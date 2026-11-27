# Storage accounting and write admission (stage B6)

This describes how the backend decides whether a write to the main database
(`data\app\threat.db`) may happen, how it bounds the space that write can use, how
it checks afterwards, and what happens when something goes wrong. Code:
`backend/threat_api/storage/` (`state.py`, `reserve.py`, `admission.py`,
`inventory.py`, `operator_actions.py`, `migration.py`).

**What this is not.** The limit `L` and the per-write reserves are *operational*
limits enforced by the application. They are not a hard physical cap on the disk,
and they do not make the database safe against power loss (see "What is not
guaranteed").

## 1. The only write path

Every write to the main database goes through `admitted_transaction(class)`:

1. Refuse if this SQLite version is not the validated one (3.45.1), or the class was
   blocked in memory after a failed follow-up.
2. Take the process-wide admission mutex (time-out: the busy time-out → `503
   database_busy`).
3. Open an unpooled connection; apply and read back `journal_mode=WAL`,
   `foreign_keys=1`, `busy_timeout`, `synchronous` (NORMAL, or FULL for FULL-sync
   classes), `secure_delete=FAST`, `ignore_check_constraints=0`; `BEGIN IMMEDIATE`.
4. Read the storage state (`PRAGMA user_version`, section 4). Refuse if the class is
   pending or blocked, if any migration is pending or blocked, or if the state is
   invalid → `503 storage_write_refused`.
5. Measure `U0` (page_count × 4096 + WAL file + WAL-index file), `P0` (page_count),
   `F0` (freelist_count); compute the class's bound (section 2) and refuse unless it
   fits (section 3) → `507 insufficient_storage_reserve`.
6. `max_page_count = P0 + N`, read back (SQLite stops transient growth:
   `SQLITE_FULL` → `507 storage_limit_reached`).
7. The caller's statements.
8. **D15**: `Δused = (P_end − P0) + (F0 − F_end) ≤ N`, read on the same connection
   before COMMIT, else ROLLBACK (`507 storage_limit_reached`). This bounds *net* page
   use; total allocations are bounded separately by the operation inventory.
   SQLite may roll back by itself after `SQLITE_FULL`; the code rolls back only if a
   transaction is still open.
9. Set the class's pending bit in `user_version` (built from the stored bits).
10. COMMIT: the write and its pending bit become durable together or not at all.
11. Measure `ΔU` (still under the mutex). Then one header-only transaction
    (`max_page_count` = current page count, so it can allocate nothing): within
    reserve → clear the pending bit (synchronous=NORMAL); above → set the blocked bit
    and clear pending (synchronous=FULL). If this follow-up fails, the pending bit
    stays and the class is also blocked in memory. **A reserve is never raised
    automatically.**

Enforcement (D20):

* the application's pooled engine has a SQLite **authorizer** that refuses INSERT,
  UPDATE, DELETE, schema changes and state-changing pragmas on the main database
  when the statement is prepared;
* a SQLAlchemy **commit guard** refuses any COMMIT outside an admitted transaction,
  unless the engine is a registered reviewed exception: `migration` (only the
  migration guard's engine, `migrations/env.py`) or `test-fixture` (test set-up
  only). The guard is installed on import and checked by every test;
* `tests/test_admission_coverage.py` parses the source and fails on any `.commit()`,
  raw `BEGIN`/`COMMIT`, `sqlite3.connect`, `create_engine` or exception registration
  outside its reviewed place, and on any write class named at a call site that is not
  in the write-path matrix (section 6).

## 2. The bound (D5, D12)

Derived from SQLite 3.45.1's B-tree code (`btree.c`: `balance` 8948–9071,
`sqlite3BtreeDelete` 9656 onward, `allocateBtreePage` 6351–6640, `freePage2`
6673–6790), with assumption **A1**: every interior page holds at least two children.

    F = N + 2·O + S·d + 2 + P                         (WAL frames)
    R = N·4096 + F·4120 + 32 + ⌈F / 4062⌉·32768        (bytes)
    d = 1 + ⌊log2(P0 + N)⌋

* `N`: net new pages allowed (also the `max_page_count` margin);
* `O`: overflow pages of the stored rows the write replaces or deletes, computed
  from SQLite's exact record format inside the transaction (validated against
  `dbstat` and page counts: no underestimate in the tests);
* `S`: operation units — insert 5 per B-tree (table + each index); update 5 for the
  table + 15 per index (delete 10 + insert 5; also covers SQLite rewriting every
  index when a table has a self-referencing foreign key, `fkey.c` 1143–1183); delete 5
  + 10 per index. B-tree counts are read from the live schema in the transaction;
* `2`: page 1 and at most one existing free-list trunk (the free-list lemma `1 + O`,
  D12: a commit touches at most the first trunk plus one page per page taken or freed,
  which N, O and S already count);
* `P`: 16 padding frames for FULL-sync commits (WAL padding when
  `POWERSAFE_OVERWRITE` is absent — the probe on the target machine showed it absent).
* 4120 = 24-byte frame header + 4096-byte page; 32 = WAL header; the WAL index grows in
  32 KiB blocks of 4062 frames (`wal.c` 1707–1725).

The follow-up transactions: clear F = 2, R = 41,040 bytes; block F = 18, R = 106,960.

## 3. Admission thresholds

    C = min(L, U0 + free disk space)
    ordinary class:  U0 + R + R_block + R_sec ≤ C
    security class:  U0 + R + R_block ≤ C
    upload (T1):     U0 + R_T1 + (R_T2 + R_block) + (R_T3 + R_block) + R_block + R_sec ≤ C
    operator command / migration: U0 + R ≤ min(L + E, U0 + free disk)

`L` = `THREAT_API_STORAGE_LIMIT_BYTES` (default 2 GiB, at most 16 GiB),
`R_sec` = 64 MiB kept for security writes, `E` = 4 MiB of emergency space for operator
commands. `python -m threat_api.cli storage status` prints every class's `N, S, d, F,
R` and admission figure **at the database's current size**, and the usage below which
uploads are admitted. Example, a fresh database (32 pages, d = 6–7):

| Class | Kind | Sync (B6-FS) | N | S | R (bytes) |
|---|---|---|---|---|---|
| T1 upload registration | ordinary | FULL | 64 | 60 | 2,363,184 |
| T2 run start | ordinary | NORMAL | 64 | 110 | 3,739,264 |
| T3 results + alerts | ordinary | FULL | 64 | 6,130 | 177,749,664 |
| failed_run | ordinary | FULL | 64 | 150 | 4,958,784 |
| T3_interrupted | ordinary | FULL | 64 | 150 | 4,958,784 |
| workflow | ordinary | FULL | 8 | 65 | 1,779,488 |
| login_success | security | FULL | 16 | 80 + 70 per eviction | counted from the sessions; at most 36,889,552 (20 evictions) |
| login_failure | security | FULL | 8 | 60 | 1,655,888 |
| audit_only | security | FULL | 8 | 20 | 667,088 |
| refresh | security | FULL | 8 | 140 | 3,633,488 |
| logout | security | FULL | 8 | 120 | 3,139,088 |
| password_change | security | FULL | 16 | 80 + 50 per active session | counted from the sessions; at most 26,968,784 |
| create_admin (account administration) | ordinary | FULL | 8 | 30 (create) / counted from the sessions (update) | 914,288 (create) |

Every FULL-sync class includes the 16-frame padding allowance P (16 × 4,120 = 65,920
bytes), which is the whole difference between the B6 and B6-FS figures.

### Durability policy (B6-FS)

`synchronous=FULL` makes SQLite sync the WAL before reporting a commit. It is used for
every class that writes an audit entry, a security decision or a run's final outcome:

| Decision | Classes | Why |
|---|---|---|
| FULL | login_success, login_failure, refresh, logout, password_change | a lost revocation, rotation, lockout count or password change after a power cut would bring back a session or a password the user believed ended |
| FULL | audit_only, workflow, create_admin (accounts), T1 | each writes an audit entry; analyst decisions and account changes are security records |
| FULL | T3, failed_run, T3_interrupted | a run's final outcome and its alerts |
| FULL | block follow-up, operator commands, migration state | storage-state changes that stop writes must not be lost |
| NORMAL | T2 (run marked running) | no audit entry; if lost, the run is still pending and start-up recovery marks it failed |
| NORMAL | pending-clear follow-up | if lost, the class is pending again: refused until an operator reviews it (fail-safe) |

FULL is what SQLite asks of the operating system. It does not prove that the data
survives a power cut: that also depends on the Windows VFS, the disk's write cache and
its controller honouring flushes, none of which was measured on the development PC
(docs/SECURITY_AND_LIMITATIONS.md).

The figures grow with `d` (the database size). Recomputed with the B6 schema and the B6-FS
policy (the alert tables add B-trees, so S for T3 is 6,130, not the 6,080 of the plan):

| Database size P0 | d | R_T3 (bytes) | Upload admission (T1 + T2 + T3 chain + R_sec) | Uploads admitted while U ≤ (L = 2 GiB) |
|---|---|---|---|---|
| 32 pages (fresh) | 7 | 177,749,664 | 251,281,856 | ≈ 1.77 GiB |
| 10,000 pages (39 MiB) | 14 | 354,899,312 | 433,334,304 | ≈ 1.596 GiB |
| 262,144 pages (1 GiB) | 19 | 481,406,688 | 563,343,680 | ≈ 1.475 GiB |
| 524,288 pages (2 GiB) | 20 | 506,727,824 | 589,365,216 | ≈ 1.451 GiB |

The plan's earlier figure (B0 ≈ 484,497,416 bytes, uploads while U ≤ ≈ 1.549 GiB at
d = 19) predates the alert indexes and is withdrawn. `storage status` prints the
figures for the real database at its current size; nothing is hard-coded. These are
worst-case bounds and an operational limit, not a disk quota: the measured T3 in the
worst-case gate used about 0.45-0.48 MB.

Login and password change count their evictions/revocations from the stored tokens
inside the transaction (`inventory.login_success_ops`, `password_change_ops`), so they
stay inside the security reserve instead of assuming all 20 sessions are touched.

## 4. Storage state in `user_version` (D16, D19, D23)

`user_version` (database header offset 60), layout 1:

| Bits | Meaning |
|---|---|
| value 0 | fresh database (every database from before B6) |
| 0–13 | blocked classes (bit = code − 1) |
| 14–27 | pending-verification classes (bit = 14 + code − 1) |
| 28–30 | layout version, must be 1 |
| 31 | must be 0 |

Class codes: 1 T1, 2 T2, 3 T3, 4 failed_run, 5 T3_interrupted, 6 workflow,
7 login_success, 8 login_failure, 9 audit_only, 10 refresh, 11 logout,
12 password_change, 13 create_admin, 14 migration.

* A pending or blocked class is refused; other classes continue (per-class isolation).
* `migration` pending or blocked refuses **every** class.
* Any other value — another layout, negative, unknown bits — is **invalid** and
  refuses every class. Reads keep working.
* Start-up only reads the state; nothing but the operator commands ever clears a
  pending or blocked bit.
* Alembic keeps its revision in `alembic_version` and never reads or writes
  `user_version`; neither does SQLAlchemy; `VACUUM` keeps it. Migrations preserve
  every bit (tested).
* **Backup and restore:** restoring a backup brings back the `user_version` the backup
  had — possibly older bits, or 0. After any restore, run `storage status` and
  reconcile the state (operator guide) before starting the server.
* **Manual editing:** never set `user_version` by hand; use the operator commands. A
  hand-set value that is not a valid layout-1 value blocks every write.

## 5. Failure behaviour

| Event | Stored state afterwards | Writes of that class |
|---|---|---|
| Body raises, D15 exceeded, `SQLITE_FULL` | unchanged (whole rollback) | allowed |
| Process killed before the operation's COMMIT | unchanged | allowed |
| Killed after COMMIT, before or during the follow-up | pending | refused until reviewed |
| Follow-up fails (disk full, I/O error) | pending (+ in-memory block) | refused until reviewed |
| Measured use above the reserve | blocked | refused until `unblock` |
| Killed after the block's COMMIT | blocked | refused until `unblock` |
| Invalid `user_version` | invalid | every class refused |

The kill cases are tested with real process termination (`os._exit` in a child
process), on Windows and POSIX alike. Disk-full cases are injected; on the Linux
workspace a full disk surfaced as `disk I/O error`, and any SQLite error in the
follow-up is treated as a failure. A real full-volume test on Windows needs a small
virtual disk and is an optional, separately approved procedure.

## 6. Write-path matrix

| File / function | Table(s) | Class | Admission | D15 | Audit | Recovery |
|---|---|---|---|---|---|---|
| `api/v1/runs.py` `_accept` | detection_runs, audit_logs | T1 | `limited_transaction` → admitted (chain T2+T3) | yes, N=64 | `detection.upload` in-txn | §5 |
| `services/runs.py` `process_run` (start) | detection_runs | T2 | admitted | N=64 | — | §5 |
| `services/runs.py` `process_run` (complete) | detection_runs, alerts, audit_logs | T3 (FULL) | admitted, policy check in-txn | N=64 | `detection.run` | §5; T3 pending → failures still recorded (D21) |
| `services/runs.py` `mark_failed` | detection_runs, audit_logs | failed_run (FULL) | admitted | N=64 | `detection.run` failed | if refused: run stays active → start-up recovery |
| `storage/recovery.py` `_finish_interrupted` | detection_runs, audit_logs | T3_interrupted (FULL) | admitted | N=64 | `detection.run` interrupted | if refused at start-up: recovery deferred, server starts read-only for it |
| `storage/recovery.py` `_audit` | audit_logs | audit_only | `audit.write` | N=8 | `quarantine.*` | counted as audit failure, retried next start-up |
| `services/auth.py` `_record_login_failure` | users, audit_logs | login_failure | admitted | N=8 | `auth.login`, `auth.lockout` | pre-checked: login refused 503 before the password check |
| `services/auth.py` `_complete_login` | users, refresh_tokens, audit_logs | login_success | admitted, evictions counted in-txn | N=16 | `auth.login`, `auth.session_evicted` | pre-checked as above |
| `services/auth.py` `refresh` | refresh_tokens, audit_logs | refresh | admitted (also its refusals) | N=8 | `auth.refresh` | 503, no token issued |
| `services/auth.py` `logout` | refresh_tokens, audit_logs | logout | admitted | N=8 | `auth.logout` | 503 |
| `services/auth.py` `change_password` | users, refresh_tokens, audit_logs | audit_only / login_failure / password_change | admitted, revocations counted in-txn | N=8/8/16 | `auth.password_change` | pre-checked: 503 before verifying |
| `services/auth.py` `create_user` (CLI `create-admin`, `create-user`, tests) | users, audit_logs | create_admin | admitted | N=8 | `user.create` | CLI prints the refusal |
| `services/auth.py` `update_account` (CLI `set-role`, `deactivate-user`, `activate-user`, `reset-password`) | users, refresh_tokens, audit_logs | create_admin | admitted (ops counted from the active sessions) | N=8 | `user.update` | CLI prints the refusal; a no-op writes nothing |
| `api/deps.py` `require_role` | audit_logs | audit_only | `audit.write_or_log` | N=8 | `authz.denied` | refused write logged; 403 unchanged |
| `api/v1/detections.py` `_run.record` | audit_logs | audit_only | `audit.write` | N=8 | `detection.analyze` | 503: no unrecorded analysis |
| `api/v1/runs.py` `export_run` | audit_logs | audit_only | `audit.write` | N=8 | `detection.export` | 503 before any byte |
| `services/runs.py` `audit_refused_upload` | audit_logs | audit_only | `audit.write_or_log` | N=8 | `detection.upload` failed | logged only |
| `services/alert_workflow.py` `apply` → `_apply_admitted` | alerts, alert_events, audit_logs | workflow | admitted (a no-op found under the lock rolls back) | N=8 | `alert.<action>` | 503; reads continue |
| CLI `init-db` / `db.migrate.upgrade_to` | schema, alembic_version, alert_policies | migration (exception) | migration guard | page ceiling per migration | — | pending until reviewed |
| CLI `storage …` (`operator_actions.change`) | audit_logs, header | operator (exception) | own space check, FULL | N=8 | `storage.*` in the same txn | audit failure → nothing changes |
| `db-status`, `storage status`, readiness | — | read only | `db/readonly.py` (`mode=ro`/`immutable=1`, `query_only`) | — | — | — |

Results files (`runs/run-<id>.db`) and the capability probe write separate files,
never the main database; they keep their B5 checks.

## 7. Migrations (D22)

See `docs/MIGRATIONS.md`. Summary: the CLI holds the process lock; a FULL-sync
header-only transaction sets `migration` pending (every class refused); Alembic runs
one transaction per migration with `max_page_count` at the plan's allowance; the result
is verified (revision, `integrity_check`, `foreign_key_check`, expected tables); only
then is pending cleared. A failure or a killed process leaves it pending until an
operator reviews it. Plain `alembic upgrade` outside the guard is refused.

## 8. SQLite assumptions

| # | Assumption | Status |
|---|---|---|
| S1 | SQLite 3.45.1 is the library in use | checked on every write; other versions: writes refused |
| S2 | WAL journal, 4096-byte pages | set and read back on every write connection |
| S3 | A1: interior pages have ≥ 2 children (depth bound) | a SQLite B-tree property; not checked at run time |
| S4 | Page and frame costs per operation as in §2 | derived from the 3.45.1 source; measured within bound in every test, never claimed as proof |
| S5 | `max_page_count` limits page-count growth of this connection's transaction | source (pager.c 5562–5568) and tested |
| S6 | `user_version` changes are transactional and only on page 1 | source (`sqlite3BtreeUpdateMeta`, btree.c 10287–10305) and crash-tested |
| S7 | `POWERSAFE_OVERWRITE` absent → 16 padding frames per FULL commit | measured by the B6 probe on the target PC (5 vs 10 frames); always reserved |

## 9. What is not guaranteed

* **Power loss or an operating-system crash** is not covered by the tests (only
  process termination is). NORMAL-sync commits can be lost after a power cut; a lost
  write loses its pending bit with it (same transaction), and a lost follow-up clear
  brings the pending bit back (safe: the class is refused until reviewed).
* The **runtime VFS and the physical disk's write-ordering/durability** on the PC are
  not verified (the probe established the build's `POWERSAFE_OVERWRITE` setting only).
* The reserve is an engineering bound from the source and A1, not a proof. The
  measured use is checked after every commit, and an overrun blocks the class.
* `L` is not a disk quota: other programs can fill the disk. Admission re-reads free
  space before every write; a disk that fills *during* a write fails that write cleanly
  (rollback) or, in a follow-up, leaves the class pending.
* Operator commands need a little space (their audit row). On a completely full disk
  they fail with nothing changed: free space first.
