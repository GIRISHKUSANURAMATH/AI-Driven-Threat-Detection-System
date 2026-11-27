# Progress checklist

Status values: done = built and verified as described; done with limitations = built and
verified, with the limitations listed in its section below; pending = not started.

| Area | Status | Verification |
|---|---|---|
| Environment inspection | done | `env_report.txt` read |
| Dataset source and licence check | done | Official UNSW page; redistribution still to confirm before publishing data |
| ML: cleaning, validation, leakage-safe splits, preprocessing | done | pytest; real run on Windows 2026-11-12 |
| ML: Logistic Regression, Random Forest, XGBoost, Isolation Forest | done | real UNSW-NB15 run on Windows, 2026-11-12 (`reports/`) |
| ML: results on the real test partition | done with limitations | macro-F1 52.62%, binary FPR 27.83%: provisional model (docs/ML_EVALUATION.md) |
| ML: model persistence, inference engine | done | Windows (B3) |
| ML: evaluation gate for changing the active model | done; ML tests verified on Windows by the owner (reported 2026-11-25; logs not seen by the developer) | 112 ML tests; never used for a promotion yet |
| Explainability (per-feature attributions) | not implemented | out of scope for this release; records carry category reliability and anomaly notes only |
| Backend B0–B4: API, database, security, authentication, model provider, detection | done | Windows |
| Backend B5: detection history and CSV upload | done with limitations | Windows, 2026-11-20: see "B5" below |
| Backend B6-0: session limit, locked login re-check, refresh limits | done | Windows, 2026-11-21: see "B6-0" below |
| Backend B6: storage admission, alerts and workflow | done; verified on Windows by the owner (reported 2026-11-25; logs not seen by the developer) | see "Release 1.0.2" below |
| B6-FS: durability policy | done; tests verified on Windows by the owner (reported 2026-11-25; logs not seen by the developer) | power-loss durability not testable here |
| B7: dashboard (frontend) | done; verified on Windows by the owner (reported 2026-11-25; logs not seen by the developer); 1.0.2 polish not yet on Windows | 30 frontend tests; browser audit of every page (workspace) |
| B8: security review and hardening, administration | done; tests verified on Windows by the owner (reported 2026-11-25; logs not seen by the developer) | see "Release 1.0" below |
| B9: local operations scripts | start.ps1 (3 runs) and stop.ps1 (2 graceful stops): Windows logs read by the developer; verify_release.ps1 stages 1-7 owner-reported; verify_alert_workflow.ps1 not yet run | see docs/FINAL_WINDOWS_VERIFICATION.md |
| Reports and exports | CSV export of scored results done (B5); no other report formats | |
| Live traffic capture | not implemented | out of scope: uploads of flow CSV files only |
| Database migration 0002 → 0003 on the real database | **done by the owner** (reported 2026-11-25), after the Backup stage | the run scored before it has no alerts by design (see "Release 1.0.2") |

## B5: detection history and CSV upload

**Verdict: COMPLETE WITH LIMITATIONS** (Windows verification finished 2026-11-20).

The table rows above date from the start of the project and were not updated for the
backend stages; this section records B5 only.

### What B5 adds

- CSV upload of flow records, scored in chunks of 5,000 rows. Upload limits: at most
  100,000 rows, and at most 25 MiB per file by default (`upload_max_bytes` in
  `backend\threat_api\config.py`, configurable from 1 KiB to 50 MiB; the value in `.env`
  was not checked).
- One results file per run (`data\app\runs\run-<id>.db`), capped at 248 MiB (`N_MAX`,
  63,488 pages of 4 KiB, in `backend\threat_api\storage\results_file.py`; this caps the
  results file, not the upload). It is checked before it is published (integrity,
  metadata, content digest, verdict counts) and published without replacing any existing
  file. Every read re-checks its size and SHA-256.
- Detection-history endpoints: run list and status, records (offsets up to 99,999),
  single records, CSV export. Export cells that a spreadsheet would run as a formula get
  a leading apostrophe (for example the dataset's `-` service value is exported as `'-`).
- Start-up recovery that moves doubtful files to `data\app\runs\quarantine\` and never
  deletes, restores or purges anything there; `python -m threat_api.cli quarantine list`.
- One server per database (exclusive process lock `data\app\threat_api.lock`, shared with
  `init-db`, `db-status`, `create-admin` and `quarantine list`); at most 2 password hashes
  at once.
- Database migration `0002_detection_runs`. SQLite migrations are atomic: each migration
  and its revision update are one transaction, so a failed `init-db` leaves the previous
  revision unchanged.

### Windows verification evidence (2026-11-20)

| Check | Result | Source |
|---|---|---|
| ML tests | 104 passed | `logs\setup_backend-20261120-210907.log` |
| Backend tests | 1,584 passed, 30 skipped | same log |
| Ruff | All checks passed | same log |
| mypy | no issues in 88 source files | same log |
| Setup | SETUP BACKEND OK | same log |
| Backup before migrating | `backups\app-before-b5-20261120-201922\` (`threat.db`, `-wal`, `-shm`) | folder listing |
| Migration | revision `0002_detection_runs`; `integrity_check` ok; 0 foreign-key problems | manual check |
| Database state after migration | existing tables and records present | manual check of the current database (not a before/after comparison) |
| End-to-end smoke test | 200 rows uploaded once (HTTP 202), 200 scored, 0 rejected, run completed; records 200 of 200; export 23,478 bytes, 200 rows | run `db11062a-4f6f-424b-bb3e-daec886f7dd2` |
| Scoring on Windows matches offline scoring | the same 200 rows scored offline with the same model bundle: 200/200 identical verdicts and categories, score difference 0 | re-scoring of the export |

The failed-migration tests (injected failures during migration `0002` and `0001`) are not
skipped on Windows and passed there as part of the 1,584. They ran on test databases; no
failed migration was attempted on the real database.

### The smoke test is not a measure of model accuracy

`data\test_uploads\b5-smoke-sample.csv` is 200 rows of `UNSW_NB15_testing-set.csv`, chosen
as 20 rows per category; its 20 Normal rows are ids 1 to 20, the first rows of the file.
It shows that upload, scoring, storage, retrieval and export work. It is far too small and
not drawn at random, so its verdicts say nothing about detection or false-alert rates.
Measured performance is in `reports\model_evaluation.json` (active XGBoost model, full
82,332-row test partition, tuned threshold 0.595: recall 0.981, false-positive rate 0.278).
`attack_score` ranks flows; it is not a probability that an attack happened.

### Tests skipped on Windows (30)

| Tests | Why skipped | What is therefore not verified on Windows |
|---|---|---|
| 12 in `test_crash_recovery.py` | use SIGKILL | recovery after the server process is killed (see limitations) |
| 14 marked POSIX-only in `test_results_storage.py` | POSIX-only behaviour | folder-flush failure handling (3), the two-name (hard-link) move and its recovery (3), physical disk allocation checks (4), symbolic-link refusal (2), no-replace rename by linking (1), lock release by a killed holder (1) |
| 1 `test_spool_folder_is_private` | POSIX permissions | the upload spool folder's privacy relies on the folder permissions Windows inherits |
| 3 symbolic-link tests (`test_a_linked_version_folder_is_refused`, `test_windows_a_symbolic_link_is_never_guarded_or_served`, `test_cleanup_never_follows_links`) | skip at run time when symbolic links cannot be created; attributed by elimination, not named in the setup log | refusal of symbolic links in those three places |

The setup log reports only the total of 30. The first 27 are skipped by markers on
Windows; the last 3 are attributed by elimination (they skip at run time when symbolic
links cannot be created). Windows has its own tests, which ran and passed, for the lock
file's sharing mode, refusal of reparse points, handle access rights and placeholder
allocation.

### Known limitations

1. Process-kill recovery is not verified on Windows: the 12 process-kill tests run on
   Linux only; on Windows, crash recovery is covered only by crashes simulated inside one
   process.
2. Quarantine move durability is unconfirmed on Windows. This implementation flushes
   folders only on POSIX systems (`fsync_folder` in `backend\threat_api\storage\fileops.py`
   does nothing on Windows), so it cannot confirm that a move's directory entries reached
   the disk, and it records every Windows move as `move_durability: unconfirmed`. A move
   may therefore not survive a power cut; files are never deleted, so a lost move leaves
   the file at its old name.
3. Quarantine record files are not signed; values rebuilt from them are labelled
   unauthenticated. Audit entries are only as trustworthy as access to the main database.
4. A byte-identical replacement of a results file would be served (the bytes are the
   verified ones). Junctions at folder level are not detected. On Linux nothing locks a
   results file between its check and its use.
5. Growth of the main database's WAL file is estimated, not capped. Physical disk
   allocation is detected, not prevented.
6. Results files are not encrypted; anyone who can read `data\app\` can read them.
7. Not exercised on Windows: uploads near the 100,000-row or 25 MiB upload limits, a
   results file near its 248 MiB cap, paging past one page of records, and the full
   82,332-row end-to-end check (run on Linux, 0 mismatches). Peak memory under load was
   measured once on Linux (about 601 MiB).
8. Preservation of the original records through the migration is not proven on the
   real database. The integrity check, the foreign-key check and the presence of tables
   and records describe the database as it is now; no before/after comparison of
   accounts, refresh tokens and audit records was recorded, and the server has been used
   since, so current row counts cannot show that the original records were kept. The
   migration tests show that a migration keeps such records unchanged, but on test
   databases only. The pre-migration backup is kept in
   `backups\app-before-b5-20261120-201922\`.
9. Future SQLite migrations cannot use `PRAGMA foreign_keys=OFF` or `VACUUM`, which do not
   work inside a transaction. PostgreSQL migration handling is checked against a stand-in
   only; no PostgreSQL server was used.
10. Mutation testing left 2 equivalent mutations; the Windows-only checks are covered by
    Windows tests but were not mutation-tested. mypy in macOS mode reports one
    `posix_fallocate` error (macOS is not a target; the call is guarded at run time).
11. The model's false-positive rate (0.278 on the test partition) is a model limitation,
    not a B5 one; the active model remains provisional.

## B6-0: session limit, locked login re-check, refresh limits

**Verdict: COMPLETE** (Windows verification finished 2026-11-21).

B6-0 is a preparatory stage before the alert work in B6. It changes only sign-in,
sessions and refresh. It adds no database migration (the schema stays at
`0002_detection_runs`) and does not change B5 storage, recovery, results files,
uploads, datasets or models. The alert stages (B6a onwards) have not started.

### What B6-0 changes

- **At most 20 active sessions per user** (`MAX_ACTIVE_SESSIONS` in
  `backend\threat_api\services\auth.py`). An active session is an unrevoked, unexpired
  refresh-token family. A login that would exceed the limit first ends the sessions
  used least recently. Least recently used is decided by the `issued_at` column of each
  session's current (unrevoked, unexpired) row in `refresh_tokens`, oldest first, with
  `id` breaking ties. Every refresh replaces the current row with a new one, so this is
  the time of the session's last refresh, or of its login if it was never refreshed.
  Each ended session gets an
  `auth.session_evicted` audit entry (family id, last use, reason, limit; no token
  values). The ended device's next refresh is refused; its current access token keeps
  working until it expires (`access_token_minutes`, 15 by default).
- **Login re-checks the account under the database write lock.** The password is
  checked first without the lock. Then one `BEGIN IMMEDIATE` transaction re-reads the
  account. If the stored password hash changed in between, the login is refused with
  401 `credentials_changed`, which does not count towards lockout. If the account was
  deactivated or locked in between, the login is refused as before. An upgraded
  password hash is written only if the stored hash is still the one that was checked.
- **Eviction, the new session and their audit entries are one transaction**, and the
  session count is taken under the write lock, so concurrent logins cannot exceed the
  limit.
- **New `backend\threat_api\db\immediate.py`:** `immediate_transaction` opens its own
  unpooled connection, applies the same connection settings as the rest of the
  application, issues `BEGIN IMMEDIATE`, and reads back `journal_mode` (wal),
  `foreign_keys` (1), `busy_timeout` (configured value) and `synchronous` (1) before
  anything is written. Any mismatch rolls back and returns 503
  `database_settings_invalid`. `backend\threat_api\db\session.py` is unchanged.
- **Ending every session of a user** (password change) now touches only unexpired,
  unrevoked tokens, so its size no longer grows with the user's history.
- **Refresh rate limits** (`POST /api/v1/auth/refresh`), in addition to the existing login
  limit:
  - per user: 30 per 60 seconds (`refresh_rate_limit`, 1 to 1,000), counted once the
    cookie's token is found and before anything is written;
  - per client address: 60 per 60 seconds (`refresh_ip_rate_limit`, 1 to 10,000), counted
    before the token is looked up;
  - window: `refresh_rate_window_seconds` (60 by default, 1 to 3,600).
  Limiter keys are `refresh-user:<user id>` and `refresh-ip:<address>`; neither the
  refresh token nor its hash is ever part of a key or a log line. A refused request
  gets 429 with `Retry-After` and writes nothing.

### Files changed (SHA-256 checked before and after copying)

| File | Change | SHA-256 after |
|---|---|---|
| `backend\threat_api\services\auth.py` | modified | `165E23492CCD980C5D5DA6F968F71DB1DBECB18984D8505204ED11F8EB7D7463` |
| `backend\threat_api\api\v1\auth.py` | modified | `3566F7B26CB7627F1EDCECD58F653A291E5624CFB7B2B5DC380527A07B1491F2` |
| `backend\threat_api\config.py` | modified (3 settings) | `847413C04B0C136AD387CD32DF85495B8CCE3C0CAA11EB8D480A279A57EF714A` |
| `backend\threat_api\main.py` | modified (2 limiters) | `10EE0E021255EA4BCAC74F35764AAA09C9CDC3CBF8B595C30458D6852C478D5D` |
| `scripts\setup_backend.ps1` | expected-count label only | `84663F2ABB116B0406DCAD9F82543C9BF8ADB91C81716AEF53E0457A674B08B3` |
| `backend\threat_api\db\immediate.py` | new | `CB8342A177721CB3D2BABE98DF0C10DCDA593B413FD87E598160ADB2835BFA8C` |
| `backend\tests\test_auth_sessions.py` | new (33 tests) | `FEEEEB6FB17850E60C5301BD0498BE4EC6E58219BD8F4CCD8C269D9176A021AA` |

Before copying, the five existing files matched their recorded hashes and the two new
paths did not exist. No existing test file was changed.

### Windows verification evidence (2026-11-21)

| Check | Result |
|---|---|
| Copied files | all 7 read back with the SHA-256 values above |
| ML tests | 104 passed |
| Backend tests | 1,617 passed, 30 skipped (B5: 1,584 passed; the 33 new tests all passed) |
| Skipped tests | the 30 skipped test IDs are exactly the same before and after B6-0 (the 30 listed under B5) |
| Ruff | passed |
| mypy | passed |
| Dependency consistency | passed |
| Database URL | no query parameters and no `file:` prefix |
| Preservation | SHA-256 manifests of `ml`, `models`, `data` and `reports` identical before and after |
| Database | `db-status` (server stopped): schema revision `0002_detection_runs` (latest `0002_detection_runs`), status up to date, exit code 0 |

The tests ran on test databases; the real database was not used by the tests. The new
tests cover: revoke-all leaving expired tokens unchanged; eviction of the least recently
used session (by last refresh, not first login); refusal of an evicted session's
refresh; no token values in eviction audit entries; eviction, new session and audit
entries rolled back together on an injected failure; 12 concurrent logins against 15
existing sessions ending with exactly 20 active sessions; `credentials_changed`, and
not counting it towards lockout; deactivation, lock and must-change set during a login;
the conditional hash upgrade; unchanged refresh rotation and reuse detection;
concurrent refreshes of one token rotating it once; no session lookup on an
authenticated request; `immediate_transaction` refusing each wrong setting (and a
database not in WAL mode) with nothing written, holding the write lock, and committing
or rolling back as a whole; the per-user and per-address refresh limits, limiter keys
and logs free of token material, concurrent limiter use, and the settings' bounds.

### Decisions recorded

- Session limit 20, least recently used first; the limit is a code constant, not a setting.
- Refresh limits 30 per user and 60 per address per 60 seconds. The address limit is
  higher because all local clients share one address; one user cannot use up the
  refreshes of everyone else.
- No deletion of refresh-token rows in B6-0 or B6. Token counts and readiness warnings
  are planned for B6a; an explicit archive-and-purge command (dry run by default,
  explicit confirmation, metadata-only archive, SHA-256 verification, bounded batches,
  audit records) is deferred to B8.

### Known limitations

1. Expired refresh-token rows are never deleted. Every login and every refresh adds a
   row (roughly 0.5 KB with its indexes), so the main database keeps growing; the
   refresh limits bound the rate, not the total.
2. The rate limiters are in-process: their counts reset when the server restarts and
   are not shared between processes. All local clients share one address, so the
   address limit acts as a limit for all users together.
3. An ended session's access token stays valid until it expires (at most
   `access_token_minutes`), because requests do not look up sessions.
4. Unchanged from B2: the wrong-password counter is updated by reading and then
   writing, so two simultaneous wrong passwords may be counted once.
5. The PostgreSQL path of `immediate_transaction` (an ordinary transaction with
   `SELECT ... FOR UPDATE`) is not tested; no PostgreSQL server was used.
6. B6-0 commits with `synchronous=NORMAL`, as before. After a power loss or operating
   system crash (not a process crash), the most recent sign-in changes, including
   revocations and password changes, can be rolled back. FULL sync for the
   security-critical writes has been decided, but no stage that implements it has been
   approved yet; it remains open until a separately approved stage includes it.

### Open items before publishing (outside B5 code)

- `.gitignore` does not exclude `data\test_uploads\` (the smoke sample holds 200 rows of
  the UNSW-NB15 testing file; the export holds the same rows' features and labels),
  quarantined results files (`*.db.quarantined`), quarantine records (`*.json`,
  `*.intent`), unfinished run files (`*.building`, `*.reserve`) or `threat_api.lock`.
  Not changed here; needs a separate decision.
- Dataset redistribution: the UNSW-NB15 terms published by UNSW (UNSWorks record "The
  UNSW-NB15 dataset", Copyright 2015 University of New South Wales,
  https://unsworks.unsw.edu.au/items/4dc0e35c-6196-4c9d-945a-c50b981e5955) grant free use
  for academic research and prohibit commercial use; redistribution is not explicitly
  addressed in that record. Permission to redistribute dataset rows or files derived from
  them (such as the smoke sample and its export) must be confirmed with the authors
  before publishing them.
- The table at the top was brought up to date in release 1.0 (2026-11-25).

## B6: storage admission, alert policy and workflow

**Verdict: IMPLEMENTED IN WORKSPACE, WORKSPACE-TESTED, NOT YET VERIFIED ON WINDOWS.**
The database migration (0002 → 0003) **requires operator approval** and has not been
run on the real database. Do not mark B6 verified until `scripts\verify_b6.ps1` stages
1, 2, 5 and 6 have passed on the development PC.

### What B6 adds

- **B6a, storage admission** (`docs/STORAGE_ACCOUNTING.md`, `docs/OPERATOR_GUIDE.md`):
  - Every main-database write runs in `admitted_transaction(class)`. There are 14 write
    classes.
  - The source-derived reserve is F = N + 2O + S·d + 2 + P, with the free-list lemma
    1 + O (D12).
  - The D15 net-page check runs before COMMIT.
  - The per-class pending and blocked state lives in `user_version` (layout 1, D16 and
    D19).
  - A commit guard and a prepare-time authorizer close all 13 earlier bypasses (D20).
  - `failed_run` is a class of its own (D21).
  - Migrations run under the migration guard (D22).
  - `storage resolve-invalid` blocks every class, and the operator then unblocks
    classes one at a time (D23).
  - The operator commands are `storage status`, `resolve-pending`, `unblock` and
    `resolve-invalid`. Each state change commits atomically with its audit row.
  - `db-status` opens the database read-only.
  - Only SQLite 3.45.1 may write.
- **B6b, alerts** (`docs/ALERTS.md`):
  - Policy v1, stored with its hash.
  - Only `attack` verdicts with a score ≥ 0.95 alert, in three bands.
  - Grouping streams during scoring and tracks at most 100,000 keys.
  - At most 400 alerts per run, including at most 3 overflow alerts (one per band).
  - Ranking is deterministic.
  - Members are read from the results file with strict query-plan checks.
  - Triggers stop alerts being deleted and stop events and policies being changed.
  - Runs from before B6 report `alerts_generated: false` and are never backfilled.
- **B6c, workflow**:
  - Actions: acknowledge, assign, unassign, resolve (with one of four dispositions),
    reopen (back to investigating), and note (at most 2,000 characters).
  - Concurrency is optimistic, using `row_version`.
  - A request that would change nothing writes nothing.
  - At most 200 events per alert, and 60 actions per minute per user.
  - Each change is one `workflow` admission (N = 8 pages).
- **Migration 0003_alerts**:
  - Adds three tables and four nullable `detection_runs` columns; existing rows are
    not rewritten.
  - The downgrade refuses while any alert exists.
- **Documentation**:
  - New: `README.md`, `docs/ARCHITECTURE.md`, `docs/API.md`,
    `docs/SECURITY_AND_LIMITATIONS.md`, `docs/TEST_EVIDENCE.md`,
    `docs/WINDOWS_VERIFICATION_B6.md`.
  - Also: the storage, alert, migration and operator documents.

### Workspace evidence (2026-11-22, Linux; not Windows)

- Backend: 1,854 tests, 1,847 passed, 7 skipped (Windows-only), 0 failed.
- ML: 104 passed.
- Ruff: clean.
- Mypy: clean (112 backend files, 13 ML files).
- T3 worst-case gate: 49 pages net (target ≤ 56, limit 64).
- Expected on Windows at the time: **1,824 passed, 30 skipped** (release 1.0: 1,866). These are the same 30 skip sites
  as above; B6 adds no skip.

### Decisions recorded

- Reserves are recomputed from the live schema at every write. With the B6 schema, S for
  T3 is 6,130. At d = 19, R_T3 ≈ 481 MB, and uploads are admitted while U ≤ ≈ 1.475 GiB
  (L = 2 GiB).
- The earlier figure of 484,497,416 bytes (≈ 1.549 GiB) is withdrawn.
- FULL sync for the security classes was assigned to B6-FS, implemented in release 1.0.

### Known limitations

See `docs/SECURITY_AND_LIMITATIONS.md` (12 items). In short:

- Power loss, OS crashes and the PC's VFS and disk durability are not covered.
- Reserves are an engineering bound, not a disk quota.
- A real full volume has been tested only on Linux.
- A restored backup brings back its own `user_version`.
- `verify_b6.ps1` has never been executed; there was no PowerShell in the workspace.
- Grouping memory has been measured on Linux only.

### Open items

- `.gitignore` ignores `*.db` but not the `threat.db.json` record that the Backup stage
  writes next to the backup under `backups\`. The record holds paths and a hash, not
  secrets. Not changed here; it needs a decision.

## Release 1.0: B6-FS, B7, B8, B9 and the ML evaluation gate (2026-11-25)

**Status: IMPLEMENTED IN WORKSPACE, WORKSPACE-TESTED, TRANSFERRED; NOT YET VERIFIED ON
WINDOWS.**
* The real database is still at `0002_detection_runs`. The 0003 migration **requires
  owner approval** (docs/WINDOWS_VERIFICATION.md, stage 5).
* Do not mark any of this verified until `scripts\verify_release.ps1` stages 1–3 and
  6–7 pass on the development PC.

### What was added
* **B6-FS.** `synchronous=FULL` for every class with an audit entry, a security decision
  or a run outcome; T2 alone stays NORMAL. The reserves were recomputed: each FULL class
  gains the 16-frame padding (65,920 bytes). Policy table: docs/STORAGE_ACCOUNTING.md.
* **B7.** The React/TypeScript dashboard in `frontend/`, served by the backend at `/`,
  plus read-only endpoints `GET /alerts`, `GET /dashboard/summary` and
  `GET /users/assignable`.
* **B8.**
  * CORS now defaults to none: the old default, localhost:5173, would have let other
    local Vite projects read API responses.
  * Account administration through the CLI (`create-user`, `set-role`,
    `deactivate-user`, `activate-user`, `reset-password`, `list-users`), admitted and
    audited, with a last-admin guard.
  * Read-only admin views `GET /admin/audit` and `GET /admin/users`.
  * The process lock is now taken before the database exists.
  * A workflow no-op found under the write lock now writes nothing.
  * A full disk before commit is now reported as 507.
* **B9.** `setup_frontend`, `start`, `stop` (graceful, through the server's stop token),
  `check_health`, `backup_db` and `verify_release` scripts. The server writes its PID
  file only after it has started.
* **ML.** Training saves candidates only. `python -m threat_ml.promote` is the gate for
  changing the active model. The active model, its reports and its thresholds are
  unchanged.

### Workspace evidence (Linux; not Windows)
* **Backend:** 1,896 tests: 1,889 passed, 7 skipped (Windows-only), 0 failed.
  Ruff clean; Mypy clean (119 files).
* **ML:** 112 passed; Ruff and Mypy clean.
* **Frontend:** 27 tests passed; typecheck, ESLint, production build; `npm audit`
  0 vulnerabilities.
* **Real browser** (headless Chrome against the real server and the built dashboard):
  all 11 workflow steps passed, with no CSP violations. It ran with the synthetic model
  and with the real XGBoost model on `b5-smoke-sample.csv` (61 alerts).
* **Expected on Windows:** backend 1,866 passed, 30 skipped (the same 30 skips as
  above); ML 112; frontend 27.

### Known limitations
`docs/SECURITY_AND_LIMITATIONS.md` (15 items) and `docs/TESTING.md` ("Not tested
anywhere"). The main ones:
* no evidence for power loss or the PC's VFS and disk durability;
* the PowerShell scripts have never been executed;
* the dashboard was tested in headless Chrome on Linux only;
* the provisional model's high false-positive rate.

## Release 1.0.1: Windows server-process identity (2026-11-25)

**Status: FIXED IN WORKSPACE, WORKSPACE-TESTED; NOT YET VERIFIED ON WINDOWS.**

* **Owner's report (Windows).** `test_a_stop_request_with_the_token_stops_the_server_cleanly`
  failed: `Popen` PID 792, while `server.pid` and uvicorn both reported 24348.
* **Cause.** The PC's `.venv\pyvenv.cfg` points to the base Python 3.11.9, and
  `.venv\Scripts\python.exe` (274,712 bytes) is CPython's venv redirector. It runs the
  base `python.exe` as a child process and waits for it.
  `uvicorn.Server.run()` (uvicorn 0.54.0) serves in its own process, and the backend
  starts no other process. So 792 is the redirector and 24348 the server. The PID file
  was right; the test was wrong.
* **Defects found along the way.**
  1. Test clean-up killed only the redirector, which can leave the server running.
  2. `stop.ps1 -Force` trusted any Python process with the PID-file PID. If that PID had
     been reused after a crash, it could kill an unrelated program.
  3. `start.ps1` showed the redirector's PID as the server's, and it accepted a stale
     PID file as "ready".
* **Fixed in.** `backend/threat_api/run.py` (`parent_pid`; millisecond `started_utc`),
  `scripts/common.ps1`, `scripts/stop.ps1`, `scripts/start.ps1`, and new tests:
  `tests/proctree.py`, `tests/launcher_shim.py`, `tests/test_run_stop.py`,
  `tests/test_stop_script.py`.
* **Workspace evidence (Linux, Python 3.11.18, uvicorn 0.54.0, PowerShell 7.4.6):**
  * Backend: 1,903 tests, 1,896 passed, 7 skipped (Windows-only), 0 failed. Ruff check
    is clean. Mypy is clean, both native and `--platform win32`.
  * The old assertion fails behind a launcher (server PID = launcher PID + 1), exactly
    as on Windows.
  * A mutation that writes the launcher's PID fails 4 tests.
  * Removing the reused-PID check makes `-Force` kill the unrelated process, and the
    test catches it.
* **Not tested anywhere.** `start.ps1`. Windows PowerShell 5.1 itself.
* **Expected on Windows:** 1,873 passed, 30 skipped.

## Release 1.0.2: release-completion audit (2026-11-25)

**Owner-reported Windows results (2026-11-25; the developer did not see the logs):**
* Migration to `0003_alerts`.
* `verify_release.ps1` stages Preflight, Tests, Rehearse, Backup, Migrate and
  PostMigration.
* Backend, ML and frontend tests; Ruff, Mypy and the frontend build.
* `start.ps1`, admin sign-in and the dashboard. The dashboard showed 200 flows,
  192 attack, 4 suspicious, 4 benign, and 0 open alerts.

**Why 0 alerts.** The PC has one run (results file dated 2026-11-20 20:39 IST), scored at
B5 before migration 0003. Alerts are generated when a run completes, and migration 0003
never backfills older runs (by design, docs/MIGRATIONS.md). So that run's 192 attack
verdicts have no alerts.
* **Reproduced in the workspace** with the real model and the same file:
  * B6-0 code at 0002, migrated with the current code: 200/192/4/4 with 0 alerts, and
    `alerts_generated: false`.
  * The same file uploaded again on 0003: **61 alerts from 161 eligible flows**
    (attack verdict with score ≥ 0.95; 8 low, 20 medium, 33 high).
  * The other 31 attack verdicts score below the 0.95 alert threshold.
* **Nothing was weakened.** The policy and thresholds are unchanged, and no alerts were
  created.

**Defects fixed (workspace-tested; not yet on Windows):**
1. The Overview showed attack verdicts beside 0 alerts with no explanation.
   * The summary now reports `runs_without_alerts`,
     `attack_verdicts_without_alerts`, `alert_eligible_flows` and `alert_min_score`.
   * The Overview shows a notice, and the open-alerts card says how many flows met the
     policy.
2. Mobile layout: at 360–390 px the Overview scrolled sideways. A wide table stretched
   its card past the screen, because grid items default to `min-width: auto`. Cards now
   use `min-w-0`; no page scrolls sideways at 360, 390, 768 or 1400 px.
3. Dates wrapped mid-value in key–value panels ("10:3 / 3 PM"; the model's raw training
   timestamp). Values now wrap at spaces, and the training date is formatted.
4. Alert history said "4 of 200 events", which reads as missing events; 200 is the cap.
   It now says "4 events; at most 200 per alert".
5. "1 runs" is now "1 run".

**Workspace evidence:**
* **Full API workflow, real model** (`e2e/workflow.py`, workspace only):
  * sign-in;
  * upload; scoring; run history; the run's alerts (61) and members;
  * acknowledge, assign, note, unassign, resolve, reopen (each audited);
  * a stale version gives 409;
  * CSV export (200 rows; audited);
  * audit log; readiness ready; analyst refused the audit log (403); no token gives
    401.
* **Browser audit of every page**, in the owner's state then after a re-upload:
  * no dead links;
  * expected API errors only: the first-load 401 session check, and the 409 duplicate
    refusal before ticking "Upload again";
  * the alert workflow through the UI; the audit log shows each action;
  * sign-out.

## Release 1.0.3: overnight completion (2026-11-26)

See `docs/FINAL_RELEASE_REPORT.md` (completion about 90% by weighted checklist),
`docs/FINAL_WINDOWS_VERIFICATION.md` (evidence per check; the remaining Windows steps)
and `docs/REMAINING_LIMITATIONS.md`.

**Remaining.** The alert workflow on Windows (`scripts\verify_alert_workflow.ps1
-Confirm`), the favicon decision, and a clean installation on a second Windows machine.

## Releases 1.0.4 to 1.0.8: current status (2026-11-26)

Where this section and the checklist table or the 1.0.3 section above differ, this
section is current. Changes per release are in `CHANGELOG.md`; the evidence is in
`docs/FINAL_RELEASE_REPORT.md` and `docs/FINAL_WINDOWS_VERIFICATION.md`.

**Resolved since 1.0.3.**
* Alert workflow on Windows: `scripts\verify_alert_workflow.ps1 -Confirm` passed on
  2026-11-26, all 29 checks.
* Favicon: `frontend\public\favicon.svg` is the original SVG again (Preflight, 233 of
  233 files).

**Release 1.0.8 test totals.** Windows: backend 1,911 passed and 31 skipped, ML 113
passed, frontend 41 passed. Workspace: backend 1,935 passed and 7 skipped. No test
failed.

**Remaining.** A clean installation on a second Windows machine (optional; a clean
installation on Linux passed). The model is still the provisional research model
described in `docs/REMAINING_LIMITATIONS.md`.
