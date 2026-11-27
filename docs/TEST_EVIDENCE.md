> **Superseded** (release of 2026-11-25) by docs/TESTING.md. Kept unchanged below as the record of stage B6.

# Test evidence for stage B6

Status labels:
* **Workspace-tested**: run in the Linux workspace (Python 3.11.18, SQLite 3.45.1, the
  same pinned packages as the PC).
* **Windows-verified**: run by the owner on the PC. **Nothing in B6 is
  Windows-verified yet.**
* **Not yet verified**: not run anywhere.

## Workspace results (2026-11-22)

| Check | Result |
|---|---|
| Backend tests (`pytest`, JUnit report) | 1,854 tests: **1,847 passed, 7 skipped, 0 failed, 0 errors** (400 s) |
| ML tests | 104 passed |
| Ruff (backend, ml, `scripts/b6_db_tools.py`) | clean |
| Mypy, backend `threat_api` + `tests` | no issues in 112 source files |
| Mypy, ml `threat_ml` | no issues in 13 source files |
| `pip check` | no broken requirements |
| T3 worst-case page gate | net growth 49 pages (target ≤ 56, hard limit 64); measured 447,904 B against a 177,749,664 B reserve; with 3 earlier runs, 476,744 B against 203,070,800 B |

The 7 Linux skips are the 7 Windows-only tests in `test_results_storage.py`; they run
on Windows. On Windows the expected result is **1,824 passed, 30 skipped**, the
same 30 skip sites as B5/B6-0 (`PROGRESS.md`). B6 adds no skip.

## What the B6 tests cover (all workspace-tested)

| Area | Tests |
|---|---|
| Storage state encode/decode, all layouts, invalid values, per-class isolation | `test_storage_state.py` (12) |
| Admission: reserve formula, overflow estimate, D15 (free-list reuse, free-then-reallocate, insert-then-delete, delete-then-insert, interleaving, growth beyond the ceiling), `SQLITE_FULL`, disk I/O errors, reserve refusal, security reserve, overrun → block, failed follow-up → pending, no recursive audit, concurrency, mutex time-out, cross-process lock contention, commit guard, prepare-time authorizer | `test_admission.py` (38) |
| Every write site and class (static AST scan and runtime commit tracing) | `test_admission_coverage.py` |
| Crash recovery with real child-process termination (`os._exit`): before the operation's COMMIT, after it, during the clear, before and after the block; repeated restarts; operator actions; audit-failure rollback; resolve-invalid then unblock one class at a time | `test_pending_recovery.py` (10) |
| Migration guard: 0003 on a B5 copy keeps every row and constraint, page plans, block bits preserved, `user_version = 0` accepted, invalid state refused, verification failure and a killed migration stay pending, space refusal, Alembic outside the guard refused, downgrade refused while alerts exist, `db-status` and `storage status` change nothing (also on an unmigrated B5 database) | `test_migration_guard.py` (12) |
| Alerts: eligibility, bands and boundaries, grouping, deterministic ranking, high_volume, 400 cap and overflow, bounded tracked groups (memory), duplicate refusal, triggers, policy hash, members partition, keyset order, strict query plans | `test_alerts.py` (23) |
| Alert API and workflow: lifecycle, every transition, no-ops (including a no-op found only under the write lock), stale `row_version`, concurrent changes, roles, assignee validation, notes, 200-event cap, rate limit, stopped class, admission class, no deletion | `test_alerts_api.py` (21) |

## Linux-only scratch evidence (not part of the test suite)

* A real full disk (6 MiB and 40 MiB tmpfs) with the workspace code:
  * a migration that does not fit is refused before it starts;
  * a write on a full disk is refused as `DiskFull` with nothing written;
  * a disk that fills during the follow-up leaves the class pending, and a restart
    keeps it refused.

  On Linux the full disk surfaced as `disk I/O error` as well as `SQLITE_FULL`; both
  are handled. A real full volume on Windows is **not yet verified**; it needs an
  optional, separately approved virtual-disk test.
* The whole B5 → B6 procedure (inspect, backup, `init-db`, inspect, `db-status`, a
  second `init-db`) was rehearsed on a scratch B5 database built with the B6-0 code.
  The PC's real database has **not** been migrated.

## Not covered anywhere

* **Power loss and operating-system crashes.** Only process termination is tested.
* **The PC's runtime VFS and physical disk durability.**
* **Detection accuracy.** Synthetic tests prove the grouping and workflow rules, not
  how well the model detects real attacks.
* **`scripts/verify_b6.ps1` itself.** It has not been executed anywhere, because
  PowerShell is not available in the workspace. It is written for Windows
  PowerShell 5.1 and its first run on Windows is its first execution.
