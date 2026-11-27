> **Superseded** (release of 2026-11-25) by docs/WINDOWS_VERIFICATION.md and scripts\verify_release.ps1. Kept unchanged below as the record of stage B6.

# Stage B6: Windows verification and migration procedure

Everything here runs on your PC, by you, in Windows PowerShell 5.1. Run one stage at a
time, read its result, and continue only when it ends in `ALL CHECKS PASSED`. Each
stage writes a log to `%USERPROFILE%\b6-verify\`.

| Stage | Changes the database? | Needs your approval first |
|---|---|---|
| 1 Preflight | no (read only) | no |
| 2 Tests | no (tests use temporary databases) | no |
| 3 Backup | no (writes a new backup file only) | no |
| 4 Migrate | **yes** (0002 → 0003) | **yes**: `-ConfirmMigration` |
| 5 PostMigration | no (read only) | no |
| 6 Smoke | only the normal sign-in writes (session row, audit entry) | no |

Before you start: stop the server (close its window or press Ctrl+C). Every stage
except Smoke checks that nothing is listening on port 8000. The CLI commands also
refuse to run while the server holds the process lock.

The command for every stage has this form (copy the whole line):

    powershell -ExecutionPolicy Bypass -File "D:\AI-Driven Threat Detection System\scripts\verify_b6.ps1" -Stage Preflight

## 1. Preflight (read only)

Checks:
* the server is stopped;
* Python is 3.11.9 and SQLite is 3.45.1;
* `pip check` passes;
* every transferred file matches `scripts\b6_manifest.sha256`;
* a hash snapshot of `ml`, `models`, `reports`, `data\raw` and `data\test_uploads` is
  recorded in `%USERPROFILE%\b6-verify\`;
* a read-only database inspection, `db-status` and `storage status` run, and the
  database files are unchanged afterwards.

Expected output, among other lines:

    PASS: Python is 3.11.9 (got 3.11.9)
    PASS: SQLite is 3.45.1 (got 3.45.1)
    PASS: every file matches scripts\b6_manifest.sha256
    Schema revision: 0002_detection_runs
    Storage state (user_version): 0x00000000
    integrity_check: ok
    foreign_key_check: 0 problem(s)
    Schema revision: 0002_detection_runs (latest: 0003_alerts)
    Status: out of date. Run: python -m threat_api.cli init-db
    PASS: db-status reports out of date (exit code 1)
    T3               not available: table 'alerts' does not exist: run init-db first
    Upload reserve: not available until the schema is up to date (run init-db).
    PASS: database, -wal and -shm unchanged by the read-only commands
    STAGE Preflight: ALL CHECKS PASSED

If it fails:
* **Manifest `DIFFERS` or `MISSING`.** A file was not transferred correctly. Do not
  continue; tell me which file.
* **SQLite is not 3.45.1.** Writes would be refused by design. Do not continue.
* **The server is listening.** Stop it and run the stage again.
* **`storage state` is not `0x00000000`.** Something has set the storage state. Do
  not continue; send me the `storage status` output.

## 2. Tests (no database change)

Runs, in order:
* the ML tests, Ruff and Mypy;
* the B6 storage, crash, admission and migration tests;
* the T3 page gate;
* the alert and workflow tests;
* the full backend suite, Ruff and Mypy (`threat_api` and `tests`).

Afterwards it compares the protected folders with the Preflight snapshot and checks
that the real database was not touched.

This stage takes about 15–30 minutes. Expected:

    ML tests: 104 passed
    Backend full suite: 1824 passed, 30 skipped
    T3 page gate lines such as: [T3 page gate] earlier_runs=0 growth=49 net=49 ...
    PASS: ml, models, reports, data\raw, data\test_uploads unchanged
    PASS: real database untouched by the tests
    STAGE Tests: ALL CHECKS PASSED

The 30 skips are the same 30 as in B5/B6-0:
* 12 `test_crash_recovery.py` tests that need SIGKILL;
* the other skip sites listed in `PROGRESS.md` ("Tests skipped on Windows (30)").

B6 adds no skips. Its crash tests use `os._exit` in child processes, which works on
Windows.

If a different skip count appears, or any test fails: do not migrate. Send me the
log's `short test summary info` section.

## 3. Backup (writes a new file only)

The stage copies `data\app\threat.db` with SQLite's online backup API into
`backups\app-before-b6-<timestamp>\threat.db`. It then runs `integrity_check` on the
copy and records the copy's SHA-256 in `threat.db.json` next to it. It refuses if
the target exists or a `-wal` file shows the database is still open.

Expected:

    "integrity_check": ["ok"]
    "user_version": "0x00000000"
    Backup file: D:\AI-Driven Threat Detection System\backups\app-before-b6-<timestamp>\threat.db
    STAGE Backup: ALL CHECKS PASSED

Keep this backup. It is the only rollback once alerts exist.

## 4. Migrate (changes the database; only after you approve it)

    powershell -ExecutionPolicy Bypass -File "D:\AI-Driven Threat Detection System\scripts\verify_b6.ps1" -Stage Migrate -ConfirmMigration -BackupFile "D:\AI-Driven Threat Detection System\backups\app-before-b6-<timestamp>\threat.db"

The stage refuses unless:
* `-ConfirmMigration` is given;
* the backup's hash matches its record;
* the server is stopped.

It then runs `init-db`, which goes through the migration guard:
1. set the `migration` pending bit (every write refused);
2. apply 0003 in one transaction with a page ceiling;
3. verify the revision, `integrity_check`, `foreign_key_check` and the tables;
4. clear the bit.

Expected:

    Schema revision: 0003_alerts (latest: 0003_alerts)
    DATABASE READY
    Storage state: 0x10000000 valid=True blocked=[] pending=[]
    Writes: allowed
    STAGE Migrate: ALL CHECKS PASSED

If it fails, the database stays refused for writes (`migration` pending). That is
intended. Do not run `init-db` again and do not edit the database. Send me:
* the log;
* the output of `storage status`.

The recovery options (`docs/MIGRATIONS.md`) are:
* review the database, then resolve the pending state; or
* restore the backup (needs your explicit decision).

## 5. PostMigration (read only)

Expected:

    Schema revision: 0003_alerts
    Storage state (user_version): 0x10000000
    integrity_check: ok
    foreign_key_check: 0 problem(s)
    rows in alert_policies: 1
    rows in alerts: 0
    Status: up to date
    Writes: allowed
    An upload (T1 with room for T2 and T3) needs ... bytes: admitted while U <= ... bytes
    PASS: db-status, storage status and inspection changed nothing on disk
    STAGE PostMigration: ALL CHECKS PASSED

The row counts of `users`, `refresh_tokens`, `audit_logs` and `detection_runs` must
equal those printed by the Preflight inspection.

## 6. Smoke (server running)

Start the server in a second window and leave it running:

    cd "D:\AI-Driven Threat Detection System\backend"
    ..\.venv\Scripts\python.exe -m threat_api.run

Then run `-Stage Smoke` in the first window. It asks for an admin username and
password. The password is read as a secure string, never shown and never logged; the
token is not printed.

Expected:

    readiness: status=ready database=ok storage=ok blocked=[] pending=[] alert_policy=ok model=...
    STAGE Smoke: ALL CHECKS PASSED

Optional manual check in the browser or with your usual client:
1. upload `data\test_uploads\b5-smoke-sample.csv`;
2. open `GET /api/v1/detections/runs/{id}/alerts`;
3. acknowledge one alert with its `row_version`.

The alerts reflect the provisional model, not proven detection accuracy.

## Optional, separately approved: a real full-disk test

A real disk-full test on Windows needs a small virtual disk (`diskpart`, which needs
administrator rights). It is not part of this procedure. Do not run it unless you
decide to; ask me for the exact steps first.
