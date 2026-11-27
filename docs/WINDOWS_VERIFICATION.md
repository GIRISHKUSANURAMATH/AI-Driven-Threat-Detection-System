# Windows verification and the 0002 → 0003 migration

You run everything here on the Windows PC that holds the installation, in Windows
PowerShell 5.1, from the project folder, one stage at a time.
* Continue only when a stage ends with `ALL CHECKS PASSED`.
* Each stage writes a log to `%USERPROFILE%\threat-verify\`.
* This guide replaces `WINDOWS_VERIFICATION_B6.md`.

| Stage | Changes the real database? | Needs your approval |
|---|---|---|
| 1 Preflight | no (read only) | no |
| 2 Tests | no (tests use temporary databases) | no |
| 3 Rehearse | no: migrates a **copy** in `%TEMP%` | no |
| 4 Backup | no: writes a new `backups\app-before-b6-<time>\` folder | no |
| 5 Migrate | **yes** (0002 → 0003) | **yes**: `-ConfirmMigration` |
| 6 PostMigration | no (read only) | no |
| 7 Smoke | only one sign-in (its session row and audit entry) | no |

**Before you start.** Stop the server if it runs (`scripts\stop.ps1`, or Ctrl+C in its
window). Stages 1–6 refuse to run while it does.

Every stage is run the same way; replace the stage name:

    powershell -ExecutionPolicy Bypass -File .\scripts\verify_release.ps1 -Stage Preflight

The script's default `-Root` is the original development folder. If your project folder
is anywhere else, add `-Root "$PWD"` to every `verify_release.ps1` command.

## 1. Preflight

**Checks:**
* the server is stopped;
* Python 3.11.9, SQLite 3.45.1, Node.js present;
* `pip check`;
* every transferred file matches `scripts\release_manifest.sha256`;
* a hash snapshot of `ml`, `models`, `reports`, `data\raw` and `data\test_uploads`,
  saved to `%USERPROFILE%\threat-verify`;
* a read-only database inspection, `db-status`, `storage status`;
* the database files are unchanged afterwards.

**Expected** (lines like these):

    PASS: Python is 3.11.9 (got 3.11.9)
    PASS: SQLite is 3.45.1 (got 3.45.1)
    PASS: every file matches scripts\release_manifest.sha256
    Schema revision: 0002_detection_runs
    Storage state (user_version): 0x00000000
    integrity_check: ok
    foreign_key_check: 0 problem(s)
    Status: out of date. Run: python -m threat_api.cli init-db
    T3               not available: table 'alerts' does not exist: run init-db first
    PASS: the read-only commands changed nothing on disk
    STAGE Preflight: ALL CHECKS PASSED

**If a check fails:**
* A manifest file is `DIFFERS` or `MISSING`: the transfer is incomplete. Stop and tell
  me which file.
* SQLite is not 3.45.1: writes would be refused by design. Stop.
* The storage state is not `0x00000000`: stop and send me the `storage status` output.

## 2. Tests (about 20–40 minutes)

Runs, in order:
* ML: tests, Ruff, Mypy;
* backend: the full suite, the T3 page gate, Ruff, Mypy;
* frontend: `npm ci`, typecheck, lint, tests, build (`setup_frontend.ps1 -Check`);
* then compares the protected folders with the Preflight snapshot and checks that the
  real database was not touched.

**Expected:** ML 113 passed · backend 1,911 passed, 31 skipped · frontend 41 passed ·
`STAGE Tests: ALL CHECKS PASSED`.

The stage checks these totals exactly (`PASS: backend totals are exactly …`).

**About the 31 skips.** They are listed in `docs/TESTING.md`: SIGKILL (12), POSIX-only
behaviour (14), POSIX permissions (1) and symbolic links (4). Any other number means
something changed: send me the `short test summary info` part of the log. **Do not migrate after a failure.**

## 3. Rehearse (migrates a copy, not your database)

The stage:
1. copies `data\app\threat.db` with the backup API into
   `%TEMP%\threat-rehearsal-<time>\`;
2. runs `init-db` against the copy (through `THREAT_API_DATABASE_URL`);
3. checks that the copy is at `0003_alerts` with integrity and foreign keys intact;
4. confirms the real database is byte-for-byte unchanged.

**Expected:** `DATABASE READY` for the copy, then `PASS: the real database is unchanged`.
The copy stays in `%TEMP%`; delete it yourself when done.

## 4. Backup

Writes `backups\app-before-b6-<time>\threat.db` and `threat.db.json`. The record holds
the SHA-256, `integrity_check` and the storage state. The stage never overwrites
anything; your `backups\app-before-b5-...` folder is untouched.

**Keep this backup.** Once alerts exist, restoring it is the only way back to the
previous version.

## 5. Migrate: only after you approve it

    powershell -ExecutionPolicy Bypass -File .\scripts\verify_release.ps1 -Stage Migrate -ConfirmMigration -BackupFile "$PWD\backups\app-before-b6-<time>\threat.db"

**It refuses unless:**
* `-ConfirmMigration` is given;
* the backup still matches its SHA-256 record;
* the server is stopped.

**What `init-db` then does**, under the migration guard (`docs/MIGRATIONS.md`):
1. sets the pending migration state, so every write is refused;
2. applies 0003 in one transaction with a page ceiling;
3. verifies the revision, `integrity_check`, `foreign_key_check` and the schema;
4. clears the state.

**Expected** (lines like these):

    DATABASE READY
    Storage state: 0x10000000 valid=True blocked=[] pending=[]
    Writes: allowed

**If it fails,** the database stays refused for writes, which is intended. Do not run
it again and do not edit the database. Send me the log and the `storage status` output.

## 6. PostMigration (read only)

**Expected:** `0003_alerts`, storage state `0x10000000`, integrity and foreign keys ok,
`Status: up to date`, `Writes: allowed`, your accounts listed, and no change on disk.

## 7. Smoke (server running)

Build the dashboard if stage 2 did not (`scripts\setup_frontend.ps1`), then start the
server:

    powershell -ExecutionPolicy Bypass -File .\scripts\start.ps1

Then run `-Stage Smoke`. It checks:
* the dashboard page and its content security policy;
* `/health`;
* an admin sign-in (password read as a secure string, never shown or logged);
* readiness, the dashboard summary, the alert list, and the audit entry of that
  sign-in.

**Expected:** `readiness: status=ready ... storage=ok alert_policy=ok model=ready` and
`ALL CHECKS PASSED`.

### Manual checks in the browser (http://127.0.0.1:8000/)

1. Sign in as your admin. The overview loads; **System status** shows everything ready.
2. **Accounts.** Stop the server and create an analyst with
   `create-user --username <name> --role analyst`. Start the server and sign in as the
   analyst: a new password is required.
3. As the analyst, upload `data\test_uploads\b5-smoke-sample.csv` (tick "Upload again"
   if you uploaded it during B5).
   * The run completes.
   * On the real model it produced 61 alerts in the workspace; the count is model- and
     data-dependent.
4. Open an alert. Acknowledge it, assign it to yourself, add a note, resolve it as
   *false positive*, then reopen it. The history shows each step.
5. As the admin, open **Audit log**. The upload, the export (if you exported) and each
   alert action are listed.
6. Stop with `scripts\stop.ps1`. Expected: `SERVER STOPPED (graceful shutdown)`.

## 8. Alert workflow (server running; after Smoke)

`scripts\verify_alert_workflow.ps1 -Confirm`: see docs/FINAL_WINDOWS_VERIFICATION.md.
It adds a permanent verification run, so it is a separate, explicit step.

## Optional, separately approved: a real full-disk test

This needs a small virtual disk (`diskpart`, administrator rights). It is not part of
this procedure. Ask me for the exact steps if you want it.
