# Final Windows verification (Release 1.0.8)

What has been verified on the owner's Windows 11 PC for release 1.0.8, and where that
evidence comes from. Every Windows result below was read from the PC on 2026-11-26.

**Evidence labels**
* **Log (PC).** A log written by the project's scripts, read through the file bridge.
* **Database copy (PC).** A byte copy of `data\app\threat.db` and its `-wal`, read in the
  developer's workspace. The real files were not opened with SQLite.
* **Rendered (PC).** The real dashboard on the PC, signed in as the owner's admin, read
  in a browser on the PC. Pages were opened and read only: nothing was clicked that
  changes data.
* **Owner-checked.** The owner looked at the page and reported what it showed.
* **NOT VERIFIED.** No Windows evidence. The reason is given.

The owner's admin account is shown as `admin` below; its real username is not published.

PC: Dell Latitude 3450, Windows 11 Pro, Python 3.11.9 (`.venv`), SQLite 3.45.1, Node.js.
Logs: `%USERPROFILE%\threat-verify\` (release stages) and `logs\` (scripts and server).

## 1. Release verification stages (1.0.8)

| Stage | Result | Evidence |
|---|---|---|
| Preflight | **PASS** | `Preflight-20261126-232758.log`: server stopped; Python 3.11.9; SQLite 3.45.1; `pip check` clean; **233 of 233** files match `scripts\release_manifest.sha256`; snapshot of **860** protected files; `integrity_check` ok, `foreign_key_check` clean; the read-only commands changed nothing on disk |
| Tests | **PASS** | `Tests-20261126-232831.log` (below) |
| PostMigration | **PASS** | `PostMigration-20261126-234332.log`: revision `0003_alerts`, integrity and foreign keys ok; `db-status`, `storage status` and `list-users` ran; database, `-wal` and `-shm` unchanged |
| Smoke | **PASS** | `Smoke-20261126-234405.log`: dashboard served; content security policy allows only its own scripts; health ok; readiness ready; summary, alert list and audit log answer |
| Rehearse, Backup, Migrate | not repeated for 1.0.8 | No schema change since revision `0003_alerts`. Last results: Rehearse **PASS** (`Rehearse-20261126-172009.log`: the copy migrates, the real database is unchanged); migration 0002 → 0003 on 2026-11-25 (`Migrate-20261125-221707.log`) |

### Tests stage, exact totals

The stage compares each suite's printed totals with the expected numbers (since 1.0.8):

| Suite | Result (Windows) |
|---|---|
| ML (pytest) | **113 passed**, 0 failed (`ML totals are exactly 113 passed`) |
| Backend (pytest) | **1,911 passed, 31 skipped, 0 failed, 0 errors** (`backend totals are exactly 1911 passed, 31 skipped`) |
| Frontend (Vitest) | **41 passed** (`frontend totals are exactly 41 passed`) |
| ML and backend Ruff, Mypy | clean |
| TypeScript, ESLint, production build | pass |
| T3 worst-case page gate | pass (at most 56 pages, limit 64) |
| Protected folders (`ml`, `models`, `reports`, `data\raw`, `data\test_uploads`) | **860 files checked: 0 changed, 0 missing, 0 added** |
| Real database during the tests | untouched |

**The 31 Windows skips** each need something Windows does not offer the test run: SIGKILL
(12), POSIX-only behaviour (14), POSIX permissions (1), and symbolic links, which need
Developer Mode or administrator rights (4). They are listed in `docs/TESTING.md`. Logs
before 1.0.8 showed the same 31 skips while the documents said 30.

**The active model is unchanged.** The snapshot hashes (SHA-256) equal those recorded
before verification: `bundle.joblib` `f61d690a…ae75c`, `metadata.json` `6898b030…0ea9`,
`current.json` `11bdc2f3…8f78`, `reports\model_evaluation.json` `94df5920…99ee`.

## 2. Signed-in browser checks (2026-11-26, about 23:45–23:58 IST)

| Check | Result | Evidence |
|---|---|---|
| Alert history shows usernames | **PASS** | Rendered: alert #1's history names the acting user on every entry. Redacted rendering, not an exact quotation (the real username is replaced by `admin`): admin acknowledge, admin assign to admin, admin note, admin unassign, admin resolve (twice), admin reopen. The text "user #" appears nowhere on the page. Assignee: "unassigned" |
| Mobile layout at 375 px | **PASS** | Rendered at 375 × 812 (alert #1, 19 member flows): page width 375 px, 0 px horizontal overflow; the 639 px member-flow table scrolls inside its card (card 16–359 px); no element outside the table extends past the viewport |
| Accounts page | **PASS** | Owner-checked and rendered: `admin`, role admin, active, last sign-in **Nov 26, 2026, 11:45 PM** (stored 18:15:19 UTC; browser time zone Asia/Calcutta), created Nov 17, 2026, 11:35 PM; no "locked" tag (the account is not locked) |
| Overview | **PASS** | Rendered figures equal the database copy: 61 alerts (33 high, 20 medium, 8 low), 60 open, 1 resolved; 161 eligible flows; 400 flows in 2 runs |
| System status | **PASS** | Rendered: overall ready; database, storage and alert policy ok; model `20261112-095831-xgboost` ready, all 12 model checks pass |
| Audit log | **PASS** | Rendered, filter `alert.`: 7 entries for alert 1 (acknowledge, assign with `assignee_id` 1, note, unassign, resolve, reopen, resolve), matching its 7 history events, `row_version` 2 to 8 |
| Throttled session refresh (1.0.6) | **PASS** | Rendered: after 61 refresh attempts from one address within a minute, the server answered 429 with `Retry-After: 60`, and the sign-in page explained the wait instead of silently signing out |

## 3. Operations and data

| Check | Result | Evidence |
|---|---|---|
| Alert workflow on Windows | **PASS** | `alert-workflow-20261126-164517.log`: `ALERT WORKFLOW: ALL CHECKS PASSED` (29 checks). A verified backup first; upload of `b5-smoke-sample.csv`; run completed; 61 alerts; members add up to the eligible flows; acknowledge, assign, note, unassign, resolve, reopen, resolve; a stale version refused (409); 7 history events; export; audit entries for every action |
| Backups | **PASS** | `logs\backup_db-20261126-164234.log` and `-165333.log`: `RESULT: PASS`, new folders `backups\app-20261126-164234` and `app-20261126-165333`. The earlier backups are kept, including `app-before-b6-20261125-221434` |
| Start | **PASS** | `logs\start-20261126-234354.log`: schema up to date, storage state valid, writes allowed, `SERVER RUNNING` |
| Graceful stop | **PASS** | `logs\stop-20261126-214143.log` and `stop-20261126-223013.log`: `SERVER STOPPED (graceful shutdown)` |
| Server errors (current run) | **PASS** | `logs\server-20261126-234357.err.log` when read: 128 × 200 and 1 × 204; no 4xx or 5xx; no tracebacks |
| Log encoding fix (1.0.3) | **PASS** | `logs\setup_frontend-20261126-234235.log` shows `✓ built in 397ms` |
| Favicon decision | resolved | The PC's `frontend\public\favicon.svg` now matches the manifest's original one-line SVG (Preflight 233 of 233) |
| Database contents | as expected | Database copy: integrity ok, `0003_alerts`; one account (`admin`, role admin, active, not locked); 2 runs of the smoke sample (200 flows each; the first predates alerting); 61 alerts; only alert #1 has workflow events |

## 4. NOT VERIFIED on Windows, and optional checks

| Item | Status | Why |
|---|---|---|
| The "locked" tag shown for a locked account | **NOT VERIFIED** | The only account is not locked, and locking one to test it was not allowed. The fix is covered by a frontend test that passed on Windows (41 passed) |
| Creating an analyst and the forced password change | **NOT VERIFIED** | Creating accounts on the real database was not allowed. Covered by backend and frontend tests on Windows and by the workspace browser run |
| Upload and alert actions by clicking through the dashboard | **NOT VERIFIED** (by click) | The same flows ran on Windows through the API (`verify_alert_workflow.ps1`, above), and their results were read in the rendered pages. Clicking through would change real data |
| Clean installation on a second Windows machine | **NOT VERIFIED** | No second machine. A clean installation from the release files passed in the developer's Linux workspace |
| A real full disk | optional, not run | Needs a small virtual disk and administrator rights. Admission control is tested with simulated limits |
| Power loss | not testable here | SQLite's FULL sync is configured; survival of a power cut on this disk is not proven |

## 5. Re-running the verification

From the project folder, server stopped. The release script's default `-Root` is the
original development folder; elsewhere, add `-Root "$PWD"` to each `verify_release.ps1`
line:

    powershell -ExecutionPolicy Bypass -File .\scripts\verify_release.ps1 -Stage Preflight
    powershell -ExecutionPolicy Bypass -File .\scripts\verify_release.ps1 -Stage Tests
    powershell -ExecutionPolicy Bypass -File .\scripts\verify_release.ps1 -Stage PostMigration
    powershell -ExecutionPolicy Bypass -File .\scripts\start.ps1
    powershell -ExecutionPolicy Bypass -File .\scripts\verify_release.ps1 -Stage Smoke
    powershell -ExecutionPolicy Bypass -File .\scripts\stop.ps1

Expected: `ALL CHECKS PASSED` for every stage, with the totals in section 1.

## 6. What these results do and do not show

The checks above verify that release 1.0.8 is installed, tested and working on the
development PC.
They say nothing about detection quality on real traffic:
* the active model `20261112-095831-xgboost` is a provisional research model. On the
  UNSW-NB15 test partition it detects 98.06% of attacks but flags **27.83% of normal
  flows** as attacks, and it knows only the nine UNSW-NB15 attack categories;
* UNSW-NB15 is lab-generated traffic from 2015, with many repeated rows, conflicting
  labels and strong class imbalance (`docs/ML_EVALUATION.md`).

**Academic demonstration: ready.** **Production: not ready** (false-positive rate, lab
data only, one machine with SQLite, no TLS, no multi-factor sign-in, no external
security review). See `docs/FINAL_RELEASE_REPORT.md`.
