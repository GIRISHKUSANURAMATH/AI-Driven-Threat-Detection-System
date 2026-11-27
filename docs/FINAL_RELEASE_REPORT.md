# Final release report: AI-Driven Threat Detection System, Release 1.0.8

Date: 2026-11-26. This report separates three kinds of claim:
* what was verified on the owner's Windows PC (from logs, a database copy, or the
  rendered dashboard);
* what was tested only in the developer's Linux workspace;
* what was not verified.

Details are in `docs/FINAL_WINDOWS_VERIFICATION.md` and `docs/REMAINING_LIMITATIONS.md`.

## 1. What the system does

A local, single-user-machine security operations console:
* **Detection.** An analyst uploads network flow records (CSV, UNSW-NB15 format). The
  backend validates them and scores every flow with an XGBoost model plus an anomaly
  detector, then stores the results.
* **Alerts.** It groups high-scoring attack flows into alerts under a fixed alert
  policy.
* **Dashboard.** A React dashboard shows runs, alerts and model evaluation. Analysts
  acknowledge, assign, annotate, resolve and reopen alerts; every action is audited.

## 2. Completed features

| Area | Features |
|---|---|
| Authentication (B2, B6-0) | Argon2 passwords; short-lived access tokens; rotating HttpOnly refresh cookie; reuse detection revokes the whole family; lockout; rate limits; session limit; forced password change |
| Roles (B1, B8) | viewer < analyst < admin, enforced on every route; account CLI with a last-admin guard |
| Detection (B3–B5) | Model integrity checks at load; single-flow and batch scoring; CSV upload with streaming validation and limits (25 MB, 100,000 rows, 10% rejected rows); background scoring; per-run results files; paging, filters, CSV export; crash recovery and quarantine |
| Alerts (B6) | Policy v1 (attack verdict, score ≥ 0.95; low/medium/high bands by score only), stored with a hash; grouping with overflow alerts; workflow with optimistic versioning (409 on conflict); append-only events; every action audited |
| Storage safety (B6, B6-FS) | Admission control for every write class, with reserves; FULL sync for security writes; migration guard; read-only status and inspection that change no database file; operator recovery commands |
| Dashboard (B7) | Overview, Alerts, Detection runs, run and alert detail, Model & evaluation, System status, Audit log, Accounts, Account settings; strict CSP (no inline scripts); responsive from 360 px; data only from the API |
| Security (B8) | CORS off by default; origin checks on cookie routes; security headers; no secrets or query strings in logs; append-only audit log |
| Operations (B9) | Setup, start, graceful stop (token; PID verified against reuse), health, verified backup, staged release verification with exact test totals, alert-workflow verification |
| ML (B3, gate) | Leakage-safe splits; candidate-only training; documented promotion gate; honest model page and documents |

Not in scope: per-flow explanations (feature attributions). Records carry the category
reliability and anomaly notes only.

## 3. Changes from Release 1.0 to 1.0.8

* **1.0.1–1.0.3.** Windows process identity for start and stop; Overview notice for runs
  scored before alerting; mobile overflow and date wrapping; the alert-workflow
  verification script; UTF-8 decoding of tool output in the Windows logs.
* **1.0.4.** Backups work with a leftover `-wal`: the source is copied byte for byte,
  every committed transaction is included, the backup is verified, nothing is
  overwritten.
* **1.0.5.** `db-status`, `storage status`, `list-users` and `b6_db_tools.py inspect`
  change no database file (main file, `-wal` and `-shm`), which fixed the PostMigration
  stage.
* **1.0.6.** The Accounts page marks locked accounts (a doubled time-zone suffix made the
  date invalid); the alert history names the assignee (redacted rendering, not an exact
  quotation: admin assign to admin, with the real username replaced by `admin`); the
  member-flow table no longer widens the page on
  a phone; a throttled session refresh is explained instead of looking like a sign-out.
* **1.0.7.** The training help points to the dataset terms that exist (`data/README.md`);
  the backup is described as needing the server stopped; clearer throttle wording.
* **1.0.8.** The Tests stage checks each suite's exact totals. This showed that Windows
  had always run 31 skips, not the documented 30; no test had failed. Documents:
  UNSW-NB15 weaknesses, severity explained as the score band only.

Every changed file is listed with its SHA-256 in `scripts/release_manifest.sha256`, and
in `CHANGELOG.md`.

## 4. Test results

| Suite | Windows PC (1.0.8, logs read) | Workspace (Linux, 1.0.8) |
|---|---|---|
| Backend (pytest) | **1,911 passed, 31 skipped, 0 failed** | 1,942 tests: 1,935 passed, 7 skipped (Windows-only), 0 failed |
| ML (pytest) | **113 passed** | 113 passed |
| Frontend (Vitest) | **41 passed** | 41 passed |
| TypeScript, ESLint, production build | pass | pass |
| Ruff, Mypy (backend and ML) | clean | clean; Mypy also with `--platform win32` |
| Release stages | Preflight, Tests, PostMigration, Smoke: **all PASS**; Rehearse PASS on 2026-11-26 17:20 (not repeated: no schema change since) | — |
| Release manifest | **233 of 233** files match | 233 of 233 |
| Protected folders | **860 files checked, 0 changed** | — |
| Alert workflow (real model, smoke sample) | **PASS**: 61 alerts, all 7 actions, 409 on a stale version, export, audit entries | 61 alerts (8/20/33) from 161 eligible flows |
| Signed-in browser checks | **PASS**: alert history usernames, 375 px layout, Accounts, Overview, System status, Audit log, throttled refresh | 19-step headless browser run on a scratch database: PASS |
| Start and graceful stop | PASS (logs read) | tested by `test_run_stop.py` and `test_stop_script.py` |
| Database integrity and foreign keys | ok, 0 violations (stages and a copy) | — |
| Dependency audit | not run | Release 1.0: `pip-audit` and `npm audit` found no known vulnerabilities. The pinned dependency files have not changed since; advisories published later are not covered |
| Static security scan (Bandit) | not run | Release 1.0: 0 High; the 8 Medium findings (SQL built from strings) were reviewed: identifiers come from constants or allow-listed values, every value is a bound parameter |
| Clean installation from the release files | not run (no second machine) | passed (Release 1.0) |

The 31 Windows skips are platform skips: SIGKILL (12), POSIX-only behaviour (14), POSIX
permissions (1), symbolic links (4); see `docs/TESTING.md`.

## 5. Security audit findings

* **Fixed.**
  * `stop.ps1 -Force` could kill an unrelated Python program whose PID reused that of a
    crashed server (1.0.1).
  * The old CORS default allowed `localhost:5173`, so any local Vite project could read
    API responses; the default is now empty (1.0).
  * Read-only commands no longer change the database's side files (1.0.5).
  * The release check now fails on wrong test totals instead of trusting the exit code
    alone (1.0.8).
* **Reviewed, no defect found.**
  * Password hashing: Argon2, parallelism 2.
  * Tokens: short-lived (15 minutes); refresh tokens rotate, and reuse revokes the
    family; refreshes are rate limited (verified on Windows: 429 after 60 per minute).
  * Cookies: HttpOnly, SameSite=Strict, path-limited.
  * Origin checks on cookie routes; the role checked on every route.
  * Input validation: Pydantic with forbidden extra fields.
  * Uploads: streamed with size, row and rejected-share limits; never stored as
    uploaded; files named by the server.
  * SQL: always parameterised (see the Bandit review).
  * CSP: `script-src 'self'; style-src 'self'`, no `unsafe-*`; 0 violations in browser
    runs. Notes containing markup are shown as text and never run.
  * Error responses carry no tracebacks.
  * The audit log is append-only (database triggers); audit details are redacted.
  * Secrets: `.env` is never read by tools and never logged. The Windows logs were
    searched: no tokens, passwords or query strings.
* **Accepted limits.** No TLS (local only), no multi-factor sign-in, no external
  penetration test.

## 6. Performance findings

* **Windows (read from logs; start-up and API times measured for Release 1.0).**
  * Model load 1.6–3.0 s; server ready about 2–5 s after launch.
  * Median API times: 2–17 ms for health, readiness, summary, alerts and audit.
  * Sign-in about 200 ms (intended password-hashing cost).
  * Full backend suite: 671.59 s; ML suite: 142.35 s.
* **Workspace (2 CPUs; not Windows figures; measured for Release 1.0).**
  * 2,000 rows scored in 0.7 s; 20,000 rows (3.5 MB) in 3.8 s, about 5,300 rows/s.
  * Peak server memory 395 MiB.
* **Hardware fit.** Within the laptop's limits: CPU-only, bounded memory and bounded
  uploads.

## 7. Model performance and limitations

The active model `20261112-095831-xgboost` is a **provisional research model**. On the
published UNSW-NB15 test partition (82,332 rows; `docs/ML_EVALUATION.md`):
* binary recall 98.06%, but a **false-positive rate of 27.83%**: about 28% of normal
  flows are flagged as attacks, so on ordinary traffic most alerts would be false
  positives;
* 10-class accuracy 71.88% and macro-F1 52.62%; Analysis, Backdoor and DoS are
  recognised poorly (F1 9.7%, 10.5%, 22.5%);
* it knows only the nine UNSW-NB15 attack categories and cannot name anything else.

**Dataset limitations.** UNSW-NB15 is lab-generated traffic from 2015, not a production
network. Its files contain many repeated rows (67,601 exact repeats in the training
file; Generic has 18,871 test rows but 3,640 distinct ones), feature-identical rows with
different labels, strong class imbalance (Worms: 44 test rows) and differently mixed
training and test partitions. All figures are offline measurements on this dataset and
say nothing about performance on another network.

## 8. Completion (weighted checklist)

Full weight: implemented, tested and with Windows evidence. Half weight: implemented and
tested in the workspace only.

| Requirement | Weight | Score | Basis |
|---|---|---|---|
| Backend API and authentication | 10 | 10 | Windows tests; real audit log; throttled refresh checked on Windows |
| Detection pipeline and run history | 10 | 10 | real runs on Windows; Windows tests |
| Alert generation and workflow | 10 | 10 | alert workflow on Windows (log); rendered alert pages and audit log |
| Database, migrations, integrity | 10 | 10 | migration, Rehearse, PostMigration on Windows; integrity on a copy |
| Security controls and audit | 10 | 10 | Windows tests; real audit log; dependency audit clean (1.0) |
| Dashboard | 10 | 10 | Windows build and tests; signed-in rendered checks, including 375 px |
| Deployment scripts | 10 | 10 | all release stages, start, graceful stop, backups and the alert workflow on Windows |
| Automated tests and quality checks | 10 | 10 | exact totals on Windows and in the workspace |
| Honest ML evaluation and promotion gate | 10 | 10 | real metrics and limitations documented and on the model page; the gate is tested (never used for a promotion) |
| Documentation | 5 | 5 | complete; reports updated to 1.0.8 |
| Clean, reproducible installation | 5 | 2.5 | clean installation passed on Linux; none on a second Windows machine |
| **Total** | **100** | **97.5** | |

**Release 1.0.8 is about 97% complete.** The remaining points need a clean installation
on a second Windows machine. Two dashboard details are not verified on Windows by design
(the "locked" tag and the forced password change for a new account; see
`docs/FINAL_WINDOWS_VERIFICATION.md`), because testing them would change real accounts.

## 9. Readiness

* **Academic demonstration: ready.** Every release stage passed on the owner's PC with
  exact test totals, and the dashboard was checked signed in. It shows:
  * a complete detection-to-triage workflow on real model output;
  * defensive engineering: admission control, audit, strict CSP, staged verification;
  * honest model reporting, including its weaknesses.
* **Production: not ready.** The reasons:
  * a 27.83% false-positive rate on lab data, and no evaluation on real traffic;
  * a 2015 lab dataset with nine attack categories;
  * CSV input only;
  * one machine, SQLite, no TLS, no high availability;
  * no multi-factor sign-in;
  * no external security review;
  * no power-loss evidence.

## 10. Decisions for the owner

1. **GitHub publication, and the dataset licence check**, by the owner. The dataset's
   terms allow academic research use; the raw files and rows derived from them are not
   included in the repository.
2. **Optional:** a clean installation on a second Windows machine, and the full-disk
   test (it needs a virtual disk and administrator rights).
