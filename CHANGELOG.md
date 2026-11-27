# Changelog

Dates are when the work was finished in the development workspace. "Windows-verified"
means the owner ran the checks on the Windows PC.

## Release 1.0.8 (2026-11-26): exact test totals in the release check

Tested in the workspace. **Not yet verified on Windows.** No application code changed:
only the release check, its tests and documents.

* **The release check did not check test counts.** `verify_release.ps1 -Stage Tests`
  printed "expect N passed" but tested only the exit code. pytest printed no totals
  either: the stage passed `-q` on top of the projects' `addopts = "-q"`, which hides
  the summary line. Counting the progress output of every Windows Tests log since
  25 November shows backend **1,905 passed, 31 skipped** for 1.0.7 (earlier logs: one
  fewer pass and 31 skips each time), never the documented 1,906 and 30. No test
  failed; the documents miscounted the skips.
  * The 31st skip is `test_web.py::test_resolve_refuses_links_out_of_the_folder`. It
    needs a symbolic link, which Windows allows only with Developer Mode or
    administrator rights, like the three symbolic-link tests already listed. It came
    with the dashboard's file serving (B7), after the B5 skip list was written.
  * New `scripts\test_counts.ps1` reads pytest and Vitest totals. The stage now passes
    pytest a single `-q` (so the totals print) and requires each suite's exact passed
    and skipped counts, with no failures or errors.
  * New `backend\tests\test_release_counts.py` (6 tests, run in PowerShell) checks
    the parser on lines from real runs, including a wrong expectation, failures, a run
    with no totals and Vitest's colour codes.
* **Documents.**
  * `docs/ML_EVALUATION.md`: a section on UNSW-NB15's own weaknesses (lab traffic from
    2015, duplicates, conflicting labels, imbalance, different partitions), with the
    measured figures.
  * `docs/USER_GUIDE.md`: severity is the score band only; what the throttled-refresh
    notice means.
  * `docs/TESTING.md` and `docs/WINDOWS_VERIFICATION.md`: the 31 Windows skips, listed.
* **Expected on Windows:** ML 113 passed; backend 1,911 passed, 31 skipped; frontend 41
  passed.

## Release 1.0.7 (2026-11-26): final review fixes

Tested in the workspace. **Not yet verified on Windows** (the throttled-refresh notice
from 1.0.6 was checked on the Windows application; see below).

* **Missing dataset document.** When the UNSW-NB15 files are missing, the training
  help named a dataset document under `docs/` that does not exist. It now points to
  `data/README.md`, where the dataset's terms are. New test
  `backend/tests/test_docs_references.py`: every `docs/<NAME>.md` named by a release
  file exists, and every relative Markdown link resolves. A new ML test checks the
  help text itself. Both fail on 1.0.6.
* **"Online backup" while the server must be stopped.** The System page and
  `docs/DEPLOYMENT.md` called `backup_db.ps1` an online backup, but it refuses while
  the server runs (since 1.0.4). Both now say "verified backup (server stopped)"; a
  frontend test checks the System page.
* **Throttle notice wording.** On the Windows application, 61 refresh attempts from
  one address within a minute produced `429` with `Retry-After: 60`, and the 1.0.6
  dashboard showed its notice instead of a silent sign-in page. Seen there without a
  session, "Your session has not ended" was misleading; it now reads "If you were signed
  in, your session has not ended".
* **Tests:** backend +2 (1,906 passed, 30 skipped expected on Windows), ML +1 (113),
  frontend +1 (41).

## Release 1.0.6 (2026-11-26): alert and dashboard review fixes

Tested in the workspace. **Not yet verified on Windows.**

Found by reviewing the alert module and every dashboard page, then running each workflow
in headless Chrome on a scratch database (your real model, a read-only copy). Your real
database and running server were not changed.

* **Accounts page never showed "locked".** The API sends `locked_until` as UTC with a
  `Z` suffix; the page appended another `Z`, so the date was invalid and the
  comparison always false. It now uses the same UTC parser as every other timestamp
  (`parseUtc`).
* **The assignee was shown as "user #N".** The name came only from the people who
  acted on the alert, so an assignee who had not acted was unnamed. The assign event
  did not say who was assigned either. `GET /alerts/{id}/events` now adds
  `assignee_username` to assign events, for every reader including viewers. The page
  names the assignee, and the history reads "ana assign to ben".
* **Alert detail overflowed on a phone.** At 375 px the page was 356 px too wide: the
  member-flows grid cell could not shrink below its table's width, which stretched the
  History card too. The table now scrolls inside its card.
* **A throttled session refresh looked like a sign-out.** Many reloads within a minute
  exceed the refresh limit (30 per user per minute, unchanged). The dashboard then
  showed the sign-in page with no reason, though the session was still valid. It now
  says so and how long to wait. A 429 during a request is shown as an error on that
  request; it no longer ends the session.
* **Overview:** the activity chart's days are UTC dates; its title now says so.
* **Tests:**
  * backend: 1 new (the assignee name on events, also for viewers);
  * frontend: 10 new (alert-list filters and paging, member paging, assignee and
    history naming, markup shown as text, trimmed notes, the 200-event refusal, locked
    accounts, throttled refresh, `parseUtc`).
  * Against the 1.0.5 code, the backend test and 4 of the frontend tests fail: the
    assignee, locked-account and throttled-refresh tests (one of them in the client
    tests). The other frontend tests cover behaviour that was already correct.
* **Expected on Windows:** backend 1,904 passed, 30 skipped; frontend 40 passed.

## Release 1.0.5 (2026-11-26): read-only commands change no database file

Tested in the workspace. **Not yet verified on Windows.**

* **The fault.** `verify_release.ps1` PostMigration failed with "the read-only commands
  changed nothing on disk". After a server stop, `threat.db-wal` and `-shm` remain
  (the server never closes its pooled connections). In that state:
  * `b6_db_tools.py inspect`, `db-status` and `storage status` read through the real
    `-wal` with `mode=ro`, which rewrites the `-shm` (content and time);
  * `list-users` used the read-write application engine. Closing that last connection
    checkpointed the `-wal` into `threat.db` (its size and SHA-256 changed) and deleted
    the `-wal` and `-shm`.

  Reproduced with SQLite 3.45.1 (the PC's version) from three starting states: no
  `-wal`, a `-wal` with committed data, and an empty `-wal`. With no `-wal` nothing
  changed, which is why the stage passed straight after `init-db`. The cause is closing
  a read-write connection, not `PRAGMA journal_mode=WAL` itself: a plain `SELECT` on
  that engine does the same.
* **The fix.**
  * **`readonly.offline_view`:** for commands that hold the process lock with the
    server stopped. With a `-wal` present, `readonly.connect` reads a byte copy of the
    file and `-wal`, merged in a temporary folder. Without one, it opens the file with
    `immutable=1`. All three files are fingerprinted (size, time, SHA-256) before and
    after, and any change fails the command.
  * **Where it is used:** `db-status`, `storage status` and `list-users`.
  * **`list-users`:** reads through `readonly.engine` (`mode=ro`, `query_only`, no
    pooling). The application engine is no longer used.
  * **`inspect`:** reads the same kind of copy and now checks the `-shm` too, not just
    the main file.
  * **Unchanged:** the running server's reads, every write path
    (`admission.admitted_transaction`) and `Compare-DbFiles`.
* **`backend/tests/test_readonly_commands.py`: 18 new tests.**
  * Each of the four commands runs as a separate process on each of the three states,
    and the size, time and SHA-256 of `threat.db`, `-wal` and `-shm` must not change.
    `list-users` must still show an account that exists only in the `-wal`. Against
    the 1.0.4 code, 8 of these 12 fail; the 4 that pass are the no-`-wal` cases.
  * The other 6 cover writes refused inside the view (plain and ORM), committed `-wal`
    data visible, a change during the read detected, and connections outside a view
    unchanged.
* `test_admission_coverage.py`: `db/readonly.py` added to the reviewed engine
  modules, which now creates only read-only engines.
* Expected Windows backend result: **1,903 passed, 30 skipped**.

## Release 1.0.4 (2026-11-26): backups with a leftover -wal; safer alert-workflow check

Tested in the workspace. **Not yet verified on Windows.**

* **`scripts/b6_db_tools.py backup`.** It refused whenever `threat.db-wal` existed, but
  a leftover `-wal` is normal after a stop: SQLite keeps it when a connection was not
  closed cleanly, and a TRUNCATE checkpoint empties it without deleting it. Now:
  * **Activity check:** the application's process lock, held for the whole backup,
    replaces "a -wal file exists".
  * **The source is never opened with SQLite.** Its file, `-wal` and `-shm` are
    fingerprinted and copied byte for byte (file and `-wal`).
  * **Committed `-wal` data is included:** opening the copy replays the `-wal`, and
    the online backup API then copies it.
  * **Success only after full checks:** the source fingerprints are unchanged; the
    backup passes `integrity_check` and `foreign_key_check`; and it has the same
    revision, storage state, schema and row counts. Optional `--expect-revision` and
    `--expect-state`.
  * **No overwrites:** an existing destination or record is refused. On failure only
    files this run created are removed, and no record is written. The record keeps
    its earlier fields and adds the checks above.
* **`backend/tests/test_db_tools_backup.py`: 11 new tests.** The tool had none. They
  cover:
  * a leftover `-wal` with committed data;
  * an empty leftover `-wal` after a TRUNCATE checkpoint;
  * no `-wal` at all;
  * an existing destination, record or side file, each refused;
  * the process lock held;
  * a source changing during the backup;
  * a corrupt backup; a corrupt source;
  * a wrong revision or state.
* **`scripts/verify_alert_workflow.ps1`.** It now requires a recent verified backup,
  stops early on failed checks, requires readiness, ends its own session, and tests
  version conflicts with a note.

## Release 1.0.3 (2026-11-26): final verification tools and reports

Tested in the workspace. **Not yet run on Windows.**

* `scripts/verify_alert_workflow.ps1`: the alert workflow on the real server.
  * It signs in (prompted password; or `-Credential`, never a plain-text argument).
  * It uploads the smoke sample again as a new run and measures alerts and bands.
  * It works one alert through every action and checks the 409, export, history,
    audit and readiness.
  * It changes nothing without `-Confirm`.
  * Tested under PowerShell 7 against a scratch server in the owner's state: all checks
    passed.
* `scripts/common.ps1`: `Invoke-Logged` decodes tool output as UTF-8. Windows logs
  showed `Γ£ô` for `✓`.
* `docs/FINAL_RELEASE_REPORT.md`, `docs/FINAL_WINDOWS_VERIFICATION.md` and
  `docs/REMAINING_LIMITATIONS.md` are new. Their evidence comes from logs and a database
  copy read from the PC, the owner's reports, a clean installation in the workspace,
  dependency and static security scans, and a workspace performance test.

## Release 1.0.2 (2026-11-25): release-completion audit

Tested in the workspace. **Not yet verified on Windows.** The owner reported Windows
results for release 1.0.1 (migration 0003, stages 1–6, test suites, start, sign-in);
see PROGRESS.md.

* **Why the dashboard showed 0 alerts.** The run on the PC was scored before migration
  0003, and older runs are never backfilled. This is by design and is not a scoring
  fault. Reproduced in the workspace: uploading the same file again gives 61 alerts.
* **Overview.** The summary reports runs without alerts, their attack verdicts, the
  flows that met the alert policy, and the policy threshold. The Overview explains the
  gap instead of showing a bare 0. The policy and thresholds are unchanged.
* **Mobile.** Cards no longer stretch past the screen, so no page scrolls sideways
  from 360 px.
* **Wording.** Dates no longer wrap mid-value. The training date is formatted. Alert
  history states its 200-event cap clearly. "1 runs" is now "1 run".
* **Tests.** One new backend test and three new frontend tests (30 in total). One of
  them pins the header to the signed-in account: it shows `/auth/me`'s username and
  role, never a fixed name. `ada`, `ana` and `vic` are test-fixture accounts only.

## Release 1.0.1 (2026-11-25): Windows server-process identity

Fixes a failure the owner reproduced on Windows, in
`test_run_stop.py::test_a_stop_request_with_the_token_stops_the_server_cleanly`.
Tested in the workspace. **Not yet verified on Windows.**

* **Cause.** `.venv\Scripts\python.exe` is CPython's venv redirector. It starts the
  base `python.exe` as a child process and waits for it. `subprocess.Popen` (and
  `Start-Process`) return the redirector's PID, while the server runs in the child.
  The PID file was right (the server's own PID); the test compared it with the
  redirector's.
* **Tests.**
  * The test now finds the server from the OS process tree and requires an exact
    match with the PID file and with uvicorn's own report.
  * A new test runs the server behind an explicit launcher on every platform.
  * Test clean-up now ends the server itself, not just the redirector (killing only
    the redirector left the server running).
* **`server.pid`.** It adds `parent_pid`, and `started_utc` now has milliseconds.
* **`stop.ps1` (security).** It now waits for, and with `-Force` kills, only a process
  that is still the server: a Python process that started before the PID file was
  written. Before, a stale PID file whose PID Windows had reused for another Python
  program could have made `-Force` kill that program.
* **`start.ps1`.** It reports the server's PID instead of the redirector's, and it
  waits for the PID file of the server it launched, not for any PID file.
* **New tests.** These run the real `stop.ps1`, under Windows PowerShell 5.1 on
  Windows.

## Release 1.0 (2026-11-25): B6-FS, B7, B8, B9

Implemented and tested in the workspace. **Not yet verified on Windows. The 0003
migration is not yet applied to the real database.**

### B6-FS: durability policy
* `synchronous=FULL` for every write class that records an audit entry, a security
  decision or a run's outcome. Only T2 (run marked running) stays NORMAL.
* The reserves include the 16-frame padding for each FULL class (+65,920 bytes each).

### B7: dashboard (`frontend/`)
* React 19, TypeScript 6, Vite 8, Tailwind CSS 4, Recharts 3. It is served by the backend
  from its own origin.
* Pages:
  * sign-in and forced password change;
  * overview (summary, severity, activity, categories, recent runs, readiness);
  * runs with upload, run detail (results paging, alerts, CSV export);
  * alert list with filters, and alert detail with members, history and every workflow
    action;
  * model and evaluation (metrics, per-category table, confusion matrix);
  * account;
  * admin: system status, audit log, accounts.
* The access token lives in memory only; the refresh is shared between concurrent
  requests; loading, empty, error and offline states throughout.
* Backend read endpoints: `GET /alerts`, `GET /dashboard/summary`,
  `GET /users/assignable`, plus event usernames and test metrics in the model view.
* 27 frontend tests. ESLint forbids raw HTML.

### B8: security and administration
* **CORS:** no cross-origin access by default. It previously allowed localhost:5173,
  Vite's default port, which other local projects use.
* **Accounts:** CLI commands `create-user`, `set-role`, `deactivate-user`,
  `activate-user`, `reset-password` and `list-users`.
  * Each change is admitted and audited.
  * The last active admin is protected.
  * Deactivation and reset end every session.
* **Admin views:** read-only `GET /admin/audit` (filters, keyset paging) and
  `GET /admin/users`.
* **Process lock:** taken even before the database exists. A second server, or
  `init-db`, can no longer run beside a server.
* **Workflow:** a request found to be a no-op under the write lock writes nothing (B6
  follow-up).
* **Disk errors:** an I/O error on a full disk before commit is reported as 507, not
  500.

### B9: local operations
* Scripts: `setup_frontend.ps1`, `start.ps1` (pre-checks, never migrates),
  `stop.ps1` (graceful, through the server's stop token), `check_health.ps1`,
  `backup_db.ps1`, `verify_release.ps1` (Preflight, Tests, Rehearse, Backup, Migrate,
  PostMigration, Smoke).
* The server writes `data\app\server.pid` only after it has started, and stops cleanly
  when its token is written to `server.stop`.
* `.gitignore` now also covers `data/app/`, `backups/` and `data/test_uploads/`.

### ML: the evaluation gate
* `threat_ml.train` saves candidates only; the active model and its reports are left
  alone.
* New `python -m threat_ml.promote`:
  * compares the candidate with the active model on the same test file (recall, false
    positives, macro-F1);
  * keeps the previous reports;
  * switches the pointer only with `--confirm --reason`.
* The active model and its results are unchanged.

### Documentation
* New: `docs/INSTALLATION.md`, `USER_GUIDE.md`, `DATABASE.md`, `SECURITY.md`,
  `DEPLOYMENT.md`, `ML_EVALUATION.md`, `TROUBLESHOOTING.md`, `TESTING.md`,
  `WINDOWS_VERIFICATION.md`, and this changelog.
* Updated the others.

## B6 (2026-11-22): storage admission, alerts, workflow
Transferred to the PC and hash-verified; not yet verified on Windows. See `PROGRESS.md`.

## B6-0 (2026-11-21): sessions, locked login re-check, refresh limits
Windows-verified.

## B0–B5 (to 2026-11-20): backend foundation to CSV uploads
Windows-verified (B5: complete with limitations).
