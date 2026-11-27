# Testing

| Suite | Command (from the folder shown) | Workspace result (Linux, 2026-11-25) | Windows (development PC) |
|---|---|---|---|
| ML | `ml`: `..\.venv\Scripts\python.exe -m pytest -q` | 113 passed | expected 113 |
| Backend | `backend`: `..\.venv\Scripts\python.exe -m pytest -q -rs` | 1,935 passed, 7 skipped (1,942 tests; 2026-11-26) | expected 1,911 passed, 31 skipped |
| Frontend | `frontend`: `npm test` | 41 passed | 27 passed before 1.0.2 (owner-reported); expected 41 |
| Lint and types | `ruff check .`, `mypy` (backend `threat_api tests`, ml `threat_ml`), `npm run typecheck`, `npm run lint` | all clean | not yet run |
| Frontend build | `npm run build` | built, no inline scripts | not yet run |
| Real-browser end to end | workspace only (Playwright + Chrome) | 11/11 steps passed, synthetic and real model | not applicable |

`scripts\verify_release.ps1` runs all of these on Windows, in stages
(`docs/WINDOWS_VERIFICATION.md`).

## Skips

* **Linux, 7 skips.** The 7 Windows-only tests in `test_results_storage.py` (Windows file
  locking and rename behaviour).
* **Windows, 31 skips.** Each needs something Windows does not offer to the test run:
  * 12 in `test_crash_recovery.py` use SIGKILL;
  * 14 in `test_results_storage.py` are POSIX-only behaviour;
  * 1 (`test_spool_folder_is_private`) relies on POSIX permissions;
  * 4 need symbolic links, which Windows allows only with Developer Mode or
    administrator rights: `test_a_linked_version_folder_is_refused`,
    `test_windows_a_symbolic_link_is_never_guarded_or_served`,
    `test_cleanup_never_follows_links` and `test_resolve_refuses_links_out_of_the_folder`.

  The B5 list in `PROGRESS.md` has 30: the fourth symbolic-link test came with the
  dashboard's file serving (B7). Every Windows log since 25 November shows 31; the
  documents said 30 until 1.0.8, when the release check started comparing totals.
* **No new skips since B6.** The new stop and crash tests use files and `os._exit`,
  which work on Windows.

## What the suites cover

* **Storage admission (B6).**
  * The storage-state codec and per-class isolation.
  * D15 net-page accounting, including the free-list cases.
  * Overflow estimates, `SQLITE_FULL` and I/O errors.
  * Commit guard and authorizer, plus a static scan of every write site.
  * Crash points, using real child processes killed with `os._exit`.
  * Operator recovery and audit-failure rollback.
  * The migration guard on B5 copies, and the T3 worst-case page gate (49 pages net;
    target ≤ 56, limit 64).
* **B6-FS.** The durability policy (`test_storage_state.py::test_b6_fs_durability_policy`)
  and the reserves it implies.
* **Alerts and workflow.** Eligibility and bands, grouping and ranking, the 400 cap and
  overflow, query plans, every transition, version conflicts, roles, limits, and a
  no-op found under the write lock.
* **Dashboard API (B7).** The summary matches the runs and alerts it reports; keyset
  paging; assignable users; reads write nothing.
* **Administration (B8).**
  * The account CLI: creation with a forced password change, role change,
    deactivation ending sessions, reset, the last-admin guard, no-op, audit, and lock
    refusal.
  * The admin audit view (paging, filters, no secrets, writes nothing).
  * The CORS default (no other origin may sign in or read).
* **Operations (B9).**
  * Graceful stop of a real server process through its stop token; a second server
    leaves the first server's PID file alone; the process lock is taken even before
    the database exists.
  * Process identity: the PID file names the server process itself, checked against
    the operating system's process tree (Toolhelp32 on Windows, `/proc` on Linux) and
    against the PID uvicorn reports. On Windows the venv's `python.exe` is a redirector
    that runs the server in a child process; a second test puts an explicit launcher in
    front of the server so this case is covered on every platform.
  * The real `scripts\stop.ps1` (Windows PowerShell 5.1 on Windows): it stops a server
    behind a launcher gracefully, and it never stops a program that reused a stale PID,
    even with `-Force`. These 4 tests skip where no PowerShell is installed (on Linux
    without `pwsh`); the workspace run used PowerShell 7.4.
* **ML gate.** Each gate check refuses on its own; promotion keeps the old reports and
  model; the CLI changes nothing without `--confirm` or after a failed gate; training
  with `activate=False` leaves the active model alone.
* **Frontend (41 tests, jsdom).**
  * The API client: token refresh, single-flight refresh, session expiry, error
    mapping, network failure, readiness 503, form bodies, upload field order.
  * Sign-in, forced password change, unreachable server.
  * Role-based navigation and route guards.
  * The dashboard's empty, real-figure and error states.
  * Workflow actions with version conflicts, assignment, note limits, reopen-only for
    resolved alerts, and viewers.
  * A model page that states only what the API measures.
  * The alert list: every filter and the `before_id` paging reach the API; the
    default "Open" filter; empty and refused-filter states.
  * Alert detail: member flows paged by score; the assignee and the assign event
    named for viewers; notes shown as text, not markup; trimmed notes; the
    200-event refusal.
  * The Accounts page marks locked and inactive accounts.
  * A throttled session refresh (429) is explained and does not end the session.
  * The System page says the backup command needs the server stopped.
* **Release totals (`test_release_counts.py`).** `verify_release.ps1` compares each
  suite's printed totals with the exact expected numbers, not just the exit code; the
  parser (`scripts\test_counts.ps1`) is tested on lines from real runs.
* **Documentation references.** Every `docs/<NAME>.md` that a release file names
  exists, and every relative Markdown link resolves (`backend/tests/test_docs_references.py`,
  scoped to the files in `scripts/release_manifest.sha256`).

## Real-browser evidence (workspace only)

A scratch harness ran the real server serving the built dashboard. Headless Chrome then:
* signed in;
* uploaded a CSV and waited for scoring;
* opened the run and exported it;
* acknowledged, assigned, noted, resolved and reopened an alert;
* viewed the overview and the model page;
* signed out, then went through a viewer's forced password change and an admin's
  audit and system pages;
* reloaded (the session came back from the cookie);
* checked a phone-sized screen.

It ran twice, all 11 steps passing each time, with no CSP violations:
* once with a synthetic model;
* once with the real XGBoost model and `b5-smoke-sample.csv`, which produced 61
  alerts.

The only console message was the expected 401 from the session check on first load.
Screenshots were delivered with the release report. This evidence is from Linux and
Chrome, not from the development Windows PC.

### Alert workflow and dashboard sweep (2026-11-26)

`alerts_e2e.py` ran the workspace server on a scratch database, with the real model (a
read-only copy) and `b5-smoke-sample.csv`. That gave 61 alerts (8 low, 20 medium,
33 high). Alert #61 there is the same alert as on the development PC: Fuzzers, low, 2 flows, scores
0.9743-0.9770, tcp/http/FIN. In headless Chrome, as an analyst, a second analyst, a
viewer and an admin, all 19 steps passed:
* every alert's band matches its scores (policy v1);
* for every filter, the alert list shows exactly the alerts the API returns;
* the alert's member flows, in score order, match its count and score range;
* acknowledge, assign, notes, resolve and reopen work, each checked against the API
  and the history;
* a stale page's change is refused and saves nothing;
* deactivated accounts and viewers cannot be assigned;
* notes containing markup are shown as text and do not run;
* the 2,000-character note limit and the 200-event limit hold;
* viewers get 403 from the API and no actions in the UI;
* the Accounts page marks locked and inactive accounts, with no password data;
* the audit log has an entry for every action;
* every page and all 74 internal links render at 1400 px and 375 px, without
  horizontal overflow;
* bad URLs show an error or empty state;
* the overview figures equal the summary API;
* signing out ends the session.

The scratch server allowed more session refreshes than the default (the sweep reloads
pages much faster than a person). The throttled-refresh behaviour itself is covered by
the frontend tests above.

## Not tested anywhere

* Power loss, operating-system crashes, and the Windows VFS or disk durability.
* A real full disk on Windows. On Linux it was tested only with a small tmpfs.
* The PowerShell scripts themselves: no PowerShell in the workspace. They are tested
  only by running them on Windows (the development PC).
* Detection accuracy on your own network traffic.
