# Local deployment and operations

The system is one process: `python -m threat_api.run` serves the API under `/api/v1`
and the built dashboard at `/`.
* It binds to 127.0.0.1 only: there is no `--host` option, so it is not reachable from
  the network.
* It uses one worker. SQLite writes are serialised through the admission mutex.

## Scripts (`scripts\`, Windows PowerShell 5.1, no admin rights)

| Script | What it does | Changes |
|---|---|---|
| `setup_backend.ps1` | installs pinned backend packages into `.venv`, runs ML/backend tests, Ruff, Mypy | `.venv`, a log |
| `setup_frontend.ps1 [-Check]` | `npm ci` + build (`-Check`: typecheck, lint, tests first) | `frontend\node_modules`, `frontend\dist`, a log |
| `start.ps1 [-Open] [-Foreground] [-Port N]` | checks `.venv`, `.env`, the database and its revision (never migrates), starts the server hidden with logs in `logs\server-*.log`, waits until `/api/v1/health` answers | starts a process |
| `verify_alert_workflow.ps1 [-Confirm]` | signs in (password prompted, not logged); uploads the smoke sample again as a new run; works one alert through the workflow; checks the export, history, audit and readiness | with `-Confirm`, adds a permanent run, its alerts and their events |
| `stop.ps1 [-Force]` | graceful stop through the server's own stop token; `-Force` kills only after the timeout | stops the process |
| `check_health.ps1 [-Readiness]` | liveness; `-Readiness` signs in as an admin and prints database, model, storage and policy status | one sign-in (audit entry) |
| `backup_db.ps1` | verified backup (server stopped) to a new `backups\app-<time>\threat.db` with a SHA-256 record | a new backup folder |
| `verify_release.ps1 -Stage ...` | staged release verification (docs/WINDOWS_VERIFICATION.md) | see the guide |

## Start and stop

```powershell
powershell -ExecutionPolicy Bypass -File scripts\start.ps1 -Open
powershell -ExecutionPolicy Bypass -File scripts\stop.ps1
```

**How stop works.** The server writes `data\app\server.pid` (its PID, port and a random
token) only after it has started. `stop.ps1` writes that token into
`data\app\server.stop`. The server then:
1. stops accepting requests and finishes the open ones;
2. runs its normal shutdown (upload worker, model, process lock);
3. removes both files.

A stop file with the wrong token is ignored.

**Which process is the server.** `.venv\Scripts\python.exe` is CPython's venv
redirector, not the interpreter: it starts the base `python.exe` as a child process and
waits for it. The PID that `start.ps1` gets back is therefore the redirector's, and the
server runs in its child. `server.pid` holds the server's own PID, plus `parent_pid`
(the redirector). `stop.ps1` waits for, and with `-Force` kills, only a process that is
still that server: a Python process that started before the PID file was written. A
PID file left by a crash, whose PID Windows has since reused, stops nothing.

If the server is killed instead (`-Force`, a crash, a power cut), the next start runs
recovery: interrupted runs are marked failed, and doubtful results files are
quarantined, never deleted.

## Logs

* `logs\server-<time>.err.log` holds the server log (start-up checks, request lines
  without query strings, errors). `logs\server-<time>.out.log` holds the start banner.
* Every script writes `logs\<script>-<time>.log`.
* Request IDs in the dashboard's error messages match the `request_id=` field in the
  log.
* Logs never contain passwords, tokens, cookies or password hashes. Audit details are
  redacted by key.

## Backups and restore

See `docs/DATABASE.md`. A backup is taken with the server stopped; a restore is a manual
procedure, on purpose.

## Resource use (16 GB laptop, CPU only)

* One upload is scored at a time.
* Uploads are capped at 25 MiB and 100,000 rows. Grouping tracks at most 100,000 alert
  keys; this was measured at about 74 MiB on Linux.
* Workflow requests are limited to 60 per minute per user; login and refresh are rate
  limited.
* Every list endpoint pages its results (at most 100–200 rows per page).

## Network access from other machines (not enabled)

The server cannot listen on the network: `run.py` has no host option. Exposing it would
need HTTPS (`THREAT_API_REFRESH_COOKIE_SECURE=true`), a reverse proxy that terminates
TLS, an `ALLOWED_HOSTS` entry, and a new security review. None of this is part of this
release.
