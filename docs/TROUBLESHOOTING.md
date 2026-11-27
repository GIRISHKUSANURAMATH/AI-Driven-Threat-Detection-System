# Troubleshooting

Start with the logs: `logs\start-*.log` and `logs\server-*.err.log` (newest first).
The request ID shown in a dashboard error matches `request_id=` in the server log.

| Symptom | Likely cause | What to do |
|---|---|---|
| `start.ps1`: ".venv\Scripts\python.exe not found" | backend not installed | `scripts\setup_backend.ps1` |
| `start.ps1`: "backend\.env not found" | no signing key yet | `cd backend; ..\.venv\Scripts\python.exe -m threat_api.cli init-secret` |
| `start.ps1`: "the schema is not up to date" | the code is newer than the database (e.g. 0002 → 0003) | back up, then follow docs/WINDOWS_VERIFICATION.md (Rehearse, Backup, Migrate) |
| `start.ps1`: "database is locked by another program" | a server or CLI command holds `data\app\threat_api.lock` | stop it (`scripts\stop.ps1`, or close the other window) |
| `start.ps1`: "another program is listening on port 8000" | some other program uses the port | close it, or `start.ps1 -Port 8010` |
| `start.ps1` times out | the model takes long to load, or start-up failed | read the last lines it prints from `server-*.err.log` |
| Server log: "Invalid settings" | a value in `backend\.env` is out of range | the log names the setting; compare with `backend\.env.example` |
| Dashboard shows a red "server is not answering" bar | server stopped or crashed | `scripts\check_health.ps1`; start it again |
| Browser shows a plain JSON 404 at `/` | dashboard not built | `scripts\setup_frontend.ps1`, then restart the server |
| "Sign in to continue" after a while | the 8-hour session ended, or the password was changed elsewhere | sign in again |
| "username or password is not correct" for a right password | the account is locked (5 failures → 15 min) or deactivated | wait, or an admin runs `reset-password` / `activate-user` |
| Error code `storage_write_refused` | a write class is pending or blocked, an invalid storage state, an unsupported SQLite version, or a pending migration | admin: stop the server, run `storage status`, follow docs/OPERATOR_GUIDE.md |
| `insufficient_storage_reserve` / `insufficient_storage` (507) | the database is near `STORAGE_LIMIT_BYTES` or the disk is nearly full | free disk space or raise the limit (at most 16 GiB) |
| `alert_policy_mismatch` (503) on upload | the stored alert policy differs from the code | do not edit the database; report it (docs/ALERTS.md) |
| `alert_version_conflict` (409) | someone else changed the alert | the page reloads; check and act again |
| `too_many_requests` (429) | rate limit (login, refresh, upload, 60 workflow actions per minute) | wait for the time shown |
| `duplicate_upload` (409) | the same file was already scored | tick "Upload again" if you meant it |
| Upload refused: "too_many_rejected_rows" | more than 10% of rows are not valid UNSW-NB15 flows | check the column names and values (the run page lists problems by column) |
| Overview: attack verdicts but 0 alerts, with a notice about runs "completed before alerting existed" | those runs were scored before migration 0003; alerts are made when a run completes and older runs are never backfilled | upload the file again (tick "Upload again if this file was already scored"); only attack verdicts scoring ≥ 0.95 become alerts |
| `stop.ps1`: "server.pid is stale ... Nothing was stopped" | the server ended without cleaning up (crash, power cut, kill); its PID may now belong to another program, so nothing is touched | nothing to do: `start.ps1` replaces the file |
| `stop.ps1`: "Still running after 60 s" | a long upload is finishing | run it again, or `-Force` (start-up recovery handles the interrupted run) |
| Readiness: model "unavailable" | the active model files failed their digest check or are missing | `cd backend; ..\.venv\Scripts\python.exe -m threat_api.cli model-check` |
| Frontend `npm ci` fails | no internet, or Node older than 22.12 | check `node --version`; retry with network access |

## Collecting information for a report

Collect these (all read-only), with the server stopped:

```powershell
cd backend
..\.venv\Scripts\python.exe -m threat_api.cli db-status
..\.venv\Scripts\python.exe -m threat_api.cli storage status
..\.venv\Scripts\python.exe -m threat_api.cli model-check
```

Include the newest `logs\server-*.err.log`. It contains no passwords or tokens.
