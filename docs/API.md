# API reference (prefix `/api/v1`, server on `127.0.0.1` only)

Roles are ordered `viewer < analyst < admin`. A role reaches every endpoint of the roles
below it. Authenticated requests send `Authorization: Bearer <access token>`. The
refresh token is an HttpOnly cookie and is never shown to scripts. Interactive OpenAPI
documentation is at `/docs` in the development environment only.

Cookie-carrying routes refuse a browser `Origin` other than the API's own (and any
origin listed in `THREAT_API_CORS_ORIGINS`, empty by default).

## Health and authentication

| Method and path | Role | Notes |
|---|---|---|
| `GET /health` | none | liveness only |
| `GET /health/ready` | admin | 200 when ready, else 503. Fields: `status`, `database`, `model`, `model_checks`, `storage` (`ok`/`degraded`/`refused`/`unknown`), `storage_blocked`, `storage_pending`, `alert_policy` |
| `POST /auth/login` | none | form fields `username`, `password`; rate limited per IP; lockout after repeated failures; at most 20 sessions per user (oldest evicted) |
| `POST /auth/refresh` | refresh cookie | rotates the refresh token; a reused token revokes its whole family; rate limited per user and per IP |
| `POST /auth/logout` | cookie or token | revokes the session; 204 |
| `GET /auth/me` | any signed-in user | the caller's account |
| `POST /auth/change-password` | any signed-in user | revokes every other session |

## Models and detection

| Method and path | Role | Notes |
|---|---|---|
| `GET /models`, `GET /models/active`, `GET /models/{version}` | viewer | model catalogue and integrity checks |
| `GET /detections/schema` | viewer | the feature schema of a flow |
| `POST /detections/analyze/flow` | analyst | one flow; audited |
| `POST /detections/analyze` | analyst | up to 500 flows; audited |

## Upload runs (B5)

| Method and path | Role | Notes |
|---|---|---|
| `POST /detections/runs` | analyst | multipart CSV upload. 202 with the run; scoring continues in the background. Refused while storage cannot hold the run's later writes (507) or the alert policy is invalid (503) |
| `GET /detections/runs` | viewer | runs, newest first |
| `GET /detections/runs/{run_id}` | viewer | one run. Since B6 also `alerts_generated`, `alert_count`, `alert_overflow_count`, `alert_eligible_flows`. Runs from before B6 show `alerts_generated: false` and are never backfilled |
| `GET /detections/runs/{run_id}/records` | viewer | scored records, keyset paging |
| `GET /detections/runs/{run_id}/records/{row_number}` | viewer | one record |
| `GET /detections/runs/{run_id}/export.csv` | analyst | CSV export; audited before the first byte |

## Alerts and workflow (B6)

| Method and path | Role | Notes |
|---|---|---|
| `GET /detections/runs/{run_id}/alerts` | viewer | the run's alerts in rank order (at most 400) |
| `GET /alerts/{alert_id}` | viewer | one alert, with `row_version` |
| `GET /alerts/{alert_id}/members` | viewer | member flows, newest-first by score; keyset paging with `after_score` + `after_row` and `limit` from 1 to 100 |
| `GET /alerts/{alert_id}/events` | viewer | the alert's history (at most 200 events) |
| `POST /alerts/{alert_id}/actions` | analyst | body `{"action", "row_version", "assignee_id"?, "disposition"?, "note"?}`; returns `{"changed", "alert"}`; 60 requests per minute per user |

Actions:
* `acknowledge`: new → investigating.
* `assign` / `unassign`: the assignee must be an active analyst or admin.
* `resolve`: needs a `disposition`: `true_positive`, `false_positive`, `benign` or `inconclusive`.
* `reopen`: resolved → investigating; clears the disposition.
* `note`: 1–2,000 characters; allowed in any status.

A request that would change nothing returns `changed: false` and writes nothing.
`docs/ALERTS.md` has the transition table.

## Dashboard support (B7) and administration (B8)

| Method and path | Role | Notes |
|---|---|---|
| `GET /alerts` | viewer | alerts across runs, newest first. Filters: `status` (`new`, `investigating`, `resolved`, `open`), `band`, `run_id`, `assignee` (`me`, `unassigned`, an id). Keyset paging: `before_id`, `limit` ≤ 100, `next_before_id` |
| `GET /dashboard/summary` | viewer | counts for the overview: runs by status, flows scored, verdicts, alerts by band, status and category, a 14-day timeline, the 10 most recent runs. Since 1.0.2 also `runs_without_alerts` and `attack_verdicts_without_alerts` (completed runs from before alerting, never backfilled), `alert_eligible_flows` (flows of alerted runs that met the policy) and `alert_min_score`. Read only; every figure from the database |
| `GET /users/assignable` | analyst | active analysts and admins (id, username, role), for assignment |
| `GET /admin/audit` | admin | audit log, newest first. Filters: `action` (exact, or a prefix ending in `.`), `outcome`, `username`; `before_id`, `limit` ≤ 100 |
| `GET /admin/users` | admin | accounts: role, active, must-change-password, lock, last sign-in. No password data |

Since B7, `GET /alerts/{id}/events` items also carry `actor_username` and `occurred_at`;
since 1.0.6, assign events also carry `assignee_username` (null on other events).
`GET /models/{version}` also carries `test_categories` (per-class test metrics) and
`test_confusion_matrix` (from the offline report).

All routes outside `/api` serve the dashboard (`GET`/`HEAD` only) when `frontend/dist`
is built.

## Error codes added in B6

| HTTP | Code | Meaning |
|---|---|---|
| 503 | `storage_write_refused` | this kind of write is stopped (pending, blocked, invalid state, migration pending, unsupported SQLite); reads continue |
| 507 | `insufficient_storage_reserve` | not enough room for this write's reserve; nothing was saved |
| 507 | `storage_limit_reached` | the write needed more pages than allowed (D15 / page ceiling); rolled back |
| 507 | `insufficient_storage` | the disk is full; nothing was saved |
| 503 | `database_busy` | the write lock was not available in time (`Retry-After: 2`) |
| 503 | `alert_policy_mismatch` | the stored alert policy differs from the code; uploads stopped |
| 404 | `alert_not_found` | no such alert |
| 409 | `alert_version_conflict` | `row_version` is stale; reload and retry |
| 409 | `invalid_transition` | the action is not possible in the current status |
| 409 | `alert_event_limit` | the alert already has 200 events |
| 422 | `invalid_workflow_request` | malformed action body (missing disposition, note too long, ...) |
| 429 | `too_many_requests` | more than 60 workflow requests in a minute (`Retry-After`) |

Refused requests (409, 422, 429, 503, 507) are logged and are not written to the
database. Writing them would itself need storage.
