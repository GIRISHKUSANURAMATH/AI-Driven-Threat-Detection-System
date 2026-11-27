# Architecture

## Components

    browser (dashboard: frontend/dist, served at /) ──HTTP, 127.0.0.1 only──►
    FastAPI app (threat_api.main: /api/v1 + the built dashboard, one origin)
                                               │
              ┌──────────────┬─────────────────┼──────────────────┬──────────────┐
              ▼              ▼                 ▼                  ▼              ▼
        auth service   detection service   runs service      alert workflow   readiness
        (services/     (services/          (services/runs,   (services/       (api/v1/
         auth.py)       detection.py)       csv_upload,       alert_workflow)  readiness)
              │              │              alerts)               │
              │              ▼                 │                  │
              │        model provider          ├─► results file per run (storage/
              │        (inference/, the        │   results_file.py; data\app\runs\)
              │         threat_ml engine)      │
              ▼                                ▼                  ▼
        ┌──────────────── storage/admission.py: admitted_transaction(class) ───────────┐
        │  every write to data\app\threat.db goes through here (commit guard, D20)     │
        └───────────────────────────────────────────────────────────────────────────────┘

* **Main database** (`data\app\threat.db`, SQLite 3.45.1, WAL): users, refresh tokens,
  audit log, detection runs, alert policies, alerts, alert events. Schema revisions
  are kept by Alembic (`alembic_version`). The storage state is in the header
  (`PRAGMA user_version`).
* **Results files** (`data\app\runs\run-<id>.db`): one SQLite file per upload run,
  written once while scoring and then opened read-only with `immutable=1`. They are
  checked against the digest recorded in the main database. If a file is doubtful it
  is moved to `quarantine\` and is never deleted.
* **Process lock** (`data\app\threat_api.lock`): one server per database. Every CLI
  command that opens the database takes the same lock, so the CLI cannot run while
  the server does.

## Reads and writes

* **Reads** use the application's pooled engine. That engine is read-only twice
  over: an SQLite authorizer refuses any INSERT, UPDATE, DELETE, schema change or
  writing pragma when the statement is prepared, and a commit guard refuses any
  COMMIT outside an admitted transaction.
* **Writes** happen only inside `admitted_transaction(database_url, class)`
  (`storage/admission.py`). In order, it:
  1. takes the admission mutex and checks the SQLite version;
  2. opens an unpooled connection, reads the settings back and starts `BEGIN IMMEDIATE`;
  3. refuses if the stored state blocks this class;
  4. measures U₀, P₀ and F₀ and computes the class's reserve R;
  5. refuses unless U₀ + R + follow-up (+ R_sec) fits;
  6. sets `max_page_count = P₀ + N`;
  7. runs the statements;
  8. runs the D15 net-page check;
  9. sets the pending bit;
  10. commits;
  11. measures ΔU;
  12. runs a header-only follow-up that clears the pending bit, or blocks the class.
  `docs/STORAGE_ACCOUNTING.md` has the formulas.
* **Two reviewed exceptions** write outside `admitted_transaction`:
  * the **migration guard** (`storage/migration.py`, `migrations/env.py`), because
    Alembic commits on its own;
  * the **operator storage commands** (`storage/operator_actions.py`), the way out of
    a blocked state.

  Both run only from the CLI, under the process lock. The static test
  `tests/test_admission_coverage.py` fails on any other write construct.

## An upload, end to end

1. `POST /api/v1/detections/runs` streams the CSV to a spool file and validates it.
   A refused file is recorded as one `audit_only` entry.
2. **T1**: one admitted transaction creates the pending run and its audit entry. It
   is admitted only if there is also room for T2 and T3.
3. **T2**: the run is marked running.
4. Scoring writes the results file and feeds every scored row to the
   `AlertGrouper`. The grouper is streaming and bounded to 100,000 tracked keys, so it
   needs no second pass over the results.
5. **T3**: in one admitted transaction (FULL sync) the run is completed with its
   results digest, its alerts (at most 400) and its audit entry. The alert policy
   hash is checked first.
6. If scoring fails, **failed_run** records the failure. It is a class of its own,
   so a pending T3 cannot stop a failure from being recorded. A run interrupted by a
   crash is marked failed at start-up by **T3_interrupted**.

## Start-up

1. Take the process lock.
2. Check the results-storage capabilities.
3. Read the storage state (read only: start-up never writes it) and log it.
4. Run results recovery (quarantine moves, interrupted runs). Recovery skips any
   step whose write class is refused.
5. Check the alert policy row against the code's policy hash. On a mismatch,
   uploads are refused and reads continue.
6. Load the model.

`GET /api/v1/health/ready` (admin) reports database, model, storage
(`ok`/`degraded`/`refused`) and alert-policy status.

## Write classes

`storage/state.py` defines the 14 write classes. `docs/STORAGE_ACCOUNTING.md` §6
has the full write-path matrix, with each class's file, function, tables, reserve,
audit and recovery behaviour.

## Dashboard (stage B7)

* **Code.** `frontend/` (React, TypeScript, Vite, Tailwind CSS, Recharts) is built into
  `frontend/dist`.
* **Serving.** `threat_api/web.py` serves the build from the API's own origin:
  * `GET`/`HEAD` only;
  * paths confined to the folder;
  * a fixed list of file types;
  * client-side routes fall back to `index.html`.

  One origin means the refresh cookie stays SameSite=Strict and no CORS is needed. The
  middleware applies the dashboard's CSP (`script-src 'self'`, no inline code) to these
  responses and the strict API CSP to `/api`.
* **Session.** The browser keeps the access token in memory and renews it with the
  refresh cookie. Page data comes only from the API: `/dashboard/summary`, `/alerts`,
  `/detections/runs`, `/models`, `/admin/...`.

## Process control (stage B9)

1. `run.py` starts uvicorn on 127.0.0.1, with one worker.
2. Once started, it writes `data/app/server.pid`: its own PID, its parent's PID, the port,
   a random token and the time. On Windows the parent is the venv's `python.exe`
   redirector, which runs the server in a child process.
3. A watcher thread stops the server gracefully when `data/app/server.stop` holds that
   token.
4. Both files are removed at exit.

`scripts/start.ps1` and `scripts/stop.ps1` use this mechanism. The process lock is
taken even before the database exists, so `init-db` or a second server cannot run
beside it.

## Accounts and administration (stage B8)

* **Accounts** are changed only from the CLI, with the server stopped:
  * `create-user`, `set-role`, `deactivate-user`, `activate-user`, `reset-password`;
  * class `create_admin` (account administration), each change audited.
* **Admins** read `GET /admin/audit` and `GET /admin/users`. Both are read-only.
