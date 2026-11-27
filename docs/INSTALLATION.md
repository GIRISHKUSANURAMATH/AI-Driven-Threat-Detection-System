# Installation (Windows 11, Windows PowerShell 5.1)

Reference machine: a Windows 11 laptop with 16 GB RAM and no GPU. Everything runs locally:
no cloud service, no paid API, no GPU, no Docker.

## Requirements

| Tool | Version | Check |
|---|---|---|
| Python | 3.11.9 from python.org, found by the `py` launcher (`py -3.11`); `setup_ml.ps1` creates the project's `.venv` from it | `.venv\Scripts\python.exe --version` |
| SQLite (inside Python) | 3.45.1 (writes are refused on any other version) | `.venv\Scripts\python.exe -c "import sqlite3; print(sqlite3.sqlite_version)"` |
| Node.js / npm | Node 22.12 or newer (tested with 22.23 and 24.21) | `node --version` |
| Disk | about 2 GB free: the Python environment (about 1.1 GB) and `frontend\node_modules` (about 0.23 GB), measured in the Linux workspace; pip and npm caches in your user profile; the two dataset CSVs (47 MB); about 7 MB per trained model; the database and results files | |

Always use `.venv\Scripts\python.exe -m pip`, never a bare `pip`: if another Python is
installed, a bare `pip` may belong to it.

## First installation

Run each from the project folder (the folder that holds `README.md`):

```powershell
# 1. ML package (once; existing installs are left alone)
powershell -ExecutionPolicy Bypass -File scripts\setup_ml.ps1
# 2. Backend packages and checks (refuses to upgrade or downgrade installed packages)
powershell -ExecutionPolicy Bypass -File scripts\setup_backend.ps1
# 3. Dashboard: npm ci from package-lock.json, then build frontend\dist
powershell -ExecutionPolicy Bypass -File scripts\setup_frontend.ps1
# 4. Secret, database and first admin (backend folder)
cd backend
..\.venv\Scripts\python.exe -m threat_api.cli init-secret
..\.venv\Scripts\python.exe -m threat_api.cli init-db
..\.venv\Scripts\python.exe -m threat_api.cli create-admin --username <your name>
cd ..
# 5. Start
powershell -ExecutionPolicy Bypass -File scripts\start.ps1 -Open
```

`init-secret` writes `backend\.env` with a random signing key. It never overwrites an
existing file and never prints the key.

`init-db` creates the database, or upgrades it under the migration guard. On a
database with data, take a backup first (`scripts\backup_db.ps1`) and follow
`docs/MIGRATIONS.md`.

## Dataset and first model

A fresh copy of the project has no dataset and no trained model. Until a model is
active, readiness reports the model as unavailable and uploads cannot be scored.

1. Download `UNSW_NB15_training-set.csv` and `UNSW_NB15_testing-set.csv` into `data\raw\`
   (`data/README.md` has the source and the dataset's terms). Check them with
   `.venv\Scripts\python.exe -m threat_ml.train --check-only`. It trains nothing; it writes a
   report to `reports\candidates\check-<time>\` and a log to `logs\train.log`.
2. Train a candidate: `powershell -ExecutionPolicy Bypass -File scripts\train_models.ps1`.
   It writes `models\<version>\` and `reports\candidates\<version>\`, and prints
   `CANDIDATE saved: models/<version>` (for example `20261201-101500-xgboost`).
3. Dry run, then activate it, with the server stopped (`scripts\stop.ps1`):

   ```powershell
   .venv\Scripts\python.exe -m threat_ml.promote --version <version>
   .venv\Scripts\python.exe -m threat_ml.promote --version <version> --confirm --reason "first model"
   ```

   With no active model, only the file and report checks apply (`docs/ML_EVALUATION.md`).
4. Start the server. **System status** should show the model as ready.

A demo CSV can be made from the testing file; the README's *First-time setup*, step 5,
has the command.

## Upgrading an existing installation (revision 0002 → 0003)

Follow `docs/WINDOWS_VERIFICATION.md`, stage by stage:

1. Preflight.
2. Tests.
3. Rehearse, which migrates a copy.
4. Backup.
5. **Migrate.** This needs your approval: `-ConfirmMigration`.
6. PostMigration.
7. Smoke.

## Configuration

Settings come from environment variables or `backend\.env`.
* `backend\.env.example` lists each setting with its safe default.
* Never commit `backend\.env`.
* Most installations change nothing except the secret that `init-secret` creates.

## Accounts

Only an admin account exists after installation. Create the others with the CLI, with
the server stopped (it shares the database lock):

```powershell
cd backend
..\.venv\Scripts\python.exe -m threat_api.cli create-user --username ana --role analyst
..\.venv\Scripts\python.exe -m threat_api.cli list-users
```

The password you type is temporary: the user must change it at first sign-in.
`docs/DATABASE.md` lists all the account commands.
