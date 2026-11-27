# Database operations

* **The main database** is `data\app\threat.db`: SQLite 3.45.1 in WAL mode, with
  4096-byte pages.
* **Schema revisions** are kept by Alembic (`alembic_version`). The head is
  `0003_alerts`. A database at `0002_detection_runs` is upgraded by `init-db` under the
  migration guard (`docs/MIGRATIONS.md`).
* **The storage state** is the header field `PRAGMA user_version`
  (`docs/STORAGE_ACCOUNTING.md`).
* **Per-run results** are separate files in `data\app\runs\`. They are written once,
  then read-only and checked by digest.

## Tables

| Table | Holds | Protection |
|---|---|---|
| users | accounts (Argon2 hashes, role, lockout) | changed only by sign-in logic and the account CLI |
| refresh_tokens | sessions (hashes only, never the token) | rotation, reuse detection, revocation |
| audit_logs | security-relevant actions | append-only (triggers refuse UPDATE and DELETE) |
| detection_runs | one row per upload | status changes only through the admitted run classes |
| alert_policies | the alert policy and its hash | append-only (triggers) |
| alerts | one row per alert | cannot be deleted; grouping fields cannot change; `row_version` must increase by one |
| alert_events | workflow history | append-only (triggers) |

## Commands (from `backend\`, server stopped; they share the server's process lock)

| Command | Writes? | Purpose |
|---|---|---|
| `db-status` | no; changes no file (see below) | schema revision, up to date or not |
| `storage status` | no; changes no file | storage state, reserves at the current size |
| `init-db` | yes | create the database or migrate it under the migration guard |
| `create-admin --username X` | yes | first administrator (password prompted twice, never an argument) |
| `create-user --username X --role viewer\|analyst\|admin` | yes | new account with a temporary password that must be changed |
| `set-role --username X --role R` | yes | change a role (effective at the next request) |
| `deactivate-user --username X` / `activate-user` | yes | stop or allow sign-in; deactivation ends every session |
| `reset-password --username X` | yes | temporary password, ends every session, clears the lockout |
| `list-users` | no; changes no file | accounts, no password data |
| `quarantine list` | no | quarantined results files |
| `storage resolve-pending/unblock/resolve-invalid` | yes | operator recovery (`docs/OPERATOR_GUIDE.md`) |

**The read-only commands change no file at all.** `db-status`, `storage status`,
`list-users` and `b6_db_tools.py inspect` leave `threat.db`, `threat.db-wal` and
`threat.db-shm` exactly as they were: same size, time and SHA-256. That holds even with a
`-wal` left by a stopped server (it may still hold committed data). Two things used to
change the files:
* reading through the real `-wal`, even read-only, rewrites the `-shm`;
* `list-users` used the read-write application engine, so closing it checkpointed the
  `-wal` into `threat.db` and deleted the `-wal` and `-shm`.

Now, with a `-wal` present, they read a byte copy of the file and `-wal` in a temporary
folder (`readonly.offline_view`). Without one, they open the file with `immutable=1`.
`list-users` reads through a `mode=ro`, `query_only` connection. Each command
fingerprints all three files before and after, and fails if anything changed. The running
server's own read-only reads are unchanged.

The account commands refuse to leave the system without an active admin. Each change is
audited (`user.create`, `user.update`), and a change that would change nothing writes
nothing.

## Backup

```powershell
powershell -ExecutionPolicy Bypass -File scripts\stop.ps1
powershell -ExecutionPolicy Bypass -File scripts\backup_db.ps1
```

The backup script (`scripts\b6_db_tools.py backup`):
* **Refuses while the server or any database-changing command runs.** It takes the
  application's own process lock (`data\app\threat_api.lock`) for the whole backup.
* **Works with a leftover `-wal`.** A `threat.db-wal` (and `-shm`) left after the server
  stopped is normal: SQLite keeps it when a connection was not closed cleanly, and a
  TRUNCATE checkpoint empties it without deleting it. Its existence alone does not mean
  the database is open.
* **Never changes the source.** It never opens `threat.db` with SQLite and does not
  checkpoint, truncate or delete the `-wal` or `-shm`. It fingerprints all three (size,
  time, SHA-256), and copies the file and `-wal` byte for byte into a temporary folder.
  Opening that copy replays the `-wal`, so every committed transaction is included.
* **Copies with SQLite's online backup API**, from that copy into the new file.
* **Reports success only if every check passes:**
  * the source fingerprints are unchanged (any change means another program wrote
    meanwhile);
  * the backup passes `integrity_check` and `foreign_key_check`;
  * it has the source's schema revision, storage state, schema and row counts.
* **Writes** `backups\app-<time>\threat.db` and `threat.db.json`: SHA-256,
  integrity_check, foreign-key violations, revision, storage state, row counts, and the
  source fingerprints.
* **Never overwrites anything.** On failure it removes only the files it created and
  writes no record.

`data\app\runs\` (the results files) is not inside the database: copy that folder
too if you need the scored records. Your earlier backup `backups\app-before-b5-...` is
never touched by any script.

## Restore (manual, on purpose)

A restore replaces the live database. It is not scripted, so it cannot happen by
accident.

1. Stop the server: `scripts\stop.ps1`.
2. Move the current files aside. Do not delete them.

   ```powershell
   $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
   New-Item -ItemType Directory "backups\replaced-$stamp" | Out-Null
   Move-Item data\app\threat.db* "backups\replaced-$stamp\"
   ```

3. Copy the backup in: `Copy-Item "backups\app-<time>\threat.db" data\app\threat.db`.
4. Check the restored file:

   ```powershell
   .venv\Scripts\python.exe scripts\b6_db_tools.py inspect data\app\threat.db
   cd backend
   ..\.venv\Scripts\python.exe -m threat_api.cli storage status
   ..\.venv\Scripts\python.exe -m threat_api.cli db-status
   ```

5. **Storage state.** A restored file brings back its own `user_version`: old pending or
   blocked bits, or none. Reconcile them before starting (`docs/OPERATOR_GUIDE.md`).
6. **Results files.** Runs recorded after the backup point to results files the restored
   database does not know. Start-up recovery quarantines unknown files; it never
   deletes them.

## Maintenance

* The application never runs `VACUUM` and never deletes history. Audit entries, alert
  events and runs are kept.
* Archiving or purging old refresh tokens or audit entries is not implemented. It needs
  its own design and recovery plan (see PROGRESS.md).
* If `storage status` shows usage close to the limit, raise
  `THREAT_API_STORAGE_LIMIT_BYTES` (at most 16 GiB) or free disk space. The reserves
  are never raised automatically.
