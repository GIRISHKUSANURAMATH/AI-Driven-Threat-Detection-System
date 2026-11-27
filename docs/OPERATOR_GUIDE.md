# Operator guide: storage state and recovery (stage B6)

All commands run from the project's `backend` folder with the project
virtual environment active, **with the server stopped** (every command takes the
database's process lock and refuses with exit code 3 while the server runs).

## Read the state (changes nothing)

```powershell
python -m threat_api.cli storage status
python -m threat_api.cli db-status
```

`storage status` prints the SQLite version, the raw state (`0x1…`), the blocked and
pending classes, whether writes are allowed, and every class's reserve at the current
database size. `db-status` and `storage status` open the database read-only and leave
no `-wal`/`-shm` file behind.

The readiness endpoint (`GET /api/v1/health/ready`, admin) reports
`storage: ok | degraded | refused` with the blocked and pending classes.

## What each state means

| State shown | Meaning | Reads | Writes |
|---|---|---|---|
| `writes: allowed` | nothing pending or blocked | yes | yes |
| `pending=[X]` | a write of class X committed but its storage use was never verified (process ended, or the follow-up failed) | yes | X refused |
| `blocked=[X]` | X used more than its reserve, or an operator blocked it | yes | X refused |
| `pending=['migration']` / `blocked=['migration']` | a migration did not finish verifying / migrations are blocked | yes | **all** refused |
| `valid=False` | `user_version` holds a value this version does not understand | yes | **all** refused |

## Decide, then act

Every command that changes the state needs `--operator NAME` and `--reason TEXT`, and
writes an audit entry (`storage.*`, user `cli:<Windows user>`) **in the same
transaction**. If that entry cannot be written, nothing changes. Every entry records
`within_reserve_established: false`: a review is recorded, never a claim that the
original write stayed within its reserve.

1. **Pending class.** Look at the database and WAL sizes (`storage status`), the
   server log around the time of the write (`storage: … committed; recording its
   verification failed` or a crash), and free disk space. Then either
   * keep it stopped: `python -m threat_api.cli storage resolve-pending --class X
     --action block --operator NAME --reason "TEXT"`, or
   * resume it: `python -m threat_api.cli storage resolve-pending --class X --action
     clear --confirm-reviewed --operator NAME --reason "TEXT"`.
2. **Blocked class.** Find out why (log: `used N bytes, above its R-byte reserve`).
   Do not raise any reserve. When satisfied: `python -m threat_api.cli storage unblock
   --class X --confirm-reviewed --operator NAME --reason "TEXT"`.
3. **Invalid state.** Usually a restored or hand-edited database. Run
   `python -m threat_api.cli storage resolve-invalid --operator NAME --reason "TEXT"`:
   it replaces the state with **every class blocked** (there is no shortcut that
   restores all writes). Then unblock the classes one at a time with `storage unblock`
   (each audited), `migration` first if a migration is needed.
4. **Migration pending.** See `docs/MIGRATIONS.md` ("If a migration fails").

## After restoring a backup

A backup carries the `user_version` it had when it was taken. After restoring one:
stop the server, run `storage status`, and reconcile: if it shows classes pending or
blocked that you have already resolved since, resolve them again (audited); if it is
`0` (a pre-B6 backup) it is treated as fresh. Then run `db-status` and
`init-db` (the migration guard applies any missing migration).

## A full disk

Operator commands need room for one audit row (they may use 4 MiB beyond the limit
`L`, but not beyond the free disk). On a completely full disk they refuse with
"nothing changed": free space on the drive first, then retry.

## Never

* edit `user_version` by hand (`PRAGMA user_version=…`): use the commands above;
* run `alembic upgrade` directly: use `python -m threat_api.cli init-db`;
* delete or edit rows in `alerts`, `alert_events`, `alert_policies` or `audit_logs`
  (triggers refuse it; do not drop them);
* run `VACUUM` or `PRAGMA foreign_keys=OFF` inside a transaction.

## Related operator tasks

* **Accounts** (create, change role, deactivate, reset password, list): `docs/DATABASE.md`.
* **Backups:** `scripts\backup_db.ps1`. **Restore:** the manual procedure in
  `docs/DATABASE.md`. After any restore, run `storage status` and reconcile the storage
  state before starting the server.
* **Audit inspection:** the dashboard's *Audit log* page (admin), or `GET /admin/audit`.
* **Start, stop and health:** `docs/DEPLOYMENT.md`.
