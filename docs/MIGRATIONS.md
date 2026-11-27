# Database migrations

Revisions: `0001_baseline` (B1–B4), `0002_detection_runs` (B5), `0003_alerts` (B6).

## How a migration runs (migration guard, D22)

`python -m threat_api.cli init-db` (the only supported way):

1. takes the database process lock (refuses while the server runs);
2. refuses if the storage state is invalid, a migration is already pending or
   blocked, or there is not enough space for the plan's reserve;
3. sets `migration` pending in a FULL-sync header-only transaction — from here every
   write class is refused;
4. runs each migration in its own transaction (`BEGIN IMMEDIATE` … `COMMIT`, schema and
   `alembic_version` together), with `max_page_count` at the plan's page allowance;
5. verifies: Alembic revision = target, `PRAGMA integrity_check` = ok,
   `PRAGMA foreign_key_check` empty, every table of the schema present;
6. clears `migration` pending.

Running `alembic upgrade` directly is refused by `migrations/env.py`. Migrations do not
touch `user_version`: block bits set before a migration are still set after it.
`PRAGMA foreign_keys=OFF` and `VACUUM` are never used.

## 0003_alerts

* new tables `alert_policies` (policy version 1 seeded), `alerts`, `alert_events`;
* seven triggers: policies and events append-only, alerts never deleted, alert
  grouping fields immutable, every alert update must raise `row_version` by one;
* four nullable columns on `detection_runs` added with plain `ALTER TABLE ADD COLUMN`:
  existing rows are not rewritten and read NULL ("no alerts generated"); runs from
  before B6 are never backfilled;
* page allowance 64; measured on the Linux workspace: 9 new pages on a B5 database
  (23 → 32 pages), 32 pages for a new database with all three revisions; the reserve
  is computed by `storage.migration` and checked before anything changes;
* downgrade refuses while any alert exists. **Rolling back after alerts exist means
  restoring the backup taken before the migration** — and any actual restore needs your
  explicit approval.

## If a migration fails

The database stays refused for writes (`migration` pending). Nothing is lost:
the failing migration's transaction was rolled back whole, earlier ones are complete.

1. `python -m threat_api.cli storage status` and `python -m threat_api.cli db-status`
   (which revision is recorded);
2. find and remove the cause (message printed by `init-db`, server log);
3. record the review: `python -m threat_api.cli storage resolve-pending --class
   migration --action clear --confirm-reviewed --operator NAME --reason "TEXT"`;
4. `python -m threat_api.cli init-db` again.

A **brand-new** database whose very first migration failed holds no tables, so the
audited command cannot run (there is no audit log yet; it refuses and changes
nothing). Such a file contains no data: delete it and its `-wal`/`-shm` files, then run
`init-db` again.

## Migrating the real database (B5 → B6)

Only after you approve it, following `docs/WINDOWS_VERIFICATION.md`: stop the
server, take a backup (stage 3 there), run `init-db`, verify (stage 5).
