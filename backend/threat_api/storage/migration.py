"""Migration guard (stage B6, D22).

Alembic commits once per migration, so a migration cannot share one transaction with
a pending bit. Instead:

1. the caller holds the database process lock (every database-changing CLI command
   does);
2. a FULL-sync header-only transaction sets the ``migration`` pending bit; while it
   is set (or ``migration`` is blocked) every write class is refused;
3. the migrations run on an engine registered as the reviewed ``migration``
   exception, with ``max_page_count`` = page count at the start + the plan's page
   allowance (SQLite stops transient growth; a failing migration rolls back as a
   whole - env.py);
4. the result is checked: Alembic revision = target, ``PRAGMA integrity_check`` = ok,
   ``PRAGMA foreign_key_check`` empty, every table of the target schema present;
5. only then a header-only transaction clears the pending bit.

If anything fails, or the process ends, the bit stays: the database stays refused for
writes until an operator reviews it (``storage resolve-pending --class migration``).
The guard refuses to start if the storage state is invalid or a migration is already
pending or blocked. Migrations never touch ``user_version`` (Alembic keeps its
revision in ``alembic_version``), so existing block bits are preserved.
"""

from __future__ import annotations

import contextvars
import logging
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from ..db import readonly
from . import admission
from . import operator_actions as op
from . import reserve as rsv
from . import state as st

logger = logging.getLogger(__name__)

MIGRATION = st.write_class("migration")


@dataclass(frozen=True)
class MigrationPlan:
    pages: int  # net page allowance (also the max_page_count margin)
    units: int  # operation units (sqlite_schema rows, seeded rows)


# Derived per revision; tests/test_migration_guard.py measures each on scratch copies.
# 0001+0002 create the B0-B5 schema on an empty file; 0003 adds the B6 alert tables.
PLANS: dict[str, MigrationPlan] = {
    "0001_baseline": MigrationPlan(pages=32, units=5 * 16),
    "0002_detection_runs": MigrationPlan(pages=32, units=5 * 16),
    "0003_alerts": MigrationPlan(pages=64, units=5 * 48),
}
DEFAULT_PLAN = MigrationPlan(pages=128, units=5 * 64)


class MigrationRefused(Exception):
    pass


class MigrationVerificationFailed(Exception):
    pass


_GUARD: contextvars.ContextVar[int | None] = contextvars.ContextVar("threat_api_migration",
                                                                     default=None)


def guard_page_limit() -> int | None:
    """The max_page_count env.py must set, or None when no guard is active."""
    return _GUARD.get()


def guard_active() -> bool:
    return _GUARD.get() is not None


def plan_for(revisions: list[str]) -> MigrationPlan:
    pages = sum(PLANS.get(r, DEFAULT_PLAN).pages for r in revisions) or DEFAULT_PLAN.pages
    units = sum(PLANS.get(r, DEFAULT_PLAN).units for r in revisions) or DEFAULT_PLAN.units
    return MigrationPlan(pages, units)


def migration_reserve(page_count: int, plan: MigrationPlan, schema_pages: int) -> int:
    # Every page of sqlite_schema may be rewritten once: counted in addition.
    frames = rsv.frames(pages=plan.pages + schema_pages, overflow=0, units=plan.units,
                        d=rsv.depth(page_count + plan.pages), full_sync=True)
    return rsv.reserve_bytes(plan.pages, frames) + 2 * rsv.FOLLOW_UP_BLOCK


def _schema_pages(database: Path) -> int:
    if not database.is_file():
        return 1
    c = readonly.connect(database)
    try:
        try:
            row = c.execute("SELECT count(*) FROM dbstat WHERE name = 'sqlite_schema'").fetchone()
            return max(int(row[0]), 1)
        except sqlite3.OperationalError:  # no dbstat in this build: every page, at most
            return int(c.execute("PRAGMA page_count").fetchone()[0]) or 1
    finally:
        c.close()


def refuse_if_unresolved(database: Path) -> None:
    stored = admission.read_state(database)
    if stored is None:
        return
    if not stored.valid:
        raise MigrationRefused("the storage state is invalid: run storage status, then "
                               "storage resolve-invalid")
    if MIGRATION.code in stored.pending:
        raise MigrationRefused("an earlier migration did not finish (migration is pending): "
                               "review it, then storage resolve-pending --class migration")


def preflight(database: Path, plan: MigrationPlan, limit: int) -> None:
    if not admission.sqlite_supported():
        raise MigrationRefused("this SQLite version is not the validated one; writes refused")
    stored = admission.read_state(database)
    if stored is not None:
        if not stored.valid:
            raise MigrationRefused("the storage state is invalid: run storage status, then "
                                   "storage resolve-invalid")
        if MIGRATION.code in stored.pending:
            raise MigrationRefused("an earlier migration did not finish (migration is pending): "
                                   "review it, then storage resolve-pending --class migration")
        if MIGRATION.code in stored.blocked:
            raise MigrationRefused("migrations are blocked: storage unblock --class migration")
    pages = 0
    if database.is_file():
        c = readonly.connect(database)
        try:
            pages = int(c.execute("PRAGMA page_count").fetchone()[0])
        finally:
            c.close()
    used = admission.usage(database, pages) if database.is_file() else 0
    need = migration_reserve(pages, plan, _schema_pages(database))
    free = admission.free_disk(database if database.parent.exists() else database.parent)
    available = min(limit + rsv.EMERGENCY_SPACE, used + free) - used
    if need > available:
        raise MigrationRefused(f"not enough space for the migration: needs {need} bytes, "
                               f"{available} available")


def verify(database: Path, *, expected_revision: str | None,
           expected_tables: set[str]) -> None:
    c = readonly.connect(database)
    try:
        integrity = [r[0] for r in c.execute("PRAGMA integrity_check")]
        if integrity != ["ok"]:
            raise MigrationVerificationFailed(f"integrity_check: {integrity[:5]}")
        problems = c.execute("PRAGMA foreign_key_check").fetchall()
        if problems:
            raise MigrationVerificationFailed(f"foreign_key_check: {len(problems)} problem(s)")
        tables = {r[0] for r in c.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
        missing = expected_tables - tables
        if missing:
            raise MigrationVerificationFailed(f"missing tables: {sorted(missing)}")
        revision = None
        if "alembic_version" in tables:
            row = c.execute("SELECT version_num FROM alembic_version").fetchone()
            revision = row[0] if row else None
        if revision != expected_revision:
            raise MigrationVerificationFailed(f"revision is {revision}, expected "
                                              f"{expected_revision}")
    finally:
        c.close()


@contextmanager
def guarded(database: Path, *, revisions: list[str], limit: int = rsv.DEFAULT_LIMIT,
            busy_timeout_ms: int = 5000) -> Iterator[None]:
    """Set the migration pending bit, run the body, leave the bit if anything fails.
    The caller verifies (``verify``) inside the body; the bit is cleared afterwards."""
    if guard_active():
        raise RuntimeError("migration guards do not nest")
    plan = plan_for(revisions)
    preflight(database, plan, limit)
    op.header_change(database, add_pending={MIGRATION.code}, busy_timeout_ms=busy_timeout_ms,
                     create=True)
    c = readonly.connect(database)
    try:
        start_pages = int(c.execute("PRAGMA page_count").fetchone()[0])
    finally:
        c.close()
    token = _GUARD.set(start_pages + plan.pages)
    try:
        yield
    except BaseException:
        logger.critical("migration failed; the database stays refused for writes until an "
                        "operator reviews it (storage status)")
        raise
    finally:
        _GUARD.reset(token)
    op.header_change(database, remove_pending={MIGRATION.code},
                     busy_timeout_ms=busy_timeout_ms)
