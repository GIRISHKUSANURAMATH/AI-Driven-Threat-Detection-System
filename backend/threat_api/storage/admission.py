"""Admission of every main-database write (stage B6: D5, D15, D16, D20).

``admitted_transaction(database_url, class_name, ops=...)`` is the only way the
application writes to the main database. In order, under a process-wide admission
mutex:

1. refuse if this SQLite version is not the gate-validated one, or the class was
   blocked in memory after a failed follow-up (below);
2. open an unpooled connection, apply and read back the connection settings,
   ``BEGIN IMMEDIATE`` (the SQLite write lock);
3. read the storage state (``user_version``, storage.state): refuse if the class is
   pending, blocked, or the state is invalid or a migration is pending;
4. measure ``U0`` (logical main size + WAL + WAL-index), ``P0`` (page_count) and ``F0``
   (freelist_count); compute the class's bound (storage.reserve) from its declared
   operations and the stored rows it replaces; refuse unless
   ``U0 + R + R_follow-up (+ R_sec for ordinary classes) <= min(L, U0 + free disk)``;
5. ``max_page_count = P0 + N`` (read back): SQLite itself stops transient growth;
6. the caller's statements;
7. D15: ``(P_end - P0) + (F0 - F_end) <= N`` on the same connection, else ROLLBACK;
8. the class's pending bit is set in ``user_version`` (built from the stored bits);
9. COMMIT: the write and its pending bit are durable together or not at all;
10. ``ΔU`` is measured; then one header-only transaction (``max_page_count`` = current
    page count, so it can allocate nothing): within reserve -> clear the pending bit
    (synchronous=NORMAL); over -> set the blocked bit and clear pending
    (synchronous=FULL). If that follow-up fails, the pending bit stays (the class
    stays refused after any restart) and the class is also blocked in memory.

Start-up never writes the state. Only the operator commands (storage.operator)
clear a pending or blocked bit, each with an audit row in the same transaction.

Commit guard (D20): an SQLAlchemy ``commit`` listener refuses any COMMIT unless an
admitted transaction is active in this context, or the engine is a registered,
reviewed exception (the migration guard; test fixtures). The application's pooled
engine also has a SQLite authorizer that refuses INSERT/UPDATE/DELETE and schema
changes on the main database, so a write outside admission fails when the statement
is prepared, not only at COMMIT.
"""

from __future__ import annotations

import contextvars
import logging
import shutil
import sqlite3
import threading
import weakref
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Connection, Engine, make_url
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from ..core.errors import AppError
from ..db import readonly
from . import reserve as rsv
from . import state as st

logger = logging.getLogger(__name__)

SUPPORTED_SQLITE_VERSIONS = frozenset({"3.45.1"})  # the gate-validated build (B6 PSOW probe)
SECURE_DELETE_FAST = 2


# --- errors ------------------------------------------------------------------------------


class StorageWriteRefused(AppError):
    def __init__(self, write_class: str, reason: str) -> None:
        super().__init__(503, "storage_write_refused",
                         "This change cannot be saved right now: database writes of this "
                         "kind are stopped until an operator reviews the storage state.")
        self.write_class = write_class
        self.reason = reason


class StorageReserveUnavailable(AppError):
    def __init__(self, write_class: str, needed: int, available: int) -> None:
        super().__init__(507, "insufficient_storage_reserve",
                         "There is not enough storage reserved for this change. "
                         "Nothing was saved.")
        self.write_class = write_class
        self.needed = needed
        self.available = available


class WriteLimitReached(AppError):
    def __init__(self, write_class: str, detail: str = "") -> None:
        super().__init__(507, "storage_limit_reached",
                         "The change needed more database space than it is allowed. "
                         "Nothing was saved.")
        self.write_class = write_class
        self.detail = detail


class DiskFull(AppError):
    def __init__(self, write_class: str) -> None:
        super().__init__(507, "insufficient_storage",
                         "The disk ran out of space. Nothing was saved.")
        self.write_class = write_class


class DatabaseBusy(AppError):
    def __init__(self) -> None:
        super().__init__(503, "database_busy", "The database is busy. Try again shortly.",
                         headers={"Retry-After": "2"})


class UnadmittedCommit(RuntimeError):
    """A COMMIT was attempted outside an admitted transaction (a bug, never a user error)."""


# --- the guard ------------------------------------------------------------------------

_ACTIVE: contextvars.ContextVar[str | None] = contextvars.ContextVar("threat_api_admitted",
                                                                       default=None)
EXCEPTION_KINDS = frozenset({"migration", "test-fixture"})
_EXCEPTIONS: weakref.WeakKeyDictionary[Engine, str] = weakref.WeakKeyDictionary()
_GUARD_INSTALLED = False


def register_exception(engine: Engine, kind: str) -> None:
    """Mark a reviewed, non-admitted writer engine. Only ``migration`` (the migration
    guard's engine) and ``test-fixture`` (test setup) exist; the static admission
    test refuses any other use."""
    if kind not in EXCEPTION_KINDS:
        raise ValueError(f"unknown admission exception {kind!r}")
    _EXCEPTIONS[engine] = kind


def exception_kind(engine: Engine) -> str | None:
    return _EXCEPTIONS.get(engine)


def active_class() -> str | None:
    return _ACTIVE.get()


def _guard(conn: Connection) -> None:
    if _ACTIVE.get() is not None or exception_kind(conn.engine) is not None:
        return
    raise UnadmittedCommit("main-database COMMIT outside an admitted transaction")


def install_commit_guard() -> None:
    global _GUARD_INSTALLED
    if not _GUARD_INSTALLED:
        event.listen(Engine, "commit", _guard)
        _GUARD_INSTALLED = True


def guard_installed() -> bool:
    return _GUARD_INSTALLED and event.contains(Engine, "commit", _guard)


install_commit_guard()

# SQLite authorizer action codes that change the main database.
_WRITE_ACTIONS = frozenset({
    sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE,
    sqlite3.SQLITE_CREATE_INDEX, sqlite3.SQLITE_CREATE_TABLE, sqlite3.SQLITE_CREATE_TRIGGER,
    sqlite3.SQLITE_CREATE_VIEW, sqlite3.SQLITE_DROP_INDEX, sqlite3.SQLITE_DROP_TABLE,
    sqlite3.SQLITE_DROP_TRIGGER, sqlite3.SQLITE_DROP_VIEW, sqlite3.SQLITE_ALTER_TABLE,
    sqlite3.SQLITE_REINDEX, sqlite3.SQLITE_ANALYZE,
})
# Pragmas that may take an argument on this engine: connection settings, and pragmas
# whose argument only names what to read (schema reflection, checks). Any other pragma
# with an argument (user_version=, max_page_count=, writable_schema=, ...) is refused.
_READ_ONLY_PRAGMAS = frozenset({
    "journal_mode", "foreign_keys", "busy_timeout", "synchronous", "query_only",
    "cache_size", "temp_store", "mmap_size",
    "table_info", "table_xinfo", "table_list", "index_list", "index_info", "index_xinfo",
    "foreign_key_list", "foreign_key_check", "integrity_check", "quick_check",
})


def read_only_authorizer(engine: Engine) -> Callable[..., int]:
    def authorize(action: int, arg1: str | None, arg2: str | None, database: str | None,
                  _source: str | None) -> int:
        if exception_kind(engine) is not None:
            return sqlite3.SQLITE_OK
        if action in _WRITE_ACTIONS and database in ("main", None):
            return sqlite3.SQLITE_DENY
        if action == sqlite3.SQLITE_PRAGMA and arg2 is not None and \
                (arg1 or "").lower() not in _READ_ONLY_PRAGMAS:
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    return authorize


# --- limits ----------------------------------------------------------------------------


@dataclass(frozen=True)
class Limits:
    limit: int = rsv.DEFAULT_LIMIT
    security_reserve: int = rsv.SECURITY_RESERVE

    @classmethod
    def from_settings(cls) -> Limits:
        from ..config import get_settings

        return cls(limit=get_settings().storage_limit_bytes)


def _size(path: Path) -> int:
    try:
        return path.stat().st_size
    except FileNotFoundError:
        return 0


def usage(database: Path, page_count: int) -> int:
    """U: logical main-database size + WAL + WAL-index files."""
    return (page_count * rsv.PAGE + _size(database.with_name(database.name + "-wal"))
            + _size(database.with_name(database.name + "-shm")))


def free_disk(database: Path) -> int:
    return shutil.disk_usage(database.parent).free


def sqlite_supported() -> bool:
    return sqlite3.sqlite_version in SUPPORTED_SQLITE_VERSIONS


# --- in-memory state per database ---------------------------------------------------------

_MUTEX = threading.Lock()
_MEMORY_BLOCKED: dict[str, set[int]] = {}
_LAST: dict[str, dict[str, Any]] = {}


def _key(database: Path) -> str:
    return str(database.resolve())


def memory_blocked(database: Path) -> set[int]:
    return set(_MEMORY_BLOCKED.get(_key(database), set()))


def reset_memory_state() -> None:
    """Forget in-memory blocks (a new process starts this way; tests call it)."""
    _MEMORY_BLOCKED.clear()
    _LAST.clear()


def last_results(database: Path) -> dict[str, Any]:
    return dict(_LAST.get(_key(database), {}))


# --- connection -------------------------------------------------------------------------


def apply_connection_settings(raw: sqlite3.Connection, *, busy_timeout_ms: int,
                              full_sync: bool) -> None:
    from ..db import immediate

    raw.execute("PRAGMA secure_delete=FAST").fetchall()  # reads back 2
    raw.execute("PRAGMA ignore_check_constraints=0").fetchall()
    immediate.apply_settings(raw, busy_timeout_ms)  # WAL, foreign keys, busy, NORMAL
    if full_sync:
        raw.execute("PRAGMA synchronous=FULL").fetchall()


def verify_connection_settings(raw: sqlite3.Connection, *, busy_timeout_ms: int,
                               full_sync: bool) -> None:
    from ..db import immediate

    wanted = immediate.required_settings(busy_timeout_ms)
    wanted.update({"synchronous": 2 if full_sync else 1, "secure_delete": SECURE_DELETE_FAST,
                   "ignore_check_constraints": 0})
    for pragma, value in wanted.items():
        got = raw.execute(f"PRAGMA {pragma}").fetchone()[0]
        if (got.lower() if isinstance(got, str) else got) != value:
            raise immediate.DatabaseSettingsInvalid(
                f"{pragma} reads back {got!r}, expected {value!r}")


def _pragma_int(raw: sqlite3.Connection, name: str) -> int:
    return int(raw.execute(f"PRAGMA {name}").fetchone()[0])


def set_page_ceiling(raw: sqlite3.Connection, pages: int) -> None:
    raw.execute(f"PRAGMA max_page_count={int(pages)}").fetchall()
    got = _pragma_int(raw, "max_page_count")
    if got != pages:
        from ..db import immediate

        raise immediate.DatabaseSettingsInvalid(
            f"max_page_count reads back {got}, expected {pages}")


# --- the admitted transaction ------------------------------------------------------------


@dataclass
class Admission:
    write_class: st.WriteClass
    database: Path
    bound: rsv.Bound | None = None
    usage_before: int = 0
    pages_before: int = 0
    free_before: int = 0
    pages_after: int = 0
    free_after: int = 0
    usage_after: int = 0
    wal_before: int = 0
    wal_after: int = 0
    outcome: str = "not_started"
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def net_pages(self) -> int:
        return (self.pages_after - self.pages_before) + (self.free_before - self.free_after)

    @property
    def measured(self) -> int:
        return self.usage_after - self.usage_before


def chain_reserve(raw: sqlite3.Connection, names: Sequence[str], page_count: int,
                  ops_for: Callable[[str], Sequence[rsv.Op]]) -> int:
    """Reserve for later writes the caller commits to (an upload's T2 and T3)."""
    total = 0
    for name in names:
        cls = st.write_class(name)
        b = rsv.bound(raw, pages=cls.pages, ops=ops_for(name), overflow=0,
                      full_sync=cls.full_sync, page_count=page_count)
        total += b.reserve + rsv.FOLLOW_UP_BLOCK
    return total


def required_space(cls: st.WriteClass, b: rsv.Bound, limits: Limits, chain: int = 0) -> int:
    need = b.reserve + rsv.FOLLOW_UP_BLOCK + chain
    if not cls.security:
        need += limits.security_reserve
    return need


@contextmanager
def admitted_transaction(
    database_url: str,
    class_name: str,
    *,
    ops: Sequence[rsv.Op] | Callable[[sqlite3.Connection], Sequence[rsv.Op]],
    busy_timeout_ms: int = 5000,
    overflow: Callable[[sqlite3.Connection], int] | None = None,
    chain: Sequence[str] = (),
    chain_ops: Callable[[str], Sequence[rsv.Op]] | None = None,
    limits: Limits | None = None,
) -> Iterator[tuple[Session, Admission]]:
    cls = st.write_class(class_name)
    if cls.global_scope:
        raise ValueError("migrations run through storage.migration, not admitted_transaction")
    url = make_url(database_url)
    if url.get_backend_name() != "sqlite":  # pragma: no cover - SQLite is the only target
        raise ValueError("admitted transactions are implemented for SQLite only")
    database = Path(url.database or "")
    info = Admission(cls, database)
    if _ACTIVE.get() is not None:
        raise RuntimeError(f"admitted transactions do not nest ({_ACTIVE.get()} is active)")
    if not sqlite_supported():
        raise StorageWriteRefused(cls.name, "sqlite_version_unsupported")
    if cls.code in memory_blocked(database):
        raise StorageWriteRefused(cls.name, "blocked_in_memory")
    if not _MUTEX.acquire(timeout=max(busy_timeout_ms, 1) / 1000):
        raise DatabaseBusy()
    token = None
    try:
        engine = create_engine(url, poolclass=NullPool,
                               connect_args={"check_same_thread": False,
                                             "isolation_level": None})
        try:
            with engine.connect() as connection:
                raw: Any = connection.connection.dbapi_connection
                assert isinstance(raw, sqlite3.Connection)
                apply_connection_settings(raw, busy_timeout_ms=busy_timeout_ms,
                                          full_sync=cls.full_sync)
                outer = connection.begin()  # SQLAlchemy's marker; no SQL is sent
                raw.execute("BEGIN IMMEDIATE")
                try:
                    verify_connection_settings(raw, busy_timeout_ms=busy_timeout_ms,
                                               full_sync=cls.full_sync)
                    state = st.decode(_pragma_int(raw, "user_version"))
                    reason = state.refusal(cls)
                    if reason:
                        raise StorageWriteRefused(cls.name, reason)
                    info.pages_before = _pragma_int(raw, "page_count")
                    info.free_before = _pragma_int(raw, "freelist_count")
                    info.usage_before = usage(database, info.pages_before)
                    info.wal_before = _size(database.with_name(database.name + "-wal"))
                    old_overflow = overflow(raw) if overflow is not None else 0
                    # Operations may depend on stored rows (read here, under the lock).
                    declared = ops(raw) if callable(ops) else ops
                    info.extra["ops"] = [(o.kind, o.table, o.count) for o in declared]
                    info.bound = rsv.bound(raw, pages=cls.pages, ops=declared,
                                           overflow=old_overflow, full_sync=cls.full_sync,
                                           page_count=info.pages_before)
                    lim = limits or Limits.from_settings()
                    extra = chain_reserve(raw, chain, info.pages_before,
                                          chain_ops or (lambda _n: ())) if chain else 0
                    need = required_space(cls, info.bound, lim, extra)
                    available = min(lim.limit, info.usage_before + free_disk(database)) \
                        - info.usage_before
                    if need > available:
                        raise StorageReserveUnavailable(cls.name, need, available)
                    set_page_ceiling(raw, info.pages_before + cls.pages)
                    token = _ACTIVE.set(cls.name)
                    session = Session(bind=connection, autoflush=False, expire_on_commit=False)
                    try:
                        yield session, info
                        session.flush()
                    finally:
                        session.close()
                    info.pages_after = _pragma_int(raw, "page_count")
                    info.free_after = _pragma_int(raw, "freelist_count")
                    if info.net_pages > cls.pages:  # D15, same connection, before COMMIT
                        raise WriteLimitReached(cls.name, f"net pages {info.net_pages} > "
                                                          f"{cls.pages}")
                    current = st.decode(_pragma_int(raw, "user_version"))
                    raw.execute("PRAGMA user_version="
                                f"{st.with_changes(current, add_pending={cls.code})}")
                    outer.commit()  # the driver's COMMIT: write + pending bit together
                    info.outcome = "committed"
                except BaseException as exc:
                    if outer.is_active:
                        outer.rollback()  # no-op at the driver if SQLite already rolled back
                    if raw.in_transaction:
                        raw.execute("ROLLBACK")
                    if _is_full(exc):
                        raise _full_error(cls, database) from exc
                    raise
                finally:
                    if token is not None:
                        _ACTIVE.reset(token)
                        token = None
                _verify_and_follow_up(raw, info, busy_timeout_ms)
        except (OperationalError, sqlite3.OperationalError) as exc:
            # Before COMMIT nothing was written. On a full disk SQLite can fail with
            # SQLITE_IOERR ("disk I/O error") as early as opening the WAL index, not
            # only with SQLITE_FULL: report that as a full disk, not a server error.
            if info.outcome != "committed" and _disk_exhausted(database, cls):
                raise DiskFull(cls.name) from exc
            raise
        finally:
            engine.dispose()
    finally:
        _MUTEX.release()


def _disk_exhausted(database: Path, cls: st.WriteClass) -> bool:
    try:
        return free_disk(database) <= (cls.pages + 1) * rsv.PAGE
    except OSError:
        return True


def _is_full(exc: BaseException) -> bool:
    return isinstance(exc, (OperationalError, sqlite3.OperationalError)) and \
        ("full" in str(exc).lower())


def _full_error(cls: st.WriteClass, database: Path) -> AppError:
    # SQLite reports its page limit and a full disk the same way (SQLITE_FULL); with room
    # left for the whole allowance it was the page limit (a heuristic, logged as such).
    try:
        room = free_disk(database) > (cls.pages + 1) * rsv.PAGE
    except OSError:
        room = False
    return WriteLimitReached(cls.name, "SQLITE_FULL at max_page_count") if room \
        else DiskFull(cls.name)


def _verify_and_follow_up(raw: sqlite3.Connection, info: Admission, busy_timeout_ms: int) -> None:
    """After COMMIT: measure ΔU and record the verification (or the block)."""
    cls = info.write_class
    database = info.database
    assert info.bound is not None
    try:
        info.usage_after = usage(database, _pragma_int(raw, "page_count"))
        info.wal_after = _size(database.with_name(database.name + "-wal"))
        within = info.measured <= info.bound.reserve
    except Exception:  # pragma: no cover - measurement itself failed: treat as unverified
        logger.exception("storage: %s committed but its use could not be measured", cls.name)
        within = False
    info.extra["within_reserve"] = within
    try:
        _header_change(raw, block=not within, code=cls.code, busy_timeout_ms=busy_timeout_ms)
        info.outcome = "verified" if within else "overrun_blocked"
    except Exception as exc:
        _MEMORY_BLOCKED.setdefault(_key(database), set()).add(cls.code)
        info.outcome = "follow_up_failed"
        logger.critical("storage: %s committed; recording its verification failed (%s). "
                        "The class stays pending (refused) until an operator reviews it.",
                        cls.name, type(exc).__name__)
    if not within:
        _MEMORY_BLOCKED.setdefault(_key(database), set()).add(cls.code)
        logger.critical("storage: %s used %d bytes, above its %d-byte reserve; the class is "
                        "blocked. The reserve is not raised automatically.", cls.name,
                        info.measured, info.bound.reserve)
    _LAST.setdefault(_key(database), {})[cls.name] = {
        "outcome": info.outcome, "measured": info.measured, "reserve": info.bound.reserve,
        "net_pages": info.net_pages, "bound": info.bound.describe(),
    }


def _header_change(raw: sqlite3.Connection, *, block: bool, code: int,
                   busy_timeout_ms: int) -> None:
    """One transaction that changes only ``user_version`` and can allocate no page."""
    raw.execute(f"PRAGMA synchronous={2 if block else 1}").fetchall()
    raw.execute("BEGIN IMMEDIATE")
    try:
        set_page_ceiling(raw, _pragma_int(raw, "page_count"))
        current = st.decode(_pragma_int(raw, "user_version"))
        if block:
            new = st.with_changes(current, add_blocked={code}, remove_pending={code})
        else:
            new = st.with_changes(current, remove_pending={code})
        raw.execute(f"PRAGMA user_version={new}")
        _before_follow_up_commit(block)
        raw.execute("COMMIT")
    except BaseException:
        if raw.in_transaction:
            raw.execute("ROLLBACK")
        raise


def _before_follow_up_commit(block: bool) -> None:
    """Test hook: crash and failure tests replace this."""


# --- read-only state access ---------------------------------------------------------


def read_state(database: Path) -> st.StorageState | None:
    """The stored state, read without writing anything (None if there is no database)."""
    if not database.is_file():
        return None
    connection = readonly.connect(database)
    try:
        return st.decode(_pragma_int(connection, "user_version"))
    finally:
        connection.close()


def status(database: Path) -> dict[str, Any]:
    stored = read_state(database)
    body: dict[str, Any] = {
        "sqlite_version": sqlite3.sqlite_version,
        "sqlite_supported": sqlite_supported(),
        "state": stored.describe() if stored else None,
        "blocked_in_memory": sorted(st.BY_CODE[c].name for c in memory_blocked(database)),
    }
    writes = "allowed"
    if not sqlite_supported():
        writes = "refused: sqlite_version_unsupported"
    elif stored is not None and stored.global_refusal():
        writes = f"refused: {stored.global_refusal()}"
    elif stored is not None and (stored.blocked or stored.pending):
        writes = "partially refused"
    body["writes"] = writes
    return body


# --- convenience for application code -------------------------------------------------


@contextmanager
def write(settings: Any, class_name: str,
          ops: Callable[[sqlite3.Connection], Sequence[rsv.Op]] | None = None
          ) -> Iterator[Session]:
    """``admitted_transaction`` with the class's declared operations (or ``ops``, read
    inside the transaction) and the application's settings; yields the session."""
    from .inventory import ops_for

    with admitted_transaction(settings.database_url, class_name,
                              ops=ops if ops is not None else ops_for(class_name),
                              busy_timeout_ms=settings.sqlite_busy_timeout_ms,
                              limits=Limits(limit=settings.storage_limit_bytes)) as (session, _):
        yield session


def ensure_available(database_url: str, *class_names: str) -> None:
    """Read-only check that each class could be admitted now (state, memory, version).
    Not a guarantee - the admitted transaction checks again under the lock - but it
    lets a caller refuse before doing work whose outcome it could not record."""
    url = make_url(database_url)
    database = Path(url.database or "")
    for name in class_names:
        cls = st.write_class(name)
        if not sqlite_supported():
            raise StorageWriteRefused(cls.name, "sqlite_version_unsupported")
        if cls.code in memory_blocked(database):
            raise StorageWriteRefused(cls.name, "blocked_in_memory")
        stored = read_state(database)
        reason = stored.refusal(cls) if stored is not None else None
        if reason:
            raise StorageWriteRefused(cls.name, reason)


def reserve_table(database: Path, limits: Limits | None = None) -> dict[str, Any]:
    """Every class's reserve at the database's current size (read only; for status
    reports - the admitted transaction recomputes it under the write lock)."""
    from .inventory import ops_for

    lim = limits or Limits()
    connection = readonly.connect(database)
    try:
        page_count = _pragma_int(connection, "page_count")
        used = usage(database, page_count)
        rows: dict[str, Any] = {}
        unavailable: dict[str, str] = {}
        for cls in st.CLASSES:
            if cls.global_scope:
                continue
            try:
                b = rsv.bound(connection, pages=cls.pages, ops=ops_for(cls.name), overflow=0,
                              full_sync=cls.full_sync, page_count=page_count)
            except ValueError as exc:  # a table of this class does not exist yet (B5 schema)
                unavailable[cls.name] = f"{exc}: run init-db first"
                continue
            rows[cls.name] = {**b.describe(), "security": cls.security,
                              "admission_bytes": required_space(cls, b, lim)}
        body: dict[str, Any] = {"page_count": page_count, "usage": used, "limit": lim.limit,
                                "free_disk": free_disk(database), "classes": rows,
                                "unavailable": unavailable,
                                "upload_admission_bytes": None,
                                "upload_admitted_while_usage_below": None}
        if all(n in rows for n in ("T1", "T2", "T3")):
            chain = sum(rows[n]["R"] + rsv.FOLLOW_UP_BLOCK for n in ("T2", "T3"))
            body["upload_admission_bytes"] = rows["T1"]["admission_bytes"] + chain
            body["upload_admitted_while_usage_below"] = \
                lim.limit - (rows["T1"]["admission_bytes"] + chain)
        return body
    finally:
        connection.close()
