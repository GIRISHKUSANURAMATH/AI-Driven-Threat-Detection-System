"""Engine and session factory.

SQLite connections get: WAL journal (readers do not block the writer), foreign-key
enforcement, a busy timeout, and synchronous=NORMAL (safe with WAL). Since stage B6
they also get an authorizer that refuses writes to the main database: the
application writes only through ``storage.admission.admitted_transaction``.
Nothing here connects or creates a file until a session is actually used.
"""

from __future__ import annotations

from collections.abc import Generator
from typing import Any

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import Session, sessionmaker

from ..config import Settings
from ..storage.admission import read_only_authorizer

_engines: dict[str, Engine] = {}


def make_engine(database_url: str, *, busy_timeout_ms: int = 5000) -> Engine:
    url = make_url(database_url)
    if url.get_backend_name() != "sqlite":
        return create_engine(url, pool_pre_ping=True)
    engine = create_engine(url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_connection: Any, _record: Any) -> None:
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)}")
            cursor.execute("PRAGMA synchronous=NORMAL")
        finally:
            cursor.close()
        # Stage B6 (D20): this engine reads; every write goes through an admitted
        # transaction on its own connection. Writes here are refused when prepared,
        # unless the engine is a reviewed exception (migration guard, test fixtures).
        dbapi_connection.set_authorizer(read_only_authorizer(engine))

    return engine


def get_engine(settings: Settings) -> Engine:
    """One engine per database URL for the life of the process."""
    engine = _engines.get(settings.database_url)
    if engine is None:
        engine = make_engine(
            settings.database_url, busy_timeout_ms=settings.sqlite_busy_timeout_ms
        )
        _engines[settings.database_url] = engine
    return engine


def session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def session_scope(engine: Engine) -> Generator[Session, None, None]:
    """Yield a session; roll back on error and always close. Used by the API dependency."""
    session = session_factory(engine)()
    try:
        yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def dispose_engines() -> None:
    for engine in _engines.values():
        engine.dispose()
    _engines.clear()
