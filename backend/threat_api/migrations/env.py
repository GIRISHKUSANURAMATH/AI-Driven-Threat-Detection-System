"""Alembic environment. The database URL comes from the application settings (never
from an ini file), and the app's engine factory is used so SQLite pragmas such as
foreign-key enforcement apply during migrations too.

Each migration is atomic: its schema changes and its alembic_version update are one
SQLite transaction (BEGIN IMMEDIATE ... COMMIT), so a failure part-way through rolls
the database back to the previous revision. Two things are needed, and only this
migration engine gets them (the application's engine, and migrations on databases
other than SQLite, are unchanged):

* transactional_ddl=True: Alembic's SQLite backend otherwise assumes DDL cannot be
  rolled back and opens no transaction for it;
* the engine sends BEGIN itself: Python's sqlite3 module only starts a transaction
  before INSERT/UPDATE/DELETE/REPLACE, so CREATE/DROP statements would otherwise each
  commit on their own. BEGIN IMMEDIATE also takes the write lock up front (waiting up
  to the busy timeout) instead of failing half-way if another connection writes.
"""

from __future__ import annotations

from typing import Any

from alembic import context
from sqlalchemy import event
from sqlalchemy.engine import Engine

from threat_api.db import models  # noqa: F401  (registers every table)
from threat_api.db.base import Base
from threat_api.db.session import make_engine

config = context.config
target_metadata = Base.metadata


def migration_engine(database_url: str) -> Engine:
    engine = make_engine(database_url)
    if engine.dialect.name == "sqlite":
        # Stage B6 (D22): migrations write only under the migration guard, which has
        # set the migration pending bit; this engine is its reviewed admission exception.
        from threat_api.storage import admission, migration

        limit = migration.guard_page_limit()
        if limit is None:
            raise RuntimeError("Run migrations through threat_api.db.migrate (the migration "
                               "guard); plain 'alembic upgrade' is not supported.")
        admission.register_exception(engine, "migration")

        @event.listens_for(engine, "connect")  # runs after make_engine's pragmas
        def _autocommit_driver(dbapi_connection: Any, _record: Any) -> None:
            dbapi_connection.isolation_level = None

        @event.listens_for(engine, "begin")
        def _begin(connection: Any) -> None:
            connection.exec_driver_sql("BEGIN IMMEDIATE")
            # Stage B6 (D22): SQLite itself stops the migration's growth at the guard's
            # page allowance (a failing migration rolls back whole).
            connection.exec_driver_sql(f"PRAGMA max_page_count={int(limit)}")

    return engine


def run_migrations_online() -> None:
    engine = migration_engine(config.get_main_option("sqlalchemy.url") or "")
    sqlite = engine.dialect.name == "sqlite"
    try:
        with engine.connect() as connection:
            context.configure(
                connection=connection,
                target_metadata=target_metadata,
                render_as_batch=True,
                compare_type=True,
                # SQLite only; other databases keep Alembic's defaults (None, False).
                transactional_ddl=True if sqlite else None,
                transaction_per_migration=sqlite,
            )
            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()


if context.is_offline_mode():
    raise RuntimeError("Offline (SQL script) migrations are not supported.")
run_migrations_online()
