"""Run Alembic migrations programmatically (no alembic.ini is needed)."""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy.engine import Engine, make_url

MIGRATIONS_DIR = Path(__file__).resolve().parents[1] / "migrations"


def alembic_config(database_url: str) -> Config:
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS_DIR))
    # ConfigParser treats '%' as interpolation; escape it in the URL.
    config.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
    return config


def sqlite_file(database_url: str) -> Path | None:
    url = make_url(database_url)
    if url.get_backend_name() != "sqlite" or not url.database:
        return None
    return Path(url.database)


def _stored_revision(path: Path) -> str | None:
    from . import readonly

    return readonly.revision(path) if path.is_file() else None


def _revisions_between(database_url: str, current: str | None, target: str) -> list[str]:
    script = ScriptDirectory.from_config(alembic_config(database_url))
    revisions = []
    for revision in script.iterate_revisions(target, current):
        revisions.append(str(revision.revision))
    return list(reversed(revisions))


def _storage_limit() -> int:
    from ..config import get_settings

    try:
        return int(get_settings().storage_limit_bytes)
    except Exception:  # settings that do not load: use the default limit
        from ..storage.reserve import DEFAULT_LIMIT

        return DEFAULT_LIMIT


def upgrade_to_head(database_url: str) -> None:
    """Upgrade under the migration guard (storage.migration, D22). The caller holds the
    database process lock (CLI commands do; tests use their own private database)."""
    upgrade_to(database_url, head_revision())


def upgrade_to(database_url: str, target: str) -> None:
    path = sqlite_file(database_url)
    if path is None:  # pragma: no cover - SQLite is the only supported target
        command.upgrade(alembic_config(database_url), target)
        return
    from ..db import models  # noqa: F401  (registers every table)
    from ..db.base import Base
    from ..storage import migration

    path.parent.mkdir(parents=True, exist_ok=True)
    current = _stored_revision(path)
    if path.is_file() and current == target:
        # Nothing to apply - unless an earlier migration never finished verifying: that
        # stays refused until an operator reviews it (never cleared here).
        migration.refuse_if_unresolved(path)
        return
    pending = _revisions_between(database_url, current, target)
    with migration.guarded(path, revisions=pending, limit=_storage_limit()):
        command.upgrade(alembic_config(database_url), target)
        tables = set(Base.metadata.tables) if target == head_revision() else set()
        migration.verify(path, expected_revision=target, expected_tables=tables)


def downgrade_to(database_url: str, target: str) -> None:
    """Downgrade under the migration guard (tests and recovery procedures only)."""
    path = sqlite_file(database_url)
    if path is None:  # pragma: no cover
        command.downgrade(alembic_config(database_url), target)
        return
    from ..storage import migration

    current = _stored_revision(path)
    revisions = _revisions_between(database_url, None, current) if current else []
    with migration.guarded(path, revisions=revisions, limit=_storage_limit()):
        command.downgrade(alembic_config(database_url), target)
        expected = None if target == "base" else target
        migration.verify(path, expected_revision=expected, expected_tables=set())


def downgrade_to_base(database_url: str) -> None:
    downgrade_to(database_url, "base")


def head_revision() -> str:
    head = ScriptDirectory.from_config(alembic_config("sqlite:///unused.db")).get_current_head()
    return str(head)


def current_revision(engine: Engine) -> str | None:
    with engine.connect() as connection:
        return MigrationContext.configure(connection).get_current_revision()
