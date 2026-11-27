from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from sqlalchemy import inspect

from threat_api.config import get_settings
from threat_api.db import models  # noqa: F401
from threat_api.db.base import Base
from threat_api.db.migrate import (
    current_revision,
    downgrade_to,
    downgrade_to_base,
    head_revision,
    upgrade_to,
    upgrade_to_head,
)
from threat_api.db.session import make_engine as _app_make_engine
from threat_api.storage import admission, operator_actions
from threat_api.storage.migration import MigrationRefused

TABLES = {"users", "refresh_tokens", "audit_logs", "detection_runs", "alert_policies",
          "alerts", "alert_events"}
HEAD = "0003_alerts"
B6_TABLES = {"alert_policies", "alerts", "alert_events"}
B6_TRIGGERS = {"alert_policies_no_update", "alert_policies_no_delete", "alerts_no_delete",
               "alerts_grouping_immutable", "alerts_row_version", "alert_events_no_update",
               "alert_events_no_delete"}


def make_engine(url: str) -> Any:  # noqa: F811 - a writable engine for test set-up
    """Stage B6: the application's engine refuses writes; tests that arrange rows
    directly use the reviewed test-fixture exception."""
    engine = _app_make_engine(url)
    admission.register_exception(engine, "test-fixture")
    return engine


def _clear_pending_migration(database: Path) -> None:
    """The operator's recovery after a failed migration (audited, D22)."""
    operator_actions.change(database, action="pending-clear", class_name="migration",
                            operator="test", reason="reviewed the failed migration",
                            confirm_reviewed=True)


def test_upgrade_creates_every_table(isolated_settings: Path) -> None:
    url = get_settings().database_url
    assert not isolated_settings.exists()
    upgrade_to_head(url)
    assert isolated_settings.is_file()
    engine = make_engine(url)
    try:
        assert set(inspect(engine).get_table_names()) == TABLES | {"alembic_version"}
        assert current_revision(engine) == head_revision() == HEAD
    finally:
        engine.dispose()


def test_migration_matches_the_models_exactly(isolated_settings: Path) -> None:
    url = get_settings().database_url
    upgrade_to_head(url)
    engine = make_engine(url)
    try:
        with engine.connect() as connection:
            context = MigrationContext.configure(connection, opts={"compare_type": True})
            diff = compare_metadata(context, Base.metadata)
            # SQLite cannot report the name of a foreign key declared on a column added
            # with ALTER TABLE ADD COLUMN (0003's detection_runs.alert_policy_id): the
            # reflected key is unnamed, so autogenerate pairs it as remove + add. That
            # one pair is the only difference allowed; the key itself is checked below.
            assert _only_unnamed_alert_policy_fk(diff), diff
            rows = connection.exec_driver_sql(
                "PRAGMA foreign_key_list(detection_runs)").all()
            assert any(r[2] == "alert_policies" and r[3] == "alert_policy_id" and r[4] == "id"
                       and r[6] == "RESTRICT" for r in rows)
    finally:
        engine.dispose()


def _only_unnamed_alert_policy_fk(diff: list[Any]) -> bool:
    if not diff:
        return True
    if len(diff) != 2 or {d[0] for d in diff} != {"remove_fk", "add_fk"}:
        return False
    for kind, fk in diff:
        cols = [c.name for c in fk.columns]
        if fk.table.name != "detection_runs" or cols != ["alert_policy_id"] or \
                fk.referred_table.name != "alert_policies":
            return False
        if kind == "remove_fk" and fk.name is not None:
            return False
    return True


def test_upgrade_is_idempotent_and_keeps_data(isolated_settings: Path) -> None:
    url = get_settings().database_url
    upgrade_to_head(url)
    engine = make_engine(url)
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "INSERT INTO audit_logs (occurred_at, action, outcome) "
            "VALUES ('2026-01-01 00:00:00', 'system.start', 'success')"
        )
    upgrade_to_head(url)
    with engine.connect() as connection:
        assert connection.exec_driver_sql("SELECT count(*) FROM audit_logs").scalar() == 1
    engine.dispose()


def test_downgrade_removes_everything(isolated_settings: Path) -> None:
    url = get_settings().database_url
    upgrade_to_head(url)
    downgrade_to_base(url)
    engine = make_engine(url)
    try:
        names = set(inspect(engine).get_table_names())
        assert not names & TABLES
        with engine.connect() as connection:
            triggers = connection.exec_driver_sql(
                "SELECT name FROM sqlite_master WHERE type = 'trigger'"
            ).all()
        assert triggers == []
    finally:
        engine.dispose()
    upgrade_to_head(url)  # and back up again


def test_append_only_triggers_exist(isolated_settings: Path) -> None:
    url = get_settings().database_url
    upgrade_to_head(url)
    engine = make_engine(url)
    with engine.connect() as connection:
        names = {
            row[0]
            for row in connection.exec_driver_sql(
                "SELECT name FROM sqlite_master WHERE type = 'trigger'"
            )
        }
    engine.dispose()
    assert names == {"audit_logs_no_update", "audit_logs_no_delete"} | B6_TRIGGERS


def test_upgrading_an_existing_b4_database_keeps_all_its_data(isolated_settings: Path) -> None:
    """The real upgrade path: a database at 0001 (B2-B4) with users and audit entries."""
    url = get_settings().database_url
    isolated_settings.parent.mkdir(parents=True, exist_ok=True)
    upgrade_to(url, "0001_baseline")
    engine = make_engine(url)
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql(
                "INSERT INTO users (username, password_hash, role, is_active, "
                "must_change_password, failed_login_count, created_at, updated_at) VALUES "
                "('ana', 'x', 'analyst', 1, 0, 0, '2026-01-01 00:00:00', '2026-01-01 00:00:00')"
            )
            connection.exec_driver_sql(
                "INSERT INTO audit_logs (occurred_at, action, outcome) "
                "VALUES ('2026-01-01 00:00:00', 'system.start', 'success')"
            )
        assert current_revision(engine) == "0001_baseline"
        before = _snapshot(engine)
        upgrade_to_head(url)
        assert current_revision(engine) == HEAD
        assert _snapshot(engine) == before  # existing rows unchanged
        names = set(inspect(engine).get_table_names())
        assert "detection_runs" in names and "detection_records" not in names
        with engine.connect() as connection:  # the audit log is still append-only
            triggers = connection.exec_driver_sql(
                "SELECT count(*) FROM sqlite_master WHERE type = 'trigger'"
            ).scalar()
        assert triggers and triggers > 0
        # and back: removing 0003 and 0002 removes only their own tables
        downgrade_to(url, "0001_baseline")
        assert "detection_runs" not in set(
            inspect(engine).get_table_names()
        )
        assert _snapshot(engine) == before
        upgrade_to_head(url)
    finally:
        engine.dispose()


def _snapshot(engine: Any) -> dict[str, list[Any]]:
    with engine.connect() as connection:
        return {
            table: [tuple(row) for row in connection.exec_driver_sql(
                f"SELECT * FROM {table} ORDER BY 1").all()]
            for table in ("users", "refresh_tokens", "audit_logs")
        }


# --- each migration is atomic ---------------------------------------------------------


def _schema(engine: Any) -> list[tuple[Any, ...]]:
    """Every table, index and trigger definition (SQLite's internal autoindexes aside)."""
    with engine.connect() as connection:
        return [tuple(row) for row in connection.exec_driver_sql(
            "SELECT type, name, tbl_name, sql FROM sqlite_master "
            "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name").all()]


def _b4_database_with_data(url: str, database: Path) -> Any:
    """A database at 0001 holding accounts, a refresh token and audit entries."""
    database.parent.mkdir(parents=True, exist_ok=True)
    upgrade_to(url, "0001_baseline")
    engine = make_engine(url)
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "INSERT INTO users (id, username, password_hash, role, is_active, "
            "must_change_password, failed_login_count, created_at, updated_at) VALUES "
            "(1, 'admin', '$argon2id$x', 'admin', 1, 0, 0, '2026-11-17 10:00:00', "
            "'2026-11-17 10:00:00'), "
            "(2, 'ana', '$argon2id$y', 'analyst', 0, 1, 2, '2026-11-17 11:00:00', "
            "'2026-11-18 09:00:00')")
        connection.exec_driver_sql(
            "INSERT INTO refresh_tokens (id, user_id, token_hash, family_id, issued_at, "
            "expires_at, revoked_at, replaced_by_id) VALUES "
            f"(1, 1, '{'a' * 64}', '11111111-2222-3333-4444-555555555555', "
            "'2026-11-18 09:00:00', '2026-11-25 09:00:00', '2026-11-18 10:00:00', NULL), "
            f"(2, 1, '{'b' * 64}', '11111111-2222-3333-4444-555555555555', "
            "'2026-11-18 10:00:00', '2026-11-25 10:00:00', NULL, NULL)")
        connection.exec_driver_sql("UPDATE refresh_tokens SET replaced_by_id = 2 WHERE id = 1")
        connection.exec_driver_sql(
            "INSERT INTO audit_logs (occurred_at, user_id, username_snapshot, action, "
            "outcome, details) VALUES "
            "('2026-11-18 09:00:00', 1, 'admin', 'auth.login', 'success', '{\"n\": 1}'), "
            "('2026-11-18 09:05:00', NULL, NULL, 'auth.login', 'failed', NULL)")
    assert current_revision(engine) == "0001_baseline"
    return engine


class InjectedFailure(Exception):
    pass


def _inject(monkeypatch: pytest.MonkeyPatch, where: str) -> dict[str, int]:
    """Make migration 0002 fail at ``where``; returns a counter proving it fired."""
    import alembic.op
    from alembic.runtime import migration

    fired = {"count": 0}
    if where == "version_stamp":  # every CREATE has run; recording 0002 then fails
        original_step = migration.HeadMaintainer.update_to_step

        def failing_step(self: Any, step: Any) -> None:
            if "0002_detection_runs" in step.to_revisions:
                fired["count"] += 1
                raise InjectedFailure(where)
            original_step(self, step)

        monkeypatch.setattr(migration.HeadMaintainer, "update_to_step", failing_step)
        return fired
    name, fail_on_call = {"create_table": ("create_table", 1),
                          "create_index": ("create_index", 2)}[where]  # fmt: skip
    original = getattr(alembic.op, name)
    calls = {"n": 0}

    def failing(*args: Any, **kwargs: Any) -> Any:
        if "detection_runs" not in (*args[:2], kwargs.get("table_name")):
            return original(*args, **kwargs)  # 0001's operations run normally
        calls["n"] += 1
        if calls["n"] == fail_on_call:
            fired["count"] += 1
            raise InjectedFailure(where)
        return original(*args, **kwargs)

    monkeypatch.setattr(alembic.op, name, failing)
    return fired


@pytest.mark.parametrize("where", ["create_table", "create_index", "version_stamp"])
def test_a_failed_upgrade_leaves_the_b4_database_exactly_as_it_was(
    isolated_settings: Path, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    url = get_settings().database_url
    engine = _b4_database_with_data(url, isolated_settings)
    try:
        data, schema = _snapshot(engine), _schema(engine)
        with monkeypatch.context() as patch:
            fired = _inject(patch, where)
            with pytest.raises(InjectedFailure):
                upgrade_to_head(url)
            assert fired["count"] == 1  # the failure really happened, at that point
        assert current_revision(engine) == "0001_baseline"
        assert "detection_runs" not in set(inspect(engine).get_table_names())
        assert _schema(engine) == schema  # no index, table or trigger left behind
        assert _snapshot(engine) == data  # users, refresh tokens, audit entries unchanged
        with engine.connect() as connection:
            assert connection.exec_driver_sql("PRAGMA integrity_check").scalar() == "ok"

        # Stage B6 (D22): the database stays refused until an operator reviews it.
        with pytest.raises(MigrationRefused, match="pending"):
            upgrade_to_head(url)
        assert admission.read_state(isolated_settings).pending == {14}  # type: ignore[union-attr]
        _clear_pending_migration(isolated_settings)
        upgrade_to_head(url)  # reviewed and the failure removed: the same upgrade succeeds
        assert current_revision(engine) == HEAD
        assert _snapshot(engine)["users"] == data["users"]
        assert _snapshot(engine)["refresh_tokens"] == data["refresh_tokens"]
        audit_after = _snapshot(engine)["audit_logs"]
        assert audit_after[:len(data["audit_logs"])] == data["audit_logs"]
        assert len(audit_after) == len(data["audit_logs"]) + 1  # the operator's entry
        data = _snapshot(engine)
        after = _schema(engine)
        assert [entry for entry in after if entry[2] not in {"detection_runs"} | B6_TABLES
                and entry[1] != "fk_detection_runs_alert_policy_id_alert_policies"] == schema
        assert {entry[2] for entry in after} - {entry[2] for entry in schema} == {
            "detection_runs"} | B6_TABLES
        upgrade_to_head(url)  # and again: nothing to do, nothing changes
        assert _schema(engine) == after and _snapshot(engine) == data
    finally:
        engine.dispose()


def test_a_failure_while_creating_a_new_database_keeps_the_completed_revision(
    isolated_settings: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One transaction per migration: 0001 is committed, 0002 is rolled back whole."""
    url = get_settings().database_url
    with monkeypatch.context() as patch:
        fired = _inject(patch, "create_index")
        with pytest.raises(InjectedFailure):
            upgrade_to_head(url)
        assert fired["count"] == 1
    engine = make_engine(url)
    try:
        assert current_revision(engine) == "0001_baseline"
        assert set(inspect(engine).get_table_names()) == (
            TABLES - {"detection_runs"} - B6_TABLES) | {"alembic_version"}
        with pytest.raises(MigrationRefused):
            upgrade_to_head(url)
        _clear_pending_migration(isolated_settings)
        upgrade_to_head(url)
        assert current_revision(engine) == HEAD
    finally:
        engine.dispose()


def test_a_failure_inside_the_baseline_migration_leaves_no_tables(
    isolated_settings: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """0001 (B1 schema) is atomic too: its tables and triggers appear together or not."""
    import alembic.op

    url = get_settings().database_url
    original = alembic.op.create_index

    def failing(*args: Any, **kwargs: Any) -> Any:
        if args and args[0] == "ix_audit_logs_action":  # the last index 0001 creates
            raise InjectedFailure("0001")
        return original(*args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(alembic.op, "create_index", failing)
        with pytest.raises(InjectedFailure):
            upgrade_to_head(url)
    engine = make_engine(url)
    try:
        assert current_revision(engine) is None
        assert _schema(engine) == []
        # Stage B6 (D22): still refused. The file holds no tables at all, so the audited
        # operator command cannot run (no audit_logs table: it changes nothing); the
        # documented recovery for a brand-new database is to remove the empty file.
        with pytest.raises(MigrationRefused):
            upgrade_to_head(url)
        with pytest.raises(operator_actions.OperatorRefused):
            _clear_pending_migration(isolated_settings)
        assert admission.read_state(isolated_settings).pending == {14}  # type: ignore[union-attr]
        engine.dispose()
        from threat_api.db.session import dispose_engines

        dispose_engines()
        for suffix in ("", "-wal", "-shm"):  # the empty file and any side file it left
            isolated_settings.with_name(isolated_settings.name + suffix).unlink(missing_ok=True)
        upgrade_to_head(url)
        assert current_revision(engine) == HEAD
        with engine.connect() as connection:
            triggers = connection.exec_driver_sql(
                "SELECT count(*) FROM sqlite_master WHERE type = 'trigger'").scalar()
        assert triggers == 2 + len(B6_TRIGGERS)
    finally:
        engine.dispose()


def test_init_db_after_a_failed_upgrade(
    isolated_settings: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The user-facing path: init-db fails, db-status says out of date, init-db again."""
    from threat_api import cli

    url = get_settings().database_url
    engine = _b4_database_with_data(url, isolated_settings)
    try:
        data = _snapshot(engine)
        with monkeypatch.context() as patch:
            _inject(patch, "version_stamp")
            with pytest.raises(InjectedFailure):
                cli.main(["init-db"])
        assert cli.main(["db-status"]) == 1
        assert "0001_baseline" in capsys.readouterr().out
        assert cli.main(["init-db"]) == 1  # stage B6: refused until reviewed
        assert "pending" in capsys.readouterr().out
        assert cli.main(["storage", "resolve-pending", "--class", "migration", "--action",
                         "clear", "--confirm-reviewed", "--operator", "test",
                         "--reason", "reviewed"]) == 0
        assert cli.main(["init-db"]) == 0
        assert "DATABASE READY" in capsys.readouterr().out
        assert cli.main(["init-db"]) == 0  # repeated: still fine
        assert cli.main(["db-status"]) == 0
        assert "up to date" in capsys.readouterr().out
        after = _snapshot(engine)
        assert after["users"] == data["users"]
        assert after["audit_logs"][:len(data["audit_logs"])] == data["audit_logs"]
    finally:
        engine.dispose()


def _traced(statements: list[str]) -> Any:
    """make_engine, but every statement SQLite receives is appended to ``statements``."""
    from sqlalchemy import event

    from threat_api.db import session

    original = session.make_engine

    def traced(*args: Any, **kwargs: Any) -> Any:
        engine = original(*args, **kwargs)

        @event.listens_for(engine, "connect")
        def _trace(dbapi_connection: Any, _record: Any) -> None:
            dbapi_connection.set_trace_callback(
                lambda sql: statements.append(" ".join(sql.split())))

        return engine

    return traced


@pytest.mark.parametrize("start", ["b4_database", "new_database"])
def test_each_migration_is_exactly_one_sqlite_transaction(
    isolated_settings: Path, monkeypatch: pytest.MonkeyPatch, start: str
) -> None:
    from threat_api.db import session

    url = get_settings().database_url
    if start == "b4_database":
        _b4_database_with_data(url, isolated_settings).dispose()
    statements: list[str] = []
    monkeypatch.setattr(session, "make_engine", _traced(statements))
    upgrade_to_head(url)  # env.py looks make_engine up afresh on every run
    # Tracing starts after make_engine's connect pragmas (checked from inside a migration
    # below). From then on every statement, Alembic's own PRAGMA reads included, is
    # inside one BEGIN IMMEDIATE ... COMMIT per migration applied, never nested.
    assert statements[0] == "BEGIN IMMEDIATE"
    transactions: list[list[str]] = []
    for statement in statements:
        if statement == "BEGIN IMMEDIATE":
            assert not transactions or transactions[-1][-1] == "COMMIT"
            transactions.append([statement])
        else:
            assert transactions and transactions[-1][-1] != "COMMIT"
            transactions[-1].append(statement)
    assert all(t[-1] == "COMMIT" for t in transactions)
    assert not any(s.startswith(("BEGIN", "SAVEPOINT", "ROLLBACK")) for t in transactions
                   for s in t[1:])  # fmt: skip
    expected = {"b4_database": ["0002_detection_runs", HEAD],
                "new_database": ["0001_baseline", "0002_detection_runs", HEAD]}[start]  # fmt: skip
    assert len(transactions) == len(expected)
    for transaction, revision in zip(transactions, expected, strict=True):
        # each migration's own schema and its version update share its transaction
        assert any(f"'{revision}'" in s and "alembic_version" in s for s in transaction)
    assert any(s.startswith("CREATE TABLE detection_runs") for s in transactions[-2])
    assert any(s.startswith("CREATE TABLE alerts") for s in transactions[-1])
    # the guard's page ceiling is set inside each migration's own transaction
    assert all(t[1].startswith("PRAGMA max_page_count=") for t in transactions)


def test_migrations_keep_the_app_connection_settings_inside_the_transaction(
    isolated_settings: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Seen from inside migration 0002: make_engine's pragmas, autocommit driver, and a
    transaction already open."""
    import alembic.op

    url = get_settings().database_url
    _b4_database_with_data(url, isolated_settings).dispose()
    seen: dict[str, Any] = {}
    original = alembic.op.create_table

    def observing(*args: Any, **kwargs: Any) -> Any:
        bind = alembic.op.get_bind()
        for pragma in ("foreign_keys", "journal_mode", "busy_timeout", "synchronous"):
            seen[pragma] = bind.exec_driver_sql(f"PRAGMA {pragma}").scalar()
        dbapi = bind.connection.dbapi_connection
        assert dbapi is not None
        seen["isolation_level"] = dbapi.isolation_level
        seen["sqlite_in_transaction"] = dbapi.in_transaction
        return original(*args, **kwargs)

    monkeypatch.setattr(alembic.op, "create_table", observing)
    upgrade_to_head(url)
    assert seen == {"foreign_keys": 1, "journal_mode": "wal", "busy_timeout": 5000,
                    "synchronous": 1, "isolation_level": None,
                    "sqlite_in_transaction": True}  # fmt: skip


def test_other_databases_keep_alembics_default_transaction_handling(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PostgreSQL is a supported scheme: env.py must not add SQLite listeners or change
    Alembic's transaction defaults for it. Runs env.py against stand-ins (no server)."""
    import contextlib
    import runpy
    import types

    import alembic

    from threat_api.db import session
    from threat_api.db.migrate import MIGRATIONS_DIR

    url = "postgresql://user@localhost/threat"
    configured: dict[str, Any] = {}
    made: list[tuple[Any, ...]] = []

    class StandInEngine:  # event.listens_for() would reject it: no listener may be added
        dialect = types.SimpleNamespace(name="postgresql")
        disposed = False

        def connect(self) -> Any:
            return contextlib.nullcontext("connection")

        def dispose(self) -> None:
            self.disposed = True

    engine = StandInEngine()

    def stand_in_make_engine(*args: Any, **kwargs: Any) -> Any:
        made.append((args, kwargs))
        return engine

    stand_in_context = types.SimpleNamespace(
        config=types.SimpleNamespace(get_main_option=lambda name: url),
        configure=lambda **kwargs: configured.update(kwargs),
        begin_transaction=contextlib.nullcontext,
        run_migrations=lambda: None,
        is_offline_mode=lambda: False,
    )
    monkeypatch.setattr(alembic, "context", stand_in_context)
    monkeypatch.setattr(session, "make_engine", stand_in_make_engine)
    runpy.run_path(str(MIGRATIONS_DIR / "env.py"))
    assert made == [((url,), {})]  # the app's engine factory, with no extra options
    assert configured["transactional_ddl"] is None  # Alembic's defaults
    assert configured["transaction_per_migration"] is False
    assert configured["connection"] == "connection" and engine.disposed


def test_the_application_engine_reads_only(isolated_settings: Path) -> None:
    """Only the migration engine sends BEGIN IMMEDIATE. Since stage B6 the application's
    pooled engine refuses every write (D20): writes go through admitted transactions."""
    from sqlalchemy.exc import DatabaseError

    from threat_api.db import session

    url = get_settings().database_url
    upgrade_to_head(url)
    statements: list[str] = []
    engine = _traced(statements)(url)
    try:
        with engine.connect() as connection:
            dbapi = connection.connection.dbapi_connection
            assert dbapi is not None and dbapi.isolation_level == ""  # sqlite3's default
            assert connection.exec_driver_sql("SELECT count(*) FROM audit_logs").scalar() == 0
        with pytest.raises(DatabaseError, match="not authorized"):
            with engine.begin() as connection:
                connection.exec_driver_sql(
                    "INSERT INTO audit_logs (occurred_at, action, outcome) "
                    "VALUES ('2026-01-01 00:00:00', 'system.start', 'success')")
        assert "BEGIN IMMEDIATE" not in statements
    finally:
        engine.dispose()
    assert session.make_engine is _app_make_engine  # nothing patched for the app


# --- detection_runs constraints (NULL-safe) -----------------------------------------


def _run_values(**overrides: Any) -> dict[str, Any]:
    values = {
        "id": "0b0e2c3a-1111-2222-3333-444455556666", "source": "upload", "status": "pending",
        "filename": "f.csv", "file_sha256": "a" * 64, "file_bytes": 1,
        "allow_duplicate": 0, "rows_received": 1, "rows_scored": 0, "rows_rejected": 0,
        "has_ground_truth": 0, "model_version": "m", "attack_threshold": 0.5,
        "anomaly_threshold_percentile": 95.0, "created_by": 1,
        "created_at": "2026-01-01 00:00:00", "results_file": None,
    }  # fmt: skip
    values.update(overrides)
    return values


def _insert_run(engine: Any, **overrides: Any) -> None:
    values = _run_values(**overrides)
    columns = ", ".join(values)
    marks = ", ".join(f":{k}" for k in values)
    from sqlalchemy import text

    with engine.begin() as connection:
        connection.execute(text(f"INSERT INTO detection_runs ({columns}) VALUES ({marks})"),
                           values)


@pytest.fixture
def runs_db(isolated_settings: Path) -> Any:
    url = get_settings().database_url
    upgrade_to_head(url)
    engine = make_engine(url)
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "INSERT INTO users (id, username, password_hash, role, is_active, "
            "must_change_password, failed_login_count, created_at, updated_at) VALUES "
            "(1, 'ana', 'x', 'analyst', 1, 0, 0, '2026-01-01 00:00:00', '2026-01-01 00:00:00')")
    yield engine
    engine.dispose()


def test_a_consistent_run_is_accepted(runs_db: Any) -> None:
    _insert_run(runs_db)
    _insert_run(runs_db, id="1b0e2c3a-1111-2222-3333-444455556666", status="completed",
                results_file="run-1b0e2c3a-1111-2222-3333-444455556666.db")


@pytest.mark.parametrize(
    "overrides",
    [
        {"status": None},
        {"id": None},
        {"id": "not-a-uuid"},
        {"id": "0B0E2C3A-1111-2222-3333-444455556666"},  # uppercase
        {"id": "0b0e2c3a-1111-2222-3333-44445555666g"},  # not hex
        {"status": "archived"},
        {"status": "completed", "results_file": None},
        {"status": "pending", "results_file": "run-0b0e2c3a-1111-2222-3333-444455556666.db"},
        {"status": "running", "results_file": "run-0b0e2c3a-1111-2222-3333-444455556666.db"},
        {"status": "failed", "results_file": "run-0b0e2c3a-1111-2222-3333-444455556666.db"},
        {"status": "completed", "results_file": "run-9b0e2c3a-1111-2222-3333-444455556666.db"},
        {"status": "completed", "results_file": "other.db"},
    ],
)
def test_inconsistent_or_null_run_states_are_refused(runs_db: Any,
                                                     overrides: dict[str, Any]) -> None:
    from sqlalchemy.exc import IntegrityError

    with pytest.raises(IntegrityError):
        _insert_run(runs_db, **overrides)


def test_two_runs_can_never_reference_the_same_file(runs_db: Any) -> None:
    from sqlalchemy import text
    from sqlalchemy.exc import IntegrityError

    rid = "1b0e2c3a-1111-2222-3333-444455556666"
    _insert_run(runs_db, id=rid, status="completed", results_file=f"run-{rid}.db")
    _insert_run(runs_db, id="2b0e2c3a-1111-2222-3333-444455556666")
    with pytest.raises(IntegrityError), runs_db.begin() as connection:
        # bypass the name rule's protection by trying to point a second row at it
        connection.execute(text("UPDATE detection_runs SET status='completed', "
                                "results_file=:f WHERE id=:i"),
                           {"f": f"run-{rid}.db", "i": "2b0e2c3a-1111-2222-3333-444455556666"})


def test_check_constraints_are_enforced_on_the_live_database(runs_db: Any) -> None:
    with runs_db.connect() as connection:
        assert connection.exec_driver_sql("PRAGMA ignore_check_constraints").scalar() == 0
        sql = connection.exec_driver_sql(
            "SELECT sql FROM sqlite_master WHERE name = 'detection_runs'").scalar()
    for name in ("id_format", "results_file_name", "results_file_status"):
        assert name in sql
    assert '"id" VARCHAR(36) NOT NULL' in sql.replace("\n", " ") or "id VARCHAR(36) NOT NULL" in sql


def test_the_migration_freezes_the_models_constraint_text() -> None:
    import importlib.util

    from threat_api.db.models import detection

    path = Path(__file__).parents[1] / "threat_api/migrations/versions/v0002_detection_runs.py"
    spec = importlib.util.spec_from_file_location("v0002", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.ID_FORMAT == detection.ID_FORMAT
    assert module.RESULTS_FILE_NAME == detection.RESULTS_FILE_NAME
    assert module.RESULTS_FILE_STATUS == detection.RESULTS_FILE_STATUS
