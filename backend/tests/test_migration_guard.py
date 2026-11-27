"""Stage B6 (D22): the migration guard, and migration 0003 on scratch copies of a B5
database. No real database is ever migrated by a test."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from conftest import fixture_engine

from threat_api import config
from threat_api.db.migrate import downgrade_to, head_revision, upgrade_to, upgrade_to_head
from threat_api.storage import admission, migration, operator_actions
from threat_api.storage import state as st

MIGRATION = st.write_class("migration").code
B5_TABLES = ("users", "refresh_tokens", "audit_logs", "detection_runs")


def url() -> str:
    return config.get_settings().database_url


def database() -> Path:
    return Path(url().removeprefix("sqlite:///"))


def b5_database() -> None:
    """A database at 0002 (B5) holding users, a token, audit entries and runs."""
    upgrade_to(url(), "0002_detection_runs")
    with fixture_engine().begin() as c:
        c.exec_driver_sql(
            "INSERT INTO users (id, username, password_hash, role, is_active, "
            "must_change_password, failed_login_count, created_at, updated_at) VALUES "
            "(1, 'admin', '$argon2id$x', 'admin', 1, 0, 0, '2026-11-17 10:00:00', "
            "'2026-11-17 10:00:00')")
        c.exec_driver_sql(
            "INSERT INTO refresh_tokens (id, user_id, token_hash, family_id, issued_at, "
            f"expires_at) VALUES (1, 1, '{'a' * 64}', '11111111-2222-3333-4444-555555555555', "
            "'2026-11-18 09:00:00', '2026-11-25 09:00:00')")
        for i in range(5):
            run_id = f"0b0e2c3a-1111-4222-8333-44445555666{i}"
            status = "completed" if i < 3 else "failed"
            c.exec_driver_sql(
                "INSERT INTO detection_runs (id, source, status, filename, file_sha256, "
                "file_bytes, allow_duplicate, rows_received, rows_scored, rows_rejected, "
                "rejection_summary, has_ground_truth, model_version, attack_threshold, "
                "anomaly_threshold_percentile, created_by, created_at, results_file, "
                "error_code) VALUES (?, 'upload', ?, 'f.csv', ?, 10, 0, 10, 10, 0, ?, 0, 'm', "
                "0.5, 95.0, 1, '2026-11-18 09:00:00', ?, ?)",
                (run_id, status, "b" * 64, json.dumps({"reasons": {"x": 1}}),
                 f"run-{run_id}.db" if status == "completed" else None,
                 None if status == "completed" else "interrupted"))
        c.exec_driver_sql("INSERT INTO audit_logs (occurred_at, action, outcome) VALUES "
                          "('2026-11-18 09:00:00', 'system.start', 'success')")


def snapshot() -> dict[str, list[Any]]:
    c = sqlite3.connect(database())
    try:
        out = {}
        for table in B5_TABLES:
            cols = [r[1] for r in c.execute(f"PRAGMA table_info({table})")]
            b5_cols = [x for x in cols if not x.startswith("alert_")]
            out[table] = [tuple(r) for r in c.execute(
                f"SELECT {', '.join(b5_cols)} FROM {table} ORDER BY 1")]
        return out
    finally:
        c.close()


def pages() -> int:
    c = sqlite3.connect(database())
    try:
        return int(c.execute("PRAGMA page_count").fetchone()[0])
    finally:
        c.close()


def test_0003_on_a_b5_copy_keeps_every_row_and_constraint(isolated_settings: Path) -> None:
    b5_database()
    before, start = snapshot(), pages()
    upgrade_to_head(url())
    assert snapshot() == before  # every B5 row, every B5 column, unchanged
    growth = pages() - start
    assert growth <= migration.PLANS["0003_alerts"].pages, growth
    c = sqlite3.connect(database())
    try:
        assert c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert c.execute("PRAGMA foreign_key_check").fetchall() == []
        assert c.execute("SELECT count(*) FROM detection_runs WHERE alert_policy_id IS NOT NULL "
                         "OR alert_count IS NOT NULL").fetchone()[0] == 0  # never backfilled
        assert c.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "0003_alerts"
        triggers = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
        assert {"audit_logs_no_update", "audit_logs_no_delete"} <= triggers  # B1 rules kept
    finally:
        c.close()
    state = admission.read_state(database())
    assert state is not None and state.valid and not state.pending and not state.blocked


def test_fresh_database_pages_are_within_the_plans(isolated_settings: Path) -> None:
    upgrade_to_head(url())
    plan = migration.plan_for(["0001_baseline", "0002_detection_runs", "0003_alerts"])
    assert pages() <= plan.pages


def test_migrations_keep_existing_block_bits(isolated_settings: Path) -> None:
    b5_database()
    c = sqlite3.connect(database(), isolation_level=None)
    c.execute(f"PRAGMA user_version={st.encode({st.write_class('T3').code}, {9})}")
    c.close()
    upgrade_to_head(url())
    state = admission.read_state(database())
    assert state is not None and state.blocked == {st.write_class("T3").code}
    assert state.pending == {9}


def test_a_b5_database_with_user_version_0_is_accepted_as_fresh(isolated_settings: Path) -> None:
    b5_database()
    c = sqlite3.connect(database(), isolation_level=None)
    c.execute("PRAGMA user_version=0")  # what every pre-B6 database holds
    c.close()
    upgrade_to_head(url())
    assert admission.read_state(database()).raw == st.encode(set(), set())  # type: ignore[union-attr]


@pytest.mark.parametrize("value", [2 << 28, -1])
def test_an_invalid_state_refuses_the_migration(isolated_settings: Path, value: int) -> None:
    b5_database()
    c = sqlite3.connect(database(), isolation_level=None)
    c.execute(f"PRAGMA user_version={value}")
    c.close()
    with pytest.raises(migration.MigrationRefused, match="invalid"):
        upgrade_to_head(url())


def test_a_verification_failure_leaves_the_database_refused(isolated_settings: Path,
                                                            monkeypatch: pytest.MonkeyPatch
                                                            ) -> None:
    b5_database()

    def failing(*_a: Any, **_k: Any) -> None:
        raise migration.MigrationVerificationFailed("integrity_check: simulated")

    monkeypatch.setattr(migration, "verify", failing)
    with pytest.raises(migration.MigrationVerificationFailed):
        upgrade_to_head(url())
    monkeypatch.undo()
    state = admission.read_state(database())
    assert state is not None and state.pending == {MIGRATION}
    for cls in st.CLASSES:  # every write class refused meanwhile
        assert state.refusal(cls) in ("migration_pending",)
    with pytest.raises(migration.MigrationRefused, match="pending"):
        upgrade_to_head(url())


def test_a_killed_migration_stays_pending_until_reviewed(isolated_settings: Path) -> None:
    b5_database()
    code = (
        "import os, sys\n"
        f"sys.path.insert(0, {str(Path(__file__).resolve().parents[1])!r})\n"
        "import alembic.op\n"
        "real = alembic.op.create_table\n"
        "def dying(name, *a, **k):\n"
        "    if name == 'alerts':\n"
        "        os._exit(9)\n"
        "    return real(name, *a, **k)\n"
        "alembic.op.create_table = dying\n"
        "from threat_api.db.migrate import upgrade_to_head\n"
        f"upgrade_to_head({url()!r})\n")
    result = subprocess.run([sys.executable, "-B", "-c", code], env=dict(os.environ),
                            capture_output=True, timeout=120)
    assert result.returncode == 9, result.stderr.decode()[-2000:]
    c = sqlite3.connect(database())
    try:
        assert c.execute("SELECT version_num FROM alembic_version").fetchone()[0] == \
            "0002_detection_runs"  # 0003 rolled back whole
        assert c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        c.close()
    state = admission.read_state(database())
    assert state is not None and state.pending == {MIGRATION}
    with pytest.raises(admission.StorageWriteRefused):
        from threat_api.services import audit

        audit.write(config.get_settings(), action="test.x", outcome="success")
    operator_actions.change(database(), action="pending-clear", class_name="migration",
                            operator="girish", reason="killed migration reviewed",
                            confirm_reviewed=True)
    upgrade_to_head(url())
    assert admission.read_state(database()).pending == set()  # type: ignore[union-attr]


def test_not_enough_space_refuses_before_anything_changes(isolated_settings: Path,
                                                          monkeypatch: pytest.MonkeyPatch) -> None:
    b5_database()
    before = admission.read_state(database())
    monkeypatch.setattr(admission, "free_disk", lambda _p: 10_000)
    with pytest.raises(migration.MigrationRefused, match="space"):
        upgrade_to_head(url())
    assert admission.read_state(database()) == before


def test_alembic_outside_the_guard_is_refused(isolated_settings: Path) -> None:
    from alembic import command

    from threat_api.db.migrate import alembic_config

    with pytest.raises(RuntimeError, match="migration guard"):
        command.upgrade(alembic_config(url()), "head")


def test_downgrade_is_refused_while_alerts_exist(isolated_settings: Path) -> None:
    upgrade_to_head(url())
    with fixture_engine().begin() as c:
        c.exec_driver_sql(
            "INSERT INTO users (id, username, password_hash, role, is_active, "
            "must_change_password, failed_login_count, created_at, updated_at) VALUES "
            "(1, 'ana', 'x', 'analyst', 1, 0, 0, '2026-01-01', '2026-01-01')")
        c.exec_driver_sql(
            "INSERT INTO detection_runs (id, source, status, filename, file_sha256, file_bytes, "
            "allow_duplicate, rows_received, rows_scored, rows_rejected, has_ground_truth, "
            "model_version, attack_threshold, anomaly_threshold_percentile, created_by, "
            "created_at, error_code) VALUES ('0b0e2c3a-1111-4222-8333-444455556666', 'upload', "
            f"'failed', 'f', '{'a' * 64}', 1, 0, 1, 0, 0, 0, 'm', 0.5, 95, 1, '2026-01-01', 'x')")
        c.exec_driver_sql(
            "INSERT INTO alerts (run_id, policy_id, band, is_overflow, verdict, "
            "predicted_category, proto, service, state, rank, member_count, max_score, "
            "min_score, top_row_number, high_volume, status, row_version, event_count, "
            "created_at, updated_at) VALUES ('0b0e2c3a-1111-4222-8333-444455556666', 1, 'low', "
            "0, 'attack', 'DoS', 'tcp', 'http', 'FIN', 1, 1, 0.96, 0.96, 1, 0, 'new', 1, 0, "
            "'2026-01-01', '2026-01-01')")
    with pytest.raises(RuntimeError, match="refusing to downgrade"):
        downgrade_to(url(), "0002_detection_runs")
    raw = sqlite3.connect(database())
    try:
        assert raw.execute("SELECT version_num FROM alembic_version").fetchone()[0] == \
            head_revision()
        assert raw.execute("SELECT count(*) FROM alerts").fetchone()[0] == 1
    finally:
        raw.close()
    assert admission.read_state(database()).pending == {MIGRATION}  # type: ignore[union-attr]


def test_db_status_changes_nothing_on_disk(isolated_settings: Path,
                                          capsys: pytest.CaptureFixture[str]) -> None:
    from threat_api import cli
    from threat_api.db.session import dispose_engines

    b5_database()
    upgrade_to_head(url())
    fixture_engine().dispose()  # the server is stopped: no connection is open
    dispose_engines()
    folder = database().parent

    def files() -> dict[str, tuple[int, int]]:
        return {p.name: (p.stat().st_size, p.stat().st_mtime_ns) for p in folder.iterdir()
                if p.name != "threat_api.lock"}

    import hashlib

    before, digest = files(), hashlib.sha256(database().read_bytes()).hexdigest()
    assert not any(n.endswith(("-wal", "-shm")) for n in before)
    assert cli.main(["db-status"]) == 0
    out = capsys.readouterr().out
    assert "up to date" in out and "Storage state: 0x10000000" in out
    assert files() == before  # no -wal, no -shm, nothing modified
    assert hashlib.sha256(database().read_bytes()).hexdigest() == digest


def test_status_commands_on_an_unmigrated_b5_database_change_nothing(
        isolated_settings: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The real database is at 0002 until the operator migrates it: db-status and
    storage status must work on it (reserves that need the B6 tables are reported as
    unavailable) and leave every file byte-for-byte unchanged."""
    import hashlib

    from threat_api import cli
    from threat_api.db.session import dispose_engines

    b5_database()
    fixture_engine().dispose()
    dispose_engines()
    folder = database().parent

    def files() -> dict[str, tuple[int, int]]:
        return {p.name: (p.stat().st_size, p.stat().st_mtime_ns) for p in folder.iterdir()
                if p.name != "threat_api.lock"}

    before, digest = files(), hashlib.sha256(database().read_bytes()).hexdigest()
    assert cli.main(["db-status"]) == 1  # out of date: exit code 1, as in B5
    out = capsys.readouterr().out
    assert "0002_detection_runs (latest: 0003_alerts)" in out and "out of date" in out
    assert cli.main(["storage", "status"]) == 0
    out = capsys.readouterr().out
    assert "valid=True blocked=[] pending=[]" in out  # 0x10000000 here: built by the guard
    assert "T3               not available" in out
    assert "Upload reserve: not available until the schema is up to date" in out
    assert "T1               ordinary" in out
    assert files() == before
    assert hashlib.sha256(database().read_bytes()).hexdigest() == digest
