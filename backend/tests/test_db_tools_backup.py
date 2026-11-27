"""``scripts/b6_db_tools.py backup``: backups of a stopped database that has a -wal.

A -wal file left behind does not mean the database is open: a process that ends
without closing its connection leaves it (with committed frames not yet checkpointed),
and a TRUNCATE checkpoint empties it without deleting it. The backup must accept those,
include every committed transaction, never change the source files, refuse while the
application's process lock is held, detect a source that changes during the backup,
and keep nothing it could not verify.
"""

from __future__ import annotations

import importlib.util
import json
import sqlite3
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType

import pytest

from threat_api.core.process_lock import ProcessLock

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "b6_db_tools.py"


@pytest.fixture(scope="module")
def tools() -> ModuleType:
    spec = importlib.util.spec_from_file_location("b6_db_tools", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA wal_autocheckpoint=0;
CREATE TABLE alembic_version (version_num TEXT NOT NULL PRIMARY KEY);
INSERT INTO alembic_version VALUES ('0003_alerts');
CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE);
CREATE TABLE runs (id INTEGER PRIMARY KEY,
                   user_id INTEGER NOT NULL REFERENCES users(id), note TEXT);
PRAGMA user_version = 268435456;
INSERT INTO users VALUES (1, 'girish');
"""


def _run_child(code: str) -> None:
    """Run ``code`` in a separate Python process that ends with os._exit(0) without
    closing its connection: SQLite leaves the -wal (and -shm) as after a server stop
    that did not close every pooled connection."""
    full = "import os, sqlite3, sys\n" + code + "\nsys.stdout.flush()\nos._exit(0)\n"
    subprocess.run([sys.executable, "-c", full], check=True, timeout=60)


def _make_db(folder: Path, *, wal_rows: int, truncate: bool = False) -> Path:
    """A WAL database whose last ``wal_rows`` committed rows live only in the -wal."""
    db = folder / "threat.db"
    _run_child(f"""
c = sqlite3.connect(r'{db}', isolation_level=None)
c.executescript('''{SCHEMA}''')
c.execute('PRAGMA wal_checkpoint(TRUNCATE)')   # everything so far is in the main file
for i in range({wal_rows}):
    c.execute('INSERT INTO runs (user_id, note) VALUES (1, ?)', (f'in-wal-{{i}}',))
if {truncate!r}:
    c.execute('PRAGMA wal_checkpoint(TRUNCATE)')
""")
    return db


def _rows_in_main_file_only(db: Path) -> int:
    """Row count seen by reading the main file alone, ignoring the -wal."""
    c = sqlite3.connect(f"{db.resolve().as_uri()}?mode=ro&immutable=1", uri=True)
    try:
        return int(c.execute("SELECT count(*) FROM runs").fetchone()[0])
    finally:
        c.close()


def _backup(tools: ModuleType, db: Path, dest: Path, *extra: str) -> int:
    return int(tools.main(["backup", str(db), str(dest), *extra]))


def _side_state(db: Path) -> dict[str, tuple[int, int, bytes] | None]:
    out: dict[str, tuple[int, int, bytes] | None] = {}
    for suffix in ("", "-wal", "-shm"):
        p = db.with_name(db.name + suffix)
        out[suffix] = ((p.stat().st_size, p.stat().st_mtime_ns, p.read_bytes())
                       if p.exists() else None)
    return out


def _dest_rows(dest: Path) -> int:
    c = sqlite3.connect(f"{dest.resolve().as_uri()}?mode=ro&immutable=1", uri=True)
    try:
        return int(c.execute("SELECT count(*) FROM runs").fetchone()[0])
    finally:
        c.close()


def test_a_leftover_wal_with_committed_data_is_backed_up_and_left_untouched(
        tools: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db = _make_db(tmp_path, wal_rows=25)
    wal = db.with_name("threat.db-wal")
    assert wal.exists() and wal.stat().st_size > 0, "the -wal must hold the committed rows"
    assert _rows_in_main_file_only(db) == 0  # the 25 rows exist only in the -wal
    before = _side_state(db)
    dest = tmp_path / "backups" / "app-1" / "threat.db"

    assert _backup(tools, db, dest) == 0
    out = capsys.readouterr().out
    assert "RESULT: PASS" in out
    assert _dest_rows(dest) == 25  # the committed -wal data is in the backup
    assert _side_state(db) == before  # file, -wal and -shm: same bytes, same times
    record = json.loads(dest.with_name("threat.db.json").read_text(encoding="utf-8"))
    assert record["integrity_check"] == ["ok"] and record["foreign_key_violations"] == 0
    assert record["backup_sha256"] == tools.sha256(dest)
    assert record["alembic_revision"] == "0003_alerts" and record["user_version"] == "0x10000000"
    assert record["rows"] == {"alembic_version": 1, "runs": 25, "users": 1}
    assert record["source_files"]["-wal"]["bytes"] == before["-wal"][0]  # type: ignore[index]
    assert "created_utc" in record  # read by scripts\verify_alert_workflow.ps1
    assert not list(dest.parent.glob(".backup-snapshot-*"))  # temporary copy removed
    assert sorted(p.name for p in dest.parent.iterdir()) == ["threat.db", "threat.db.json"]


def test_an_empty_leftover_wal_after_a_truncate_checkpoint_is_accepted(
        tools: ModuleType, tmp_path: Path) -> None:
    """The owner's case: checkpoint(TRUNCATE) returned (0, 0, 0), the -wal stayed."""
    db = _make_db(tmp_path, wal_rows=7, truncate=True)
    wal = db.with_name("threat.db-wal")
    assert wal.exists() and wal.stat().st_size == 0
    before = _side_state(db)
    dest = tmp_path / "b" / "threat.db"
    assert _backup(tools, db, dest) == 0
    assert _dest_rows(dest) == 7
    assert _side_state(db) == before


def test_no_wal_at_all_still_works(tools: ModuleType, tmp_path: Path) -> None:
    db = tmp_path / "threat.db"
    c = sqlite3.connect(db)
    c.executescript(SCHEMA.replace("PRAGMA journal_mode=WAL;", ""))
    c.close()
    assert not db.with_name("threat.db-wal").exists()
    dest = tmp_path / "b" / "threat.db"
    assert _backup(tools, db, dest) == 0
    assert _dest_rows(dest) == 0


@pytest.mark.parametrize("existing", ["threat.db", "threat.db.json", "threat.db-wal"])
def test_an_existing_destination_or_record_is_refused_and_untouched(
        tools: ModuleType, tmp_path: Path, existing: str,
        capsys: pytest.CaptureFixture[str]) -> None:
    db = _make_db(tmp_path, wal_rows=1)
    folder = tmp_path / "backups" / "app-old"
    folder.mkdir(parents=True)
    (folder / existing).write_bytes(b"an earlier backup")
    assert _backup(tools, db, folder / "threat.db") == 1
    assert "already exists" in capsys.readouterr().out
    assert (folder / existing).read_bytes() == b"an earlier backup"
    assert [p.name for p in folder.iterdir()] == [existing]


def test_refused_while_the_application_holds_the_process_lock(
        tools: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db = _make_db(tmp_path, wal_rows=1)
    before = _side_state(db)
    dest = tmp_path / "b" / "threat.db"
    with ProcessLock(tmp_path / "threat_api.lock", "server"):
        assert _backup(tools, db, dest) == 1
    assert "process lock is held" in capsys.readouterr().out
    assert not dest.exists() and not dest.parent.exists()
    assert _side_state(db) == before


def test_a_source_that_changes_during_the_backup_is_detected_and_nothing_kept(
        tools: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    db = _make_db(tmp_path, wal_rows=3)
    original: Callable[[Path, Path], Path] = tools._copy_snapshot

    def copy_then_write(source: Path, folder: Path) -> Path:
        copy = original(source, folder)
        # Another program (not holding the application's lock) writes meanwhile.
        c = sqlite3.connect(source, isolation_level=None)
        c.execute("INSERT INTO runs (user_id, note) VALUES (1, 'concurrent')")
        c.close()
        return copy

    monkeypatch.setattr(tools, "_copy_snapshot", copy_then_write)
    dest = tmp_path / "new-folder" / "threat.db"
    assert _backup(tools, db, dest) == 1
    out = capsys.readouterr().out
    assert "the source changed during the backup" in out and "RESULT: FAIL" in out
    assert not dest.parent.exists()  # the folder this run created is removed too


def test_a_corrupt_backup_is_rejected_and_removed(
        tools: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    db = _make_db(tmp_path, wal_rows=200)
    original = tools.connect_read_only
    kept = tmp_path / "backups"
    kept.mkdir()  # an existing folder: kept, only this run's files go

    def corrupt_then_open(path: Path) -> sqlite3.Connection:
        if path.parent == kept:  # the destination, just written
            data = bytearray(path.read_bytes())
            page = int.from_bytes(data[16:18], "big") or 65536
            for i in range(page * 2 + 8, page * 2 + 200):  # damage a table page
                data[i] = 0xFF
            path.write_bytes(bytes(data))
        return original(path)

    monkeypatch.setattr(tools, "connect_read_only", corrupt_then_open)
    dest = kept / "threat.db"
    assert _backup(tools, db, dest) == 1
    out = capsys.readouterr().out
    assert "malformed" in out or "fails integrity_check" in out
    assert "RESULT: FAIL" in out and "No backup was kept" in out
    assert list(kept.iterdir()) == []  # backup and record gone; the folder itself kept


def test_a_corrupt_source_is_refused(tools: ModuleType, tmp_path: Path,
                                     capsys: pytest.CaptureFixture[str]) -> None:
    db = _make_db(tmp_path, wal_rows=200, truncate=True)
    data = bytearray(db.read_bytes())
    page = int.from_bytes(data[16:18], "big") or 65536
    for i in range(page * 2 + 8, page * 2 + 200):
        data[i] = 0xFF
    db.write_bytes(bytes(data))
    dest = tmp_path / "b" / "threat.db"
    assert _backup(tools, db, dest) == 1
    out = capsys.readouterr().out
    assert ("malformed" in out or "fails integrity_check" in out) and "RESULT: FAIL" in out
    assert not dest.exists() and not dest.parent.exists()


def test_an_unexpected_schema_revision_or_state_is_rejected(
        tools: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db = _make_db(tmp_path, wal_rows=1)
    dest = tmp_path / "b" / "threat.db"
    assert _backup(tools, db, dest, "--expect-revision", "0002_detection_runs") == 1
    assert "expected 0002_detection_runs" in capsys.readouterr().out
    assert not dest.exists()
    assert _backup(tools, db, dest, "--expect-revision", "0003_alerts",
                   "--expect-state", "0x10000000") == 0
