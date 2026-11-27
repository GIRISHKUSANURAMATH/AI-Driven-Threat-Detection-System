"""The offline read-only commands change no database file: main file, -wal or -shm.

``verify_release.ps1`` (PostMigration) runs ``b6_db_tools.py inspect``, ``db-status``,
``storage status`` and ``list-users`` with the server stopped, then compares the size,
modification time and SHA-256 of ``threat.db``, ``threat.db-wal`` and ``threat.db-shm``.

A stopped server can leave a -wal behind (its pooled connections are never closed). That
-wal may still hold committed transactions, or it may be empty. Two mechanisms used to
change the files in that state:

* opening the real -wal, even with ``mode=ro``, rewrites the -shm wal-index;
* a read-write connection that closes last (``list-users`` used the application
  engine) checkpoints the -wal into the main file and deletes the -wal and -shm.

Each command runs here as a separate process, exactly as the release script runs it.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import TEST_JWT_SECRET

from threat_api.db import readonly

BACKEND = Path(__file__).resolve().parents[1]
SCRIPT = BACKEND.parent / "scripts" / "b6_db_tools.py"
SUFFIXES = ("", "-wal", "-shm")
STATES = ("no-wal", "wal-with-data", "empty-wal")
COMMANDS = {
    "inspect": [str(SCRIPT), "inspect", "{db}", "--expect-revision", "{revision}"],
    "db-status": ["-m", "threat_api.cli", "db-status"],
    "storage status": ["-m", "threat_api.cli", "storage", "status"],
    "list-users": ["-m", "threat_api.cli", "list-users"],
}

# A scratch account row (the hash is a placeholder, never a real password hash).
INSERT_USER = ("INSERT INTO users (username, password_hash, role, is_active, "
               "must_change_password, failed_login_count, created_at, updated_at) "
               "VALUES (?, 'not-a-hash', ?, 1, 0, 0, '2026-01-01 00:00:00.000000', "
               "'2026-01-01 00:00:00.000000')")


def _env(tmp: Path, db: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("THREAT_API_")}
    env.update({
        "THREAT_API_DATABASE_URL": f"sqlite:///{db.as_posix()}",
        "THREAT_API_JWT_SECRET": TEST_JWT_SECRET,
        "THREAT_API_MODELS_DIR": str(tmp / "no models"),
        "THREAT_API_REPORTS_DIR": str(tmp / "no reports"),
        "THREAT_API_UPLOAD_SPOOL_DIR": str(tmp / "spool"),
        "THREAT_API_FRONTEND_DIST_DIR": str(tmp / "no dashboard"),
    })
    return env


def _files(db: Path) -> dict[str, tuple[int, int, str] | None]:
    out: dict[str, tuple[int, int, str] | None] = {}
    for suffix in SUFFIXES:
        f = db.with_name(db.name + suffix)
        out[suffix or "db"] = ((f.stat().st_size, f.stat().st_mtime_ns,
                                hashlib.sha256(f.read_bytes()).hexdigest())
                               if f.exists() else None)
    return out


def _child(code: str) -> None:
    """Run ``code`` in a process that ends with os._exit(0), never closing its
    connection: SQLite leaves the -wal and -shm, as a stopped server does."""
    full = "import os, sqlite3\n" + code + "\nos._exit(0)\n"
    subprocess.run([sys.executable, "-c", full], check=True, timeout=60)


@pytest.fixture(scope="module")
def templates(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    """One migrated database per starting state, with one account."""
    root = tmp_path_factory.mktemp("readonly-templates")
    out: dict[str, Path] = {}
    for state in STATES:
        folder = root / state
        folder.mkdir()
        db = folder / "threat.db"
        env = _env(root, db)
        subprocess.run([sys.executable, "-m", "threat_api.cli", "init-db"], cwd=BACKEND,
                       env=env, check=True, capture_output=True, timeout=120)
        c = sqlite3.connect(db, isolation_level=None)
        try:
            c.execute(INSERT_USER, ("girish", "admin"))
        finally:
            c.close()  # last connection: everything is in the main file, no -wal
        if state != "no-wal":
            # 'wal-only' exists only in the -wal (unless the state empties it).
            _child(f"""
c = sqlite3.connect(r'{db}', isolation_level=None)
c.execute('PRAGMA wal_autocheckpoint=0')
c.execute({INSERT_USER!r}, ("wal-only", "viewer"))
if {state == 'empty-wal'!r}:
    c.execute('PRAGMA wal_checkpoint(TRUNCATE)')
""")
        files = _files(db)
        assert (files["-wal"] is None) == (state == "no-wal")
        if state == "wal-with-data":
            assert files["-wal"] is not None and files["-wal"][0] > 0
        if state == "empty-wal":
            assert files["-wal"] is not None and files["-wal"][0] == 0
        out[state] = db
    return out


def _copy_state(template: Path, folder: Path) -> Path:
    folder.mkdir(parents=True)
    for suffix in SUFFIXES:
        src = template.with_name(template.name + suffix)
        if src.exists():
            shutil.copy2(src, folder / src.name)
    return folder / template.name


def _revision(db: Path) -> str:
    c = sqlite3.connect(f"{db.resolve().as_uri()}?mode=ro&immutable=1", uri=True)
    try:
        return str(c.execute("SELECT version_num FROM alembic_version").fetchone()[0])
    finally:
        c.close()


@pytest.mark.parametrize("state", STATES)
@pytest.mark.parametrize("command", list(COMMANDS))
def test_command_changes_no_database_file(templates: dict[str, Path], tmp_path: Path,
                                          state: str, command: str) -> None:
    db = _copy_state(templates[state], tmp_path / "app")
    before = _files(db)
    args = [a.replace("{db}", str(db)).replace("{revision}", _revision(templates[state]))
            for a in COMMANDS[command]]
    interpreter = [sys.executable, "-I"] if command == "inspect" else [sys.executable]
    result = subprocess.run(interpreter + args, cwd=BACKEND, env=_env(tmp_path, db),
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
    after = _files(db)
    for key in ("db", "-wal", "-shm"):
        assert after[key] == before[key], f"{command} changed {key} ({state})"
    if command == "list-users":
        # Committed data still in the -wal is read, not lost or skipped.
        assert "girish" in result.stdout
        assert ("wal-only" in result.stdout) == (state != "no-wal")


def test_offline_view_reads_committed_wal_data(templates: dict[str, Path],
                                               tmp_path: Path) -> None:
    db = _copy_state(templates["wal-with-data"], tmp_path / "app")
    before = _files(db)
    with readonly.offline_view(db):
        c = readonly.connect(db)
        try:
            names = {row[0] for row in c.execute("SELECT username FROM users")}
        finally:
            c.close()
    assert names == {"girish", "wal-only"}
    assert _files(db) == before


def test_offline_view_still_refuses_writes(templates: dict[str, Path],
                                           tmp_path: Path) -> None:
    db = _copy_state(templates["wal-with-data"], tmp_path / "app")
    before = _files(db)
    with readonly.offline_view(db):
        c = readonly.connect(db)
        try:
            with pytest.raises(sqlite3.Error):
                c.execute("DELETE FROM users")
        finally:
            c.close()
    assert _files(db) == before


@pytest.mark.parametrize("state", ["no-wal", "wal-with-data"])
def test_offline_view_detects_a_change_during_the_read(templates: dict[str, Path],
                                                       tmp_path: Path, state: str) -> None:
    db = _copy_state(templates[state], tmp_path / "app")
    with pytest.raises(readonly.SourceChanged):
        with readonly.offline_view(db):
            os.utime(db, ns=(db.stat().st_atime_ns, db.stat().st_mtime_ns + 1_000_000_000))


def test_connect_outside_a_view_is_unchanged(templates: dict[str, Path],
                                             tmp_path: Path) -> None:
    """The server's own read-only connections keep reading the live -wal."""
    db = _copy_state(templates["wal-with-data"], tmp_path / "app")
    assert readonly._views.get() is None  # no redirect outside offline_view
    c = readonly.connect(db)
    try:
        names = {row[0] for row in c.execute("SELECT username FROM users")}
    finally:
        c.close()
    assert names == {"girish", "wal-only"}  # the live -wal is read


def test_readonly_engine_refuses_orm_writes(templates: dict[str, Path],
                                            tmp_path: Path) -> None:
    from sqlalchemy import delete
    from sqlalchemy.exc import OperationalError
    from sqlalchemy.orm import Session

    from threat_api.db.models import User

    db = _copy_state(templates["wal-with-data"], tmp_path / "app")
    before = _files(db)
    with readonly.offline_view(db):
        engine = readonly.engine(db)
        try:
            with Session(engine) as session:
                assert {u.username for u in session.query(User)} == {"girish", "wal-only"}
                with pytest.raises(OperationalError):
                    session.execute(delete(User))
                    session.flush()
        finally:
            engine.dispose()
    assert _files(db) == before
