"""Read-only access to the main SQLite file that changes nothing on disk (stage B6).

``mode=ro`` alone still creates empty ``-wal`` and ``-shm`` files next to a database
that has none (a cleanly closed WAL database), and leaves them. So:

* no ``-wal`` file: there is no WAL content to read, and the file is opened with
  ``immutable=1`` (no locking, no side files);
* a ``-wal`` file exists (another process has the database open, or it was not closed
  cleanly): ``mode=ro`` reads it without changing it; SQLite may update the
  ``-shm`` index file, which holds no data.

``query_only`` is set as well, so even a mistaken statement cannot write.

Offline commands (the server stopped, the process lock held) must not change the files
at all, not even the ``-shm``: release verification compares them. Reading a ``-wal``
rewrites the ``-shm``; a read-write connection that closes last checkpoints the ``-wal``
into the main file and deletes both. ``offline_view`` therefore reads a byte copy
whenever a ``-wal`` exists; see there.
"""

from __future__ import annotations

import hashlib
import shutil
import sqlite3
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from sqlalchemy.engine import Engine

# Real database path -> the copy that ``connect`` opens instead (inside offline_view).
_views: ContextVar[dict[str, Path] | None] = ContextVar("readonly_views", default=None)

SIDE_SUFFIXES = ("", "-wal", "-shm")


class SourceChanged(RuntimeError):
    """The database files changed while an offline command was reading them."""


def fingerprint(path: Path) -> dict[str, tuple[int, int, str] | None]:
    """Size, modification time and SHA-256 of the file, its -wal and -shm (None when
    absent). Plain file reads: nothing is changed."""
    out: dict[str, tuple[int, int, str] | None] = {}
    for suffix in SIDE_SUFFIXES:
        f = path.with_name(path.name + suffix)
        if not f.exists():
            out[suffix or "db"] = None
            continue
        digest = hashlib.sha256()
        with f.open("rb") as handle:
            for block in iter(lambda: handle.read(1 << 20), b""):
                digest.update(block)
        st = f.stat()
        out[suffix or "db"] = (st.st_size, st.st_mtime_ns, digest.hexdigest())
    return out


@contextmanager
def offline_view(path: Path) -> Iterator[None]:
    """Make ``connect(path)`` read the database without changing any of its files.

    For commands that run while nothing else uses the database (the server stopped and
    the application's process lock held). Never used by the running server.

    * **No -wal.** ``connect`` opens the file itself with ``immutable=1``: no locks, no
      side files.
    * **A -wal exists** (left by a process that did not close its connections, possibly
      holding committed data). The file and its -wal are copied byte for byte into a
      temporary folder. The copy's -wal is checkpointed into the copy, so it holds every
      committed transaction. Inside the block, ``connect(path)`` opens that copy.
    * **Either way**, the file, -wal and -shm are fingerprinted before and after.
      ``SourceChanged`` is raised if anything differs: whatever was read might then be
      inconsistent.
    """
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(path)
    before = fingerprint(path)
    wal = path.with_name(path.name + "-wal")
    with tempfile.TemporaryDirectory(prefix="threat-readonly-",
                                     ignore_cleanup_errors=True) as tmp:
        token = None
        if before["-wal"] is not None:
            copy = Path(tmp) / path.name
            shutil.copyfile(path, copy)
            shutil.copyfile(wal, copy.with_name(copy.name + "-wal"))
            c = sqlite3.connect(copy, isolation_level=None)  # replays the copied -wal
            try:
                c.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
            finally:
                c.close()  # the last connection: the copy's -wal is merged and removed
            views = dict(_views.get() or {})
            views[str(path.resolve())] = copy
            token = _views.set(views)
        try:
            yield
        finally:
            if token is not None:
                _views.reset(token)
    after = fingerprint(path)
    if after != before:
        changed = ", ".join(k for k in before if before[k] != after[k])
        raise SourceChanged(f"the database files changed while they were read ({changed}); "
                            "is the server or another program using the database?")


def connect(path: Path) -> sqlite3.Connection:
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(path)
    redirected = (_views.get() or {}).get(str(path.resolve()))
    if redirected is not None:
        path = redirected
    wal = path.with_name(path.name + "-wal")
    options = "mode=ro" if wal.exists() else "mode=ro&immutable=1"
    connection = sqlite3.connect(f"{path.resolve().as_uri()}?{options}", uri=True,
                                 isolation_level=None)
    connection.execute("PRAGMA query_only=1").fetchall()
    return connection


def engine(path: Path) -> Engine:
    """A SQLAlchemy engine whose every connection is ``connect(path)`` (``mode=ro`` or
    ``immutable=1``, ``query_only``): for reading ORM rows offline. No pooling, so no
    connection outlives its use. Dispose it after use."""
    from sqlalchemy import create_engine
    from sqlalchemy.pool import NullPool

    path = Path(path)
    return create_engine("sqlite://", creator=lambda: connect(path), poolclass=NullPool)


def revision(path: Path) -> str | None:
    connection = connect(path)
    try:
        exists = connection.execute(
            "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='alembic_version'"
        ).fetchone()
        if not exists:
            return None
        row = connection.execute("SELECT version_num FROM alembic_version").fetchone()
        return str(row[0]) if row else None
    finally:
        connection.close()
