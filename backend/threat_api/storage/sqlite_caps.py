"""SQLite capability checks for results storage.

* ``check_temp_store``: the loaded SQLite library must keep temporary structures in
  memory. ``PRAGMA compile_options`` must contain ``TEMP_STORE=3``, or ``TEMP_STORE=1``
  or ``2`` (then every connection sets and reads back ``temp_store = 2``).
  ``TEMP_STORE=0``, a missing entry or an empty list is refused. The pragma read-back
  alone proves nothing: with ``TEMP_STORE=0`` it still reads back 2.
* ``apply_settings``: set and read back each setting on a connection.
* ``page_limit_self_test``: in a scratch WAL database, confirm that ``page_count``
  counts growth that is still only in the WAL, that ``max_page_count`` reads back
  exactly as set, and that it refuses growth past the limit.

Any failure disables results storage (``results_storage_unsupported``).
"""

from __future__ import annotations

import os
import re
import sqlite3
import uuid
from pathlib import Path
from typing import Any

_TEMP_STORE = re.compile(r"TEMP_STORE=(\d+)")


class CapabilityError(Exception):
    """SQLite on this machine cannot give a guarantee results storage relies on."""


def compile_options(connection: sqlite3.Connection) -> list[str]:
    return [row[0] for row in connection.execute("PRAGMA compile_options")]


def temp_store_option(options: list[str]) -> int | None:
    values = [int(m.group(1)) for o in options if (m := _TEMP_STORE.fullmatch(o))]
    return values[0] if len(values) == 1 else None


def check_temp_store(options: list[str]) -> int:
    value = temp_store_option(options)
    if value is None:
        raise CapabilityError("SQLite does not report its TEMP_STORE compile option")
    if value == 0:
        raise CapabilityError("SQLite was built to keep temporary files on disk (TEMP_STORE=0)")
    if value not in (1, 2, 3):
        raise CapabilityError(f"unrecognised TEMP_STORE={value}")
    return value


def apply_settings(connection: sqlite3.Connection, settings: dict[str, Any]) -> None:
    """Set each pragma and confirm the value read back; raises CapabilityError."""
    for name, value in settings.items():
        rows = connection.execute(f"PRAGMA {name}={value}").fetchall()
        current = connection.execute(f"PRAGMA {name}").fetchone()
        got = current[0] if current else (rows[0][0] if rows else None)
        want: Any = value
        if isinstance(got, str):
            got, want = got.lower(), str(value).lower()
        if got != want:
            raise CapabilityError(f"PRAGMA {name} reads back {got!r}, expected {value!r}")


def set_max_page_count(connection: sqlite3.Connection, pages: int) -> None:
    """Set ``max_page_count`` and confirm it reads back exactly (never silently raised)."""
    connection.execute(f"PRAGMA max_page_count={int(pages)}").fetchall()
    effective = connection.execute("PRAGMA max_page_count").fetchone()[0]
    if effective != pages:
        raise CapabilityError(f"max_page_count reads back {effective}, expected {pages}")


def page_count(connection: sqlite3.Connection) -> int:
    return int(connection.execute("PRAGMA page_count").fetchone()[0])


def page_limit_self_test(folder: Path) -> dict[str, Any]:
    """Prove the page-count guarantees on this SQLite build; returns the evidence."""
    path = folder / f"selftest-{uuid.uuid4().hex}.db"
    writer = reader = None
    try:
        writer = sqlite3.connect(path, isolation_level=None)
        writer.execute("PRAGMA page_size=4096")
        if writer.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower() != "wal":
            raise CapabilityError("WAL mode is not available")
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.execute("CREATE TABLE t(x BLOB)")
        writer.execute("INSERT INTO t VALUES (zeroblob(100))")
        reader = sqlite3.connect(path, isolation_level=None)
        reader.execute("BEGIN")
        reader.execute("SELECT count(*) FROM t").fetchone()  # holds an old snapshot
        main_before = os.path.getsize(path)
        writer.execute("BEGIN IMMEDIATE")
        writer.execute("INSERT INTO t VALUES (zeroblob(40960))")  # about 10 pages
        writer.execute("COMMIT")
        grown = page_count(writer)
        if os.path.getsize(path) != main_before:
            raise CapabilityError("the self-test could not keep growth in the WAL")
        if grown * 4096 <= main_before:
            raise CapabilityError("page_count does not count growth that is only in the WAL")
        # within the limit
        writer.execute("BEGIN IMMEDIATE")
        n0 = page_count(writer)
        set_max_page_count(writer, n0 + 64)
        writer.execute("INSERT INTO t VALUES (zeroblob(102400))")  # about 25 pages
        n1 = page_count(writer)
        writer.execute("COMMIT")
        if not 0 < n1 - n0 <= 64:
            raise CapabilityError(f"unexpected page growth {n1 - n0}")
        # over the limit
        writer.execute("BEGIN IMMEDIATE")
        n0 = page_count(writer)
        set_max_page_count(writer, n0 + 64)
        try:
            writer.execute("INSERT INTO t VALUES (zeroblob(409600))")  # about 100 pages
        except sqlite3.OperationalError as exc:
            if "full" not in str(exc).lower():
                raise CapabilityError(f"unexpected error past the limit: {exc}") from exc
            if writer.in_transaction:  # SQLite may already have rolled back on SQLITE_FULL
                writer.execute("ROLLBACK")
        else:
            writer.execute("ROLLBACK")
            raise CapabilityError("max_page_count did not refuse growth past the limit")
        if page_count(writer) != n0:
            raise CapabilityError("page_count changed after a refused transaction")
        return {"sqlite_version": sqlite3.sqlite_version, "pages_after_wal_growth": grown}
    finally:
        for connection in (reader, writer):
            if connection is not None:
                try:
                    connection.close()
                except sqlite3.Error:
                    pass
        for suffix in ("", "-wal", "-shm", "-journal"):
            try:
                os.unlink(f"{path}{suffix}")
            except FileNotFoundError:
                pass


def storage_capabilities(folder: Path) -> dict[str, Any]:
    """Run every check; raises CapabilityError with the first failure."""
    probe = sqlite3.connect(":memory:")
    try:
        option = check_temp_store(compile_options(probe))
        apply_settings(probe, {"temp_store": 2})
    finally:
        probe.close()
    evidence = page_limit_self_test(folder)
    evidence["temp_store_compile_option"] = option
    return evidence
