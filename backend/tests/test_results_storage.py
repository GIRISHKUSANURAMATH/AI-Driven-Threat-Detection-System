"""Unit tests for results storage (threat_api.storage) and the B5 safety controls.

Windows-only behaviour (guard handles, FileAllocationInfo, compressed folders) is
covered by the tests marked ``windows``; they are skipped elsewhere and run during the
Windows verification.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import os
import random
import sqlite3
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from conftest import fixture_engine
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from threat_api import cli, config
from threat_api.core import security
from threat_api.core.process_lock import LockHeld, ProcessLock
from threat_api.db.models import AuditLog, DetectionRun, User
from threat_api.db.types import utc_now
from threat_api.storage import accounting, fileops, results_file, sqlite_caps
from threat_api.storage.accounting import (
    MAIN_PAGES_PER_TRANSACTION,
    Reservation,
    ResultsStorageUnsupported,
    StorageAllocationExceeded,
    StorageAllocationUnverified,
    StorageLimitReached,
    limited_transaction,
    placeholder_size,
)
from threat_api.storage.layout import ensure_dirs, lock_path_for, quarantine_dir_for
from threat_api.storage.recovery import (
    QUARANTINED,
    flush_outcome,
    quarantine_listing,
    recover,
)
from threat_api.storage.recovery import _audit as _real_audit
from threat_api.storage.results_file import ResultsCatalog

windows = pytest.mark.skipif(sys.platform != "win32", reason="Windows-only behaviour")
posix = pytest.mark.skipif(sys.platform == "win32", reason="POSIX-only behaviour")
MIB = 1024 * 1024


# --- SQLite capabilities --------------------------------------------------------------


@pytest.mark.parametrize(
    ("options", "accepted"),
    [(["TEMP_STORE=3"], True), (["TEMP_STORE=2"], True), (["THREADSAFE=1", "TEMP_STORE=1"], True),
     (["TEMP_STORE=0"], False), ([], False), (["THREADSAFE=1"], False),
     (["TEMP_STORE=x"], False), (["TEMP_STORE=1", "TEMP_STORE=2"], False)],
)
def test_the_temp_store_compile_option_rule(options: list[str], accepted: bool) -> None:
    if accepted:
        assert sqlite_caps.check_temp_store(options) in (1, 2, 3)
    else:
        with pytest.raises(sqlite_caps.CapabilityError):
            sqlite_caps.check_temp_store(options)


def test_this_sqlite_library_passes_the_compile_option_rule() -> None:
    connection = sqlite3.connect(":memory:")
    options = sqlite_caps.compile_options(connection)
    connection.close()
    print("SQLite", sqlite3.sqlite_version, [o for o in options if "TEMP_STORE" in o])
    assert sqlite_caps.check_temp_store(options) in (1, 2, 3)


class FakeConnection:
    """Answers PRAGMA reads with a fixed value, to simulate a setting that won't stick."""

    def __init__(self, value: Any) -> None:
        self.value = value

    def execute(self, sql: str) -> Any:
        value = self.value

        class Cursor:
            def fetchall(self) -> list[Any]:
                return []

            def fetchone(self) -> tuple[Any]:
                return (value,)

        return Cursor()


@pytest.mark.parametrize(("pragma", "wanted", "got"),
                         [("temp_store", 2, 1), ("journal_mode", "OFF", "memory"),
                          ("query_only", 1, 0), ("mmap_size", 0, 268435456)])
def test_a_setting_that_does_not_read_back_is_refused(pragma: str, wanted: Any,
                                                      got: Any) -> None:
    with pytest.raises(sqlite_caps.CapabilityError):
        sqlite_caps.apply_settings(FakeConnection(got), {pragma: wanted})  # type: ignore[arg-type]


def test_max_page_count_must_read_back_exactly() -> None:
    with pytest.raises(sqlite_caps.CapabilityError):
        sqlite_caps.set_max_page_count(FakeConnection(100), 64)  # type: ignore[arg-type]
    connection = sqlite3.connect(":memory:")
    connection.execute("CREATE TABLE t(x)")
    current = sqlite_caps.page_count(connection)
    with pytest.raises(sqlite_caps.CapabilityError):  # SQLite raises it to the current size
        sqlite_caps.set_max_page_count(connection, current - 1 if current > 1 else 0)
    connection.close()


def test_the_capability_probe_requires_temp_store_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[dict[str, Any]] = []
    real = sqlite_caps.apply_settings

    def spy(connection: Any, settings: dict[str, Any]) -> None:
        asked.append(dict(settings))
        real(connection, settings)

    monkeypatch.setattr(sqlite_caps, "apply_settings", spy)
    sqlite_caps.storage_capabilities(tmp_path)
    assert {"temp_store": 2} in asked


def test_the_page_limit_self_test_passes_and_leaves_nothing(tmp_path: Path) -> None:
    evidence = sqlite_caps.storage_capabilities(tmp_path)
    print("self-test evidence:", evidence)
    assert evidence["sqlite_version"] == sqlite3.sqlite_version
    assert list(tmp_path.iterdir()) == []


def test_wal_page_count_counts_uncheckpointed_growth_and_the_limit_refuses(
    tmp_path: Path,
) -> None:
    """Revision 12/13 regression: the main database in WAL mode, growth only in the WAL,
    a reader blocking checkpoints; max_page_count reads back exactly and refuses."""
    path = tmp_path / "m.db"
    writer = sqlite3.connect(path, isolation_level=None)
    writer.execute("PRAGMA journal_mode=WAL")
    writer.execute("PRAGMA wal_autocheckpoint=0")
    writer.execute("CREATE TABLE t(x BLOB)")
    reader = sqlite3.connect(path, isolation_level=None)
    reader.execute("BEGIN")
    reader.execute("SELECT count(*) FROM t").fetchone()
    on_disk = os.path.getsize(path)
    for _ in range(5):
        writer.execute("INSERT INTO t VALUES (zeroblob(40960))")
    assert os.path.getsize(path) == on_disk  # still only in the WAL
    writer.execute("BEGIN IMMEDIATE")
    n0 = sqlite_caps.page_count(writer)
    assert n0 * 4096 > on_disk  # page_count includes the WAL's growth
    sqlite_caps.set_max_page_count(writer, n0 + 64)
    assert writer.execute("PRAGMA max_page_count").fetchone()[0] == n0 + 64
    writer.execute("INSERT INTO t VALUES (zeroblob(102400))")  # about 25 pages
    n1 = sqlite_caps.page_count(writer)
    writer.execute("COMMIT")
    assert 0 < n1 - n0 <= 64
    writer.execute("BEGIN IMMEDIATE")
    n0 = sqlite_caps.page_count(writer)
    sqlite_caps.set_max_page_count(writer, n0 + 64)
    with pytest.raises(sqlite3.OperationalError, match="full"):
        writer.execute("INSERT INTO t VALUES (zeroblob(409600))")  # about 100 pages
    if writer.in_transaction:
        writer.execute("ROLLBACK")
    assert sqlite_caps.page_count(writer) == n0
    reader.close()
    writer.close()


# --- file operations and the placeholder ----------------------------------------------


@posix
def test_rename_never_replaces_an_existing_file(tmp_path: Path) -> None:
    source, target = tmp_path / "a", tmp_path / "b"
    source.write_bytes(b"new")
    target.write_bytes(b"existing")
    with fileops.Guard(source, delete=True) as guard, pytest.raises(FileExistsError):
        guard.rename_noreplace(target)
    assert target.read_bytes() == b"existing" and source.read_bytes() == b"new"
    with fileops.Guard(source, delete=True) as guard:
        guard.rename_noreplace(tmp_path / "c")
        assert guard.links() == 1 and guard.sha256() == hashlib.sha256(b"new").hexdigest()
    assert not source.exists() and (tmp_path / "c").read_bytes() == b"new"


@posix
def test_the_guard_refuses_symbolic_links(tmp_path: Path) -> None:
    (tmp_path / "real").write_bytes(b"x")
    (tmp_path / "link").symlink_to(tmp_path / "real")
    with pytest.raises(OSError):
        fileops.Guard(tmp_path / "link")


@posix
def test_the_placeholder_is_physically_allocated(tmp_path: Path) -> None:
    placeholder = fileops.Placeholder(tmp_path / "p.reserve", 8 * MIB)
    try:
        assert placeholder.allocated() >= 8 * MIB  # st_blocks, not just the length
        placeholder.resize(3 * MIB)
        assert placeholder.allocated() >= 3 * MIB and placeholder.size == 3 * MIB
        placeholder.resize(5 * MIB)
        assert placeholder.allocated() >= 5 * MIB
    finally:
        placeholder.delete()
    assert not (tmp_path / "p.reserve").exists()


@posix
def test_a_placeholder_that_cannot_be_allocated_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import errno

    def no_space(*args: Any) -> None:
        raise OSError(errno.ENOSPC, "no space")

    monkeypatch.setattr(os, "posix_fallocate", no_space)
    with pytest.raises(fileops.AllocationUnverified):
        fileops.Placeholder(tmp_path / "p.reserve", 8 * MIB)
    assert not (tmp_path / "p.reserve").exists()
    with pytest.raises(accounting.StorageReservationUnavailable):
        Reservation.create(tmp_path / "q.reserve")


@posix
def test_an_unverifiable_allocation_is_refused(tmp_path: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fileops.Placeholder, "allocated", lambda self: self.size - 1)
    with pytest.raises(fileops.AllocationUnverified):
        fileops.Placeholder(tmp_path / "p.reserve", 4 * MIB)


def test_the_code_type_checks_for_windows_as_well(tmp_path: Path) -> None:
    """Regression: POSIX-only calls (statvfs, st_blocks, pread, posix_fallocate, flock,
    SIGKILL) behind a guard mypy cannot narrow failed mypy on Windows only. Platform
    branches must use ``sys.platform`` checks, so check as Windows here too."""
    api = pytest.importorskip("mypy.api")
    backend = Path(__file__).resolve().parents[1]
    out, err, status = api.run([
        "--config-file", str(backend / "pyproject.toml"), "--platform", "win32",
        "--cache-dir", str(tmp_path / "mypy-cache"),
        str(backend / "threat_api"), str(backend / "tests")])
    assert status == 0, out + err


@windows
def test_windows_placeholder_allocation_is_verified_on_disk(tmp_path: Path) -> None:
    import shutil

    free_before = shutil.disk_usage(tmp_path).free
    placeholder = fileops.Placeholder(tmp_path / "p.reserve", 64 * MIB)
    try:
        assert placeholder.allocated() >= 64 * MIB  # FileStandardInfo.AllocationSize
        assert fileops._compressed_size(placeholder.path) >= 64 * MIB  # type: ignore[attr-defined]
        assert free_before - shutil.disk_usage(tmp_path).free >= 60 * MIB  # supporting evidence
        placeholder.resize(16 * MIB)
        assert placeholder.allocated() >= 16 * MIB
    finally:
        placeholder.delete()


@windows
def test_windows_guard_blocks_other_writers_renames_and_deletes(tmp_path: Path) -> None:
    path = tmp_path / "f.db"
    path.write_bytes(b"x" * 4096)
    with fileops.Guard(path, share_read_only=True):
        with pytest.raises(PermissionError):
            open(path, "r+b")  # noqa: SIM115
        with pytest.raises(PermissionError):
            os.replace(path, tmp_path / "g.db")
        with pytest.raises(PermissionError):
            os.unlink(path)
        with open(path, "rb") as reader:  # reading is still allowed
            assert reader.read(1) == b"x"


@windows
def test_windows_compressed_folders_are_refused(tmp_path: Path) -> None:
    import ctypes
    import subprocess

    folder = tmp_path / "compressed"
    folder.mkdir()
    done = subprocess.run(["compact", "/c", str(folder)], capture_output=True)
    if done.returncode != 0:
        pytest.skip("this volume does not support compression")
    _ = ctypes
    with pytest.raises(fileops.AllocationUnverified):
        fileops.Placeholder(folder / "p.reserve", 8 * MIB)


# --- reservation accounting ------------------------------------------------------------


class FakePlaceholder:
    def __init__(self, size: int, fail_at: int | None = None) -> None:
        self.size = size
        self.fail_at = fail_at
        self.changes = 0

    def resize(self, size: int) -> None:
        self.changes += 1
        if self.fail_at is not None and self.changes == self.fail_at:
            raise fileops.AllocationUnverified("simulated: another program took the space")
        self.size = size

    def delete(self) -> None:
        self.size = 0


def fake_reservation(cluster: int, fail_at: int | None = None) -> Reservation:
    reservation = Reservation(Path("x"), cluster)
    reservation.placeholder = FakePlaceholder(placeholder_size(cluster), fail_at)  # type: ignore[assignment]
    return reservation


def test_placeholder_sizes_for_each_cluster_size() -> None:
    assert placeholder_size(4096) == int(255.75 * MIB)
    assert placeholder_size(64 * 1024) == int(255.8125 * MIB)
    assert placeholder_size(2 * MIB) % (2 * MIB) == 0


def test_the_typical_100000_row_table() -> None:
    """Revision 11/12 worked example: 4 KiB clusters, N0 = 5, 704 pages per batch."""
    r = fake_reservation(4096)
    r.release_transaction("T1")
    assert r.size == 253.25 * MIB
    r.release_transaction("T2")
    assert r.size == 250.75 * MIB
    allocated = 0
    r.before_batch(allocated, results_file.INIT_PAGES)
    pages, allocated = 5, 5 * 4096
    r.after_batch(allocated, pages, results_file.INIT_PAGES)
    assert r.size == 250.75 * MIB - 20 * 1024
    for _ in range(40):
        limit = min(results_file.N_MAX, pages + results_file.BATCH_PAGES)
        r.before_batch(allocated, limit)
        assert r.size + allocated + (limit * 4096 - allocated) + 5 * MIB == 255.75 * MIB
        pages += 704
        allocated = pages * 4096
        r.after_batch(allocated, pages, limit)
        assert r.size + allocated + 5 * MIB == 255.75 * MIB  # the invariant
    assert pages == 28_165 and r.size == 250.75 * MIB - 28_165 * 4096  # 140.73046875 MiB
    r.release_transaction("T3")
    assert r.size == 137.98046875 * MIB and r.exact  # T3 share is 2.75 MiB


def test_the_64_kib_cluster_worst_case_table() -> None:
    r = fake_reservation(64 * 1024)
    r.release_transaction("T1")
    r.release_transaction("T2")
    assert r.size == 250.75 * MIB
    r.before_batch(0, results_file.INIT_PAGES)
    pages, allocated = 5, 64 * 1024
    r.after_batch(allocated, pages, results_file.INIT_PAGES)
    assert r.size == 250.6875 * MIB
    for k in range(1, 17):
        limit = min(results_file.N_MAX, pages + results_file.BATCH_PAGES)
        r.before_batch(allocated, limit)
        pages = limit  # every batch fills its logical cap
        allocated = fileops.round_up(pages * 4096, 64 * 1024)
        r.after_batch(allocated, pages, limit)
        if k == 15:
            assert pages == 61_445 and r.size == 10.6875 * MIB
    assert pages == results_file.N_MAX and allocated == 248 * MIB and r.size == 2.75 * MIB
    r.release_transaction("T3")
    assert r.size == 0


def test_the_invariant_holds_for_random_runs() -> None:
    rng = random.Random(4)
    for _ in range(200):
        cluster = rng.choice([4096, 64 * 1024, 2 * MIB])
        r = fake_reservation(cluster)
        start = r.size
        for name in ("T1", "T2"):
            r.release_transaction(name)
        released = start - r.size
        pages, allocated = 5, fileops.round_up(5 * 4096, cluster)
        r.before_batch(0, results_file.INIT_PAGES)
        r.after_batch(allocated, pages, results_file.INIT_PAGES)
        for _ in range(rng.randint(1, 60)):
            if pages >= results_file.N_MAX:
                break
            limit = min(results_file.N_MAX, pages + results_file.BATCH_PAGES)
            r.before_batch(allocated, limit)
            in_flight = fileops.round_up(limit * 4096, cluster) - allocated
            assert r.size + allocated + in_flight + released == start
            pages = rng.randint(pages, limit)
            allocated = fileops.round_up(pages * 4096, cluster)
            r.after_batch(allocated, pages, limit)
            assert r.size + allocated + released == start


def test_allocation_outcomes() -> None:
    r = fake_reservation(4096)
    r.before_batch(0, 100)
    with pytest.raises(StorageAllocationExceeded):  # beyond what was released: detected
        r.after_batch(101 * 4096, 100, 100)
    r = fake_reservation(4096)
    r.before_batch(0, 100)
    with pytest.raises(StorageAllocationUnverified):  # smaller than the file: refused
        r.after_batch(49 * 4096, 50, 100)
    r = fake_reservation(4096)
    r.before_batch(0, 100)
    r.after_batch(60 * 4096, 50, 100)  # more than the model, within the release
    assert r.exact is False
    r = fake_reservation(4096)
    r.before_batch(0, 100)
    r.after_batch(50 * 4096, 50, 100)
    assert r.exact is True


def test_a_failed_restore_stops_the_run() -> None:
    r = fake_reservation(4096, fail_at=2)
    r.before_batch(0, 100)
    with pytest.raises(accounting.InsufficientStorageDuringRun):
        r.after_batch(50 * 4096, 50, 100)


def test_transaction_shares_are_released_once_and_add_up() -> None:
    for cluster, extra in ((4096, 0), (64 * 1024, 64 * 1024)):
        r = fake_reservation(cluster)
        start = r.size
        for name in ("T1", "T2", "T3", "T1", "T3"):
            r.release_transaction(name)
        assert start - r.size == 0.75 * MIB + extra + 7 * MIB


# --- main-database transactions (quantities B, C, D) -----------------------------------


@pytest.fixture()
def main_db(migrated_db: Path) -> str:
    return config.get_settings().database_url


def checkpoint(url: str) -> None:
    connection = sqlite3.connect(url.removeprefix("sqlite:///"), isolation_level=None)
    try:
        assert connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] == 0
    finally:
        connection.close()


def test_b_page_count_growth_is_measured_and_limited(main_db: str) -> None:
    with limited_transaction(main_db, "T1", busy_timeout_ms=5000) as (db, stats):
        db.execute(text("CREATE TABLE IF NOT EXISTS scratch(x BLOB)"))
        db.execute(text("INSERT INTO scratch VALUES (zeroblob(40000))"))
    assert 0 < stats.page_growth <= MAIN_PAGES_PER_TRANSACTION
    with pytest.raises(StorageLimitReached), \
            limited_transaction(main_db, "T2", busy_timeout_ms=5000) as (db, _stats):
        db.execute(text("INSERT INTO scratch VALUES (zeroblob(400000))"))  # ~100 pages
    engine = fixture_engine()
    with engine.connect() as connection:
        assert connection.exec_driver_sql("SELECT count(*) FROM scratch").scalar() == 1


def test_b_the_limit_never_applies_to_other_connections(main_db: str) -> None:
    with limited_transaction(main_db, "T1", busy_timeout_ms=5000) as (db, _stats):
        db.execute(text("CREATE TABLE IF NOT EXISTS scratch(x BLOB)"))
    engine = fixture_engine()
    with engine.begin() as connection:  # an unrelated writer can grow past 64 pages
        connection.exec_driver_sql("INSERT INTO scratch VALUES (zeroblob(1000000))")
        assert (connection.exec_driver_sql("PRAGMA max_page_count").scalar() or 0) > 10**6


def test_b_a_max_page_count_that_does_not_read_back_disables_storage(
    main_db: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Stage B6: the ceiling is set by the admitted transaction; ask it for a value
    # SQLite caps (2**33 pages), so the read-back differs.
    from threat_api.storage import admission

    real = admission.set_page_ceiling
    monkeypatch.setattr(admission, "set_page_ceiling",
                        lambda raw, pages: real(raw, pages + 2**33))
    with pytest.raises(ResultsStorageUnsupported), \
            limited_transaction(main_db, "T1", busy_timeout_ms=5000) as (db, _stats):
        db.execute(text("SELECT 1"))


def test_c_wal_growth_is_observed_not_limited(main_db: str,
                                              caplog: pytest.LogCaptureFixture) -> None:
    """A transaction that grows the page count by 0 but rewrites many pages: it commits,
    and its WAL growth is only recorded and warned about (an estimate, not a cap)."""
    engine = fixture_engine()
    with engine.begin() as connection:
        connection.exec_driver_sql("CREATE TABLE wide(x BLOB)")
        for _ in range(800):
            connection.exec_driver_sql("INSERT INTO wide VALUES (zeroblob(3500))")
    engine.dispose()
    checkpoint(main_db)
    with limited_transaction(main_db, "T1", busy_timeout_ms=5000) as (db, stats):
        db.execute(text("UPDATE wide SET x = randomblob(3500)"))  # rewrites ~800 pages
    assert stats.page_growth <= 0
    assert stats.wal_growth > accounting.WAL_SHARES["T1"]
    assert "above its" in caplog.text


@posix
def test_d_main_file_physical_allocation_appears_only_at_checkpoint(main_db: str) -> None:
    """Quantity D is a physical observation: pages reach the main file at checkpoint."""
    path = Path(main_db.removeprefix("sqlite:///"))
    engine = fixture_engine()
    engine.dispose()
    checkpoint(main_db)
    before = fileops.allocated_size(path)
    with limited_transaction(main_db, "T1", busy_timeout_ms=5000) as (db, stats):
        db.execute(text("CREATE TABLE IF NOT EXISTS scratch(x BLOB)"))
        db.execute(text("INSERT INTO scratch VALUES (zeroblob(100000))"))
    after_commit = fileops.allocated_size(path)
    engine.dispose()
    checkpoint(main_db)
    after_checkpoint = fileops.allocated_size(path)
    print("D observed:", before, after_commit, after_checkpoint, "pages", stats.page_growth)
    assert after_checkpoint > before  # observed, no limit asserted


# --- results file: writing, caps, gate, publication ------------------------------------


def writer_for(tmp_path: Path, rows: int = 10, name: str = "r.building") -> Any:
    from threat_ml import schema

    return results_file.ResultsWriter(
        tmp_path / name, run_id="0b0e2c3a-1111-2222-3333-444455556666", model_version="m",
        feature_order=list(schema.ALL_FEATURES), row_count=rows, created_at="t")


def sample_rows(count: int, start: int = 1, wide: bool = False) -> list[tuple[Any, ...]]:
    rows = []
    for n in range(start, start + count):
        features = json.dumps([float(n)] * 42) if n % 2 or wide else None
        rows.append((n, f"f{n}", "attack" if n % 2 else "benign", "Exploits", "normal",
                     (n % 97) / 97, 0.5, float(n % 100), n % 2,
                     json.dumps(["x"]) if n % 3 else None,
                     "tcp", "-", "FIN", 0.1, 1, 1, n, 1, "Exploits", 1,
                     ("x" * 3000) if wide else features))
    return rows


def expected_for(writer: Any, numbers: list[int], verdicts: dict[str, int]) -> Any:
    from threat_ml import schema

    return results_file.Expected("0b0e2c3a-1111-2222-3333-444455556666", "m",
                                 list(schema.ALL_FEATURES), numbers, writer.digest.hexdigest(),
                                 verdicts)


def build(tmp_path: Path, count: int = 10) -> tuple[Path, Any]:
    writer = writer_for(tmp_path, count)
    writer.initialize()
    rows = sample_rows(count)
    writer.write(rows, writer.batch_limit())
    writer.close()
    verdicts: dict[str, int] = {}
    for row in rows:
        verdicts[row[2]] = verdicts.get(row[2], 0) + 1
    return writer.path, expected_for(writer, [r[0] for r in rows], verdicts)


def test_n0_is_five_pages_and_settings_read_back(tmp_path: Path) -> None:
    writer = writer_for(tmp_path)
    writer.initialize()
    assert writer.pages == 5 and os.path.getsize(writer.path) == 5 * 4096
    for pragma, value in (("journal_mode", "off"), ("temp_store", 2), ("mmap_size", 0),
                          ("cache_size", -16384), ("locking_mode", "exclusive")):
        got = writer._connection.execute(f"PRAGMA {pragma}").fetchone()[0]
        assert (got.lower() if isinstance(got, str) else got) == value
    writer.close()
    assert results_file.side_files(writer.path) == []


def test_sqlite_enforces_the_page_cap_without_any_app_check(tmp_path: Path) -> None:
    writer = writer_for(tmp_path, 100)
    writer.initialize()
    with pytest.raises(sqlite3.OperationalError, match="full"):
        writer.write(sample_rows(100, wide=True), writer.pages + 20)  # ~80 pages needed
    writer.close()
    assert os.path.getsize(writer.path) <= (5 + 20) * 4096


def test_a_valid_build_passes_the_gate_and_publishes(tmp_path: Path) -> None:
    path, expected = build(tmp_path)
    verified = results_file.verify_build(path, expected)
    final = tmp_path / "run-0b0e2c3a-1111-2222-3333-444455556666.db"
    results_file.publish(verified, final)
    verified.guard.close()
    assert not path.exists() and final.exists()
    assert verified.sha256 == hashlib.sha256(final.read_bytes()).hexdigest()


@pytest.mark.parametrize("damage", ["pages", "header", "delete_row", "value", "meta", "length"])
def test_the_gate_refuses_damaged_or_changed_builds(tmp_path: Path, damage: str) -> None:
    path, expected = build(tmp_path, 400)
    if damage == "pages":  # a whole b-tree page overwritten
        data = bytearray(path.read_bytes())
        data[3 * 4096 : 4 * 4096] = b"\xff" * 4096
        path.write_bytes(bytes(data))
    elif damage == "header":
        data = bytearray(path.read_bytes())
        data[0:16] = b"not a database!!"
        path.write_bytes(bytes(data))
    elif damage in ("delete_row", "value", "meta"):
        connection = sqlite3.connect(path)
        connection.execute("PRAGMA journal_mode=OFF")
        if damage == "delete_row":
            connection.execute("DELETE FROM records WHERE row_number = 7")
        elif damage == "value":  # a well-formed file with one changed score
            connection.execute("UPDATE records SET attack_score = 0.123 WHERE row_number = 7")
        else:
            connection.execute("UPDATE meta SET value='other' WHERE key='model_version'")
        connection.commit()
        connection.close()
    else:
        with open(path, "ab") as handle:
            handle.write(b"x" * 10)
    with pytest.raises(results_file.ResultsIntegrityFailed):
        results_file.verify_build(path, expected)


def test_the_verified_build_token_cannot_be_forged_or_reused(tmp_path: Path) -> None:
    path, expected = build(tmp_path)
    with pytest.raises(TypeError):
        results_file.VerifiedBuild(object(), None, "x", "s", 1, "c")  # type: ignore[arg-type]
    verified = results_file.verify_build(path, expected)
    results_file.publish(verified, tmp_path / "run-a.db")
    with pytest.raises(results_file.ResultsIntegrityFailed):
        results_file.publish(verified, tmp_path / "run-b.db")
    verified.guard.close()


@pytest.mark.parametrize("change", ["append", "replace"])
def test_a_change_between_checking_and_publishing_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    """The checked file is reopened with delete access for the rename; anything that
    changed in between (content or the file itself) is refused."""
    path, expected = build(tmp_path)
    real_init = fileops.Guard.__init__

    def init(self: Any, target: Path, **kwargs: Any) -> None:
        if kwargs.get("delete") and Path(target) == path:  # the publication handle
            if change == "append":
                with open(path, "ab") as handle:
                    handle.write(b"x")
            else:
                data = path.read_bytes()
                os.replace(path, tmp_path / "kept.db")  # the original stays in use
                path.write_bytes(data)  # same bytes, a different file
        real_init(self, target, **kwargs)

    monkeypatch.setattr(fileops.Guard, "__init__", init)
    with pytest.raises(results_file.ResultsIntegrityFailed):
        results_file.verify_build(path, expected)


def test_a_file_sqlite_cannot_open_is_reported_as_unavailable_not_as_corrupt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, expected = build(tmp_path)
    real = results_file.readonly_connection
    monkeypatch.setattr(results_file, "readonly_connection",
                        lambda p: real(tmp_path / "no such folder" / "x.db"))
    with pytest.raises(results_file.ResultsFileUnavailable) as caught:
        results_file.verify_build(path, expected)
    assert caught.value.code == "results_file_unavailable"
    assert "unable to open" in caught.value.detail


BUILD_RUN = "0b0e2c3a-1111-2222-3333-444455556666"
CHANGER = """
import os, sys
path, other = sys.argv[1], sys.argv[2]
outcomes = []
for name, attempt in (
    ("write", lambda: open(path, "r+b").close()),
    ("rename", lambda: os.rename(path, other)),
    ("replace", lambda: os.replace(other + ".src", path)),
    ("delete", lambda: os.unlink(path)),
):
    try:
        attempt()
        outcomes.append(name + ":done")
    except PermissionError:
        outcomes.append(name + ":refused")
print(" ".join(outcomes))
"""


def published_for_serving(tmp_path: Path) -> tuple[Any, Path, ResultsCatalog]:
    """A file published through the real gate, and a completed run that references it."""
    from types import SimpleNamespace

    runs = tmp_path / "runs"
    runs.mkdir()
    path, expected = build(runs)
    verified = results_file.verify_build(path, expected)
    final = runs / results_file.final_name(BUILD_RUN)
    results_file.publish(verified, final)
    verified.guard.close()  # as process_run does, before T3
    run = SimpleNamespace(id=BUILD_RUN, status="completed", results_file=final.name,
                          results_sha256=verified.sha256, results_bytes=verified.size)
    return run, final, ResultsCatalog(runs)


def test_the_production_serving_path_queries_while_its_guard_is_held(
    tmp_path: Path,
) -> None:
    """catalog.open -> _verify (serving guard) -> readonly_connection, exactly as the API
    does, then a query; on Windows another process cannot change the file meanwhile."""
    import subprocess

    run, final, catalog = published_for_serving(tmp_path)
    (tmp_path / "other.db.src").write_bytes(b"not the results")
    try:
        with catalog.open(run) as opened:
            page = results_file.list_records(opened, filters={}, sort="row_number",
                                             order="asc", offset=0, limit=5)
            assert page[0] if isinstance(page, tuple) else page
            count = opened.connection.execute("SELECT count(*) FROM records").fetchone()[0]
            assert count == 10
            if fileops.IS_WINDOWS:  # pragma: no cover - Windows only
                done = subprocess.run(
                    [sys.executable, "-c", CHANGER, str(final), str(tmp_path / "other.db")],
                    capture_output=True, text=True, timeout=60)
                assert done.stdout.split() == ["write:refused", "rename:refused",
                                               "replace:refused", "delete:refused"], done
                assert hashlib.sha256(final.read_bytes()).hexdigest() == run.results_sha256
        with catalog.open(run) as opened:  # served again from the held guard
            assert opened.connection.execute("SELECT count(*) FROM records").fetchone()[0] == 10
    finally:
        catalog.forget()


def test_a_file_that_cannot_be_opened_for_serving_is_unavailable_not_corrupt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import errno

    run, final, catalog = published_for_serving(tmp_path)
    real = fileops.Guard.__init__

    def busy(self: Any, target: Path, **kwargs: Any) -> None:
        if Path(target) == final:
            raise PermissionError(errno.EACCES, "simulated: sharing violation")
        real(self, target, **kwargs)

    monkeypatch.setattr(fileops.Guard, "__init__", busy)
    with pytest.raises(results_file.ResultsFileUnavailable), catalog.open(run):
        pass


def test_a_change_after_publication_is_refused_at_the_first_read(tmp_path: Path) -> None:
    """Between releasing the publication guard and the first read the file is not held;
    a change there is detected by the size/SHA-256 check under the serving guard."""
    run, final, catalog = published_for_serving(tmp_path)
    data = bytearray(final.read_bytes())
    data[-100] ^= 0xFF
    final.write_bytes(bytes(data))
    try:
        with pytest.raises(results_file.RunDataIntegrityError), catalog.open(run):
            pass
        final.unlink()
        with pytest.raises(results_file.RunDataMissing), catalog.open(run):
            pass
    finally:
        catalog.forget()


@windows
def test_windows_a_symbolic_link_is_never_guarded_or_served(tmp_path: Path) -> None:
    target, link = tmp_path / "real.db", tmp_path / "link.db"
    target.write_bytes(b"x" * 4096)
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("creating symbolic links is not permitted here")
    with pytest.raises(OSError, match="not a regular file"):
        fileops.Guard(link, share_read_only=True)
    assert fileops.identity_of(link) is None


@windows
def test_windows_sqlite_reads_under_the_checking_handle_but_not_a_deleting_one(
    tmp_path: Path,
) -> None:
    """The B5 Windows failure: a handle with delete access makes SQLite's open fail."""
    path, _expected = build(tmp_path)
    with fileops.Guard(path, write=True, share_read_only=True):
        connection = results_file.readonly_connection(path)
        assert connection.execute("SELECT count(*) FROM records").fetchone()[0] == 10
        connection.close()
    with fileops.Guard(path, write=True, delete=True, share_read_only=True), \
            pytest.raises(sqlite3.OperationalError, match="unable to open"):
        results_file.readonly_connection(path)
    with fileops.Guard(path, share_read_only=True):  # the catalog's serving guard
        connection = results_file.readonly_connection(path)
        connection.close()


@windows
def test_windows_a_quarantine_handle_can_flush(tmp_path: Path) -> None:
    """The B5 Windows failure: FlushFileBuffers needs write access."""
    path = tmp_path / "f.db"
    path.write_bytes(b"x" * 4096)
    with fileops.Guard(path, delete=True, share_read_only=True) as guard, \
            pytest.raises(OSError, match="flush"):
        guard.flush()
    with fileops.Guard(path, write=True, delete=True, share_read_only=True) as guard:
        guard.flush()


@windows
def test_windows_the_lock_file_can_be_read_but_not_taken_or_removed(
    migrated_db: Path,
) -> None:
    path = lock_path_for(config.get_settings())
    with ProcessLock(path, "server"):
        assert path.read_bytes() == b""  # readable, e.g. by a backup or a scan
        with pytest.raises(LockHeld):
            ProcessLock(path, "second").acquire()
        with pytest.raises(PermissionError):
            os.unlink(path)
        with pytest.raises(PermissionError):
            open(path, "r+b")  # noqa: SIM115


def test_publication_never_replaces_an_existing_file(tmp_path: Path) -> None:
    path, expected = build(tmp_path)
    final = tmp_path / "run-0b0e2c3a-1111-2222-3333-444455556666.db"
    final.write_bytes(b"someone else's file")
    verified = results_file.verify_build(path, expected)
    with pytest.raises(FileExistsError):
        results_file.publish(verified, final)
    verified.guard.close()
    assert final.read_bytes() == b"someone else's file" and path.exists()


def test_no_query_plan_sorts_in_a_temporary_b_tree(tmp_path: Path) -> None:
    path, _expected = build(tmp_path, 3000)
    connection = results_file.readonly_connection(path)
    opened = results_file.Opened(connection, [])
    names = ["verdict", "predicted_category", "min_score", "max_score", "is_anomalous",
             "has_notes", "ground_truth_category"]
    values = {"verdict": "attack", "predicted_category": "Exploits", "min_score": 0.2,
              "max_score": 0.9, "is_anomalous": True, "has_notes": True,
              "ground_truth_category": "Exploits"}
    combinations = 0
    for size in range(len(names) + 1):
        for combo in itertools.combinations(names, size):
            for sort in results_file.SORTS:
                for order in ("asc", "desc"):
                    results_file.list_records(opened, filters={k: values[k] for k in combo},
                                              sort=sort, order=order, offset=2900, limit=200)
                    combinations += 1
    assert combinations == 768
    with pytest.raises(results_file.QueryPlanRejected):
        results_file.checked(connection, "SELECT * FROM records ORDER BY flow_id", [])
    connection.close()


def test_reader_settings_read_back(tmp_path: Path) -> None:
    path, _expected = build(tmp_path)
    connection = results_file.readonly_connection(path)
    assert connection.execute("PRAGMA query_only").fetchone()[0] == 1
    with pytest.raises(sqlite3.OperationalError):
        connection.execute("DELETE FROM records")
    connection.close()
    assert results_file.side_files(path) == []


# --- recovery -----------------------------------------------------------------------------


@pytest.fixture()
def storage(migrated_db: Path, make_user: Callable[..., User]) -> Path:
    make_user("ana", role="analyst")
    return ensure_dirs(config.get_settings())


def add_run(run_id: str, status: str, results_file_name: str | None = None) -> None:
    engine = fixture_engine()
    with Session(engine) as session:
        user = session.scalars(select(User)).first()
        assert user is not None
        session.add(DetectionRun(
            id=run_id, source="upload", status=status, filename="x.csv",
            file_sha256="f" * 64, file_bytes=1, allow_duplicate=False, rows_received=1,
            rows_scored=0, rows_rejected=0, has_ground_truth=False, model_version="x",
            attack_threshold=0.5, anomaly_threshold_percentile=95.0, created_by=user.id,
            created_at=utc_now(), results_file=results_file_name,
            results_bytes=4 if results_file_name else None,
        ))
        session.commit()


def bypass_constraints(sql: str, params: dict[str, Any]) -> None:
    """Simulate outside tampering: edit the database with CHECK constraints ignored."""
    path = config.get_settings().database_url.removeprefix("sqlite:///")
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA ignore_check_constraints=ON")
    connection.execute("DROP INDEX IF EXISTS uq_detection_runs_results_file")
    connection.execute(sql, params)
    connection.commit()
    connection.close()


def ids(*digits: str) -> list[str]:
    return [f"{d * 8}-{d * 4}-{d * 4}-{d * 4}-{d * 12}" for d in digits]


def test_recovery_classifies_every_case_and_is_idempotent(storage: Path) -> None:
    settings = config.get_settings()
    kept, missing, leftover, mismatch, unexpected, dup_a, dup_b, orphan, active = ids(
        "1", "2", "3", "4", "5", "6", "7", "8", "9")
    add_run(kept, "completed", f"run-{kept}.db")
    (storage / f"run-{kept}.db").write_bytes(b"good")
    add_run(missing, "completed", f"run-{missing}.db")
    add_run(leftover, "failed")
    (storage / f"run-{leftover}.db").write_bytes(b"leftover")
    add_run(mismatch, "completed", f"run-{mismatch}.db")
    (storage / f"run-{mismatch}.db").write_bytes(b"x")
    add_run(unexpected, "failed")
    (storage / f"run-{unexpected}.db").write_bytes(b"y")
    add_run(dup_a, "completed", f"run-{dup_a}.db")
    add_run(dup_b, "completed", f"run-{dup_b}.db")
    (storage / f"run-{dup_a}.db").write_bytes(b"z")
    (storage / f"run-{orphan}.db").write_bytes(b"no run")
    add_run(active, "running")
    (storage / f"run-{active}.building").write_bytes(b"torn")
    (storage / f"run-{active}.reserve").write_bytes(b"\0")
    (storage / "notes.txt").write_text("ours? no")
    (storage / "link.db").symlink_to(storage / "notes.txt") if sys.platform != "win32" else None
    bypass_constraints("UPDATE detection_runs SET results_file=:f WHERE id=:i",
                       {"f": f"run-{orphan}.db", "i": mismatch})
    bypass_constraints("UPDATE detection_runs SET results_file=:f WHERE id=:i",
                       {"f": f"run-{unexpected}.db", "i": unexpected})
    bypass_constraints("UPDATE detection_runs SET results_file=:f WHERE id=:i",
                       {"f": f"run-{dup_a}.db", "i": dup_b})
    report = recover(settings)
    reasons = {name.split(".")[0][4:]: None for name, _ in report.quarantined}
    assert report.interrupted == [active]
    assert sorted(report.kept) == [f"run-{kept}.db"]
    assert missing in report.missing
    assert set(report.deleted) == {f"run-{active}.building", f"run-{active}.reserve"}
    assert set(reasons) == {leftover, mismatch, unexpected, dup_a, orphan}
    engine = fixture_engine()
    with Session(engine) as session:
        audit_reasons = {e.details["original"]: e.details["reason"] for e in session.scalars(
            select(AuditLog).where(AuditLog.action == "quarantine.moved")) if e.details}
        run = session.get(DetectionRun, active)
        assert run is not None and run.status == "failed" and run.error_code == "interrupted"
    assert audit_reasons == {f"run-{leftover}.db": "completion_not_recorded",
                             f"run-{mismatch}.db": "reference_mismatch",
                             f"run-{unexpected}.db": "unexpected_reference",
                             f"run-{dup_a}.db": "duplicate_reference",
                             f"run-{orphan}.db": "orphan"}
    remaining = sorted(p.name for p in storage.iterdir())
    assert f"run-{kept}.db" in remaining and "notes.txt" in remaining
    contents = sorted(p.name for p in quarantine_dir_for(settings).iterdir())
    quarantined = [n for n in contents if QUARANTINED.fullmatch(n)]
    assert len(quarantined) == 5
    assert contents == sorted(quarantined + [f"{n}.json" for n in quarantined])  # records
    assert not [n for n in remaining if n.endswith(".intent")]
    again = recover(settings)  # repeated recovery changes nothing
    assert not again.quarantined and not again.deleted and not again.interrupted
    assert not again.moves_finished and again.audits_added == 0
    assert sorted(p.name for p in quarantine_dir_for(settings).iterdir()) == contents


def test_quarantine_never_overwrites_and_a_failed_move_stays_unserved(
    storage: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = config.get_settings()
    (orphan,) = ids("8")
    (storage / f"run-{orphan}.db").write_bytes(b"orphan")
    from threat_api.storage import recovery

    monkeypatch.setattr(recovery.secrets, "token_hex", lambda n: "abcdef01")
    monkeypatch.setattr(recovery, "datetime", type("D", (), {
        "now": staticmethod(lambda tz: __import__("datetime").datetime(2026, 1, 1, tzinfo=tz))}))
    blocker = quarantine_dir_for(settings) / (
        f"run-{orphan}.20260101T000000Z.abcdef01.db.quarantined")
    blocker.write_bytes(b"already here")
    report = recover(settings)
    assert blocker.read_bytes() == b"already here"  # never overwritten
    assert (storage / f"run-{orphan}.db").exists() and f"run-{orphan}.db" in report.ignored


def quarantine_audits() -> dict[str, dict[str, Any]]:
    """quarantine.moved entries by quarantine name; fails on a duplicate entry."""
    engine = fixture_engine()
    with Session(engine) as session:
        rows = list(session.scalars(select(AuditLog)
                                    .where(AuditLog.action == "quarantine.moved")))
    names = [row.target_id for row in rows]
    assert len(names) == len(set(names)), f"duplicate quarantine entries: {names}"
    return {row.target_id: dict(row.details or {}) for row in rows if row.target_id}


def published_leftover(storage: Path, content: bytes = b"verified results") -> tuple[Path, str]:
    """A failed run with a published file nothing references (completion not recorded)."""
    (run_id,) = ids("3")
    add_run(run_id, "failed")
    path = storage / f"run-{run_id}.db"
    path.write_bytes(content)
    return path, hashlib.sha256(content).hexdigest()


def assert_quarantined_once(storage: Path, original: Path, sha: str) -> str:
    """Exactly one quarantined copy of ``original`` with its record and one audit entry;
    nothing left in runs/. Returns the quarantine name."""
    folder = quarantine_dir_for(config.get_settings())
    contents = sorted(p.name for p in folder.iterdir())
    files = [n for n in contents if QUARANTINED.fullmatch(n)]
    assert len(files) == 1, contents
    name = files[0]
    assert contents == [name, f"{name}.json"]
    assert hashlib.sha256((folder / name).read_bytes()).hexdigest() == sha  # data intact
    record = json.loads((folder / f"{name}.json").read_text())
    assert record == {"original": original.name, "quarantine_name": name,
                      "size": (folder / name).stat().st_size, "sha256": sha,
                      "reason": "completion_not_recorded"}
    entry = quarantine_audits()[name]
    assert {k: entry[k] for k in record} == record
    assert sorted(p.name for p in storage.iterdir()) == ["quarantine"]
    return name


def test_a_published_file_of_a_failed_run_is_quarantined_not_deleted(storage: Path) -> None:
    original, sha = published_leftover(storage)
    report = recover(config.get_settings())
    assert report.deleted == [] and [o for o, _ in report.quarantined] == [original.name]
    name = assert_quarantined_once(storage, original, sha)
    entry = quarantine_audits()[name]
    assert entry["recorded_by"] == "move" and entry["move_observed"] is True
    assert entry["file_flush"] == "succeeded"
    folders = "not_performed" if fileops.IS_WINDOWS else "succeeded"
    expected = flush_outcome(True, folders, folders)
    assert {k: entry[k] for k in expected} == expected
    if not fileops.IS_WINDOWS:  # file and both folders flushed by the rename
        assert entry["directory_flush"] == "succeeded"
        assert entry["move_durability"] == "confirmed_by_flushes"


def test_a_failed_move_leaves_the_file_intact_and_is_retried_at_the_next_start_up(
    storage: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import errno

    settings = config.get_settings()
    original, sha = published_leftover(storage)
    real = fileops.Guard.move_noreplace

    def failing(self: Any, target: Path) -> Any:
        if Path(target).parent == quarantine_dir_for(settings):
            raise OSError(errno.EIO, "simulated: the move failed")
        return real(self, target)

    monkeypatch.setattr(fileops.Guard, "move_noreplace", failing)
    report = recover(settings)
    assert original.name in report.ignored and not report.quarantined
    assert hashlib.sha256(original.read_bytes()).hexdigest() == sha  # untouched
    assert [p.name for p in quarantine_dir_for(settings).iterdir()] == []
    assert quarantine_audits() == {}
    monkeypatch.undo()
    retry = recover(settings)  # the next start-up
    assert [o for o, _ in retry.quarantined] == [original.name]
    assert_quarantined_once(storage, original, sha)
    again = recover(settings)
    assert not again.quarantined and not again.moves_finished and again.audits_added == 0


@pytest.mark.parametrize(("file_flushed", "destination", "source", "expected"), [
    (True, "succeeded", "succeeded", ("succeeded", "succeeded", "confirmed_by_flushes")),
    (False, "succeeded", "succeeded", ("failed", "succeeded", "unconfirmed")),
    (True, "failed", "not_attempted", ("succeeded", "failed", "unconfirmed")),
    (True, "succeeded", "failed", ("succeeded", "failed", "unconfirmed")),
    (True, "not_performed", "not_performed", ("succeeded", "not_performed", "unconfirmed")),
    (False, "not_performed", "not_performed", ("failed", "not_performed", "unconfirmed")),
])
def test_durability_is_stated_per_platform_and_never_overclaimed(
    file_flushed: bool, destination: str, source: str, expected: tuple[str, str, str]
) -> None:
    outcome = flush_outcome(file_flushed, destination, source)
    assert (outcome["file_flush"], outcome["directory_flush"],
            outcome["move_durability"]) == expected
    assert outcome["destination_directory_flush"] == destination
    assert outcome["source_directory_flush"] == source


def failing_folder_flush(monkeypatch: pytest.MonkeyPatch, which: str) -> None:
    """Make one folder flush fail, but only once the file has been linked into
    quarantine (earlier flushes, such as the record's, still work)."""
    real = fileops.fsync_folder
    quarantine = quarantine_dir_for(config.get_settings())

    def flush(folder: Path) -> None:
        linked = any(QUARANTINED.fullmatch(p.name) for p in quarantine.iterdir())
        target = quarantine if which == "destination" else quarantine.parent
        if linked and Path(folder) == target:
            raise OSError(5, f"simulated: flushing the {which} folder failed")
        real(folder)

    monkeypatch.setattr(fileops, "fsync_folder", flush)


@posix
def test_a_destination_folder_flush_failure_is_recorded_and_keeps_the_original_name(
    storage: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = config.get_settings()
    original, sha = published_leftover(storage)
    failing_folder_flush(monkeypatch, "destination")
    report = recover(settings)
    assert [o for o, _ in report.quarantined] == [original.name]  # observed, not unmoved
    assert original.name not in report.ignored
    (moved,) = [p for p in quarantine_dir_for(settings).iterdir()
                if QUARANTINED.fullmatch(p.name)]
    assert os.path.samefile(original, moved)  # the original name was kept: never lost
    entry = quarantine_audits()[moved.name]
    assert entry["move_observed"] is True and entry["original_name_kept"] is True
    assert entry["destination_directory_flush"] == "failed"
    assert entry["source_directory_flush"] == "not_attempted"
    assert entry["directory_flush"] == "failed" and entry["move_durability"] == "unconfirmed"
    monkeypatch.undo()
    later = recover(settings)  # the next start-up removes only the extra name
    assert later.moves_finished and not later.quarantined and later.audits_added == 0
    assert_quarantined_once(storage, original, sha)
    assert quarantine_audits()[moved.name]["move_durability"] == "unconfirmed"  # as observed
    again = recover(settings)
    assert not again.moves_finished and not again.quarantined and again.audits_added == 0


@posix
def test_a_source_folder_flush_failure_is_recorded_as_an_unconfirmed_move(
    storage: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = config.get_settings()
    original, sha = published_leftover(storage)
    failing_folder_flush(monkeypatch, "source")
    # The runs folder cannot be flushed at all here, so start-up stops at recovery's own
    # final flush of that folder (existing fail-safe behaviour) -- but only after the
    # move has been recorded and audited as it happened.
    with pytest.raises(OSError, match="source folder"):
        recover(settings)
    assert not original.exists()  # the move completed; only its flush failed
    (moved,) = [p for p in quarantine_dir_for(settings).iterdir()
                if QUARANTINED.fullmatch(p.name)]
    entry = quarantine_audits()[moved.name]
    assert entry["move_observed"] is True and entry["original_name_kept"] is False
    assert entry["destination_directory_flush"] == "succeeded"
    assert entry["source_directory_flush"] == "failed"
    assert entry["directory_flush"] == "failed" and entry["move_durability"] == "unconfirmed"
    monkeypatch.undo()
    for _ in range(2):  # repeated start-ups: no duplicate entry, nothing lost
        later = recover(settings)
        assert not later.quarantined and later.audits_added == 0 and not later.deleted
        assert_quarantined_once(storage, original, sha)


@posix
def test_a_second_name_is_kept_when_the_quarantine_folder_cannot_be_flushed(
    storage: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = config.get_settings()
    original, sha = published_leftover(storage)
    name = f"run-{ids('3')[0]}.20260101T000000Z.0123abcd.db.quarantined"
    os.link(original, quarantine_dir_for(settings) / name)
    real = fileops.fsync_folder

    def flush(folder: Path) -> None:
        if Path(folder) == quarantine_dir_for(settings):
            raise OSError(5, "simulated")
        real(folder)

    monkeypatch.setattr(fileops, "fsync_folder", flush)
    report = recover(settings)  # does not stop start-up
    assert not report.moves_finished and original.exists()  # both names kept
    monkeypatch.undo()
    assert recover(settings).moves_finished == [name] and not original.exists()


def test_a_flush_failure_after_the_move_still_records_and_audits_it(
    storage: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Seen on Windows: the rename succeeded, then the flush failed. The move is real, so
    it is recorded and audited, not reported as 'left in place'."""
    import errno

    original, sha = published_leftover(storage)

    def fail(self: Any) -> None:
        raise OSError(errno.EIO, "simulated: flush failed")

    monkeypatch.setattr(fileops.Guard, "flush", fail)
    report = recover(config.get_settings())
    monkeypatch.undo()
    assert [o for o, _ in report.quarantined] == [original.name] and not report.ignored
    name = assert_quarantined_once(storage, original, sha)
    entry = quarantine_audits()[name]
    assert entry["move_observed"] is True and entry["file_flush"] == "failed"
    assert entry["move_durability"] == "unconfirmed"  # never described as durable
    (row,) = quarantine_listing(config.get_settings())
    assert row["file_flush"] == "failed" and row["move_durability"] == "unconfirmed"
    assert "durability is not confirmed" in caplog.text


def test_an_audit_failure_keeps_the_move_and_is_recorded_exactly_later(
    storage: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sqlalchemy.exc import OperationalError

    from threat_api.storage import recovery

    settings = config.get_settings()
    original, sha = published_leftover(storage)

    def no_database(*args: Any, **kwargs: Any) -> None:
        raise OperationalError("INSERT INTO audit_log", {}, Exception("database is locked"))

    monkeypatch.setattr(recovery, "_audit", no_database)
    first = recover(settings)  # the move succeeds; its audit write fails
    assert [o for o, _ in first.quarantined] == [original.name]
    assert first.audit_failures == 1 and first.audits_added == 0
    folder = quarantine_dir_for(settings)
    (name,) = [p.name for p in folder.iterdir() if QUARANTINED.fullmatch(p.name)]
    assert quarantine_audits() == {}
    for _ in range(2):  # repeated start-ups while the database still refuses
        again = recover(settings)
        assert again.audit_failures == 1 and again.audits_added == 0
        assert sorted(p.name for p in folder.iterdir()) == [name, f"{name}.json"]
        assert hashlib.sha256((folder / name).read_bytes()).hexdigest() == sha
    monkeypatch.undo()
    fixed = recover(settings)
    assert fixed.audits_added == 1 and fixed.audit_failures == 0
    assert assert_quarantined_once(storage, original, sha) == name
    entry = quarantine_audits()[name]
    assert entry["recorded_by"] == "recovery" and entry["metadata"] == "metadata_found"
    assert entry["rebuilt_from_record"] is True and entry["record_authenticated"] is False
    assert entry["content_matches_record"] is True
    assert entry["sha256_now"] == sha
    assert recover(settings).audits_added == 0  # recorded once only
    assert len(quarantine_audits()) == 1


class Crash(BaseException):
    """Stands in for the process dying at that point (no clean-up code runs)."""


STAGES = ["after_record_written", pytest.param("after_link", marks=posix),
          "after_rename", "after_record_filed"]


@pytest.mark.parametrize("stage", STAGES)
def test_an_interrupted_quarantine_move_is_finished_once(
    storage: Path, monkeypatch: pytest.MonkeyPatch, stage: str
) -> None:
    from threat_api.storage import recovery

    settings = config.get_settings()
    original, sha = published_leftover(storage)
    quarantine = quarantine_dir_for(settings)
    real_move = fileops.Guard.move_noreplace

    def move(self: Any, target: Path) -> Any:
        if Path(target).parent == quarantine and Path(target).name.endswith(".quarantined"):
            if stage == "after_record_written":
                raise Crash()
            if stage == "after_link":  # POSIX: both names now refer to the file
                os.link(self.path, target)
                fileops.fsync_folder(quarantine)
                raise Crash()
        return real_move(self, target)

    def crash(*args: Any, **kwargs: Any) -> None:
        raise Crash()

    monkeypatch.setattr(fileops.Guard, "move_noreplace", move)
    if stage == "after_rename":
        monkeypatch.setattr(recovery, "_file_record", crash)
    if stage == "after_record_filed":
        monkeypatch.setattr(recovery, "_audit_move", crash)
    with pytest.raises(Crash):
        recover(settings)
    left = sorted(p.name for p in storage.iterdir())
    print(stage, "after the crash:", left, sorted(p.name for p in quarantine.iterdir()))
    if stage == "after_link":
        (twin,) = [p for p in quarantine.iterdir() if QUARANTINED.fullmatch(p.name)]
        assert os.stat(twin).st_nlink == 2 and os.path.samefile(twin, original)
    monkeypatch.undo()
    recover(settings)
    assert_quarantined_once(storage, original, sha)
    again = recover(settings)
    assert not again.quarantined and not again.moves_finished and not again.deleted
    assert again.audits_added == 0
    assert_quarantined_once(storage, original, sha)


@posix
def test_a_second_name_without_any_record_is_removed_and_the_file_kept(storage: Path) -> None:
    """A quarantined file that still has its original name, with no record anywhere: the
    original name is removed, the data stays in quarantine, the audit invents nothing."""
    settings = config.get_settings()
    original, sha = published_leftover(storage)
    name = f"run-{ids('3')[0]}.20260101T000000Z.0123abcd.db.quarantined"
    os.link(original, quarantine_dir_for(settings) / name)
    report = recover(settings)
    assert report.moves_finished == [name] and not report.quarantined
    assert sorted(p.name for p in storage.iterdir()) == ["quarantine"]
    moved = quarantine_dir_for(settings) / name
    assert hashlib.sha256(moved.read_bytes()).hexdigest() == sha and moved.stat().st_nlink == 1
    entry = quarantine_audits()[name]
    assert entry["metadata"] == "metadata_missing" and entry["reason"] is None
    assert entry["rebuilt_from_record"] is False and entry["sha256_now"] == sha
    assert recover(settings).moves_finished == []


def test_a_record_never_removes_a_different_file_under_the_original_name(
    storage: Path,
) -> None:
    """A left-over move record whose quarantined file exists, while a different file now
    has the original name: that file is not removed; it is quarantined on its own."""
    from threat_api.storage import recovery

    settings = config.get_settings()
    original, sha = published_leftover(storage, b"the file that was moved")
    name = f"run-{ids('3')[0]}.20260101T000000Z.0123abcd.db.quarantined"
    moved = quarantine_dir_for(settings) / name
    os.replace(original, moved)
    recovery._write_record(storage / f"{name}.intent", {
        "original": original.name, "quarantine_name": name, "size": moved.stat().st_size,
        "sha256": sha, "reason": "completion_not_recorded"})
    original.write_bytes(b"a different file under the same name")
    newer = hashlib.sha256(original.read_bytes()).hexdigest()
    report = recover(settings)
    assert report.moves_finished == [name]
    assert hashlib.sha256(moved.read_bytes()).hexdigest() == sha
    files = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
             for p in quarantine_dir_for(settings).iterdir() if QUARANTINED.fullmatch(p.name)}
    assert sorted(files.values()) == sorted([sha, newer])  # both kept, nothing deleted
    assert sorted(p.name for p in storage.iterdir()) == ["quarantine"]


def test_a_name_taken_during_the_move_voids_its_record_and_overwrites_nothing(
    storage: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Another file takes the chosen quarantine name between the check and the rename:
    nothing is replaced, the void record is removed, a new name is used."""
    settings = config.get_settings()
    original, sha = published_leftover(storage)
    quarantine = quarantine_dir_for(settings)
    real = fileops.Guard.move_noreplace
    raced: list[Path] = []

    def race(self: Any, target: Path) -> Any:
        target = Path(target)
        if target.parent == quarantine and not raced:
            target.write_bytes(b"someone else's file")
            raced.append(target)
        return real(self, target)

    monkeypatch.setattr(fileops.Guard, "move_noreplace", race)
    recover(settings)
    monkeypatch.undo()
    (blocker,) = raced
    assert blocker.read_bytes() == b"someone else's file"  # never replaced
    assert not (quarantine / f"{blocker.name}.json").exists()  # no record claims it
    assert not [p for p in storage.iterdir() if p.name.endswith(".intent")]
    files = [p for p in quarantine.iterdir() if QUARANTINED.fullmatch(p.name)
             and p != blocker]
    assert len(files) == 1 and hashlib.sha256(files[0].read_bytes()).hexdigest() == sha
    record = json.loads((quarantine / f"{files[0].name}.json").read_text())
    assert record["quarantine_name"] == files[0].name and record["sha256"] == sha


def test_a_stray_record_never_claims_a_quarantined_file(
    storage: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A record file already exists for the first chosen name, with no file: that name is
    skipped, the stray record is left untouched and never attached to this file."""
    import datetime as real_datetime

    from threat_api.storage import recovery

    settings = config.get_settings()
    original, sha = published_leftover(storage)
    (run_id,) = ids("3")
    stray = quarantine_dir_for(settings) / (
        f"run-{run_id}.20260101T000000Z.aaaaaaaa.db.quarantined.json")
    forged = b'{"original": "forged", "reason": "forged"}'
    stray.write_bytes(forged)
    tokens = iter(["aaaaaaaa", "bbbbbbbb"])
    monkeypatch.setattr(recovery.secrets, "token_hex", lambda n: next(tokens))
    monkeypatch.setattr(recovery, "datetime", type("D", (), {"now": staticmethod(
        lambda tz: real_datetime.datetime(2026, 1, 1, tzinfo=tz))}))
    recover(settings)
    monkeypatch.undo()
    assert stray.read_bytes() == forged  # untouched
    name = f"run-{run_id}.20260101T000000Z.bbbbbbbb.db.quarantined"
    folder = quarantine_dir_for(settings)
    assert sorted(p.name for p in folder.iterdir()) == sorted([stray.name, name, f"{name}.json"])
    record = json.loads((folder / f"{name}.json").read_text())
    assert record["original"] == original.name and record["sha256"] == sha
    assert sorted(p.name for p in storage.iterdir()) == ["quarantine"]


# --- malformed and unreadable move records ---------------------------------------------


def quarantined_with_record(storage: Path, record_bytes: bytes | None) -> tuple[Path, str]:
    """A quarantined file (no audit entry yet) with the given bytes as its record file."""
    folder = quarantine_dir_for(config.get_settings())
    name = f"run-{ids('3')[0]}.20260101T000000Z.0123abcd.db.quarantined"
    data = os.urandom(3 * 4096)
    (folder / name).write_bytes(data)
    if record_bytes is not None:
        (folder / f"{name}.json").write_bytes(record_bytes)
    return folder / name, hashlib.sha256(data).hexdigest()


def assert_nothing_guessed(name: str, status: str, sha: str, source: str) -> dict[str, Any]:
    entry = quarantine_audits()[name]
    assert {k: entry[k] for k in ("original", "size", "sha256", "reason")} == dict.fromkeys(
        ("original", "size", "sha256", "reason"))  # nothing invented
    assert entry["metadata"] == status and entry["rebuilt_from_record"] is False
    assert entry["record_authenticated"] is False
    assert entry["metadata_source"] == source and entry["metadata_problem"]
    assert entry["sha256_now"] == sha and entry["size_now"] == 3 * 4096  # observed only
    return entry


def valid_record(name: str) -> dict[str, Any]:
    return {"original": f"run-{ids('3')[0]}.db", "quarantine_name": name, "size": 12288,
            "sha256": "0" * 64, "reason": "orphan"}


MALFORMED = {
    "not_json": lambda n: b"{this is not json",
    "not_utf8": lambda n: b'{"original": "\xff\xfe"}',
    "not_an_object": lambda n: b"[1, 2, 3]",
    "empty": lambda n: b"",
    "missing_field": lambda n: json.dumps({k: v for k, v in valid_record(n).items()
                                           if k != "reason"}).encode(),
    "unexpected_field": lambda n: json.dumps({**valid_record(n), "extra": 1}).encode(),
    "other_file": lambda n: json.dumps({**valid_record(n),
                                        "quarantine_name": "x.db.quarantined"}).encode(),
    "bad_original": lambda n: json.dumps({**valid_record(n), "original": "../x"}).encode(),
    "size_is_text": lambda n: json.dumps({**valid_record(n), "size": "12288"}).encode(),
    "size_is_bool": lambda n: json.dumps({**valid_record(n), "size": True}).encode(),
    "negative_size": lambda n: json.dumps({**valid_record(n), "size": -1}).encode(),
    "bad_sha256": lambda n: json.dumps({**valid_record(n), "sha256": "abc"}).encode(),
    "bad_reason": lambda n: json.dumps({**valid_record(n), "reason": "Guess!"}).encode(),
    # a valid record, then more bytes: only the first 4,097 bytes would parse as valid
    "too_large": lambda n: json.dumps(valid_record(n)).encode().ljust(4097) + b"trailing",
}


@pytest.mark.parametrize("kind", list(MALFORMED))
def test_a_malformed_record_is_reported_as_malformed_and_never_trusted(
    storage: Path, kind: str
) -> None:
    settings = config.get_settings()
    name = f"run-{ids('3')[0]}.20260101T000000Z.0123abcd.db.quarantined"
    content = MALFORMED[kind](name)
    moved, sha = quarantined_with_record(storage, content)
    record_file = moved.parent / f"{moved.name}.json"
    report = recover(settings)
    assert report.bad_records == [(moved.name, "metadata_malformed")]
    assert report.audits_added == 1
    assert_nothing_guessed(moved.name, "metadata_malformed", sha,
                           f"quarantine/{moved.name}.json")
    assert hashlib.sha256(moved.read_bytes()).hexdigest() == sha  # data untouched
    assert record_file.read_bytes() == content  # the bad record is left exactly as found
    for _ in range(2):  # repeated recovery: no second entry, nothing moved or removed
        again = recover(settings)
        assert again.audits_added == 0 and not again.deleted and not again.quarantined
        assert sorted(p.name for p in moved.parent.iterdir()) == [moved.name, record_file.name]
    assert len(quarantine_audits()) == 1
    (row,) = quarantine_listing(settings)
    assert row["metadata"] == "metadata_malformed" and row["matches_record"] is None
    assert row["original"] is None and row["reason"] is None


def test_a_record_that_is_not_a_regular_file_is_reported_as_unreadable(storage: Path) -> None:
    settings = config.get_settings()
    moved, sha = quarantined_with_record(storage, None)
    (moved.parent / f"{moved.name}.json").mkdir()  # a folder where the record should be
    report = recover(settings)
    assert report.bad_records == [(moved.name, "metadata_unreadable")]
    entry = assert_nothing_guessed(moved.name, "metadata_unreadable", sha,
                                   f"quarantine/{moved.name}.json")
    assert entry["metadata_problem"] == "not a regular file"
    assert (moved.parent / f"{moved.name}.json").is_dir()  # left alone
    assert recover(settings).audits_added == 0 and len(quarantine_audits()) == 1


@posix
def test_a_record_that_is_a_symbolic_link_is_never_followed(storage: Path) -> None:
    settings = config.get_settings()
    name = f"run-{ids('3')[0]}.20260101T000000Z.0123abcd.db.quarantined"
    moved, sha = quarantined_with_record(storage, None)
    elsewhere = storage.parent / "forged.json"
    elsewhere.write_text(json.dumps(valid_record(name)))
    (moved.parent / f"{moved.name}.json").symlink_to(elsewhere)
    recover(settings)
    assert_nothing_guessed(moved.name, "metadata_unreadable", sha,
                           f"quarantine/{moved.name}.json")


def test_a_record_that_cannot_be_read_is_reported_as_unreadable(
    storage: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import builtins
    import errno

    from threat_api.storage import recovery

    settings = config.get_settings()
    name = f"run-{ids('3')[0]}.20260101T000000Z.0123abcd.db.quarantined"
    moved, sha = quarantined_with_record(storage, json.dumps(valid_record(name)).encode())

    def refuse(path: Any, *args: Any, **kwargs: Any) -> Any:
        if str(path).endswith(".json"):
            raise OSError(errno.EIO, "simulated: input/output error")
        return builtins.open(path, *args, **kwargs)

    monkeypatch.setattr(recovery, "open", refuse, raising=False)
    report = recover(settings)
    assert report.bad_records == [(moved.name, "metadata_unreadable")]
    entry = assert_nothing_guessed(moved.name, "metadata_unreadable", sha,
                                   f"quarantine/{moved.name}.json")
    assert entry["metadata_problem"] == "cannot be read"
    assert recover(settings).audits_added == 0
    monkeypatch.undo()  # readable again: the first entry stands, no duplicate is added
    assert recover(settings).audits_added == 0 and len(quarantine_audits()) == 1
    assert hashlib.sha256(moved.read_bytes()).hexdigest() == sha


def test_a_malformed_pending_record_is_left_and_never_acted_on(storage: Path) -> None:
    """A move record still in runs/ that is malformed: not deleted, not used to move or
    remove anything. The original file is quarantined normally under a new name."""
    settings = config.get_settings()
    original, sha = published_leftover(storage)
    name = f"run-{ids('3')[0]}.20260101T000000Z.0123abcd.db.quarantined"
    pending = storage / f"{name}.intent"
    pending.write_bytes(b'{"original": "run-')  # truncated
    report = recover(settings)
    assert (pending.name, "metadata_malformed") in report.bad_records
    assert pending.read_bytes() == b'{"original": "run-'  # left exactly as found
    files = [p for p in quarantine_dir_for(settings).iterdir()
             if QUARANTINED.fullmatch(p.name)]
    assert len(files) == 1 and files[0].name != name
    assert hashlib.sha256(files[0].read_bytes()).hexdigest() == sha
    assert quarantine_audits()[files[0].name]["reason"] == "completion_not_recorded"
    again = recover(settings)
    assert not again.quarantined and again.audits_added == 0 and pending.exists()
    assert len(quarantine_audits()) == 1


def test_a_pending_record_that_could_not_be_filed_still_rebuilds_the_entry(
    storage: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sqlalchemy.exc import OperationalError

    from threat_api.storage import recovery

    settings = config.get_settings()
    original, sha = published_leftover(storage)

    def cannot_file(*args: Any, **kwargs: Any) -> None:
        raise OSError("simulated: the record cannot be moved")

    def no_database(*args: Any, **kwargs: Any) -> None:
        raise OperationalError("INSERT INTO audit_log", {}, Exception("database is locked"))

    monkeypatch.setattr(recovery, "_file_record", cannot_file)
    monkeypatch.setattr(recovery, "_audit", no_database)
    recover(settings)  # moved; record stuck in runs/; audit refused
    monkeypatch.setattr(recovery, "_audit", _real_audit)  # the database works again
    recover(settings)
    (name,) = [p.name for p in quarantine_dir_for(settings).iterdir()
               if QUARANTINED.fullmatch(p.name)]
    entry = quarantine_audits()[name]
    assert entry["metadata"] == "metadata_found"
    assert entry["metadata_source"] == f"runs/{name}.intent"
    assert entry["original"] == original.name and entry["sha256"] == sha
    assert entry["reason"] == "completion_not_recorded"
    monkeypatch.undo()
    recover(settings)  # now the record is filed next to the file; no second entry
    assert (quarantine_dir_for(settings) / f"{name}.json").is_file()
    assert len(quarantine_audits()) == 1


# --- record authenticity: records are checked, not authenticated -------------------------


def test_a_forged_but_structurally_valid_record_is_used_only_as_unauthenticated(
    storage: Path,
) -> None:
    """Recovery cannot tell a forged record from a genuine one when it is well formed and
    matches the file's size and SHA-256. It uses it, and labels it as unauthenticated."""
    settings = config.get_settings()
    moved, sha = quarantined_with_record(storage, None)
    forged = {"original": f"run-{ids('5')[0]}.db",  # an invented name and reason
              "quarantine_name": moved.name, "size": moved.stat().st_size,
              "sha256": sha, "reason": "orphan"}
    record_file = moved.parent / f"{moved.name}.json"
    record_file.write_text(json.dumps(forged))
    content = record_file.read_bytes()
    assert recover(settings).audits_added == 1
    entry = quarantine_audits()[moved.name]
    assert {k: entry[k] for k in forged} == forged  # indistinguishable: accepted as given
    assert entry["recorded_by"] == "recovery" and entry["rebuilt_from_record"] is True
    assert entry["record_authenticated"] is False  # and never presented as authentic
    assert entry["file_flush"] == "unknown" and entry["directory_flush"] == "unknown"
    assert entry["move_durability"] == "unconfirmed"  # that move was never observed
    assert entry["metadata"] == "metadata_found" and entry["content_matches_record"] is True
    (row,) = quarantine_listing(settings)
    assert row["values_from"] == "audit_rebuilt_from_record"
    assert row["record_authenticated"] is False
    assert record_file.read_bytes() == content  # nothing rewritten or removed
    assert hashlib.sha256(moved.read_bytes()).hexdigest() == sha
    assert recover(settings).audits_added == 0 and len(quarantine_audits()) == 1


def test_a_record_altered_after_its_move_was_audited_never_replaces_the_audit(
    storage: Path,
) -> None:
    """The entry written at the move holds the values the application observed; a record
    file changed later (still well formed, same hash) does not override it."""
    settings = config.get_settings()
    original, sha = published_leftover(storage)
    recover(settings)
    name = assert_quarantined_once(storage, original, sha)
    record_file = quarantine_dir_for(settings) / f"{name}.json"
    altered = {**json.loads(record_file.read_text()), "original": f"run-{ids('5')[0]}.db",
               "reason": "orphan"}
    record_file.write_text(json.dumps(altered))
    again = recover(settings)
    assert again.audits_added == 0 and not again.quarantined and not again.deleted
    entry = quarantine_audits()[name]
    assert entry["recorded_by"] == "move"
    assert entry["original"] == original.name and entry["reason"] == "completion_not_recorded"
    (row,) = quarantine_listing(settings)
    assert row["values_from"] == "audit_at_move"
    assert row["original"] == original.name and row["reason"] == "completion_not_recorded"
    assert json.loads(record_file.read_text()) == altered  # left as found


def test_a_forged_pending_record_cannot_move_or_delete_any_data(storage: Path) -> None:
    """Forged but valid records in runs/ naming a served file: one whose quarantine file
    does not exist, one whose quarantine file does. Neither moves or removes data."""
    settings = config.get_settings()
    (served_id,) = ids("1")
    add_run(served_id, "completed", f"run-{served_id}.db")
    served = storage / f"run-{served_id}.db"
    served.write_bytes(b"served results")
    served_sha = hashlib.sha256(b"served results").hexdigest()
    folder = quarantine_dir_for(settings)
    absent = f"run-{served_id}.20260101T000000Z.0000000a.db.quarantined"
    present = f"run-{served_id}.20260101T000000Z.0000000b.db.quarantined"
    (folder / present).write_bytes(b"an unrelated quarantined file")
    for name in (absent, present):
        (storage / f"{name}.intent").write_text(json.dumps({
            "original": served.name, "quarantine_name": name, "size": 14,
            "sha256": served_sha, "reason": "orphan"}))
    report = recover(settings)
    assert report.kept == [served.name]
    assert served.read_bytes() == b"served results" and served.stat().st_nlink == 1
    assert (folder / present).read_bytes() == b"an unrelated quarantined file"
    assert not (folder / absent).exists() and not report.quarantined
    # The forged record for the existing file is filed beside it; its values do not
    # match that file, and its audit entry says the record is unauthenticated.
    entry = quarantine_audits()[present]
    assert entry["record_authenticated"] is False and entry["content_matches_record"] is False
    again = recover(settings)
    assert again.kept == [served.name] and again.audits_added == 0
    assert served.read_bytes() == b"served results"


@posix
def test_a_served_file_is_never_treated_as_a_second_name(storage: Path) -> None:
    """A hard link from quarantine to a completed run's file (outside interference) does
    not make recovery remove the served name."""
    settings = config.get_settings()
    (run_id,) = ids("1")
    add_run(run_id, "completed", f"run-{run_id}.db")
    served = storage / f"run-{run_id}.db"
    served.write_bytes(b"good")
    other = quarantine_dir_for(settings) / f"run-{run_id}.20260101T000000Z.0123abcd.db.quarantined"
    os.link(served, other)
    report = recover(settings)
    assert report.kept == [served.name] and served.read_bytes() == b"good"
    assert not report.moves_finished


def test_a_quarantined_file_without_record_or_audit_is_recorded_without_guessing(
    storage: Path,
) -> None:
    settings = config.get_settings()
    name = f"run-{ids('8')[0]}.20260101T000000Z.0123abcd.db.quarantined"
    (quarantine_dir_for(settings) / name).write_bytes(b"moved, then crashed")
    assert recover(settings).audits_added == 1
    assert recover(settings).audits_added == 0
    entry = quarantine_audits()[name]
    assert entry["original"] is None and entry["reason"] is None  # nothing invented
    assert entry["size"] is None and entry["sha256"] is None
    assert entry["metadata"] == "metadata_missing" and entry["recorded_by"] == "recovery"
    assert entry["rebuilt_from_record"] is False and entry["record_authenticated"] is False
    assert entry["sha256_now"] == hashlib.sha256(b"moved, then crashed").hexdigest()
    listing = quarantine_listing(settings)
    assert [e["name"] for e in listing] == [name]
    assert listing[0]["matches_record"] is None and listing[0]["metadata"] == "metadata_missing"


def test_recovery_that_cannot_commit_stops_start_up(
    storage: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from contextlib import contextmanager

    from threat_api.storage import recovery

    (active,) = ids("9")
    add_run(active, "running")

    @contextmanager
    def broken(*args: Any, **kwargs: Any) -> Iterator[Any]:
        raise accounting.InsufficientStorageDuringRun()
        yield  # pragma: no cover

    monkeypatch.setattr(accounting, "limited_transaction", broken)
    with pytest.raises(recovery.RecoveryIncomplete):
        recover(config.get_settings())


def test_recovery_records_an_unavailable_reservation(
    storage: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (active,) = ids("9")
    add_run(active, "running")

    def no_space(*args: Any, **kwargs: Any) -> None:
        raise fileops.AllocationUnverified("simulated")

    monkeypatch.setattr(fileops.Placeholder, "__init__", no_space)
    recover(config.get_settings())
    engine = fixture_engine()
    with Session(engine) as session:
        entry = session.scalars(select(AuditLog).where(AuditLog.action == "detection.run")).one()
    assert entry.details == {"reason": "interrupted", "reservation": "unavailable"}


# --- process lock and CLI ------------------------------------------------------------------


def test_the_lock_is_exclusive_and_released(migrated_db: Path) -> None:
    path = lock_path_for(config.get_settings())
    with ProcessLock(path, "test"):
        with pytest.raises(LockHeld):
            ProcessLock(path, "second").acquire()
    with ProcessLock(path, "again"):
        pass


@posix
def test_a_killed_holder_releases_the_lock(migrated_db: Path) -> None:
    import subprocess

    path = lock_path_for(config.get_settings())
    script = ("import sys, time; sys.path.insert(0, sys.argv[2]);"
              "from threat_api.core.process_lock import ProcessLock;"
              "ProcessLock(__import__('pathlib').Path(sys.argv[1]), 'child').acquire();"
              "print('held', flush=True); time.sleep(60)")
    child = subprocess.Popen([sys.executable, "-c", script, str(path),
                              str(Path(__file__).parents[1])], stdout=subprocess.PIPE)
    assert child.stdout is not None and child.stdout.readline().strip() == b"held"
    with pytest.raises(LockHeld):
        ProcessLock(path, "test").acquire()
    child.kill()
    child.wait()
    child.stdout.close()
    with ProcessLock(path, "after"):
        pass


def test_every_cli_command_is_classified() -> None:
    import argparse

    parser_commands: set[str] = set()
    original = argparse.ArgumentParser.parse_args

    def capture(self: Any, args: Any = None, namespace: Any = None) -> Any:
        for action in self._actions:
            if isinstance(action, argparse._SubParsersAction):
                parser_commands.update(action.choices)
        raise SystemExit(0)

    argparse.ArgumentParser.parse_args = capture  # type: ignore[method-assign]
    try:
        with pytest.raises(SystemExit):
            cli.main(["db-status"])
    finally:
        argparse.ArgumentParser.parse_args = original  # type: ignore[method-assign]
    assert parser_commands == set(cli.COMMAND_LOCKS)


@pytest.mark.parametrize("command", [["init-db"], ["db-status"], ["quarantine", "list"],
                                     ["create-admin", "--username", "boss"],
                                     ["create-user", "--username", "ana", "--role", "analyst"],
                                     ["set-role", "--username", "boss", "--role", "viewer"],
                                     ["deactivate-user", "--username", "boss"],
                                     ["activate-user", "--username", "boss"],
                                     ["reset-password", "--username", "boss"], ["list-users"]])
def test_locked_cli_commands_refuse_while_the_lock_is_held(
    migrated_db: Path, command: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    with ProcessLock(lock_path_for(config.get_settings()), "server"):
        assert cli.main(command) == 3
    assert "Refused" in capsys.readouterr().out


def test_locked_cli_commands_work_when_nothing_holds_the_lock(migrated_db: Path) -> None:
    assert cli.main(["db-status"]) == 0
    assert cli.main(["quarantine", "list"]) == 0


# --- Argon2 concurrency ----------------------------------------------------------------------


def test_at_most_two_password_hashes_run_at_once(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(security, "HASH_WAIT_SECONDS", 0.3)
    assert security.MAX_CONCURRENT_HASHES == 2  # the real, module-level semaphore is used
    active = {"now": 0, "most": 0}
    lock = threading.Lock()
    real = security._password_hash.hash

    def slow(password: str) -> str:
        with lock:
            active["now"] += 1
            active["most"] = max(active["most"], active["now"])
        time.sleep(0.6)
        with lock:
            active["now"] -= 1
        return real(password)

    monkeypatch.setattr(security._password_hash, "hash", slow)
    outcomes: list[str] = []

    def attempt() -> None:
        try:
            security.hash_password("Correct-Horse-Battery-42")
            outcomes.append("ok")
        except security.ServerBusy:
            outcomes.append("busy")

    threads = [threading.Thread(target=attempt) for _ in range(3)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert active["most"] == 2
    assert sorted(outcomes) == ["busy", "ok", "ok"]  # the third waited 0.3 s, then 503
