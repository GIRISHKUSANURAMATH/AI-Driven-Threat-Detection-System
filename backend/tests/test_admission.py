"""Stage B6 (D5, D12, D15, D16, D20): admitted main-database transactions.

Linux and Windows run these alike; none needs a small disk (disk-full cases are
injected; a real full-volume test is a separate, optional Windows procedure).
"""

from __future__ import annotations

import os
import sqlite3
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from conftest import fixture_engine
from sqlalchemy import select, text

from threat_api import config
from threat_api.db.models import AuditLog, User
from threat_api.storage import admission
from threat_api.storage import reserve as rsv
from threat_api.storage import state as st
from threat_api.storage.inventory import OPS, ops_for

AUDIT = (rsv.Op("insert", "audit_logs"),)


def url() -> str:
    return config.get_settings().database_url


def database() -> Path:
    return Path(url().removeprefix("sqlite:///"))


def stored() -> st.StorageState:
    value = admission.read_state(database())
    assert value is not None
    return value


def audit_count() -> int:
    c = sqlite3.connect(database())
    try:
        return int(c.execute("SELECT count(*) FROM audit_logs").fetchone()[0])
    finally:
        c.close()


def write_audit(class_name: str = "audit_only", **kwargs: Any) -> admission.Admission:
    with admission.admitted_transaction(url(), class_name, ops=kwargs.pop("ops", AUDIT),
                                        **kwargs) as (session, info):
        session.add(AuditLog(action="test.write", outcome="success"))
    return info


# --- the bound ------------------------------------------------------------------------


def test_follow_up_reserves_match_the_derivation() -> None:
    assert rsv.FOLLOW_UP_BLOCK == 106_960 and rsv.FOLLOW_UP_CLEAR == 41_040


def test_reserve_formula() -> None:
    # F = N + 2O + S*d + 2 + P; R = N*4096 + F*4120 + 32 + ceil(F/4062)*32768
    assert rsv.frames(pages=64, overflow=3, units=6000, d=19, full_sync=True) == \
        64 + 6 + 6000 * 19 + 2 + 16
    f = 64 + 6 + 6000 * 19 + 2 + 16
    assert rsv.reserve_bytes(64, f) == 64 * 4096 + f * 4120 + 32 + -(-f // 4062) * 32768
    assert rsv.depth(1) == 1 and rsv.depth(2) == 2 and rsv.depth(2**18) == 19


def test_operation_units_follow_the_live_schema(migrated_db: Path) -> None:
    c = sqlite3.connect(migrated_db)
    try:
        btrees = {t: rsv.btree_count(c, t) for t in
                  ("audit_logs", "users", "refresh_tokens", "detection_runs", "alerts",
                   "alert_events")}
        assert btrees == {"audit_logs": 4, "users": 2, "refresh_tokens": 4,
                          "detection_runs": 8, "alerts": 3, "alert_events": 2}
        units = {name: rsv.operation_units(c, ops) for name, ops in OPS.items()}
    finally:
        c.close()
    # Hand-derived (B6 review): audit-only 20, workflow 65 (alert update 35 + event 10 +
    # audit 20), refresh with the self-referencing key counted as a full rewrite.
    assert units["audit_only"] == 20
    assert units["workflow"] == 35 + 10 + 20
    assert units["T3"] == (5 + 15 * 7) + 20 + 400 * 15
    assert units["T1"] == 5 * 8 + 20 and units["T2"] == 5 + 15 * 7
    assert set(OPS) == {c.name for c in st.CLASSES if not c.global_scope}


def test_inventory_constants_match_the_services() -> None:
    from threat_api.services import alerts, auth
    from threat_api.storage import inventory

    assert inventory.MAX_ACTIVE_SESSIONS == auth.MAX_ACTIVE_SESSIONS
    assert inventory.MAX_ALERTS_PER_RUN == alerts.MAX_ALERTS


@pytest.mark.parametrize("size", [0, 1, 100, 4000, 4061, 4062, 4100, 8000, 12_345, 100_000])
def test_overflow_estimate_is_exact(tmp_path: Path, size: int) -> None:
    """Exact record format: an empty table's one row needs exactly the estimated number
    of overflow pages (page_count - 2: page 1 and the table's root)."""
    path = tmp_path / f"o{size}.db"
    c = sqlite3.connect(path, isolation_level=None)
    try:
        c.execute("PRAGMA page_size=4096")
        c.execute("CREATE TABLE t(a, b, c)")
        values = (size, "x" * size, None)
        c.execute("INSERT INTO t VALUES (?, ?, ?)", values)
        assert c.execute("PRAGMA page_count").fetchone()[0] - 2 == \
            rsv.overflow_pages(rsv.record_payload(values))
    finally:
        c.close()


def test_no_auth_row_can_overflow() -> None:
    """Users, refresh tokens: their largest possible records stay in one cell, so their
    updates have O = 0 (column limits from the models)."""
    user = (2**40, "u" * 32, "h" * 255, "admin", 1, 1, 2**31, "2026-01-01 00:00:00.000000",
            "2026-01-01 00:00:00.000000", "2026-01-01 00:00:00.000000",
            "2026-01-01 00:00:00.000000", "2026-01-01 00:00:00.000000")
    token = (2**40, 2**40, "t" * 64, "f" * 36, "2026-01-01 00:00:00.000000",
             "2026-01-01 00:00:00.000000", "2026-01-01 00:00:00.000000", 2**40)
    assert rsv.overflow_pages(rsv.record_payload(user)) == 0
    assert rsv.overflow_pages(rsv.record_payload(token)) == 0


# --- an admitted write ---------------------------------------------------------------


def test_a_write_commits_verifies_and_leaves_a_clean_state(migrated_db: Path) -> None:
    before = audit_count()
    info = write_audit()
    assert audit_count() == before + 1
    assert info.outcome == "verified" and info.measured <= info.bound.reserve  # type: ignore[union-attr]
    assert stored().blocked == set() and stored().pending == set()
    assert admission.active_class() is None


def test_the_pending_bit_commits_in_the_same_transaction(migrated_db: Path,
                                                         monkeypatch: pytest.MonkeyPatch
                                                         ) -> None:
    seen: list[int] = []
    real = admission._verify_and_follow_up

    def look(raw: sqlite3.Connection, info: admission.Admission, busy: int) -> None:
        other = sqlite3.connect(database())
        seen.append(int(other.execute("PRAGMA user_version").fetchone()[0]))
        other.close()
        real(raw, info, busy)

    monkeypatch.setattr(admission, "_verify_and_follow_up", look)
    write_audit()
    assert st.decode(seen[0]).pending == {st.write_class("audit_only").code}
    assert stored().pending == set()


def test_a_body_that_raises_rolls_back_everything(migrated_db: Path) -> None:
    before = audit_count()
    with pytest.raises(RuntimeError):
        with admission.admitted_transaction(url(), "audit_only", ops=AUDIT) as (s, _):
            s.add(AuditLog(action="test.write", outcome="success"))
            s.flush()
            raise RuntimeError("boom")
    assert audit_count() == before and stored().raw == 0x1000_0000


def test_a_pending_class_is_refused_others_are_not(migrated_db: Path) -> None:
    c = sqlite3.connect(database(), isolation_level=None)
    c.execute(f"PRAGMA user_version={st.encode(set(), {st.write_class('audit_only').code})}")
    c.close()
    before = audit_count()
    with pytest.raises(admission.StorageWriteRefused) as caught:
        write_audit()
    assert caught.value.reason == "pending_verification" and audit_count() == before
    write_audit("login_failure", ops=ops_for("login_failure"))  # another class still works
    assert stored().pending == {st.write_class("audit_only").code}  # and keeps that bit


def test_an_invalid_state_refuses_every_write_but_reads_work(migrated_db: Path,
                                                             make_user: Callable[..., User]
                                                             ) -> None:
    make_user("ana")
    c = sqlite3.connect(database(), isolation_level=None)
    c.execute(f"PRAGMA user_version={2 << 28}")
    c.close()
    for cls in st.CLASSES:
        if cls.global_scope:
            continue
        with pytest.raises(admission.StorageWriteRefused) as caught:
            with admission.admitted_transaction(url(), cls.name, ops=()) as _:
                pass
        assert caught.value.reason == "storage_state_invalid"
    with fixture_engine().connect() as connection:  # reads are unaffected
        assert connection.execute(select(User.username)).scalars().all() == ["ana"]


def test_an_unsupported_sqlite_version_refuses_writes(migrated_db: Path,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(admission, "SUPPORTED_SQLITE_VERSIONS", frozenset({"3.0.0"}))
    with pytest.raises(admission.StorageWriteRefused) as caught:
        write_audit()
    assert caught.value.reason == "sqlite_version_unsupported"
    assert admission.status(database())["writes"] == "refused: sqlite_version_unsupported"


def test_admitted_transactions_do_not_nest(migrated_db: Path) -> None:
    with admission.admitted_transaction(url(), "audit_only", ops=AUDIT) as (_s, _i):
        with pytest.raises(RuntimeError, match="do not nest"):
            write_audit()


# --- reserves -----------------------------------------------------------------------


def test_a_write_whose_reserve_does_not_fit_is_refused_before_writing(migrated_db: Path
                                                                      ) -> None:
    before = audit_count()
    used = admission.usage(database(), 1)
    with pytest.raises(admission.StorageReserveUnavailable) as caught:
        write_audit(limits=admission.Limits(limit=used + 10_000))
    assert caught.value.needed > caught.value.available and audit_count() == before
    assert stored().pending == set()


def test_security_classes_keep_the_security_reserve(migrated_db: Path) -> None:
    """Ordinary classes must leave R_sec free; security classes may use it."""
    page_count = 64
    c = sqlite3.connect(database())
    try:
        page_count = int(c.execute("PRAGMA page_count").fetchone()[0])
        b = rsv.bound(c, pages=8, ops=AUDIT, overflow=0,
                      full_sync=st.write_class("audit_only").full_sync,
                      page_count=page_count)
    finally:
        c.close()
    limit = admission.usage(database(), page_count) + b.reserve + rsv.FOLLOW_UP_BLOCK + 50_000
    write_audit("audit_only", limits=admission.Limits(limit=limit))  # security: fits
    with pytest.raises(admission.StorageReserveUnavailable):
        write_audit("create_admin", ops=AUDIT, limits=admission.Limits(limit=limit))


def test_free_disk_space_counts(migrated_db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(admission, "free_disk", lambda _p: 1_000)
    with pytest.raises(admission.StorageReserveUnavailable):
        write_audit()


def test_an_upload_is_admitted_only_with_room_for_its_later_writes(migrated_db: Path,
                                                                   make_user: Callable[..., User]
                                                                   ) -> None:
    from threat_api.storage.accounting import limited_transaction

    make_user("ana")
    c = sqlite3.connect(database())
    try:
        pages = int(c.execute("PRAGMA page_count").fetchone()[0])
        t1 = rsv.bound(c, pages=64, ops=ops_for("T1"), overflow=0, full_sync=False,
                       page_count=pages)
    finally:
        c.close()
    # room for T1 alone (and R_sec), but not for T2 + T3 as well
    limit = admission.usage(database(), pages) + t1.reserve + rsv.FOLLOW_UP_BLOCK \
        + rsv.SECURITY_RESERVE + 10_000
    monkeypatch_limits = admission.Limits(limit=limit)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(admission.Limits, "from_settings",
                      classmethod(lambda cls: monkeypatch_limits))
        with pytest.raises(admission.StorageReserveUnavailable):
            with limited_transaction(url(), "T1", busy_timeout_ms=5000) as (_db, _s):
                pass


# --- D15 ------------------------------------------------------------------------------


def _blob_table(rows: int, size: int = 3000) -> None:
    with fixture_engine().begin() as connection:
        connection.exec_driver_sql("CREATE TABLE IF NOT EXISTS scratch(x BLOB)")
        for _ in range(rows):
            connection.exec_driver_sql(f"INSERT INTO scratch VALUES (zeroblob({size}))")


def _scratch(body: Callable[[Any], object], *, pages: int = 8) -> admission.Admission:
    ops = (rsv.Op("insert", "scratch", 100), rsv.Op("delete", "scratch", 100))
    cls = st.write_class("workflow")
    assert cls.pages == pages
    with admission.admitted_transaction(url(), "workflow", ops=ops) as (session, info):
        body(session)
    return info


def test_d15_growth_beyond_the_ceiling_rolls_back(migrated_db: Path) -> None:
    _blob_table(0)
    with pytest.raises(admission.WriteLimitReached):  # SQLITE_FULL at max_page_count
        _scratch(lambda s: [s.execute(text("INSERT INTO scratch VALUES (zeroblob(3000))"))
                            for _ in range(20)])
    with fixture_engine().connect() as connection:
        assert connection.exec_driver_sql("SELECT count(*) FROM scratch").scalar() == 0
    assert stored().pending == set()


def test_d15_free_list_reuse_counts_as_net_use(migrated_db: Path) -> None:
    """Pages taken from the free list do not raise page_count but are net use: 20 pages
    from the free list exceed N = 8 even though the file does not grow."""
    _blob_table(30)
    with fixture_engine().begin() as connection:
        connection.exec_driver_sql("DELETE FROM scratch")  # ~30 pages to the free list
    with pytest.raises(admission.WriteLimitReached) as caught:
        _scratch(lambda s: [s.execute(text("INSERT INTO scratch VALUES (zeroblob(3000))"))
                            for _ in range(20)])
    assert caught.value.detail.startswith("net pages")  # D15, not the page ceiling


def test_d15_insert_then_delete_in_one_transaction_is_within(migrated_db: Path) -> None:
    _blob_table(0)

    def body(s: Any) -> None:
        for _ in range(6):
            s.execute(text("INSERT INTO scratch VALUES (zeroblob(3000))"))
        s.execute(text("DELETE FROM scratch"))

    info = _scratch(body)
    assert info.net_pages <= 8 and info.outcome == "verified"


def test_d15_delete_then_insert_reuses_freed_pages(migrated_db: Path) -> None:
    _blob_table(20)

    def body(s: Any) -> None:
        s.execute(text("DELETE FROM scratch"))
        for _ in range(20):  # free-then-reallocate: net use about zero
            s.execute(text("INSERT INTO scratch VALUES (zeroblob(3000))"))

    info = _scratch(body)
    assert info.net_pages <= 8 and info.pages_after == info.pages_before
    assert info.outcome == "verified"


def test_d15_interleaved_free_and_allocate(migrated_db: Path) -> None:
    _blob_table(40)

    def body(s: Any) -> None:
        for _ in range(10):
            s.execute(text("DELETE FROM scratch WHERE rowid IN "
                           "(SELECT rowid FROM scratch LIMIT 3)"))
            for _ in range(3):
                s.execute(text("INSERT INTO scratch VALUES (zeroblob(3000))"))

    info = _scratch(body)
    assert info.net_pages <= 8 and info.outcome == "verified"


def test_sqlite_full_from_the_disk_is_reported_as_disk_full(migrated_db: Path,
                                                            monkeypatch: pytest.MonkeyPatch
                                                            ) -> None:
    _blob_table(0)
    calls = {"n": 0}
    real = admission.free_disk

    def shrinking(path: Path) -> int:  # plenty at admission, nothing when classifying
        calls["n"] += 1
        return real(path) if calls["n"] == 1 else 0

    monkeypatch.setattr(admission, "free_disk", shrinking)
    with pytest.raises(admission.DiskFull):
        _scratch(lambda s: [s.execute(text("INSERT INTO scratch VALUES (zeroblob(3000))"))
                            for _ in range(20)])


# --- verification and follow-up -----------------------------------------------------


def test_an_overrun_blocks_the_class_and_never_raises_its_reserve(migrated_db: Path) -> None:
    """Undeclared work (here about 250 KB of WAL from a 'zero-operation' write; the
    FULL-sync audit_only reserve is about 173 KB since B6-FS) is caught by the
    measurement after COMMIT: the class is blocked, in memory and persistently."""
    _blob_table(60)
    with fixture_engine().begin() as connection:
        connection.exec_driver_sql("PRAGMA wal_checkpoint(TRUNCATE)")
    with admission.admitted_transaction(url(), "audit_only", ops=()) as (session, info):
        session.execute(text("UPDATE scratch SET x = randomblob(3000)"))  # ~60 page writes
    assert info.outcome == "overrun_blocked" and info.measured > info.bound.reserve  # type: ignore[union-attr]
    code = st.write_class("audit_only").code
    assert stored().blocked == {code} and stored().pending == set()
    assert code in admission.memory_blocked(database())
    with pytest.raises(admission.StorageWriteRefused) as caught:
        write_audit()
    assert caught.value.reason == "blocked_in_memory"
    admission.reset_memory_state()  # a restart: the persistent block still refuses
    with pytest.raises(admission.StorageWriteRefused) as caught:
        write_audit()
    assert caught.value.reason == "blocked"


@pytest.mark.parametrize("block", [False, True])
def test_a_failed_follow_up_leaves_the_class_pending(migrated_db: Path,
                                                     monkeypatch: pytest.MonkeyPatch,
                                                     block: bool) -> None:
    def fail(is_block: bool) -> None:
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(admission, "_before_follow_up_commit", fail)
    if block:
        monkeypatch.setattr(rsv.Bound, "reserve", property(lambda self: 0))
    before = audit_count()
    info = write_audit()
    assert audit_count() == before + 1  # the write itself stands
    assert info.outcome == "follow_up_failed"
    code = st.write_class("audit_only").code
    assert stored().pending == {code} and stored().blocked == set()
    monkeypatch.undo()
    admission.reset_memory_state()  # restart: still refused, by the persistent bit
    with pytest.raises(admission.StorageWriteRefused) as caught:
        write_audit()
    assert caught.value.reason == "pending_verification"


def test_refusals_write_nothing_about_themselves(migrated_db: Path) -> None:
    """No recursive audit: a refused write records no audit entry of its refusal."""
    c = sqlite3.connect(database(), isolation_level=None)
    c.execute(f"PRAGMA user_version={st.encode({st.write_class('audit_only').code}, set())}")
    c.close()
    before = audit_count()
    from threat_api.services import audit

    assert audit.write_or_log(config.get_settings(), action="test.refused",
                              outcome="failed") is False
    assert audit_count() == before


# --- concurrency ---------------------------------------------------------------------


def test_concurrent_admitted_writes_all_commit_in_turn(migrated_db: Path) -> None:
    before = audit_count()
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            for _ in range(10):
                write_audit()
        except BaseException as exc:  # pragma: no cover - reported below
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == [] and audit_count() == before + 40
    assert stored().pending == set() and stored().blocked == set()


def test_the_admission_mutex_times_out_as_database_busy(migrated_db: Path) -> None:
    acquired = admission._MUTEX.acquire()
    assert acquired
    try:
        with pytest.raises(admission.DatabaseBusy):
            write_audit(busy_timeout_ms=50)
    finally:
        admission._MUTEX.release()


def test_another_process_holding_the_write_lock_is_waited_for(migrated_db: Path) -> None:
    other = sqlite3.connect(database(), isolation_level=None)
    other.execute("BEGIN IMMEDIATE")
    try:
        with pytest.raises(sqlite3.OperationalError, match="locked|busy"):
            write_audit(busy_timeout_ms=100)
    finally:
        other.execute("ROLLBACK")
        other.close()
    write_audit()


# --- the guard ----------------------------------------------------------------------


def test_the_commit_guard_is_installed_and_refuses_unadmitted_commits(migrated_db: Path
                                                                      ) -> None:
    from threat_api.db.session import get_engine

    assert admission.guard_installed()
    engine = get_engine(config.get_settings())
    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))
        with pytest.raises(admission.UnadmittedCommit):
            connection.commit()


def test_the_application_engine_refuses_writes_when_prepared(migrated_db: Path) -> None:
    from sqlalchemy.exc import DatabaseError

    from threat_api.db.session import get_engine

    engine = get_engine(config.get_settings())
    for statement in ("INSERT INTO audit_logs(occurred_at, action, outcome) VALUES "
                      "('2026-01-01', 'x.yz', 'success')", "DELETE FROM users",
                      "UPDATE users SET role = 'admin'", "CREATE TABLE evil(x)",
                      "DROP TABLE users", "PRAGMA user_version=0",
                      "PRAGMA writable_schema=1"):
        with engine.connect() as connection:
            with pytest.raises(DatabaseError, match="not authorized"):
                connection.exec_driver_sql(statement)


def test_only_reviewed_exception_kinds_exist() -> None:
    with pytest.raises(ValueError):
        admission.register_exception(fixture_engine(), "maintenance")
    assert admission.EXCEPTION_KINDS == {"migration", "test-fixture"}


def test_status_is_read_only(migrated_db: Path) -> None:
    before = sorted(p.name for p in database().parent.iterdir())
    stat = database().stat()
    admission.status(database())
    after = sorted(p.name for p in database().parent.iterdir())
    assert after == before and database().stat().st_mtime_ns == stat.st_mtime_ns
    assert os.path.getsize(database()) == stat.st_size


# --- operations counted inside the transaction ------------------------------------


def test_login_declares_its_evictions_from_the_stored_tokens(migrated_db: Path,
                                                             make_user: Callable[..., User]
                                                             ) -> None:
    import uuid
    from datetime import timedelta

    from conftest import STRONG_PASSWORD

    from threat_api.core import security
    from threat_api.db.models import RefreshToken
    from threat_api.db.types import utc_now
    from threat_api.services import auth

    user = make_user("ana")
    login = lambda: auth.login(fixture_session_for_reads(), config.get_settings(),  # noqa: E731
                               username="ana", password=STRONG_PASSWORD, client_ip=None)
    login()
    db = Path(url().removeprefix("sqlite:///"))
    first = admission.last_results(db)["login_success"]["bound"]
    assert first["S"] == 2 * 20 + 20 + 20  # users x2, one token, one audit entry
    with fixture_engine().begin() as connection:  # 24 more active sessions
        from sqlalchemy.orm import Session

        with Session(bind=connection) as session:
            for i in range(24):
                session.add(RefreshToken(
                    user_id=user.id, token_hash=security.hash_refresh_token(
                        security.new_refresh_token()), family_id=str(uuid.uuid4()),
                    issued_at=utc_now() - timedelta(minutes=30 - i),
                    expires_at=utc_now() + timedelta(hours=1)))
            session.flush()
    login()
    second = admission.last_results(db)["login_success"]
    evicted = 25 - (auth.MAX_ACTIVE_SESSIONS - 1)
    assert second["bound"]["S"] == 80 + evicted * (5 + 15 * 3) + evicted * 20
    assert second["outcome"] == "verified"


def fixture_session_for_reads() -> Any:
    from sqlalchemy.orm import sessionmaker

    return sessionmaker(bind=fixture_engine(), autoflush=False, expire_on_commit=False)()


def test_a_disk_io_error_inside_the_write_rolls_back_and_leaves_no_state(
        migrated_db: Path) -> None:
    """An I/O error (not SQLITE_FULL) in the statements: nothing commits, no pending bit,
    the class stays writable."""
    before = audit_count()
    with pytest.raises(sqlite3.OperationalError, match="disk I/O error"):
        with admission.admitted_transaction(url(), "audit_only", ops=AUDIT) as (s, _):
            s.add(AuditLog(action="test.write", outcome="success"))
            s.flush()
            raise sqlite3.OperationalError("disk I/O error")
    assert audit_count() == before and stored().raw == 0x1000_0000
    assert admission.memory_blocked(database()) == set()
    write_audit()
    assert audit_count() == before + 1


def test_a_disk_io_error_in_the_follow_up_leaves_the_class_pending(
        migrated_db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """On a real full disk Linux reported ``disk I/O error`` from the follow-up, not
    SQLITE_FULL (scratch measurement); any error there keeps the class pending."""
    def fail(is_block: bool) -> None:
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(admission, "_before_follow_up_commit", fail)
    info = write_audit()
    assert info.outcome == "follow_up_failed"
    code = st.write_class("audit_only").code
    assert stored().pending == {code}
    with pytest.raises(admission.StorageWriteRefused) as caught:
        write_audit()
    assert caught.value.reason == "blocked_in_memory"
    monkeypatch.undo()
    admission.reset_memory_state()
    with pytest.raises(admission.StorageWriteRefused) as caught:
        write_audit()
    assert caught.value.reason == "pending_verification"


def test_an_io_error_on_a_full_disk_before_commit_is_reported_as_disk_full(
        migrated_db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Measured on a real full disk (Linux): opening the write failed with ``disk I/O
    error`` before admission. Nothing is written and the answer is DiskFull (507)."""
    real = admission.apply_connection_settings

    def failing(raw: sqlite3.Connection, **kwargs: Any) -> None:
        real(raw, **kwargs)
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(admission, "apply_connection_settings", failing)
    monkeypatch.setattr(admission, "free_disk", lambda _p: 0)
    before = audit_count()
    with pytest.raises(admission.DiskFull):
        write_audit()
    monkeypatch.undo()
    assert audit_count() == before and stored().pending == set()


def test_an_io_error_with_free_space_is_not_called_a_full_disk(
        migrated_db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = admission.apply_connection_settings

    def failing(raw: sqlite3.Connection, **kwargs: Any) -> None:
        real(raw, **kwargs)
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(admission, "apply_connection_settings", failing)
    with pytest.raises(sqlite3.OperationalError, match="disk I/O error"):
        write_audit()
