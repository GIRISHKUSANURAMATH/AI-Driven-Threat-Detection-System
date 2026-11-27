"""Stage B6 (D16, D19, D23): the storage state kept in ``user_version``."""

from __future__ import annotations

import itertools
import sqlite3
from pathlib import Path

import pytest

from threat_api.storage import state as st

CODES = [c.code for c in st.CLASSES]


def test_layout_constants() -> None:
    assert st.encode(set(), set()) == 0x1000_0000
    assert st.decode(0).valid and st.decode(0).fresh  # every pre-B6 database
    assert st.decode(0x1000_0000).valid and not st.decode(0x1000_0000).fresh
    assert len(st.CLASSES) == 14 and sorted(CODES) == list(range(1, 15))
    assert [c.name for c in st.CLASSES if c.global_scope] == ["migration"]


@pytest.mark.parametrize("code", CODES)
def test_every_single_class_round_trips(code: int) -> None:
    for blocked, pending in (({code}, set()), (set(), {code}), ({code}, {code})):
        value = st.encode(blocked, pending)
        decoded = st.decode(value)
        assert decoded.valid and decoded.blocked == blocked and decoded.pending == pending
        assert value >> 28 == 1 and value < 2**31


def test_all_combinations_of_three_classes_round_trip() -> None:
    for blocked in itertools.combinations(CODES, 3):
        for pending in itertools.combinations(CODES, 2):
            value = st.encode(set(blocked), set(pending))
            decoded = st.decode(value)
            assert (decoded.blocked, decoded.pending) == (set(blocked), set(pending))


def test_everything_blocked_and_pending() -> None:
    value = st.encode(set(CODES), set(CODES))
    decoded = st.decode(value)
    assert decoded.valid and decoded.blocked == set(CODES) == decoded.pending
    assert value == 0x1FFF_FFFF


@pytest.mark.parametrize("value", [
    2 << 28, 7 << 28,  # unknown layouts
    -1, -5, -(2**31),  # negative (sign bit)
    1, 1 << 3, (1 << 14) | 1,  # bits without a layout
    2**31, 2**32 - 1,  # out of range for a 32-bit signed header field
])
def test_invalid_values_refuse_every_class(value: int) -> None:
    decoded = st.decode(value)
    assert not decoded.valid and decoded.problem
    for cls in st.CLASSES:
        assert decoded.refusal(cls) == "storage_state_invalid"
    with pytest.raises(ValueError):
        st.with_changes(decoded, add_pending={1})


def test_pending_or_blocked_refuses_only_its_own_class() -> None:
    t3 = st.write_class("T3")
    state = st.decode(st.encode(set(), {t3.code}))
    for cls in st.CLASSES:
        expected = "pending_verification" if cls is t3 else None
        assert state.refusal(cls) == expected
    state = st.decode(st.encode({t3.code}, set()))
    assert state.refusal(t3) == "blocked"
    assert state.refusal(st.write_class("failed_run")) is None  # D21


def test_a_pending_or_blocked_migration_refuses_every_class() -> None:
    migration = st.write_class("migration")
    for blocked, pending, reason in (
            (set(), {migration.code}, "migration_pending"),
            ({migration.code}, set(), "migration_blocked")):
        state = st.decode(st.encode(blocked, pending))
        assert all(state.refusal(c) == reason for c in st.CLASSES)


def test_changes_keep_every_other_class_bit() -> None:
    state = st.decode(st.encode({2, 9}, {3, 6}))
    new = st.decode(st.with_changes(state, add_pending={7}))
    assert new.blocked == {2, 9} and new.pending == {3, 6, 7}
    new = st.decode(st.with_changes(new, add_blocked={3}, remove_pending={3}))
    assert new.blocked == {2, 3, 9} and new.pending == {6, 7}


def test_unknown_class_codes_are_rejected() -> None:
    with pytest.raises(ValueError):
        st.encode({15}, set())
    with pytest.raises(ValueError):
        st.write_class("T4")


def test_all_blocked_is_the_resolve_invalid_target() -> None:
    state = st.decode(st.all_blocked())
    assert state.valid and state.blocked == set(CODES) and not state.pending


def test_vacuum_keeps_user_version(tmp_path: Path) -> None:
    """D19: VACUUM preserves the header field (vacuum.c 342-348); the project never runs
    VACUUM, but an operator might."""
    path = tmp_path / "v.db"
    c = sqlite3.connect(path, isolation_level=None)
    c.execute("CREATE TABLE t(x)")
    value = st.encode({3}, {9})
    c.execute(f"PRAGMA user_version={value}")
    c.execute("VACUUM")
    assert c.execute("PRAGMA user_version").fetchone()[0] == value
    c.close()


def test_nothing_else_in_the_project_writes_user_version() -> None:
    """D19: only admission (pending bits, follow-ups) and the operator commands write
    the field; Alembic, SQLAlchemy and every other module never do."""
    import re

    root = Path(__file__).resolve().parents[1] / "threat_api"
    writes = re.compile(r"user_version\s*=")
    found = {str(p.relative_to(root)).replace("\\", "/") for p in root.rglob("*.py")
             if writes.search(p.read_text(encoding="utf-8"))}
    assert found == {"storage/admission.py", "storage/operator_actions.py"}, found


def test_b6_fs_durability_policy() -> None:
    """B6-FS: every class that writes an audit entry, a security decision or a run's
    final outcome commits with synchronous=FULL; only T2 (no audit, recoverable) uses
    NORMAL."""
    normal = {c.name for c in st.CLASSES if not c.full_sync}
    assert normal == {"T2"}
    for name in ("login_success", "login_failure", "refresh", "logout", "password_change",
                 "audit_only", "create_admin", "workflow", "T1", "T3", "failed_run",
                 "T3_interrupted", "migration"):
        assert st.write_class(name).full_sync, name
