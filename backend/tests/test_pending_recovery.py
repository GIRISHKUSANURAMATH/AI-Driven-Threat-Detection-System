"""Stage B6 (D16, D23): pending verification survives real process termination, start-up
never clears it, and only audited operator commands resolve it.

The crashes are real: a child process performs one admitted write and ends itself with
``os._exit`` at a chosen point (no clean-up, no atexit handlers, no buffered output), on
Windows and POSIX alike. They show process-termination safety, not power-loss safety:
a power cut can lose a commit that the operating system had not written to disk.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from threat_api import cli, config
from threat_api.storage import admission, operator_actions
from threat_api.storage import state as st

CHILD = Path(__file__).with_name("storage_crash_child.py")
AUDIT_ONLY = st.write_class("audit_only").code


def database() -> Path:
    return Path(config.get_settings().database_url.removeprefix("sqlite:///"))


def crash(point: str) -> int:
    result = subprocess.run([sys.executable, "-B", str(CHILD), config.get_settings().database_url,
                             point], env=dict(os.environ), capture_output=True, timeout=120)
    assert result.returncode == 9, result.stderr.decode()[-2000:]
    return result.returncode


def raw_state() -> st.StorageState:
    value = admission.read_state(database())
    assert value is not None
    return value


def audit_rows(action: str) -> list[tuple[str, dict[str, object]]]:
    c = sqlite3.connect(database())
    try:
        return [(r[0], json.loads(r[1]) if r[1] else {}) for r in c.execute(
            "SELECT username_snapshot, details FROM audit_logs WHERE action = ? ORDER BY id",
            (action,))]
    finally:
        c.close()


def crash_rows() -> int:
    c = sqlite3.connect(database())
    try:
        return int(c.execute("SELECT count(*) FROM audit_logs WHERE action = 'test.crash'"
                             ).fetchone()[0])
    finally:
        c.close()


def write() -> None:
    from threat_api.services import audit

    audit.write(config.get_settings(), action="test.after", outcome="success")


@pytest.mark.parametrize(("point", "rows", "pending", "blocked"), [
    ("before_commit", 0, set(), set()),  # nothing committed: the write and its bit
    ("after_commit", 1, {AUDIT_ONLY}, set()),  # committed, never verified
    ("during_clear", 1, {AUDIT_ONLY}, set()),  # the clear did not commit
    ("before_block", 1, {AUDIT_ONLY}, set()),  # the block did not commit: still pending
    ("after_block", 1, set(), {AUDIT_ONLY}),  # the block committed
])
def test_a_kill_at_each_point_leaves_a_safe_state(migrated_db: Path, point: str, rows: int,
                                                  pending: set[int], blocked: set[int]
                                                  ) -> None:
    crash(point)
    assert crash_rows() == rows
    state = raw_state()
    assert state.valid and state.pending == pending and state.blocked == blocked
    c = sqlite3.connect(database())
    try:
        assert c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        c.close()
    if pending or blocked:
        for _restart in range(3):  # ordinary restarts never clear it
            admission.reset_memory_state()
            with pytest.raises(admission.StorageWriteRefused):
                write()
            assert raw_state().pending == pending and raw_state().blocked == blocked
    else:
        write()  # nothing to recover


def test_start_up_reads_the_state_and_never_writes_it(migrated_db: Path) -> None:
    from fastapi.testclient import TestClient

    from threat_api.main import create_app

    crash("after_commit")
    before = raw_state().raw
    for _restart in range(3):
        admission.reset_memory_state()
        with TestClient(create_app()) as client:  # the server's full start-up
            assert client.get("/api/v1/health").status_code == 200
        assert raw_state().raw == before


def test_pending_to_block_then_unblock_with_audit(migrated_db: Path,
                                                  capsys: pytest.CaptureFixture[str]) -> None:
    crash("after_commit")
    base = ["--operator", "girish", "--reason", "WAL size reviewed"]
    assert cli.main(["storage", "resolve-pending", "--class", "audit_only", "--action",
                     "block", *base]) == 0
    assert raw_state().blocked == {AUDIT_ONLY} and raw_state().pending == set()
    assert cli.main(["storage", "unblock", "--class", "audit_only", *base]) == 1  # no confirm
    assert "--confirm-reviewed is required" in capsys.readouterr().out
    assert cli.main(["storage", "unblock", "--class", "audit_only", "--confirm-reviewed",
                     *base]) == 0
    assert raw_state().blocked == set()
    write()
    entries = audit_rows("storage.pending_to_block") + audit_rows("storage.unblock")
    assert len(entries) == 2
    for who, details in entries:
        assert who is not None and who.startswith("cli:")
        assert details["operator"] == "girish" and details["reason"] == "WAL size reviewed"
        assert details["class"] == "audit_only"
        assert details["within_reserve_established"] is False
        assert str(details["previous_state"]).startswith("0x")


def test_pending_clear_needs_confirmation_and_never_claims_the_reserve(
        migrated_db: Path, capsys: pytest.CaptureFixture[str]) -> None:
    crash("during_clear")
    args = ["storage", "resolve-pending", "--class", "audit_only", "--action", "clear",
            "--operator", "girish", "--reason", "checked"]
    assert cli.main(args) == 1
    assert raw_state().pending == {AUDIT_ONLY}
    assert cli.main([*args, "--confirm-reviewed"]) == 0
    out = capsys.readouterr().out
    assert "does not establish that the original write stayed within its reserve" in out
    assert raw_state().pending == set()
    ((_who, details),) = audit_rows("storage.pending_clear")
    assert details["within_reserve_established"] is False


def test_operator_and_reason_are_required(migrated_db: Path) -> None:
    crash("after_commit")
    for operator, reason in (("", "x"), ("x", ""), ("  ", "x")):
        with pytest.raises(operator_actions.OperatorRefused):
            operator_actions.change(database(), action="pending-to-block",
                                    class_name="audit_only", operator=operator, reason=reason)
    with pytest.raises(SystemExit):  # argparse: both options are required
        cli.main(["storage", "resolve-pending", "--class", "audit_only", "--action", "block"])
    assert raw_state().pending == {AUDIT_ONLY}


def test_a_failing_audit_insert_changes_nothing(migrated_db: Path) -> None:
    crash("after_commit")
    before = raw_state().raw
    c = sqlite3.connect(database(), isolation_level=None)
    c.execute("CREATE TRIGGER test_fail_audit BEFORE INSERT ON audit_logs "
              "BEGIN SELECT RAISE(ABORT, 'audit write failed'); END")
    c.close()
    with pytest.raises(operator_actions.OperatorRefused, match="audit write failed"):
        operator_actions.change(database(), action="pending-to-block", class_name="audit_only",
                                operator="girish", reason="test")
    assert raw_state().raw == before
    c = sqlite3.connect(database(), isolation_level=None)
    c.execute("DROP TRIGGER test_fail_audit")
    c.close()
    operator_actions.change(database(), action="pending-to-block", class_name="audit_only",
                            operator="girish", reason="test")
    assert raw_state().blocked == {AUDIT_ONLY}


def test_actions_that_do_not_apply_are_refused(migrated_db: Path) -> None:
    for action in ("pending-to-block", "pending-clear", "unblock"):
        with pytest.raises(operator_actions.OperatorRefused, match="not (pending|blocked)"):
            operator_actions.change(database(), action=action, class_name="T3",
                                    operator="g", reason="r", confirm_reviewed=True)
    with pytest.raises(operator_actions.OperatorRefused, match="valid"):
        operator_actions.change(database(), action="resolve-invalid", class_name=None,
                                operator="g", reason="r")


@pytest.mark.parametrize("value", [2 << 28, -5, 1 << 3])
def test_resolve_invalid_blocks_every_class_then_unblock_one_by_one(
        migrated_db: Path, value: int) -> None:
    c = sqlite3.connect(database(), isolation_level=None)
    c.execute(f"PRAGMA user_version={value}")
    c.close()
    with pytest.raises(admission.StorageWriteRefused):
        write()
    with pytest.raises(operator_actions.OperatorRefused, match="invalid"):
        operator_actions.change(database(), action="unblock", class_name="audit_only",
                                operator="g", reason="r", confirm_reviewed=True)
    result = operator_actions.change(database(), action="resolve-invalid", class_name=None,
                                     operator="girish", reason="restored from backup?")
    assert result.previous == value
    state = raw_state()
    assert state.valid and state.blocked == {c.code for c in st.CLASSES}
    with pytest.raises(admission.StorageWriteRefused):
        write()  # still refused: no shortcut restores every write
    for name in ("migration", "audit_only"):
        operator_actions.change(database(), action="unblock", class_name=name, operator="g",
                                reason="reviewed", confirm_reviewed=True)
    write()
    assert raw_state().blocked == {c.code for c in st.CLASSES} - {
        st.write_class("migration").code, AUDIT_ONLY}
    ((_who, details),) = audit_rows("storage.resolve_invalid")
    assert details["previous_problem"] and details["within_reserve_established"] is False


def test_operator_commands_refuse_while_the_server_holds_the_lock(
        migrated_db: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from threat_api.core.process_lock import ProcessLock
    from threat_api.storage.layout import lock_path_for

    crash("after_commit")
    lock = ProcessLock(lock_path_for(config.get_settings()), "server").acquire()
    try:
        assert cli.main(["storage", "resolve-pending", "--class", "audit_only", "--action",
                         "block", "--operator", "g", "--reason", "r"]) == 3
    finally:
        lock.release()
    assert raw_state().pending == {AUDIT_ONLY}


def test_storage_status_reports_without_changing_anything(
        migrated_db: Path, capsys: pytest.CaptureFixture[str]) -> None:
    crash("after_commit")
    def files() -> list[str]:  # the process-lock file is the command's own, not the database's
        return sorted(p.name for p in database().parent.iterdir() if p.name != "threat_api.lock")

    before = (raw_state().raw, database().stat().st_mtime_ns, files())
    assert cli.main(["storage", "status"]) == 0
    out = capsys.readouterr().out
    assert "pending=['audit_only']" in out and "partially refused" in out
    after = (raw_state().raw, database().stat().st_mtime_ns, files())
    assert after == before
