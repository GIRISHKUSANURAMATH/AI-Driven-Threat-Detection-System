"""Stage B8: account administration from the CLI (create-user, set-role,
deactivate-user, activate-user, reset-password, list-users).

Each change is one admitted ``create_admin`` transaction with its audit entry; the
server must be stopped (the commands take the process lock)."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import STRONG_PASSWORD
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from threat_api import cli
from threat_api.core.process_lock import ProcessLock
from threat_api.db.models import AuditLog, RefreshToken, User
from threat_api.main import API_PREFIX, create_app
from threat_api.storage.layout import lock_path_for

OTHER = "Second-Strong-Passphrase-77"


@pytest.fixture()
def answers(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    queue: list[str] = []
    monkeypatch.setattr(cli, "prompt_password", lambda _prompt: queue.pop(0))
    return queue


def _admin(answers: list[str]) -> None:
    answers.extend([STRONG_PASSWORD, STRONG_PASSWORD])
    assert cli.main(["create-admin", "--username", "root"]) == 0


def _user(db: Session, name: str) -> User:
    db.expire_all()
    return db.scalars(select(User).where(User.username == name)).one()


def _login(api: TestClient, name: str, password: str) -> int:
    return api.post(f"{API_PREFIX}/auth/login",
                    data={"username": name, "password": password}).status_code


def _audits(db: Session) -> list[AuditLog]:
    db.expire_all()
    return list(db.scalars(select(AuditLog).where(AuditLog.action == "user.update")
                           .order_by(AuditLog.id)))


def test_create_user_sets_a_temporary_password_that_must_be_changed(
        migrated_db: Path, answers: list[str], db_session: Session,
        capsys: pytest.CaptureFixture[str]) -> None:
    answers.extend([STRONG_PASSWORD, STRONG_PASSWORD])
    assert cli.main(["create-user", "--username", "Ana", "--role", "analyst"]) == 0
    out = capsys.readouterr().out
    assert "USER CREATED: ana" in out and STRONG_PASSWORD not in out
    user = _user(db_session, "ana")
    assert user.role == "analyst" and user.must_change_password and user.is_active
    entry = db_session.scalars(select(AuditLog).where(AuditLog.action == "user.create")).one()
    assert entry.details == {"username": "ana", "role": "analyst", "via": "cli"}
    with TestClient(create_app()) as api:
        r = api.post(f"{API_PREFIX}/auth/login", data={"username": "ana",
                                                        "password": STRONG_PASSWORD})
        assert r.status_code == 200 and r.json()["must_change_password"] is True
        token = r.json()["access_token"]
        # until the password is changed, only the account endpoints answer
        runs = api.get(f"{API_PREFIX}/detections/runs",
                       headers={"Authorization": f"Bearer {token}"})
        assert runs.status_code == 403


def test_set_role_and_deactivate_are_audited_and_end_sessions_on_deactivation(
        migrated_db: Path, answers: list[str], db_session: Session,
        capsys: pytest.CaptureFixture[str]) -> None:
    _admin(answers)
    answers.extend([STRONG_PASSWORD, STRONG_PASSWORD])
    assert cli.main(["create-user", "--username", "vic", "--role", "viewer"]) == 0
    assert cli.main(["set-role", "--username", "vic", "--role", "analyst"]) == 0
    assert _user(db_session, "vic").role == "analyst"
    with TestClient(create_app()) as api:
        assert _login(api, "vic", STRONG_PASSWORD) == 200
    assert cli.main(["deactivate-user", "--username", "vic"]) == 0
    out = capsys.readouterr().out
    assert "USER UPDATED: vic role=analyst active=no; sessions ended: 1" in out
    vic = _user(db_session, "vic")
    assert not vic.is_active
    db_session.expire_all()
    assert all(t.revoked_at is not None for t in db_session.scalars(
        select(RefreshToken).where(RefreshToken.user_id == vic.id)))
    with TestClient(create_app()) as api:
        assert _login(api, "vic", STRONG_PASSWORD) == 401
    entries = _audits(db_session)
    assert [(e.details or {})["after"] for e in entries] == [
        {"role": "analyst", "is_active": True}, {"role": "analyst", "is_active": False}]
    assert (entries[1].details or {})["logins_ended"] == 1
    assert cli.main(["activate-user", "--username", "vic"]) == 0
    assert _user(db_session, "vic").is_active


def test_reset_password_ends_sessions_and_forces_a_change(
        migrated_db: Path, answers: list[str], db_session: Session) -> None:
    _admin(answers)
    answers.extend([STRONG_PASSWORD, STRONG_PASSWORD])
    assert cli.main(["create-user", "--username", "ana", "--role", "analyst"]) == 0
    answers.extend([OTHER, OTHER])
    assert cli.main(["reset-password", "--username", "ana"]) == 0
    ana = _user(db_session, "ana")
    assert ana.must_change_password and ana.failed_login_count == 0
    with TestClient(create_app()) as api:
        assert _login(api, "ana", STRONG_PASSWORD) == 401
        assert _login(api, "ana", OTHER) == 200
    assert (_audits(db_session)[-1].details or {})["reset_required"] is True


def test_the_last_active_admin_cannot_be_demoted_or_deactivated(
        migrated_db: Path, answers: list[str], db_session: Session,
        capsys: pytest.CaptureFixture[str]) -> None:
    _admin(answers)
    for argv in (["set-role", "--username", "root", "--role", "analyst"],
                 ["deactivate-user", "--username", "root"]):
        assert cli.main(argv) == 1
        assert "no active admin" in capsys.readouterr().out
    root = _user(db_session, "root")
    assert root.role == "admin" and root.is_active and _audits(db_session) == []


def test_a_no_op_change_writes_nothing_and_unknown_users_are_refused(
        migrated_db: Path, answers: list[str], db_session: Session,
        capsys: pytest.CaptureFixture[str]) -> None:
    _admin(answers)
    assert cli.main(["set-role", "--username", "root", "--role", "admin"]) == 0
    assert "NO CHANGE" in capsys.readouterr().out
    assert cli.main(["deactivate-user", "--username", "nobody"]) == 1
    assert "No user named" in capsys.readouterr().out
    assert _audits(db_session) == []


def test_list_users_reads_only(migrated_db: Path, answers: list[str],
                               capsys: pytest.CaptureFixture[str]) -> None:
    _admin(answers)
    before = migrated_db.read_bytes()
    assert cli.main(["list-users"]) == 0
    out = capsys.readouterr().out
    assert "root" in out and "admin" in out and "1 account(s)" in out
    assert "$argon2" not in out
    assert migrated_db.read_bytes() == before


def test_account_commands_refuse_while_the_server_holds_the_lock(
        migrated_db: Path, answers: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    from threat_api import config

    lock = ProcessLock(lock_path_for(config.get_settings()), "server").acquire()
    try:
        assert cli.main(["list-users"]) == 3
        assert "Refused" in capsys.readouterr().out
    finally:
        lock.release()
