from __future__ import annotations

import os
import threading
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from conftest import fixture_engine
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError, StatementError
from sqlalchemy.orm import Session

from threat_api.config import get_settings
from threat_api.db.migrate import upgrade_to_head
from threat_api.db.models import AuditLog, RefreshToken, User
from threat_api.db.session import make_engine, session_factory, session_scope
from threat_api.db.types import utc_now


@pytest.fixture()
def db(isolated_settings: Path) -> Session:
    settings = get_settings()
    upgrade_to_head(settings.database_url)
    return session_factory(fixture_engine())()


def _user(name: str = "alice", role: str = "analyst") -> User:
    return User(username=name, password_hash="argon2-placeholder", role=role)


def test_sqlite_pragmas_are_applied(isolated_settings: Path) -> None:
    engine = make_engine(get_settings().database_url)
    isolated_settings.parent.mkdir(parents=True, exist_ok=True)
    with engine.connect() as connection:
        values = {
            name: connection.exec_driver_sql(f"PRAGMA {name}").scalar()
            for name in ("journal_mode", "foreign_keys", "busy_timeout", "synchronous")
        }
    engine.dispose()
    assert values == {"journal_mode": "wal", "foreign_keys": 1, "busy_timeout": 5000,
                      "synchronous": 1}  # fmt: skip


def test_creating_an_engine_does_not_create_a_file(isolated_settings: Path) -> None:
    make_engine(get_settings().database_url).dispose()
    assert not isolated_settings.parent.exists()


def test_user_round_trip_with_defaults(db: Session) -> None:
    db.add(_user())
    db.commit()
    user = db.scalars(select(User)).one()
    assert user.is_active is True and user.must_change_password is False
    assert user.failed_login_count == 0
    assert user.created_at.tzinfo is not None and user.created_at.utcoffset() == timedelta(0)


@pytest.mark.parametrize(
    "fields",
    [{"role": "root"}, {"username": "ab"}, {"username": "x" * 33}, {"failed_login_count": -1}],
)
def test_user_constraints(db: Session, fields: dict[str, object]) -> None:
    user = _user()
    for key, value in fields.items():
        setattr(user, key, value)
    db.add(user)
    with pytest.raises(IntegrityError):
        db.commit()


def test_usernames_are_unique(db: Session) -> None:
    db.add_all([_user("alice"), _user("alice")])
    with pytest.raises(IntegrityError):
        db.commit()


def test_naive_datetimes_are_rejected_and_values_come_back_in_utc(db: Session) -> None:
    user = _user()
    user.locked_until = datetime(2026, 1, 1, 12, 0)  # naive
    db.add(user)
    with pytest.raises(StatementError, match="naive datetime"):
        db.commit()
    db.rollback()
    ist = timezone(timedelta(hours=5, minutes=30))
    user = _user("bob")
    user.locked_until = datetime(2026, 1, 1, 17, 30, tzinfo=ist)
    db.add(user)
    db.commit()
    db.expire_all()
    stored = db.scalars(select(User).where(User.username == "bob")).one().locked_until
    assert stored == datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


def test_refresh_token_constraints_and_cascade(db: Session) -> None:
    user = _user()
    db.add(user)
    db.commit()
    now = utc_now()
    token = RefreshToken(user_id=user.id, token_hash="a" * 64, family_id="f" * 36,
                         issued_at=now, expires_at=now + timedelta(hours=8))  # fmt: skip
    db.add(token)
    db.commit()
    for bad in (
        {"token_hash": "short"},
        {"expires_at": now - timedelta(seconds=1)},
        {"user_id": 9999},
        {"token_hash": "a" * 64},  # duplicate hash
    ):
        values = {"user_id": user.id, "token_hash": "b" * 64, "family_id": "f" * 36,
                  "issued_at": now, "expires_at": now + timedelta(hours=1)} | bad  # fmt: skip
        db.add(RefreshToken(**values))
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()
    db.delete(db.get(User, user.id))
    db.commit()
    assert db.scalars(select(RefreshToken)).all() == []


def test_audit_log_is_append_only(db: Session) -> None:
    db.add(AuditLog(action="system.start", outcome="success", details={"k": "v"}))
    db.commit()
    with pytest.raises(IntegrityError, match="append-only"):
        db.execute(text("UPDATE audit_logs SET outcome = 'failed'"))
    db.rollback()
    with pytest.raises(IntegrityError, match="append-only"):
        db.execute(text("DELETE FROM audit_logs"))
    db.rollback()
    entry = db.scalars(select(AuditLog)).one()
    entry.outcome = "failed"
    with pytest.raises(IntegrityError, match="append-only"):
        db.commit()
    db.rollback()
    assert db.scalars(select(AuditLog)).one().outcome == "success"


def test_audit_outcome_constraint(db: Session) -> None:
    db.add(AuditLog(action="system.start", outcome="maybe"))
    with pytest.raises(IntegrityError):
        db.commit()


def test_users_with_audit_history_cannot_be_deleted(db: Session) -> None:
    user = _user()
    db.add(user)
    db.commit()
    db.add(AuditLog(action="auth.login", outcome="success", user_id=user.id))
    db.commit()
    db.delete(user)
    with pytest.raises(IntegrityError):
        db.commit()


def test_session_scope_rolls_back_on_error(db: Session) -> None:
    engine = fixture_engine()  # stage B6: the app's own engine refuses writes
    scope = session_scope(engine)
    session = next(scope)
    session.add(_user("carol"))
    session.flush()
    with pytest.raises(RuntimeError):
        scope.throw(RuntimeError("boom"))
    assert db.scalars(select(User).where(User.username == "carol")).first() is None


def test_concurrent_writers_wait_instead_of_failing(isolated_settings: Path) -> None:
    settings = get_settings()
    upgrade_to_head(settings.database_url)
    engine = fixture_engine()  # busy_timeout behaviour of two writer connections
    errors: list[BaseException] = []

    def write(prefix: str) -> None:
        try:
            for i in range(25):
                with session_factory(engine)() as session:
                    session.add(_user(f"{prefix}{i:03d}"))
                    session.commit()
        except BaseException as error:  # pragma: no cover - reported below
            errors.append(error)

    threads = [threading.Thread(target=write, args=(p,)) for p in ("aa", "bb", "cc", "dd")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    with session_factory(engine)() as session:
        assert len(session.scalars(select(User)).all()) == 100
    assert os.path.exists(str(isolated_settings) + "-wal")
