"""Stage B6-0: session limit, locked login re-check, bounded revoke-all, refresh limits."""

from __future__ import annotations

import re
import sqlite3
import threading
import uuid
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from conftest import OTHER_PASSWORD, STRONG_PASSWORD, fixture_engine
from fastapi.testclient import TestClient
from sqlalchemy import event, func, select
from sqlalchemy.orm import Session

from threat_api import config
from threat_api.api.v1.auth import REFRESH_COOKIE
from threat_api.core import security
from threat_api.db import immediate
from threat_api.db.immediate import DatabaseSettingsInvalid
from threat_api.db.models import AuditLog, RefreshToken, User
from threat_api.db.session import get_engine, session_factory
from threat_api.db.types import utc_now
from threat_api.main import API_PREFIX, create_app
from threat_api.services import auth as auth_service
from threat_api.storage import admission

LOGIN = f"{API_PREFIX}/auth/login"
REFRESH = f"{API_PREFIX}/auth/refresh"
ME = f"{API_PREFIX}/auth/me"
CAP = auth_service.MAX_ACTIVE_SESSIONS


# --- helpers -------------------------------------------------------------------


def api_login(api: TestClient) -> Any:
    return api.post(LOGIN, data={"username": "alice", "password": STRONG_PASSWORD})


def cookie_of(api: TestClient) -> str:
    value = api.cookies.get(REFRESH_COOKIE)
    assert value is not None
    return value


def new_session() -> Session:
    return session_factory(fixture_engine())()


def service_login(username: str = "alice", password: str = STRONG_PASSWORD) -> Any:
    with new_session() as session:
        return auth_service.login(
            session, config.get_settings(), username=username, password=password,
            client_ip="127.0.0.1",
        )


def seed_tokens(user_id: int, count: int, *, start: datetime, step: timedelta,
                expired: bool = False) -> list[str]:
    """Add ``count`` single-token sessions issued at start, start+step, ...; returns
    their family ids. Expired ones expired an hour ago."""
    families = []
    with new_session() as session:
        for index in range(count):
            issued = start + step * index
            family = str(uuid.uuid4())
            families.append(family)
            expires = (utc_now() - timedelta(hours=1)) if expired else issued + timedelta(hours=8)
            if expires <= issued:
                issued = expires - timedelta(minutes=1)
            session.add(RefreshToken(
                user_id=user_id, token_hash=security.hash_refresh_token(
                    security.new_refresh_token()),
                family_id=family, issued_at=issued, expires_at=expires,
            ))
        session.commit()
    return families


def active_families(user_id: int) -> set[str]:
    with new_session() as session:
        at = utc_now()
        return set(session.scalars(select(RefreshToken.family_id).where(
            RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None),
            RefreshToken.expires_at > at)))


def audits(action: str) -> list[AuditLog]:
    with new_session() as session:
        return list(session.scalars(
            select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id)))


def token_count() -> int:
    with new_session() as session:
        return int(session.scalar(select(func.count()).select_from(RefreshToken)) or 0)


def user_row(user_id: int) -> User:
    with new_session() as session:
        user = session.get(User, user_id)
        assert user is not None
        return user


@pytest.fixture()
def alice(make_user: Callable[..., User]) -> User:
    return make_user()


# --- revoke-all touches only active tokens ----------------------------------------


def test_revoke_all_leaves_expired_tokens_untouched(alice: User) -> None:
    now = utc_now()
    seed_tokens(alice.id, 5, start=now - timedelta(days=3), step=timedelta(minutes=1),
                expired=True)
    with new_session() as session:
        before = {r.id: (r.revoked_at, r.replaced_by_id) for r in session.scalars(
            select(RefreshToken))}
        assert auth_service._revoke_all_for_user(session, alice.id, utc_now()) == 0
        session.commit()
        after = {r.id: (r.revoked_at, r.replaced_by_id) for r in session.scalars(
            select(RefreshToken))}
    assert after == before


def test_revoke_all_skips_already_revoked_tokens(alice: User) -> None:
    service_login()
    with new_session() as session:
        assert auth_service._revoke_all_for_user(session, alice.id, utc_now()) == 1
        session.commit()
        assert auth_service._revoke_all_for_user(session, alice.id, utc_now()) == 0


def test_password_change_revokes_at_most_the_active_sessions(alice: User) -> None:
    now = utc_now()
    seed_tokens(alice.id, 500, start=now - timedelta(days=5), step=timedelta(seconds=1),
                expired=True)
    seed_tokens(alice.id, CAP, start=now - timedelta(minutes=30), step=timedelta(seconds=1))
    with new_session() as session:
        expired_before = sorted((r.id, r.revoked_at) for r in session.scalars(
            select(RefreshToken).where(RefreshToken.expires_at <= utc_now())))
        user = session.get(User, alice.id)
        assert user is not None
        auth_service.change_password(
            session, config.get_settings(), user=user, current_password=STRONG_PASSWORD,
            new_password=OTHER_PASSWORD, client_ip=None)
    entry = audits("auth.password_change")[-1]
    assert entry.outcome == "success" and (entry.details or {})["revoked_count"] == CAP
    assert len(active_families(alice.id)) == 1  # only the new session
    with new_session() as session:
        expired_after = sorted((r.id, r.revoked_at) for r in session.scalars(
            select(RefreshToken).where(RefreshToken.expires_at <= utc_now())))
    assert expired_after == expired_before  # byte-for-byte the same rows


# --- the session limit -------------------------------------------------------------


def test_login_below_the_limit_evicts_nothing(alice: User) -> None:
    seed_tokens(alice.id, CAP - 1, start=utc_now() - timedelta(hours=1),
                step=timedelta(minutes=1))
    service_login()
    assert len(active_families(alice.id)) == CAP
    assert audits("auth.session_evicted") == []
    assert audits("auth.login")[-1].details is None


def test_login_at_the_limit_evicts_the_least_recently_used_session(alice: User) -> None:
    families = seed_tokens(alice.id, CAP, start=utc_now() - timedelta(hours=1),
                           step=timedelta(minutes=1))
    service_login()
    active = active_families(alice.id)
    assert len(active) == CAP
    assert families[0] not in active and set(families[1:]) <= active
    evicted = audits("auth.session_evicted")
    assert len(evicted) == 1
    assert (evicted[0].details or {})["family_id"] == families[0]
    assert (audits("auth.login")[-1].details or {}) == {"evicted_count": 1}


def test_least_recently_used_means_last_refresh_not_first_login(
    api: TestClient, alice: User
) -> None:
    # The oldest login is refreshed now, so the second-oldest is the one used least.
    assert api_login(api).status_code == 200
    first_cookie = cookie_of(api)
    seed_tokens(alice.id, CAP - 1, start=utc_now() + timedelta(seconds=1),
                step=timedelta(seconds=1))
    with new_session() as session:
        first_family = session.scalars(select(RefreshToken.family_id).where(
            RefreshToken.token_hash == security.hash_refresh_token(first_cookie))).one()
        second_oldest = session.scalars(select(RefreshToken.family_id).where(
            RefreshToken.user_id == alice.id, RefreshToken.family_id != first_family)
            .order_by(RefreshToken.issued_at)).first()
    original_now = auth_service.now
    later = utc_now() + timedelta(minutes=5)
    try:
        auth_service.now = lambda: later  # type: ignore[assignment]
        assert api.post(REFRESH).status_code == 200
        service_login()
    finally:
        auth_service.now = original_now  # type: ignore[assignment]
    active = active_families(alice.id)
    assert first_family in active and second_oldest not in active


def test_an_evicted_session_can_no_longer_refresh(api: TestClient, alice: User) -> None:
    assert api_login(api).status_code == 200
    old_cookie = cookie_of(api)
    seed_tokens(alice.id, CAP - 1, start=utc_now() + timedelta(seconds=1),
                step=timedelta(seconds=1))
    service_login()  # evicts the API client's session, the least recently used
    api.cookies.clear()
    api.cookies.set(REFRESH_COOKIE, old_cookie, domain="testserver.local",
                    path=f"{API_PREFIX}/auth")
    response = api.post(REFRESH)
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_refresh_token"


def test_eviction_audit_contains_no_token_material(alice: User) -> None:
    seed_tokens(alice.id, CAP, start=utc_now() - timedelta(hours=1), step=timedelta(minutes=1))
    service_login()
    entry = audits("auth.session_evicted")[0]
    assert set(entry.details or {}) == {"family_id", "last_used_at", "reason", "limit"}
    with new_session() as session:
        hashes = set(session.scalars(select(RefreshToken.token_hash)))
    text = repr(entry.details)
    assert not any(h in text for h in hashes)


def test_eviction_new_session_and_audit_are_one_transaction(
    alice: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed_tokens(alice.id, CAP, start=utc_now() - timedelta(hours=1), step=timedelta(minutes=1))
    before_active, before_tokens = active_families(alice.id), token_count()
    before_audits = len(audits("auth.session_evicted")) + len(audits("auth.login"))

    def fail(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("injected after eviction")

    monkeypatch.setattr(auth_service, "_issue", fail)
    with pytest.raises(RuntimeError, match="injected"):
        service_login()
    assert active_families(alice.id) == before_active
    assert token_count() == before_tokens
    assert len(audits("auth.session_evicted")) + len(audits("auth.login")) == before_audits
    assert user_row(alice.id).last_login_at is None


def test_the_limit_counts_only_unexpired_unrevoked_sessions(alice: User) -> None:
    seed_tokens(alice.id, 30, start=utc_now() - timedelta(days=2), step=timedelta(minutes=1),
                expired=True)
    revoked = seed_tokens(alice.id, 30, start=utc_now() - timedelta(hours=2),
                          step=timedelta(minutes=1))
    with new_session() as session:
        for family in revoked:
            auth_service._revoke_family(session, family, utc_now())
        session.commit()
    seed_tokens(alice.id, CAP - 1, start=utc_now() - timedelta(hours=1), step=timedelta(minutes=1))
    service_login()
    assert audits("auth.session_evicted") == []
    assert len(active_families(alice.id)) == CAP


def test_concurrent_logins_never_exceed_the_limit(alice: User) -> None:
    seed_tokens(alice.id, 15, start=utc_now() - timedelta(hours=1), step=timedelta(minutes=1))
    workers, barrier, errors = 12, threading.Barrier(12), []

    def worker() -> None:
        try:
            barrier.wait(timeout=30)
            service_login()
        except Exception as exc:  # noqa: BLE001 - reported below
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=120)
    assert errors == []
    assert len(active_families(alice.id)) == CAP
    assert len(audits("auth.session_evicted")) == 15 + workers - CAP
    assert len([a for a in audits("auth.login") if a.outcome == "success"]) == workers


# --- the locked re-check after the password check --------------------------------


def _during_login(monkeypatch: pytest.MonkeyPatch, action: Callable[[], None]) -> None:
    monkeypatch.setattr(auth_service, "_after_password_check", action)


def test_password_changed_during_login_is_refused_as_credentials_changed(
    alice: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    def change() -> None:
        with new_session() as session:
            user = session.get(User, alice.id)
            assert user is not None
            auth_service.change_password(
                session, config.get_settings(), user=user, current_password=STRONG_PASSWORD,
                new_password=OTHER_PASSWORD, client_ip=None)

    _during_login(monkeypatch, change)
    with pytest.raises(auth_service.CredentialsChanged) as caught:
        service_login()
    assert caught.value.status_code == 401 and caught.value.code == "credentials_changed"
    entry = audits("auth.login")[-1]
    assert entry.outcome == "failed" and (entry.details or {})["reason"] == "credentials_changed"
    assert len(active_families(alice.id)) == 1  # only the password change's own session


def test_credentials_changed_does_not_count_towards_lockout(
    alice: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    def change_hash() -> None:
        with new_session() as session:
            user = session.get(User, alice.id)
            assert user is not None
            user.password_hash = security.hash_password(OTHER_PASSWORD)
            session.commit()

    _during_login(monkeypatch, change_hash)
    for _ in range(config.get_settings().lockout_threshold + 1):
        with pytest.raises(auth_service.CredentialsChanged):
            service_login(password=STRONG_PASSWORD)
        with new_session() as session:  # put the checked hash back for the next round
            user = session.get(User, alice.id)
            assert user is not None
            user.password_hash = security.hash_password(STRONG_PASSWORD)
            session.commit()
    row = user_row(alice.id)
    assert row.failed_login_count == 0 and row.locked_until is None
    assert audits("auth.lockout") == []


@pytest.mark.parametrize("change", ["deactivate", "lock"])
def test_account_disabled_during_login_is_refused(
    alice: User, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    def disable() -> None:
        with new_session() as session:
            user = session.get(User, alice.id)
            assert user is not None
            if change == "deactivate":
                user.is_active = False
            else:
                user.locked_until = utc_now() + timedelta(minutes=10)
            session.commit()

    _during_login(monkeypatch, disable)
    with pytest.raises(auth_service.InvalidCredentials):
        service_login()
    entry = audits("auth.login")[-1]
    assert entry.outcome == "denied"
    assert (entry.details or {})["reason"] == ("inactive" if change == "deactivate" else "locked")
    assert active_families(alice.id) == set()


def test_must_change_flag_is_read_under_the_lock(
    alice: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    def require_change() -> None:
        with new_session() as session:
            user = session.get(User, alice.id)
            assert user is not None
            user.must_change_password = True
            session.commit()

    _during_login(monkeypatch, require_change)
    issued = service_login()
    assert issued.user.must_change_password is True


def _old_parameter_hash(password: str) -> str:
    from argon2 import PasswordHasher

    return PasswordHasher(time_cost=1, memory_cost=8, parallelism=1).hash(password)


def test_upgraded_hash_is_written_when_the_stored_hash_is_unchanged(alice: User) -> None:
    old = _old_parameter_hash(STRONG_PASSWORD)
    with new_session() as session:
        user = session.get(User, alice.id)
        assert user is not None
        user.password_hash = old
        session.commit()
    assert security.verify_password(STRONG_PASSWORD, old)[1] is not None  # asks to rehash
    service_login()
    stored = user_row(alice.id).password_hash
    assert stored != old and security.verify_password(STRONG_PASSWORD, stored)[0]


def test_upgraded_hash_is_not_written_over_a_hash_changed_meanwhile(
    alice: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = _old_parameter_hash(STRONG_PASSWORD)
    with new_session() as session:
        user = session.get(User, alice.id)
        assert user is not None
        user.password_hash = old
        session.commit()
    assert security.verify_password(STRONG_PASSWORD, old)[1] is not None  # asks to rehash
    replacement = security.hash_password(OTHER_PASSWORD)

    def change() -> None:
        with new_session() as session:
            user = session.get(User, alice.id)
            assert user is not None
            user.password_hash = replacement
            session.commit()

    _during_login(monkeypatch, change)
    with pytest.raises(auth_service.CredentialsChanged):
        service_login()
    assert user_row(alice.id).password_hash == replacement


# --- behaviour that must not change ------------------------------------------------


def test_refresh_rotation_keeps_the_session_count(api: TestClient, alice: User) -> None:
    assert api_login(api).status_code == 200
    for _ in range(5):
        before = api.cookies.get(REFRESH_COOKIE)
        response = api.post(REFRESH)
        assert response.status_code == 200
        assert api.cookies.get(REFRESH_COOKIE) != before
    assert len(active_families(alice.id)) == 1
    with new_session() as session:
        rows = list(session.scalars(select(RefreshToken).order_by(RefreshToken.id)))
    assert len(rows) == 6 and all(r.revoked_at is not None for r in rows[:-1])
    assert all(r.replaced_by_id == rows[i + 1].id for i, r in enumerate(rows[:-1]))


def test_reusing_a_rotated_token_still_ends_the_session(api: TestClient, alice: User) -> None:
    assert api_login(api).status_code == 200
    stolen = cookie_of(api)
    assert api.post(REFRESH).status_code == 200
    api.cookies.clear()
    api.cookies.set(REFRESH_COOKIE, stolen, domain="testserver.local", path=f"{API_PREFIX}/auth")
    assert api.post(REFRESH).status_code == 401
    assert active_families(alice.id) == set()
    assert (audits("auth.refresh")[-1].details or {})["reason"] == "reused_rotated_token"


def test_concurrent_refreshes_of_one_token_rotate_it_once(alice: User) -> None:
    issued = service_login()
    barrier, results = threading.Barrier(2), []

    def worker() -> None:
        with new_session() as session:
            barrier.wait(timeout=30)
            try:
                auth_service.refresh(session, config.get_settings(),
                                     raw_token=issued.refresh_token, client_ip=None)
                results.append("ok")
            except auth_service.InvalidRefreshToken:
                results.append("refused")

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert sorted(results) == ["ok", "refused"]
    with new_session() as session:
        unrevoked = session.scalar(select(func.count()).select_from(RefreshToken).where(
            RefreshToken.revoked_at.is_(None)))
    assert unrevoked in (0, 1)  # one rotation, or a detected reuse that ended the session


def test_an_authenticated_request_does_not_read_sessions(api: TestClient, alice: User) -> None:
    token = api_login(api).json()["access_token"]
    statements: list[str] = []
    engine = get_engine(config.get_settings())

    def capture(_conn: Any, _cursor: Any, statement: str, *_args: Any) -> None:
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", capture)
    try:
        assert api.get(ME, headers={"Authorization": f"Bearer {token}"}).status_code == 200
    finally:
        event.remove(engine, "before_cursor_execute", capture)
    assert statements and not any("refresh_tokens" in s for s in statements)
    assert len([s for s in statements if s.lstrip().upper().startswith("SELECT")]) == 1


# --- the locked write transaction (B6-0 immediate_transaction, now admitted in B6) ----


@pytest.mark.parametrize(
    ("pragma", "statement"),
    [("foreign_keys", "PRAGMA foreign_keys=OFF"), ("busy_timeout", "PRAGMA busy_timeout=1"),
     ("synchronous", "PRAGMA synchronous=NORMAL")],  # B6-FS: logins commit FULL
)
def test_admitted_transaction_refuses_a_wrong_setting_before_writing(
    alice: User, monkeypatch: pytest.MonkeyPatch, pragma: str, statement: str
) -> None:
    from threat_api.storage import admission

    original = admission.apply_connection_settings

    def wrong(raw: sqlite3.Connection, **kwargs: Any) -> None:
        original(raw, **kwargs)  # the settings as admission applies them, then a wrong one
        raw.execute(statement)

    monkeypatch.setattr(admission, "apply_connection_settings", wrong)
    before_tokens, before_audits = token_count(), len(audits("auth.login"))
    with pytest.raises(DatabaseSettingsInvalid) as caught:
        service_login()
    assert caught.value.detail.startswith(pragma)
    assert token_count() == before_tokens and len(audits("auth.login")) == before_audits
    assert user_row(alice.id).last_login_at is None


def test_admitted_transaction_refuses_a_database_not_in_wal_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, migrated_db: Path
) -> None:
    plain = tmp_path / "rollback-journal.db"
    connection = sqlite3.connect(plain)
    connection.execute("CREATE TABLE t(x)")
    connection.close()
    monkeypatch.setattr(immediate, "apply_settings", lambda raw, busy: (
        raw.execute("PRAGMA foreign_keys=ON"), raw.execute(f"PRAGMA busy_timeout={busy}"),
        raw.execute("PRAGMA synchronous=NORMAL")))
    settings = config.get_settings().model_copy(
        update={"database_url": f"sqlite:///{plain.as_posix()}"})
    with pytest.raises(DatabaseSettingsInvalid) as caught:
        with admission.write(settings, "login_failure") as tx:
            tx.execute(select(1))
    assert caught.value.detail.startswith("journal_mode")
    connection = sqlite3.connect(plain)
    assert connection.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
    connection.close()


def test_admitted_transaction_holds_the_write_lock(migrated_db: Path) -> None:
    settings = config.get_settings()
    with admission.write(settings, "login_failure") as tx:
        tx.execute(select(1))
        other = sqlite3.connect(migrated_db, timeout=0.2, isolation_level=None)
        try:
            with pytest.raises(sqlite3.OperationalError, match="locked|busy"):
                other.execute("BEGIN IMMEDIATE")
        finally:
            other.close()


def test_admitted_transaction_commits_or_rolls_back_as_a_whole(
    alice: User, migrated_db: Path
) -> None:
    settings = config.get_settings()
    with pytest.raises(RuntimeError):
        with admission.write(settings, "login_failure") as tx:
            user = tx.get(User, alice.id)
            assert user is not None
            user.failed_login_count = 3
            tx.flush()
            raise RuntimeError("roll back")
    assert user_row(alice.id).failed_login_count == 0
    with admission.write(settings, "login_failure") as tx:
        user = tx.get(User, alice.id)
        assert user is not None
        user.failed_login_count = 2
    assert user_row(alice.id).failed_login_count == 2


# --- refresh rate limits --------------------------------------------------------------


@pytest.fixture()
def limited_api(
    migrated_db: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[TestClient]:
    monkeypatch.setenv("THREAT_API_REFRESH_RATE_LIMIT", "3")
    monkeypatch.setenv("THREAT_API_REFRESH_IP_RATE_LIMIT", "5")
    monkeypatch.setenv("THREAT_API_LOGIN_RATE_LIMIT", "100")
    config.get_settings.cache_clear()
    with TestClient(create_app()) as client:
        yield client


def _login_as(client: TestClient, username: str) -> str:
    client.cookies.clear()
    assert client.post(LOGIN, data={"username": username,
                                    "password": STRONG_PASSWORD}).status_code == 200
    return str(client.cookies.get(REFRESH_COOKIE))


def _refresh_with(client: TestClient, cookie: str) -> tuple[int, str]:
    client.cookies.clear()
    client.cookies.set(REFRESH_COOKIE, cookie, domain="testserver.local",
                       path=f"{API_PREFIX}/auth")
    response = client.post(REFRESH)
    return response.status_code, str(client.cookies.get(REFRESH_COOKIE) or cookie)


def test_refresh_is_limited_per_user_across_sessions_without_writing(
    limited_api: TestClient, make_user: Callable[..., User]
) -> None:
    alice = make_user()
    cookies = [_login_as(limited_api, "alice") for _ in range(2)]
    tokens_before = token_count()
    statuses = []
    for index in range(4):
        status, cookies[index % 2] = _refresh_with(limited_api, cookies[index % 2])
        statuses.append(status)
    assert statuses == [200, 200, 200, 429]
    assert token_count() == tokens_before + 3  # the refused refresh wrote nothing
    assert len(audits("auth.refresh")) == 3
    assert len(active_families(alice.id)) == 2  # the refused session still works later


def test_refresh_is_limited_per_address_for_all_users(
    limited_api: TestClient, make_user: Callable[..., User]
) -> None:
    for name in ("alice", "bobby"):
        make_user(name)
    cookies = {name: _login_as(limited_api, name) for name in ("alice", "bobby")}
    statuses = []
    for index in range(6):
        name = ("alice", "bobby")[index % 2]
        status, cookies[name] = _refresh_with(limited_api, cookies[name])
        statuses.append(status)
    assert statuses == [200, 200, 200, 200, 200, 429]  # 3 + 2 per user, 5 per address


def test_refresh_limit_keys_and_logs_never_contain_token_material(
    limited_api: TestClient, make_user: Callable[..., User], caplog: pytest.LogCaptureFixture
) -> None:
    make_user()
    cookie = _login_as(limited_api, "alice")
    seen = [cookie]
    for _ in range(4):
        _status, cookie = _refresh_with(limited_api, cookie)
        seen.append(cookie)
    state = limited_api.app.state  # type: ignore[attr-defined]
    keys = list(state.refresh_user_limiter._hits) + list(state.refresh_ip_limiter._hits)
    assert keys and all(re.fullmatch(r"refresh-(ip:.+|user:\d+)", key) for key in keys)
    material = seen + [security.hash_refresh_token(c) for c in seen]
    assert not any(m in key for m in material for key in keys)
    assert not any(m in caplog.text for m in material)


def test_concurrent_refresh_requests_respect_the_limit(alice: User) -> None:
    from threat_api.core.rate_limit import SlidingWindowLimiter

    limiter = SlidingWindowLimiter(30, 60)
    allowed, barrier = [], threading.Barrier(50)

    def worker() -> None:
        barrier.wait(timeout=30)
        if limiter.hit(f"refresh-user:{alice.id}") is None:
            allowed.append(1)

    threads = [threading.Thread(target=worker) for _ in range(50)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert len(allowed) == 30


def test_refresh_limit_settings_have_safe_bounds(migrated_db: Path) -> None:
    settings = config.get_settings()
    assert (settings.refresh_rate_limit, settings.refresh_ip_rate_limit,
            settings.refresh_rate_window_seconds) == (30, 60, 60)
    for name, value in (("refresh_rate_limit", 0), ("refresh_ip_rate_limit", 0),
                        ("refresh_rate_window_seconds", 0), ("refresh_rate_limit", 1001)):
        with pytest.raises(ValueError):
            config.Settings.model_validate({**settings.model_dump(), name: value})
