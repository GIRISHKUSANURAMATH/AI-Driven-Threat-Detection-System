"""Logout regression tests (fix after the B2 audit).

Logout must end the refresh-token session using the refresh cookie alone, so it
still works after the 15-minute access token has expired.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from conftest import STRONG_PASSWORD
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from threat_api.api.v1.auth import REFRESH_COOKIE
from threat_api.config import get_settings
from threat_api.core import security
from threat_api.db.models import AuditLog, RefreshToken, User
from threat_api.main import API_PREFIX

LOGIN = f"{API_PREFIX}/auth/login"
REFRESH = f"{API_PREFIX}/auth/refresh"
LOGOUT = f"{API_PREFIX}/auth/logout"
ME = f"{API_PREFIX}/auth/me"
COOKIE_PATH = f"{API_PREFIX}/auth"


def sign_in(api: TestClient, username: str = "alice") -> tuple[str, str]:
    response = api.post(LOGIN, data={"username": username, "password": STRONG_PASSWORD})
    assert response.status_code == 200
    return str(response.json()["access_token"]), str(api.cookies[REFRESH_COOKIE])


def use_cookie(api: TestClient, value: str | None) -> None:
    """Replace (or remove) the client's refresh cookie."""
    api.cookies.clear()
    if value is not None:
        api.cookies.set(REFRESH_COOKIE, value, domain="testserver.local", path=COOKIE_PATH)


def expired_token(user: User) -> str:
    settings = get_settings()
    return security.create_access_token(
        user_id=user.id,
        role=user.role,
        password_changed_at=user.password_changed_at,
        secret=settings.require_jwt_secret(),
        issuer=settings.jwt_issuer,
        audience=settings.jwt_audience,
        lifetime=timedelta(minutes=15),
        now=datetime.now(UTC) - timedelta(minutes=20),
    )


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def tokens(db: Session) -> list[RefreshToken]:
    db.expire_all()
    return list(db.scalars(select(RefreshToken).order_by(RefreshToken.id)))


def logout_audits(db: Session) -> list[AuditLog]:
    db.expire_all()
    return list(
        db.scalars(select(AuditLog).where(AuditLog.action == "auth.logout").order_by(AuditLog.id))
    )


def assert_cookie_cleared(response: Any) -> None:
    header = response.headers["set-cookie"].lower()
    assert header.startswith(f"{REFRESH_COOKIE}=") and "max-age=0" in header
    assert f"path={COOKIE_PATH}" in header


# --- required regression cases -------------------------------------------------


def test_logout_with_a_valid_access_token(
    api: TestClient, make_user: Callable[..., User], db_session: Session
) -> None:
    make_user()
    access, cookie = sign_in(api)
    response = api.post(LOGOUT, headers=bearer(access))
    assert response.status_code == 204
    assert_cookie_cleared(response)
    assert all(row.revoked_at is not None for row in tokens(db_session))
    assert logout_audits(db_session)[-1].details == {
        "revoked_count": 1, "method": "refresh_cookie"
    }


def test_logout_with_an_expired_access_token_and_a_valid_cookie(
    api: TestClient, make_user: Callable[..., User], db_session: Session
) -> None:
    user = make_user()
    _access, cookie = sign_in(api)
    stale = expired_token(user)
    assert api.get(ME, headers=bearer(stale)).status_code == 401  # really expired
    response = api.post(LOGOUT, headers=bearer(stale))
    assert response.status_code == 204
    assert_cookie_cleared(response)
    assert all(row.revoked_at is not None for row in tokens(db_session))


def test_logout_with_no_access_token_and_a_valid_cookie(
    api: TestClient, make_user: Callable[..., User], db_session: Session
) -> None:
    make_user()
    sign_in(api)
    assert api.post(LOGOUT).status_code == 204
    assert all(row.revoked_at is not None for row in tokens(db_session))


def test_logout_revokes_every_token_of_the_session(
    api: TestClient, make_user: Callable[..., User], db_session: Session
) -> None:
    make_user()
    sign_in(api)
    assert api.post(REFRESH).status_code == 200  # the session now has two tokens
    assert api.post(REFRESH).status_code == 200  # ... and three
    other = TestClient(api.app)
    sign_in(other)  # a second, independent session
    response = api.post(LOGOUT)
    assert response.status_code == 204
    rows = tokens(db_session)
    first_family = rows[0].family_id
    session_rows = [row for row in rows if row.family_id == first_family]
    assert len(session_rows) == 3 and all(row.revoked_at is not None for row in session_rows)
    assert logout_audits(db_session)[-1].details == {
        "revoked_count": 1, "method": "refresh_cookie"  # 2 were already rotated out
    }
    assert other.post(REFRESH).status_code == 200  # the other session is untouched


@pytest.mark.parametrize("with_expired_token", [False, True])
def test_refresh_with_the_revoked_cookie_is_rejected(
    api: TestClient,
    make_user: Callable[..., User],
    db_session: Session,
    with_expired_token: bool,
) -> None:
    user = make_user()
    access, cookie = sign_in(api)
    headers = bearer(expired_token(user)) if with_expired_token else bearer(access)
    assert api.post(LOGOUT, headers=headers).status_code == 204
    use_cookie(api, cookie)
    refused = api.post(REFRESH)
    assert refused.status_code == 401
    assert refused.json()["error"]["code"] == "invalid_refresh_token"
    assert_cookie_cleared(refused)
    denied = db_session.scalars(
        select(AuditLog).where(AuditLog.action == "auth.refresh", AuditLog.outcome == "denied")
    ).one()
    assert denied.details == {"reason": "revoked", "revoked_count": 0}


@pytest.mark.parametrize("origin", ["http://evil.example.com", "null", "http://localhost:3000"])
def test_cross_origin_logout_is_rejected_and_revokes_nothing(
    api: TestClient, make_user: Callable[..., User], db_session: Session, origin: str
) -> None:
    make_user()
    access, _cookie = sign_in(api)
    for headers in ({"Origin": origin}, {"Origin": origin, **bearer(access)}):
        response = api.post(LOGOUT, headers=headers)
        assert response.status_code == 403
        assert response.json()["error"]["code"] == "origin_not_allowed"
    assert all(row.revoked_at is None for row in tokens(db_session))
    assert logout_audits(db_session) == []
    assert api.post(REFRESH).status_code == 200  # the session still works


def test_logout_from_the_dashboard_origin_is_allowed(
    api: TestClient, make_user: Callable[..., User]
) -> None:
    make_user()
    sign_in(api)
    response = api.post(LOGOUT, headers={"Origin": "http://localhost:5173"})
    assert response.status_code == 204


# --- other cases ---------------------------------------------------------------


@pytest.mark.parametrize("cookie", [None, "x" * 43, "not-a-token", ""])
def test_logout_with_nothing_valid_is_refused_without_an_audit_entry(
    api: TestClient,
    make_user: Callable[..., User],
    db_session: Session,
    cookie: str | None,
) -> None:
    user = make_user()
    for headers in ({}, bearer("garbage"), bearer(expired_token(user))):
        use_cookie(api, cookie)
        response = api.post(LOGOUT, headers=headers)
        assert response.status_code == 401
        assert response.json()["error"]["code"] == "not_authenticated"
        assert response.headers["www-authenticate"] == "Bearer"
    assert logout_audits(db_session) == []


def test_logout_with_only_a_valid_access_token_is_recorded(
    api: TestClient, make_user: Callable[..., User], db_session: Session
) -> None:
    make_user()
    access, _cookie = sign_in(api)
    use_cookie(api, None)
    response = api.post(LOGOUT, headers=bearer(access))
    assert response.status_code == 204
    assert logout_audits(db_session)[-1].details == {
        "revoked_count": 0, "method": "access_token"
    }


def test_logout_twice_is_harmless(
    api: TestClient, make_user: Callable[..., User], db_session: Session
) -> None:
    make_user()
    _access, cookie = sign_in(api)
    assert api.post(LOGOUT).status_code == 204
    use_cookie(api, cookie)
    assert api.post(LOGOUT).status_code == 204  # known but already revoked: nothing to do
    assert [row.details for row in logout_audits(db_session)] == [
        {"revoked_count": 1, "method": "refresh_cookie"},
        {"revoked_count": 0, "method": "refresh_cookie"},
    ]


def test_logout_audit_is_attributed_to_the_cookies_owner(
    api: TestClient, make_user: Callable[..., User], db_session: Session
) -> None:
    make_user("alice")
    make_user("bob")
    _alice_access, alice_cookie = sign_in(api, "alice")
    bob_access, _bob_cookie = sign_in(api, "bob")
    use_cookie(api, alice_cookie)
    assert api.post(LOGOUT, headers=bearer(bob_access)).status_code == 204
    entry = logout_audits(db_session)[-1]
    assert entry.username_snapshot == "alice"
    # Holding alice's cookie already allowed refreshing her session, so ending it
    # grants nothing new. Bob's own session is not affected.
    api.cookies.clear()
    assert api.get(ME, headers=bearer(bob_access)).status_code == 200


def test_logout_stores_and_logs_no_secrets(
    api: TestClient,
    make_user: Callable[..., User],
    migrated_db: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    user = make_user()
    access, cookie = sign_in(api)
    stale = expired_token(user)
    with caplog.at_level("DEBUG"):
        assert api.post(LOGOUT, headers=bearer(stale)).status_code == 204
    logged = caplog.text
    raw = b"".join(p.read_bytes() for p in migrated_db.parent.iterdir() if p.is_file())
    for secret in (cookie, access, stale, STRONG_PASSWORD):
        assert secret not in logged
        assert secret.encode() not in raw


def test_other_endpoints_still_require_a_valid_access_token(
    api: TestClient, make_user: Callable[..., User]
) -> None:
    user = make_user()
    sign_in(api)  # a valid refresh cookie is present
    stale = bearer(expired_token(user))
    assert api.get(ME).status_code == 401
    assert api.get(ME, headers=stale).status_code == 401
    change = {"current_password": STRONG_PASSWORD, "new_password": "Violet-Lantern-Harbour-77"}
    assert api.post(f"{API_PREFIX}/auth/change-password", json=change).status_code == 401
    assert api.post(
        f"{API_PREFIX}/auth/change-password", json=change, headers=stale
    ).status_code == 401
