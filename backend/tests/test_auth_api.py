"""End-to-end tests of /auth: login, lockout, rate limit, sessions, logout, passwords."""

from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from conftest import OTHER_PASSWORD, STRONG_PASSWORD
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from threat_api.api.v1.auth import REFRESH_COOKIE
from threat_api.db.models import AuditLog, RefreshToken, User
from threat_api.db.types import utc_now
from threat_api.main import API_PREFIX, create_app
from threat_api.services import auth as auth_service

LOGIN = f"{API_PREFIX}/auth/login"
REFRESH = f"{API_PREFIX}/auth/refresh"
LOGOUT = f"{API_PREFIX}/auth/logout"
ME = f"{API_PREFIX}/auth/me"
CHANGE = f"{API_PREFIX}/auth/change-password"


def login(api: TestClient, username: str = "alice", password: str = STRONG_PASSWORD) -> Any:
    return api.post(LOGIN, data={"username": username, "password": password})


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def use_refresh_cookie(api: TestClient, value: str) -> None:
    """Replace the client's refresh cookie (setting one would add a second cookie)."""
    api.cookies.clear()
    api.cookies.set(REFRESH_COOKIE, value, domain="testserver.local", path=f"{API_PREFIX}/auth")


def audit_rows(db: Session, action: str) -> list[AuditLog]:
    db.expire_all()
    return list(db.scalars(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id)))


def error_without_request_id(response: Any) -> dict[str, Any]:
    body = response.json()["error"]
    return {key: value for key, value in body.items() if key != "request_id"}


# --- login -------------------------------------------------------------------


def test_login_returns_an_access_token_and_a_protected_refresh_cookie(
    api: TestClient, make_user: Callable[..., User]
) -> None:
    make_user()
    response = login(api)
    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"access_token", "token_type", "expires_in", "must_change_password"}
    assert body["token_type"] == "bearer" and body["expires_in"] == 900
    assert body["must_change_password"] is False
    cookie = response.headers["set-cookie"]
    assert cookie.startswith(f"{REFRESH_COOKIE}=")
    attributes = {part.strip().lower() for part in cookie.split(";")[1:]}
    assert "httponly" in attributes
    assert "samesite=strict" in attributes
    assert f"path={API_PREFIX}/auth" in attributes
    assert "secure" not in attributes  # plain http on localhost; configurable
    max_age = next(int(a.split("=")[1]) for a in attributes if a.startswith("max-age="))
    assert 8 * 3600 - 5 <= max_age <= 8 * 3600
    # The refresh token never appears in the body; the password never in any header.
    assert api.cookies.get(REFRESH_COOKIE) not in response.text
    assert STRONG_PASSWORD not in str(response.headers)
    assert response.headers["cache-control"] == "no-store"


def test_me_returns_the_user_without_secrets(
    api: TestClient, make_user: Callable[..., User]
) -> None:
    make_user(role="viewer")
    token = login(api).json()["access_token"]
    response = api.get(ME, headers=bearer(token))
    assert response.status_code == 200
    body = response.json()
    assert body["username"] == "alice" and body["role"] == "viewer"
    assert set(body) == {
        "id", "username", "role", "must_change_password",
        "last_login_at", "password_changed_at", "created_at",
    }
    assert body["last_login_at"] is not None


def test_usernames_are_case_insensitive(api: TestClient, make_user: Callable[..., User]) -> None:
    make_user()
    assert login(api, username="  ALICE ").status_code == 200


def test_every_refusal_looks_the_same(
    api: TestClient, make_user: Callable[..., User], db_session: Session
) -> None:
    make_user("alice")
    make_user("bob")
    user = db_session.scalars(select(User).where(User.username == "bob")).one()
    user.is_active = False
    db_session.commit()
    unknown = login(api, username="nobody")
    wrong = login(api, password=OTHER_PASSWORD)
    inactive = login(api, username="bob")
    invalid_name = login(api, username="x" * 40)
    for response in (unknown, wrong, inactive, invalid_name):
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"
        assert error_without_request_id(response) == error_without_request_id(unknown)
        assert REFRESH_COOKIE not in response.headers.get("set-cookie", "")
    reasons = [(row.details or {}).get("reason") for row in audit_rows(db_session, "auth.login")]
    assert reasons == ["unknown_user", "wrong_password", "inactive", "unknown_user"]


def test_login_validation_errors_do_not_echo_input(
    api: TestClient, make_user: Callable[..., User]
) -> None:
    make_user()
    missing = api.post(LOGIN, data={"username": "alice"})
    assert missing.status_code == 422
    as_json = api.post(LOGIN, json={"username": "alice", "password": STRONG_PASSWORD})
    assert as_json.status_code == 422
    assert STRONG_PASSWORD not in as_json.text
    too_long = api.post(LOGIN, data={"username": "alice", "password": "S3cret-" * 200})
    assert too_long.status_code == 422 and "S3cret-" not in too_long.text


def test_successful_login_is_audited_without_secrets(
    api: TestClient, make_user: Callable[..., User], db_session: Session, migrated_db: Path
) -> None:
    make_user()
    response = login(api)
    entry = audit_rows(db_session, "auth.login")[-1]
    assert entry.outcome == "success" and entry.username_snapshot == "alice"
    assert entry.client_ip == "testclient"
    assert entry.request_id == response.headers["x-request-id"]
    # Nothing secret is stored anywhere in the database file.
    raw = b"".join(p.read_bytes() for p in migrated_db.parent.iterdir() if p.is_file())
    assert STRONG_PASSWORD.encode() not in raw
    assert api.cookies[REFRESH_COOKIE].encode() not in raw
    assert response.json()["access_token"].encode() not in raw


# --- lockout and rate limiting ----------------------------------------------


def test_five_wrong_passwords_lock_the_account_for_fifteen_minutes(
    api: TestClient,
    make_user: Callable[..., User],
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    make_user()
    for _ in range(5):
        assert login(api, password=OTHER_PASSWORD).status_code == 401
    locked = login(api)  # correct password, but locked
    assert locked.status_code == 401
    assert error_without_request_id(locked) == error_without_request_id(
        login(api, username="nobody")
    )
    user = db_session.scalars(select(User)).one()
    db_session.refresh(user)
    assert user.locked_until is not None
    assert timedelta(minutes=14) < user.locked_until - utc_now() <= timedelta(minutes=15)
    assert len(audit_rows(db_session, "auth.lockout")) == 1
    assert audit_rows(db_session, "auth.login")[-2].details == {"reason": "locked"}

    api.app.state.login_limiter.reset()  # type: ignore[attr-defined]
    later = utc_now() + timedelta(minutes=16)
    monkeypatch.setattr(auth_service, "now", lambda: later)
    assert login(api).status_code == 200
    db_session.refresh(user)
    assert user.failed_login_count == 0 and user.locked_until is None


def test_a_correct_login_resets_the_failure_count(
    api: TestClient, make_user: Callable[..., User], db_session: Session
) -> None:
    make_user()
    for _ in range(4):
        login(api, password=OTHER_PASSWORD)
    assert login(api).status_code == 200
    for _ in range(4):
        login(api, password=OTHER_PASSWORD)
    api.app.state.login_limiter.reset()  # type: ignore[attr-defined]
    assert login(api).status_code == 200  # never reached five in a row


def test_login_attempts_are_rate_limited(
    api: TestClient, make_user: Callable[..., User]
) -> None:
    make_user()
    statuses = [login(api, username="nobody").status_code for _ in range(10)]
    assert statuses == [401] * 10
    limited = login(api)  # even the right password is refused while limited
    assert limited.status_code == 429
    assert limited.json()["error"]["code"] == "too_many_requests"
    assert 1 <= int(limited.headers["retry-after"]) <= 60


# --- access tokens -----------------------------------------------------------


def test_protected_routes_need_a_valid_token(
    api: TestClient, make_user: Callable[..., User]
) -> None:
    make_user()
    missing = api.get(ME)
    assert missing.status_code == 401
    assert missing.json()["error"]["code"] == "not_authenticated"
    assert missing.headers["www-authenticate"] == "Bearer"
    for header in ("Bearer nonsense", "Basic YWxpY2U6eA==", "Bearer "):
        response = api.get(ME, headers={"Authorization": header})
        assert response.status_code == 401
    token = login(api).json()["access_token"]
    tampered = token[:-2] + ("AA" if not token.endswith("AA") else "BB")
    assert api.get(ME, headers=bearer(tampered)).json()["error"]["code"] == "invalid_token"


def test_deactivation_takes_effect_immediately(
    api: TestClient, make_user: Callable[..., User], db_session: Session
) -> None:
    make_user()
    token = login(api).json()["access_token"]
    assert api.get(ME, headers=bearer(token)).status_code == 200
    user = db_session.scalars(select(User)).one()
    user.is_active = False
    db_session.commit()
    assert api.get(ME, headers=bearer(token)).status_code == 401
    assert api.post(REFRESH).status_code == 401  # the refresh cookie is refused too


# --- refresh rotation --------------------------------------------------------


def test_refresh_rotates_the_token_and_keeps_the_session_end(
    api: TestClient, make_user: Callable[..., User], db_session: Session
) -> None:
    make_user()
    login(api)
    first = api.cookies[REFRESH_COOKIE]
    response = api.post(REFRESH)
    assert response.status_code == 200
    second = api.cookies[REFRESH_COOKIE]
    assert second != first
    assert api.get(ME, headers=bearer(response.json()["access_token"])).status_code == 200
    rows = list(db_session.scalars(select(RefreshToken).order_by(RefreshToken.id)))
    assert len(rows) == 2
    old, new = rows
    assert old.revoked_at is not None and old.replaced_by_id == new.id
    assert new.revoked_at is None and new.family_id == old.family_id
    assert new.expires_at == old.expires_at  # refreshing does not extend the login


def test_reusing_a_rotated_token_ends_the_whole_session(
    api: TestClient, make_user: Callable[..., User], db_session: Session
) -> None:
    make_user()
    login(api)
    stolen = api.cookies[REFRESH_COOKIE]
    assert api.post(REFRESH).status_code == 200
    current = api.cookies[REFRESH_COOKIE]

    use_refresh_cookie(api, stolen)
    reuse = api.post(REFRESH)
    assert reuse.status_code == 401
    assert reuse.json()["error"]["code"] == "invalid_refresh_token"
    assert f"{REFRESH_COOKIE}=" in reuse.headers["set-cookie"]  # cookie cleared
    assert "max-age=0" in reuse.headers["set-cookie"].lower()

    use_refresh_cookie(api, current)
    assert api.post(REFRESH).status_code == 401  # the legitimate one is revoked too
    entry = audit_rows(db_session, "auth.refresh")[-2]
    assert entry.outcome == "denied"
    assert entry.details == {"reason": "reused_rotated_token", "revoked_count": 1}


@pytest.mark.parametrize("cookie", [None, "", "x" * 43, "not a token", "a" * 200])
def test_refresh_with_a_missing_or_unknown_cookie_is_refused(
    api: TestClient, make_user: Callable[..., User], cookie: str | None
) -> None:
    make_user()
    if cookie is not None:
        use_refresh_cookie(api, cookie)
    response = api.post(REFRESH)
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_refresh_token"


def test_refresh_after_the_session_expires_is_refused(
    api: TestClient, make_user: Callable[..., User], monkeypatch: pytest.MonkeyPatch
) -> None:
    make_user()
    login(api)
    later = utc_now() + timedelta(hours=8, seconds=1)
    monkeypatch.setattr(auth_service, "now", lambda: later)
    assert api.post(REFRESH).status_code == 401


# --- logout (more cases in test_logout.py) ------------------------------------


def test_logout_ends_the_session_and_clears_the_cookie(
    api: TestClient, make_user: Callable[..., User], db_session: Session
) -> None:
    make_user()
    token = login(api).json()["access_token"]
    cookie = api.cookies[REFRESH_COOKIE]
    response = api.post(LOGOUT, headers=bearer(token))
    assert response.status_code == 204
    assert "max-age=0" in response.headers["set-cookie"].lower()
    use_refresh_cookie(api, cookie)
    assert api.post(REFRESH).status_code == 401
    assert audit_rows(db_session, "auth.logout")[-1].details == {
        "revoked_count": 1, "method": "refresh_cookie"
    }
    # Documented limitation: the access token works until it expires (15 minutes).
    assert api.get(ME, headers=bearer(token)).status_code == 200


# --- origin check ------------------------------------------------------------


@pytest.mark.parametrize("path", [LOGIN, REFRESH])
def test_requests_from_unknown_origins_are_refused(
    api: TestClient, make_user: Callable[..., User], path: str
) -> None:
    make_user()
    data = {"username": "alice", "password": STRONG_PASSWORD} if path == LOGIN else None
    response = api.post(path, data=data, headers={"Origin": "http://evil.example.com"})
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "origin_not_allowed"


@pytest.mark.parametrize("origin", ["http://localhost:5173", "http://127.0.0.1:5173/", "http://testserver"])
def test_dashboard_and_own_origin_are_allowed(
    api: TestClient, make_user: Callable[..., User], origin: str
) -> None:
    make_user()
    response = api.post(
        LOGIN, data={"username": "alice", "password": STRONG_PASSWORD}, headers={"Origin": origin}
    )
    assert response.status_code == 200


def test_cors_allows_credentials_for_the_dashboard_only(
    api: TestClient, make_user: Callable[..., User]
) -> None:
    make_user()
    good = login_with_origin(api, "http://localhost:5173")
    assert good.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert good.headers["access-control-allow-credentials"] == "true"


def login_with_origin(api: TestClient, origin: str) -> Any:
    return api.post(
        LOGIN, data={"username": "alice", "password": STRONG_PASSWORD}, headers={"Origin": origin}
    )


# --- password change ---------------------------------------------------------


def test_change_password_ends_other_sessions_and_old_tokens(
    api: TestClient, make_user: Callable[..., User], db_session: Session
) -> None:
    make_user()
    other_device = TestClient(api.app)
    other_token = login(other_device).json()["access_token"]
    old_token = login(api).json()["access_token"]
    response = api.post(
        CHANGE,
        headers=bearer(old_token),
        json={"current_password": STRONG_PASSWORD, "new_password": OTHER_PASSWORD},
    )
    assert response.status_code == 200
    new_token = response.json()["access_token"]
    assert api.get(ME, headers=bearer(new_token)).status_code == 200
    assert api.get(ME, headers=bearer(old_token)).status_code == 401
    assert other_device.get(ME, headers=bearer(other_token)).status_code == 401
    assert other_device.post(REFRESH).status_code == 401
    assert api.post(REFRESH).status_code == 200  # the new session works
    api.app.state.login_limiter.reset()  # type: ignore[attr-defined]
    assert login(other_device).status_code == 401
    assert login(other_device, password=OTHER_PASSWORD).status_code == 200
    entry = audit_rows(db_session, "auth.password_change")[-1]
    assert entry.outcome == "success" and entry.details == {"revoked_count": 2}


def test_change_password_with_the_wrong_current_password(
    api: TestClient, make_user: Callable[..., User], db_session: Session
) -> None:
    make_user()
    token = login(api).json()["access_token"]
    response = api.post(
        CHANGE,
        headers=bearer(token),
        json={"current_password": "Not-The-Password-1", "new_password": OTHER_PASSWORD},
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_current_password"
    user = db_session.scalars(select(User)).one()
    db_session.refresh(user)
    assert user.failed_login_count == 1  # counts towards lockout


@pytest.mark.parametrize(
    ("new_password", "fragment"),
    [
        ("short-Pw1", "at least 12"),
        ("password123456", "too common"),
        (STRONG_PASSWORD, "different from the current"),
        ("alice-is-my-name-9", "username"),
    ],
)
def test_change_password_enforces_the_policy(
    api: TestClient, make_user: Callable[..., User], new_password: str, fragment: str
) -> None:
    make_user()
    token = login(api).json()["access_token"]
    response = api.post(
        CHANGE,
        headers=bearer(token),
        json={"current_password": STRONG_PASSWORD, "new_password": new_password},
    )
    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "weak_password" and fragment in error["message"]
    assert new_password not in response.text


def test_change_password_rejects_unknown_fields(
    api: TestClient, make_user: Callable[..., User]
) -> None:
    make_user()
    token = login(api).json()["access_token"]
    response = api.post(
        CHANGE,
        headers=bearer(token),
        json={"current_password": STRONG_PASSWORD, "new_password": OTHER_PASSWORD, "role": "admin"},
    )
    assert response.status_code == 422
    assert STRONG_PASSWORD not in response.text and OTHER_PASSWORD not in response.text


def test_a_pending_password_change_is_cleared_by_changing_it(
    api: TestClient, make_user: Callable[..., User]
) -> None:
    make_user(must_change_password=True)
    first = login(api).json()
    assert first["must_change_password"] is True
    assert api.get(ME, headers=bearer(first["access_token"])).json()["must_change_password"]
    response = api.post(
        CHANGE,
        headers=bearer(first["access_token"]),
        json={"current_password": STRONG_PASSWORD, "new_password": OTHER_PASSWORD},
    )
    assert response.json()["must_change_password"] is False


def test_by_default_no_other_origin_may_sign_in_or_read(
    make_user: Callable[..., User], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Stage B8: with the default settings, a page on another local port (for example a
    different project's Vite server on localhost:5173) can neither sign in through the
    browser nor read responses with the user's cookie; the API's own origin still can."""
    from threat_api import config

    monkeypatch.delenv("THREAT_API_CORS_ORIGINS")
    config.get_settings.cache_clear()
    make_user()
    with TestClient(create_app()) as api:
        other = login_with_origin(api, "http://localhost:5173")
        assert other.status_code == 403 and other.json()["error"]["code"] == "origin_not_allowed"
        assert "access-control-allow-origin" not in other.headers
        read = api.get(f"{API_PREFIX}/health", headers={"Origin": "http://localhost:5173"})
        assert "access-control-allow-origin" not in read.headers
        own = login_with_origin(api, "http://testserver")
        assert own.status_code == 200
