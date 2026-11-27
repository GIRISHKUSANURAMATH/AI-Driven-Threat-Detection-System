"""Role-based access control: enforced on the server, from the stored role."""

from __future__ import annotations

from collections.abc import Callable

import pytest
from conftest import STRONG_PASSWORD
from fastapi import Depends, FastAPI
from fastapi.routing import iter_route_contexts
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from threat_api.api import deps
from threat_api.db.models import AuditLog, User
from threat_api.main import API_PREFIX, create_app

ROLES = ("viewer", "analyst", "admin")


def _app_with_role_routes() -> FastAPI:
    """The real app plus test-only routes, one per minimum role (not shipped)."""
    app = create_app()
    for role in ROLES:
        app.add_api_route(f"/test-only/{role}", _endpoint_for(role), methods=["GET"])
    return app


def _endpoint_for(role: str) -> Callable[..., dict[str, str]]:
    def endpoint(user: User = Depends(deps.require_role(role))) -> dict[str, str]:  # noqa: B008
        return {"user": user.username}

    return endpoint


@pytest.fixture()
def role_api(migrated_db: object) -> TestClient:
    return TestClient(_app_with_role_routes())


def _token(client: TestClient, username: str) -> str:
    response = client.post(
        f"{API_PREFIX}/auth/login", data={"username": username, "password": STRONG_PASSWORD}
    )
    assert response.status_code == 200, response.text
    return str(response.json()["access_token"])


@pytest.mark.parametrize("user_role", ROLES)
def test_role_matrix(
    role_api: TestClient, make_user: Callable[..., User], user_role: str
) -> None:
    make_user(user_role, role=user_role)
    token = _token(role_api, user_role)
    for route_role in ROLES:
        response = role_api.get(
            f"/test-only/{route_role}", headers={"Authorization": f"Bearer {token}"}
        )
        allowed = ROLES.index(user_role) >= ROLES.index(route_role)
        assert response.status_code == (200 if allowed else 403), (user_role, route_role)
        if not allowed:
            assert response.json()["error"]["code"] == "forbidden"


def test_denials_are_audited(
    role_api: TestClient, make_user: Callable[..., User], db_session: Session
) -> None:
    make_user("vera", role="viewer")
    token = _token(role_api, "vera")
    role_api.get("/test-only/admin?secret=1", headers={"Authorization": f"Bearer {token}"})
    entry = db_session.scalars(select(AuditLog).where(AuditLog.action == "authz.denied")).one()
    assert entry.outcome == "denied" and entry.username_snapshot == "vera"
    assert entry.details == {
        "method": "GET", "path": "/test-only/admin", "required_role": "admin", "role": "viewer"
    }


def test_the_stored_role_wins_over_the_token(
    role_api: TestClient, make_user: Callable[..., User], db_session: Session
) -> None:
    make_user("ada", role="admin")
    token = _token(role_api, "ada")  # token says "admin"
    headers = {"Authorization": f"Bearer {token}"}
    assert role_api.get("/test-only/admin", headers=headers).status_code == 200
    user = db_session.scalars(select(User).where(User.username == "ada")).one()
    user.role = "viewer"
    db_session.commit()
    assert role_api.get("/test-only/admin", headers=headers).status_code == 403
    assert role_api.get("/test-only/viewer", headers=headers).status_code == 200


def test_a_pending_password_change_blocks_role_routes(
    role_api: TestClient, make_user: Callable[..., User]
) -> None:
    make_user("newbie", role="admin", must_change_password=True)
    token = _token(role_api, "newbie")
    headers = {"Authorization": f"Bearer {token}"}
    response = role_api.get("/test-only/viewer", headers=headers)
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "password_change_required"
    assert role_api.get(f"{API_PREFIX}/auth/me", headers=headers).status_code == 200


def test_unknown_roles_cannot_be_required() -> None:
    with pytest.raises(ValueError):
        deps.require_role("superuser")


# Every route of the real app and who may call it. A new route must be added here,
# with its access rule, or this test fails.
EXPECTED_ACCESS: dict[tuple[str, str], object] = {
    ("GET", f"{API_PREFIX}/health"): "public",
    ("POST", f"{API_PREFIX}/auth/login"): "public",
    ("POST", f"{API_PREFIX}/auth/refresh"): "public",
    # Authenticated by the refresh cookie (access token optional); see test_logout.py.
    ("POST", f"{API_PREFIX}/auth/logout"): "public",
    ("GET", f"{API_PREFIX}/auth/me"): [("viewer", True)],
    ("POST", f"{API_PREFIX}/auth/change-password"): [("viewer", True)],
    ("GET", f"{API_PREFIX}/health/ready"): [("admin", False)],
    ("GET", f"{API_PREFIX}/models"): [("viewer", False)],
    ("GET", f"{API_PREFIX}/models/active"): [("viewer", False)],
    ("GET", f"{API_PREFIX}/models/{{version}}"): [("viewer", False)],
    ("GET", f"{API_PREFIX}/detections/schema"): [("viewer", False)],
    ("POST", f"{API_PREFIX}/detections/analyze/flow"): [("analyst", False)],
    ("POST", f"{API_PREFIX}/detections/analyze"): [("analyst", False)],
    ("POST", f"{API_PREFIX}/detections/runs"): [("analyst", False)],
    ("GET", f"{API_PREFIX}/detections/runs"): [("viewer", False)],
    ("GET", f"{API_PREFIX}/detections/runs/{{run_id}}"): [("viewer", False)],
    ("GET", f"{API_PREFIX}/detections/runs/{{run_id}}/records"): [("viewer", False)],
    ("GET", f"{API_PREFIX}/detections/runs/{{run_id}}/records/{{row_number}}"): [
        ("viewer", False)
    ],
    ("GET", f"{API_PREFIX}/detections/runs/{{run_id}}/export.csv"): [("analyst", False)],
    # stage B6: alerts (viewers read; analysts and admins act)
    ("GET", f"{API_PREFIX}/detections/runs/{{run_id}}/alerts"): [("viewer", False)],
    ("GET", f"{API_PREFIX}/alerts/{{alert_id}}"): [("viewer", False)],
    ("GET", f"{API_PREFIX}/alerts/{{alert_id}}/members"): [("viewer", False)],
    ("GET", f"{API_PREFIX}/alerts/{{alert_id}}/events"): [("viewer", False)],
    ("POST", f"{API_PREFIX}/alerts/{{alert_id}}/actions"): [("analyst", False)],
    # stage B7: dashboard support (read only; assignment candidates for analysts)
    ("GET", f"{API_PREFIX}/alerts"): [("viewer", False)],
    ("GET", f"{API_PREFIX}/dashboard/summary"): [("viewer", False)],
    ("GET", f"{API_PREFIX}/users/assignable"): [("analyst", False)],
    # stage B8: administration views (read only)
    ("GET", f"{API_PREFIX}/admin/audit"): [("admin", False)],
    ("GET", f"{API_PREFIX}/admin/users"): [("admin", False)],
}


def test_every_route_declares_its_access_rule() -> None:
    actual: dict[tuple[str, str], object] = {}
    # iter_route_contexts is how FastAPI itself walks included routers (for OpenAPI).
    for route in iter_route_contexts(create_app().routes):
        if route.methods is None:
            continue  # not an endpoint (e.g. a mount)
        assert route.path is not None
        for method in route.methods:
            key = (method, route.path)
            access = deps.route_access(route.dependant)
            if key in deps.PUBLIC_ROUTES:
                assert access == [], f"{key} is public but also declares a role"
                actual[key] = "public"
            else:
                assert len(access) == 1, f"{key} must use exactly one access dependency"
                actual[key] = access
    assert actual == EXPECTED_ACCESS
    assert set(deps.PUBLIC_ROUTES) <= set(actual)
