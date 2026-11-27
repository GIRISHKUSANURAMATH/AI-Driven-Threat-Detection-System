from __future__ import annotations

import logging

import pytest
from fastapi import APIRouter
from fastapi.testclient import TestClient
from pydantic import BaseModel, Field

from threat_api.core.errors import AppError
from threat_api.main import API_PREFIX, create_app


class Payload(BaseModel):
    count: int = Field(ge=0)
    name: str


@pytest.fixture()
def client() -> TestClient:
    app = create_app()
    router = APIRouter()

    @router.post("/validate")
    def validate(body: Payload) -> Payload:
        return body

    @router.get("/conflict")
    def conflict() -> None:
        raise AppError(409, "duplicate_thing", "That thing already exists.")

    @router.get("/crash")
    def crash() -> None:
        raise ValueError("password=hunter2 at D:\\secret\\path.py line 12")

    app.include_router(router, prefix=f"{API_PREFIX}/t")
    return TestClient(app, raise_server_exceptions=False)


def _error(response) -> dict:  # type: ignore[no-untyped-def,type-arg]
    body = response.json()
    assert set(body) == {"error"}
    assert body["error"]["request_id"] == response.headers["x-request-id"]
    return body["error"]  # type: ignore[no-any-return]


def test_not_found(client: TestClient) -> None:
    response = client.get(f"{API_PREFIX}/missing")
    assert response.status_code == 404
    error = _error(response)
    assert error["code"] == "not_found" and error["message"] == "Not found."


def test_method_not_allowed_keeps_allow_header(client: TestClient) -> None:
    response = client.delete(f"{API_PREFIX}/health")
    assert response.status_code == 405
    assert _error(response)["code"] == "method_not_allowed"
    assert "GET" in response.headers["allow"]


def test_validation_error_lists_problems_without_echoing_input(client: TestClient) -> None:
    response = client.post(
        f"{API_PREFIX}/t/validate", json={"count": -5, "name": 123, "secret": "TOPSECRET"}
    )
    assert response.status_code == 422
    error = _error(response)
    assert error["code"] == "validation_error"
    locations = {tuple(item["loc"]) for item in error["details"]}
    assert ("body", "count") in locations and ("body", "name") in locations
    for item in error["details"]:
        assert set(item) == {"loc", "msg", "type"}
    assert "TOPSECRET" not in response.text and "-5" not in response.text


def test_malformed_json_is_a_validation_error(client: TestClient) -> None:
    response = client.post(
        f"{API_PREFIX}/t/validate",
        content=b"{not json",
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 422
    assert "{not json" not in response.text


def test_app_error_is_passed_through(client: TestClient) -> None:
    response = client.get(f"{API_PREFIX}/t/conflict")
    assert response.status_code == 409
    error = _error(response)
    assert error == {
        "code": "duplicate_thing",
        "message": "That thing already exists.",
        "request_id": response.headers["x-request-id"],
    }


def test_unhandled_error_is_generic_and_logged_with_request_id(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.ERROR, logger="threat_api.errors")
    response = client.get(f"{API_PREFIX}/t/crash", headers={"X-Request-ID": "crash-12345678"})
    assert response.status_code == 500
    error = _error(response)
    assert error["code"] == "internal_error"
    assert error["message"] == "An internal error occurred."
    for leak in ("hunter2", "password", "secret", "path.py", "ValueError", "Traceback"):
        assert leak not in response.text
    logged = [r for r in caplog.records if r.name == "threat_api.errors"]
    assert logged and logged[0].exc_info is not None  # full detail stays in the server log
    assert error["request_id"] == "crash-12345678"
