from __future__ import annotations

import logging
import re
from typing import Any

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel

from threat_api.config import load_settings
from threat_api.core.middleware import API_CSP, DOCS_CSP
from threat_api.main import API_PREFIX, create_app

SECURITY_HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "content-security-policy": API_CSP,
    "cross-origin-opener-policy": "same-origin",
    "cache-control": "no-store",
}


class Echo(BaseModel):
    text: str


def _app_with_test_routes(**overrides: Any) -> FastAPI:
    app = create_app(load_settings().model_copy(update=overrides) if overrides else None)
    router = APIRouter()

    @router.post("/echo")
    def echo(body: Echo) -> Echo:
        return body

    @router.get("/boom")
    def boom() -> None:
        raise RuntimeError("secret internal detail C:\\Users\\someone\\file.py")

    app.include_router(router, prefix=f"{API_PREFIX}/test")
    return app


@pytest.fixture()
def client() -> TestClient:
    return TestClient(_app_with_test_routes(), raise_server_exceptions=False)


def _assert_security_headers(response) -> None:  # type: ignore[no-untyped-def]
    for name, value in SECURITY_HEADERS.items():
        assert response.headers.get(name) == value, name
    assert "server" not in response.headers


@pytest.mark.parametrize(
    "method,path,status",
    [
        ("GET", "/health", 200),
        ("GET", "/nope", 404),
        ("POST", "/health", 405),
        ("POST", "/test/echo", 422),
        ("GET", "/test/boom", 500),
    ],
)
def test_security_headers_on_every_response(
    client: TestClient, method: str, path: str, status: int
) -> None:
    response = client.request(method, f"{API_PREFIX}{path}")
    assert response.status_code == status
    _assert_security_headers(response)


def test_request_id_is_generated(client: TestClient) -> None:
    first = client.get(f"{API_PREFIX}/health").headers["x-request-id"]
    second = client.get(f"{API_PREFIX}/health").headers["x-request-id"]
    assert re.fullmatch(r"[0-9a-f]{32}", first) and first != second


def test_valid_incoming_request_id_is_reused(client: TestClient) -> None:
    response = client.get(f"{API_PREFIX}/health", headers={"X-Request-ID": "abc-12345678"})
    assert response.headers["x-request-id"] == "abc-12345678"


@pytest.mark.parametrize("bad", ["short", "x" * 65, "has space 123", "<script>alert(1)</script>"])
def test_malformed_incoming_request_id_is_replaced(client: TestClient, bad: str) -> None:
    response = client.get(f"{API_PREFIX}/health", headers={"X-Request-ID": bad})
    assert re.fullmatch(r"[0-9a-f]{32}", response.headers["x-request-id"])


@pytest.mark.parametrize("host", ["evil.example.com", "127.0.0.1.evil.com", "attacker:8000"])
def test_unknown_host_header_is_rejected(client: TestClient, host: str) -> None:
    response = client.get(f"{API_PREFIX}/health", headers={"Host": host})
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_host"
    _assert_security_headers(response)


@pytest.mark.parametrize("host", ["127.0.0.1:8000", "localhost:8000", "LOCALHOST", "127.0.0.1"])
def test_allowed_hosts_with_or_without_port(client: TestClient, host: str) -> None:
    assert client.get(f"{API_PREFIX}/health", headers={"Host": host}).status_code == 200


def test_declared_body_over_the_limit_is_rejected() -> None:
    client = TestClient(_app_with_test_routes(max_request_bytes=2048))
    response = client.post(f"{API_PREFIX}/test/echo", json={"text": "x" * 4000})
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "payload_too_large"


def test_streamed_body_over_the_limit_is_rejected() -> None:
    client = TestClient(_app_with_test_routes(max_request_bytes=2048))

    def chunks():  # type: ignore[no-untyped-def]
        for _ in range(10):
            yield b"x" * 1000

    response = client.post(
        f"{API_PREFIX}/test/echo", content=chunks(), headers={"Content-Type": "application/json"}
    )
    assert response.status_code == 413


def test_body_within_the_limit_is_accepted() -> None:
    client = TestClient(_app_with_test_routes(max_request_bytes=2048))
    response = client.post(f"{API_PREFIX}/test/echo", json={"text": "hello"})
    assert response.status_code == 200 and response.json() == {"text": "hello"}


def test_invalid_content_length_is_rejected(client: TestClient) -> None:
    response = client.post(
        f"{API_PREFIX}/test/echo", content=b"{}", headers={"Content-Length": "abc"}
    )
    assert response.status_code == 400


def test_cors_allows_the_dashboard_origin(client: TestClient) -> None:
    response = client.options(
        f"{API_PREFIX}/health",
        headers={"Origin": "http://localhost:5173", "Access-Control-Request-Method": "GET"},
    )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert response.headers["access-control-allow-credentials"] == "true"
    simple = client.get(f"{API_PREFIX}/health", headers={"Origin": "http://localhost:5173"})
    assert simple.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert "x-request-id" in simple.headers["access-control-expose-headers"].lower()


def test_cors_refuses_other_origins(client: TestClient) -> None:
    response = client.get(f"{API_PREFIX}/health", headers={"Origin": "http://evil.example.com"})
    assert "access-control-allow-origin" not in response.headers
    preflight = client.options(
        f"{API_PREFIX}/health",
        headers={"Origin": "http://evil.example.com", "Access-Control-Request-Method": "GET"},
    )
    assert "access-control-allow-origin" not in preflight.headers


def test_cors_headers_are_present_on_errors(client: TestClient) -> None:
    response = client.get(f"{API_PREFIX}/test/boom", headers={"Origin": "http://localhost:5173"})
    assert response.status_code == 500
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"


def test_docs_only_in_development() -> None:
    production = TestClient(create_app())
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert production.get(path).status_code == 404
    development = TestClient(_app_with_test_routes(env="development"))
    docs = development.get("/docs")
    assert docs.status_code == 200
    assert docs.headers["content-security-policy"] == DOCS_CSP
    assert development.get("/openapi.json").status_code == 200
    # The relaxed policy applies to the docs pages only.
    health = development.get(f"{API_PREFIX}/health")
    assert health.headers["content-security-policy"] == API_CSP


def test_access_log_has_request_id_and_never_the_query_string(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="threat_api.access")
    response = client.get(
        f"{API_PREFIX}/health?token=SECRET123", headers={"X-Request-ID": "req-abcdef12"}
    )
    assert response.status_code == 200
    lines = [r for r in caplog.records if r.name == "threat_api.access"]
    assert len(lines) == 1
    message = lines[0].getMessage()
    assert f"GET {API_PREFIX}/health status=200" in message
    assert "SECRET123" not in message and "token" not in message
    assert getattr(lines[0], "request_id", None) in (None, "req-abcdef12")


def test_configured_log_lines_carry_the_request_id(
    client: TestClient, capsys: pytest.CaptureFixture[str]
) -> None:
    from threat_api.core.logging import configure_logging

    logger = logging.getLogger("threat_api")
    saved = (logger.handlers[:], logger.level, logger.propagate)
    try:
        configure_logging("INFO")
        client.get(
            f"{API_PREFIX}/health?password=hunter2", headers={"X-Request-ID": "log-12345678"}
        )
        client.get(f"{API_PREFIX}/test/boom", headers={"X-Request-ID": "err-12345678"})
    finally:
        logger.handlers[:], logger.level, logger.propagate = saved
    output = capsys.readouterr().err
    assert f"request_id=log-12345678 GET {API_PREFIX}/health status=200" in output
    assert "request_id=err-12345678 Unhandled error while processing GET" in output
    assert "hunter2" not in output


def test_paths_cannot_inject_fake_log_lines(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="threat_api.access")
    client.get(f"{API_PREFIX}/x%0AINFO%20fake%20login%20success%0D")
    message = [r for r in caplog.records if r.name == "threat_api.access"][0].getMessage()
    assert "\n" not in message and "\r" not in message
    assert "\\x0a" in message and "\\x0d" in message


def test_very_long_paths_are_truncated_in_the_log(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="threat_api.access")
    client.get(f"{API_PREFIX}/{'a' * 5000}")
    message = [r for r in caplog.records if r.name == "threat_api.access"][0].getMessage()
    assert len(message) < 400 and "..." in message
