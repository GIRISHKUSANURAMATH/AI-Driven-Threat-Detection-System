from __future__ import annotations

import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx2
import pytest
from fastapi.testclient import TestClient

from threat_api import run
from threat_api.main import API_PREFIX, create_app


@pytest.fixture()
def client() -> TestClient:
    return TestClient(create_app())


def test_health_returns_ok(client: TestClient) -> None:
    response = client.get(f"{API_PREFIX}/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.headers["content-type"].startswith("application/json")


def test_health_reveals_nothing_else(client: TestClient) -> None:
    body = client.get(f"{API_PREFIX}/health").json()
    assert set(body) == {"status"}


def test_health_rejects_other_methods(client: TestClient) -> None:
    assert client.post(f"{API_PREFIX}/health").status_code == 405


def test_unknown_route_is_404(client: TestClient) -> None:
    assert client.get(f"{API_PREFIX}/does-not-exist").status_code == 404
    assert client.get("/health").status_code == 404  # only the versioned path exists


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
def test_interactive_docs_are_disabled(client: TestClient, path: str) -> None:
    assert client.get(path).status_code == 404


EXPECTED_ROUTES = {
    f"{API_PREFIX}/health": {"get"},
    f"{API_PREFIX}/auth/login": {"post"},
    f"{API_PREFIX}/auth/refresh": {"post"},
    f"{API_PREFIX}/auth/logout": {"post"},
    f"{API_PREFIX}/auth/me": {"get"},
    f"{API_PREFIX}/auth/change-password": {"post"},
    f"{API_PREFIX}/health/ready": {"get"},
    f"{API_PREFIX}/models": {"get"},
    f"{API_PREFIX}/models/active": {"get"},
    f"{API_PREFIX}/models/{{version}}": {"get"},
    f"{API_PREFIX}/detections/schema": {"get"},
    f"{API_PREFIX}/detections/analyze/flow": {"post"},
    f"{API_PREFIX}/detections/analyze": {"post"},
    f"{API_PREFIX}/detections/runs": {"get", "post"},
    f"{API_PREFIX}/detections/runs/{{run_id}}": {"get"},
    f"{API_PREFIX}/detections/runs/{{run_id}}/records": {"get"},
    f"{API_PREFIX}/detections/runs/{{run_id}}/records/{{row_number}}": {"get"},
    f"{API_PREFIX}/detections/runs/{{run_id}}/export.csv": {"get"},
    f"{API_PREFIX}/detections/runs/{{run_id}}/alerts": {"get"},
    f"{API_PREFIX}/alerts/{{alert_id}}": {"get"},
    f"{API_PREFIX}/alerts/{{alert_id}}/members": {"get"},
    f"{API_PREFIX}/alerts/{{alert_id}}/events": {"get"},
    f"{API_PREFIX}/alerts/{{alert_id}}/actions": {"post"},
    # stage B7/B8: dashboard support and administration views (all read only)
    f"{API_PREFIX}/alerts": {"get"},
    f"{API_PREFIX}/dashboard/summary": {"get"},
    f"{API_PREFIX}/users/assignable": {"get"},
    f"{API_PREFIX}/admin/audit": {"get"},
    f"{API_PREFIX}/admin/users": {"get"},
}


def test_only_expected_routes_exist() -> None:
    # The OpenAPI document is generated in-process (it is not served: openapi_url is None).
    schema = create_app().openapi()
    assert {path: set(methods) for path, methods in schema["paths"].items()} == EXPECTED_ROUTES


def test_creating_the_app_has_no_side_effects(tmp_path: Path, isolated_settings: Path) -> None:
    """Importing and creating the app must not load the ML stack, open a database
    connection or write any file. (SQLAlchemy is imported by the auth routes since
    stage B2; importing it does not connect to anything.)"""
    code = (
        "import sys; from threat_api.main import create_app; create_app(); "
        "from threat_api.db import session; "
        "loaded = [m for m in sys.modules if m.split('.')[0] in "
        "('threat_ml', 'sklearn', 'xgboost', 'joblib')]; "
        "print(','.join(sorted(loaded)) + '|' + str(len(session._engines)))"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], cwd=tmp_path, capture_output=True, text=True, timeout=60
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "|0"  # no ML modules, no database engine
    assert list(tmp_path.iterdir()) == []
    assert not isolated_settings.parent.exists()  # the configured database was not created


def test_server_binds_to_localhost_only() -> None:
    assert run.HOST == "127.0.0.1"
    server = run.build_server(8000)
    assert server.config.host == "127.0.0.1"
    assert server.config.reload is False
    assert server.config.workers == 1


def test_there_is_no_host_option() -> None:
    with pytest.raises(SystemExit):
        run.parse_args(["--host", "0.0.0.0"])
    assert run.parse_args([]).port == 8000
    assert run.parse_args(["--port", "8123"]).port == 8123


@pytest.mark.parametrize("port", ["80", "0", "70000", "abc"])
def test_invalid_ports_are_rejected(port: str) -> None:
    with pytest.raises(SystemExit):
        run.parse_args(["--port", port])


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_real_server_answers_on_localhost() -> None:
    """Start the real uvicorn server briefly and call it over a socket."""
    port = _free_port()
    server = run.build_server(port)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 15
        while not server.started:
            assert time.monotonic() < deadline, "server did not start"
            time.sleep(0.05)
        response = httpx2.get(f"http://127.0.0.1:{port}{API_PREFIX}/health", timeout=5)
        assert response.status_code == 200
        assert response.json() == {"status": "ok"}
        assert "server" not in response.headers  # no server banner
    finally:
        server.should_exit = True
        thread.join(timeout=15)
    assert not thread.is_alive()
