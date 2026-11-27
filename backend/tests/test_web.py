"""Stage B7: the built dashboard is served from the API's origin, confined to its
folder, with the dashboard's content security policy; the API is unaffected."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from threat_api.core.middleware import API_CSP, APP_CSP
from threat_api.main import API_PREFIX, create_app
from threat_api.web import resolve


@pytest.fixture()
def dist(tmp_path: Path, isolated_settings: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    folder = tmp_path / "dist"
    (folder / "assets").mkdir(parents=True)
    (folder / "index.html").write_text("<!doctype html><title>SOC</title>", encoding="utf-8")
    (folder / "assets" / "app-1a2b.js").write_text("console.log(1)", encoding="utf-8")
    (folder / "assets" / "app-1a2b.css").write_text("body{}", encoding="utf-8")
    (folder / "assets" / "notes.md").write_text("not served", encoding="utf-8")
    (tmp_path / "secret.txt").write_text("outside", encoding="utf-8")
    monkeypatch.setenv("THREAT_API_FRONTEND_DIST_DIR", str(folder))
    return folder


def test_index_assets_and_client_routes(dist: Path) -> None:
    with TestClient(create_app()) as client:
        home = client.get("/")
        assert home.status_code == 200 and "<title>SOC</title>" in home.text
        assert home.headers["content-type"].startswith("text/html")
        assert home.headers["content-security-policy"] == APP_CSP
        assert home.headers["x-frame-options"] == "DENY"
        js = client.get("/assets/app-1a2b.js")
        assert js.status_code == 200 and js.headers["content-type"].startswith("text/javascript")
        assert client.get("/assets/app-1a2b.css").headers["content-type"].startswith("text/css")
        route = client.get("/alerts/12")  # a client-side route gets the app
        assert route.status_code == 200 and "<title>SOC</title>" in route.text


def test_the_api_keeps_its_own_policy_and_404s(dist: Path) -> None:
    with TestClient(create_app()) as client:
        health = client.get(f"{API_PREFIX}/health")
        assert health.status_code == 200
        assert health.headers["content-security-policy"] == API_CSP
        missing = client.get(f"{API_PREFIX}/no-such-thing")
        assert missing.status_code == 404 and missing.json()["error"]["code"] == "not_found"
        assert client.get("/api").status_code == 404
        assert client.post("/").status_code == 405


@pytest.mark.parametrize("path", [
    "/assets/missing.js", "/assets/notes.md", "/../secret.txt", "/assets/../../secret.txt",
    "/%2e%2e/secret.txt", "/.env", "/assets/.hidden.js", "/C:/Windows/win.ini",
    "/assets/app-1a2b.js%00.html", "/a\\b",
])
def test_nothing_outside_the_folder_or_of_another_type_is_served(dist: Path, path: str
                                                                 ) -> None:
    with TestClient(create_app()) as client:
        response = client.get(path)
        assert response.status_code == 404, (path, response.status_code)
        assert "outside" not in response.text and "not served" not in response.text


def test_resolve_refuses_links_out_of_the_folder(tmp_path: Path) -> None:
    folder = tmp_path / "dist"
    folder.mkdir()
    (folder / "index.html").write_text("x", encoding="utf-8")
    outside = tmp_path / "outside.js"
    outside.write_text("x", encoding="utf-8")
    try:
        os.symlink(outside, folder / "link.js")
    except (OSError, NotImplementedError):
        pytest.skip("creating symbolic links is not permitted here")
    assert resolve(folder, "link.js") is None
    assert resolve(folder, "index.html") == folder / "index.html"


def test_without_a_build_nothing_is_served(isolated_settings: Path) -> None:
    with TestClient(create_app()) as client:
        assert client.get("/").status_code == 404
        assert client.get(f"{API_PREFIX}/health").status_code == 200


def test_serving_can_be_turned_off(dist: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("THREAT_API_SERVE_FRONTEND", "false")
    with TestClient(create_app()) as client:
        assert client.get("/").status_code == 404
