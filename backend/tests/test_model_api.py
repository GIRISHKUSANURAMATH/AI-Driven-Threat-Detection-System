"""Model lifecycle in the app, the /models endpoints, /health/ready and model-check.

The models are trained on SYNTHETIC data in a temporary folder (conftest); the
project's real models/ and reports/ folders are never read by these tests.
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pandas as pd
import pytest
from conftest import STRONG_PASSWORD
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from threat_api import cli, main
from threat_api.api.v1 import readiness
from threat_api.db.models import AuditLog, User
from threat_api.inference.provider import (
    AnalysisOutput,
    Check,
    LoadedModel,
    ModelInfo,
    Status,
    UnavailableModel,
)
from threat_api.main import API_PREFIX, create_app

MODELS = f"{API_PREFIX}/models"
READY = f"{API_PREFIX}/health/ready"


def token(client: TestClient, username: str) -> dict[str, str]:
    response = client.post(
        f"{API_PREFIX}/auth/login", data={"username": username, "password": STRONG_PASSWORD}
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


@pytest.fixture()
def users(make_user: Callable[..., User]) -> None:
    make_user("ada", role="admin")
    make_user("ana", role="analyst")
    make_user("vic", role="viewer")


class StubProvider:
    """A controlled provider for API tests that need no real model."""

    def __init__(self, *, ready: bool = True) -> None:
        self._ready = ready
        self.closed = False
        self.calls = 0

    @property
    def status(self) -> Status:
        return "ready" if self._ready and not self.closed else "unavailable"

    @property
    def problem(self) -> str | None:
        return None if self._ready else "load_failed"

    @property
    def info(self) -> ModelInfo | None:
        if not self._ready:
            return None
        return ModelInfo(
            version="20990101-000000-stub", selected_model="stub", created_at_utc="2099-01-01",
            data_source="synthetic", attack_threshold=0.5, anomaly_threshold_percentile=95.0,
            class_names=("Normal", "DoS"), input_features=("proto",),
            model_input_column_count=3, environment_differences=(), load_seconds=0.0,
        )

    @property
    def checks(self) -> tuple[Check, ...]:
        return (Check("stub", self._ready, "stub provider"),)

    @property
    def ready(self) -> bool:
        return self._ready and not self.closed

    def analyze(self, flows: pd.DataFrame) -> AnalysisOutput:
        self.calls += 1
        return AnalysisOutput("20990101-000000-stub", pd.DataFrame())

    def close(self) -> None:
        self.closed = True


def assert_no_paths(text: str, *roots: Path) -> None:
    for root in roots:
        assert str(root) not in text and root.as_posix() not in text
    assert "/tmp" not in text and ":\\\\" not in text and "bundle.joblib" not in text


# --- lifecycle -------------------------------------------------------------------


def test_the_model_is_not_loaded_until_start_up(use_model_tree: Path) -> None:
    app = create_app()
    assert app.state.model_provider.status == "not_loaded"


def test_start_up_loads_the_model_once_and_shutdown_releases_it(
    use_model_tree: Path, users: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    import threat_ml.registry as registry

    # Count calls to the ML package's file loader: every way of loading goes through it.
    calls: list[Path] = []
    original = registry.load_bundle

    def counting(models_dir: Path, version: str | None = None) -> Any:
        calls.append(models_dir)
        return original(models_dir, version)

    monkeypatch.setattr(registry, "load_bundle", counting)
    app = create_app()
    with TestClient(app) as client:
        loaded = app.state.model_provider
        assert isinstance(loaded, LoadedModel) and loaded.ready
        headers = token(client, "vic")
        for _ in range(5):
            assert client.get(f"{MODELS}/active", headers=headers).status_code == 200
        assert len(calls) == 1  # once at start-up, never per request
        assert calls[0] == use_model_tree / "models"
    assert not loaded.ready and loaded.engine is None  # released at shutdown
    assert app.state.model_provider.status == "not_loaded"


def test_an_unloadable_model_does_not_stop_the_api(
    use_model_tree: Path, users: None, model_version: str
) -> None:
    (use_model_tree / "models" / model_version / "bundle.joblib").write_bytes(b"garbage")
    app = create_app()
    with TestClient(app) as client:
        assert client.get(f"{API_PREFIX}/health").json() == {"status": "ok"}
        assert app.state.model_provider.problem == "load_failed"
        response = client.get(f"{MODELS}/active", headers=token(client, "vic"))
        assert response.status_code == 503
        assert response.json()["error"]["code"] == "model_unavailable"


def test_start_up_loading_can_be_turned_off(
    use_model_tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from threat_api import config

    monkeypatch.setenv("THREAT_API_LOAD_MODEL_ON_STARTUP", "false")
    config.get_settings.cache_clear()
    monkeypatch.setattr(main, "load_active_model", lambda _: pytest.fail("must not load"))
    app = create_app()
    with TestClient(app):
        assert app.state.model_provider.problem == "disabled"


def test_an_injected_provider_replaces_loading(
    migrated_db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(main, "load_active_model", lambda _: pytest.fail("must not load"))
    stub = StubProvider()
    app = create_app(model_provider=stub)
    with TestClient(app):
        assert app.state.model_provider is stub
    assert stub.closed


def test_start_up_never_writes_to_the_models_folder(use_model_tree: Path, users: None) -> None:
    def state() -> list[tuple[str, bytes]]:
        return sorted(
            (str(p), p.read_bytes()) for p in use_model_tree.rglob("*") if p.is_file()
        )

    before = state()
    with TestClient(create_app()) as client:
        client.get(MODELS, headers=token(client, "ada"))
        client.get(READY, headers=token(client, "ada"))
    assert state() == before


# --- /health/ready ----------------------------------------------------------------


def test_ready_when_database_and_model_are_up(use_model_tree: Path, users: None) -> None:
    with TestClient(create_app()) as client:
        response = client.get(READY, headers=token(client, "ada"))
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ready" and body["database"] == "ok"
    assert body["model"]["status"] == "ready" and body["model"]["problem"] is None
    assert [c["name"] for c in body["model_checks"]][-1] == "self_test"
    assert all(c["passed"] for c in body["model_checks"])
    assert_no_paths(response.text, use_model_tree)


def test_not_ready_without_a_model(migrated_db: Path, users: None) -> None:
    with TestClient(create_app()) as client:  # the test models folder does not exist
        response = client.get(READY, headers=token(client, "ada"))
    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "not_ready" and body["database"] == "ok"
    assert body["model"] == {
        "status": "unavailable",
        "version": None,
        "problem": "no_active_model",
        "message": "No active model is configured (models/current.json is missing).",
    }
    assert body["model_checks"] == [
        {"name": "pointer", "passed": False, "detail": "current.json not found"}
    ]


def test_not_ready_when_the_database_fails(
    migrated_db: Path,
    users: None,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    from sqlalchemy import text

    with TestClient(create_app(model_provider=StubProvider())) as client:
        headers = token(client, "ada")
        monkeypatch.setattr(readiness, "text", lambda _: text("SELECT * FROM no_such_table"))
        response = client.get(READY, headers=headers)
    assert response.status_code == 503
    assert response.json()["database"] == "error"
    assert "no_such_table" not in response.text
    assert "database check failed: OperationalError" in caplog.text


@pytest.mark.parametrize("username", ["ana", "vic"])
def test_readiness_is_for_admins_only(
    migrated_db: Path, users: None, db_session: Session, username: str
) -> None:
    with TestClient(create_app(model_provider=StubProvider())) as client:
        assert client.get(READY).status_code == 401
        response = client.get(READY, headers=token(client, username))
    assert response.status_code == 403
    denied = db_session.scalars(select(AuditLog).where(AuditLog.action == "authz.denied")).one()
    assert denied.details is not None and denied.details["path"] == READY


def test_public_health_is_unchanged(migrated_db: Path) -> None:
    with TestClient(create_app(model_provider=StubProvider(ready=False))) as client:
        response = client.get(f"{API_PREFIX}/health")
    assert response.status_code == 200 and response.json() == {"status": "ok"}


# --- /models ----------------------------------------------------------------------


def test_list_models(use_model_tree: Path, users: None, model_version: str) -> None:
    models = use_model_tree / "models"
    shutil.copytree(models / model_version, models / "20200101-000000-older")
    (models / "20200101-000000-older" / "metadata.json").write_text("{broken")
    (models / "not-a-version").mkdir()
    (models / "20200101-000001-file").write_text("x")  # a file, not a folder
    with TestClient(create_app()) as client:
        response = client.get(MODELS, headers=token(client, "vic"))
    assert response.status_code == 200
    body = response.json()
    assert body["active_version"] == model_version
    assert body["model"]["status"] == "ready" and body["model"]["version"] == model_version
    assert [item["version"] for item in body["items"]] == [model_version, "20200101-000000-older"]
    newest, older = body["items"]
    assert newest["is_active"] and newest["is_loaded"] and newest["metadata_status"] == "ok"
    assert newest["selected_model"] and newest["data_source"] == "synthetic"
    assert older == {
        "version": "20200101-000000-older", "metadata_status": "unreadable",
        "created_at_utc": None, "selected_model": None, "data_source": None,
        "test_macro_f1": None, "is_active": False, "is_loaded": False,
    }
    assert_no_paths(response.text, use_model_tree)


def test_active_model(use_model_tree: Path, users: None, model_version: str) -> None:
    metadata = json.loads((use_model_tree / "models" / model_version / "metadata.json").read_text())
    with TestClient(create_app()) as client:
        response = client.get(f"{MODELS}/active", headers=token(client, "vic"))
    assert response.status_code == 200
    body = response.json()
    assert body["version"] == model_version
    assert body["attack_threshold"] == metadata["attack_threshold"]
    assert body["class_names"] == metadata["class_names"]
    assert body["input_feature_count"] == 40
    assert body["environment_matches_training"] is True
    assert "not confirmed incidents" in body["interpretation"]
    evaluation = body["evaluation"]
    assert evaluation is not None and "Offline evaluation" in evaluation["source"]
    assert set(evaluation["categories"]) == set(metadata["class_names"])
    for row in evaluation["categories"].values():
        expected = "normal" if row["validation_precision"] >= 0.5 else "low"
        assert row["reliability"] == expected
    # internals never leave the server
    for secret in ("sha256", "platform", "source_files", "config"):
        assert secret not in response.text
    assert_no_paths(response.text, use_model_tree)


def test_evaluation_is_omitted_when_the_report_is_for_another_model(
    use_model_tree: Path, users: None
) -> None:
    report = use_model_tree / "reports" / "model_evaluation.json"
    data = json.loads(report.read_text())
    data["model_version"] = "20990101-000000-other"
    report.write_text(json.dumps(data))
    with TestClient(create_app()) as client:
        response = client.get(f"{MODELS}/active", headers=token(client, "vic"))
    assert response.status_code == 200 and response.json()["evaluation"] is None


@pytest.mark.parametrize("content", ["{broken", "[]", '{"model_version": 1}'])
def test_a_broken_report_is_ignored(use_model_tree: Path, users: None, content: str) -> None:
    (use_model_tree / "reports" / "model_evaluation.json").write_text(content)
    with TestClient(create_app()) as client:
        response = client.get(f"{MODELS}/active", headers=token(client, "vic"))
    assert response.status_code == 200 and response.json()["evaluation"] is None


def test_category_reliability_threshold_is_configurable(
    use_model_tree: Path, users: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from threat_api import config

    monkeypatch.setenv("THREAT_API_CATEGORY_RELIABILITY_MIN_PRECISION", "1.0")
    config.get_settings.cache_clear()
    with TestClient(create_app()) as client:
        body = client.get(f"{MODELS}/active", headers=token(client, "vic")).json()
    rows = body["evaluation"]["categories"].values()
    assert all(r["reliability"] == ("normal" if r["validation_precision"] == 1.0 else "low")
               for r in rows)


def test_active_model_unavailable(migrated_db: Path, users: None) -> None:
    with TestClient(create_app(model_provider=StubProvider(ready=False))) as client:
        response = client.get(f"{MODELS}/active", headers=token(client, "vic"))
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "model_unavailable"


def test_model_details(use_model_tree: Path, users: None, model_version: str) -> None:
    with TestClient(create_app()) as client:
        response = client.get(f"{MODELS}/{model_version}", headers=token(client, "vic"))
    assert response.status_code == 200
    body = response.json()
    assert body["summary"]["version"] == model_version and body["summary"]["is_active"]
    assert body["details"]["input_features"][:3] == ["proto", "service", "state"]
    assert body["details"]["excluded_features"] == ["stcpb", "dtcpb"]
    rows = body["details"]["training_rows"]
    assert set(rows) == {"train_fit_rows", "validation_rows", "test_rows"}
    assert body["evaluation"] is not None
    assert_no_paths(response.text, use_model_tree)


def test_model_details_for_unknown_or_invalid_versions(
    use_model_tree: Path, users: None
) -> None:
    with TestClient(create_app()) as client:
        headers = token(client, "vic")
        unknown = client.get(f"{MODELS}/20990101-000000-nothing", headers=headers)
        assert unknown.status_code == 404
        error = unknown.json()["error"]
        # Exact wording is part of the API contract (regression check, B3 clean-up).
        assert error["code"] == "model_version_not_found"
        assert error["message"] == "No model version with that name."
        assert set(error) == {"code", "message", "request_id"}
        assert b'"message":"No model version with that name."' in unknown.content
        for bad in ("UPPER-case", "..", "20990101-000000-x;rm", "%2e%2e%2fcurrent.json"):
            response = client.get(f"{MODELS}/{bad}", headers=headers)
            assert response.status_code in (404, 422), bad
            assert "current.json" not in response.text or response.status_code == 404


@pytest.mark.parametrize("path", ["", "/active", "/20990101-000000-x"])
def test_models_endpoints_need_sign_in(migrated_db: Path, path: str) -> None:
    with TestClient(create_app(model_provider=StubProvider())) as client:
        assert client.get(f"{MODELS}{path}").status_code == 401


def test_a_pending_password_change_blocks_model_endpoints(
    migrated_db: Path, make_user: Callable[..., User]
) -> None:
    make_user("newbie", role="admin", must_change_password=True)
    with TestClient(create_app(model_provider=StubProvider())) as client:
        response = client.get(MODELS, headers=token(client, "newbie"))
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "password_change_required"


# --- model-check ------------------------------------------------------------------


def test_model_check_reports_a_ready_model(
    use_model_tree: Path, model_version: str, capsys: pytest.CaptureFixture[str]
) -> None:
    before = sorted(p.read_bytes() for p in use_model_tree.rglob("*") if p.is_file())
    assert cli.main(["model-check"]) == 0
    out = capsys.readouterr().out
    assert "MODEL READY" in out and f"Version: {model_version}" in out
    assert "[FAIL]" not in out and out.count("[PASS]") == 12
    assert_no_paths(out, use_model_tree)
    assert sorted(p.read_bytes() for p in use_model_tree.rglob("*") if p.is_file()) == before


def test_model_check_reports_a_missing_model(
    isolated_settings: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["model-check"]) == 1
    out = capsys.readouterr().out
    assert "MODEL UNAVAILABLE: no_active_model" in out and "[FAIL] pointer" in out


def test_model_check_reports_a_corrupted_model(
    use_model_tree: Path, model_version: str, capsys: pytest.CaptureFixture[str]
) -> None:
    (use_model_tree / "models" / model_version / "bundle.joblib").write_bytes(b"\x00" * 64)
    assert cli.main(["model-check"]) == 1
    assert "MODEL UNAVAILABLE: load_failed" in capsys.readouterr().out


def test_unavailable_model_default() -> None:
    model = UnavailableModel()
    assert model.status == "not_loaded" and model.problem == "not_loaded" and not model.ready
