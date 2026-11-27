"""HTTP tests for /detections: access, validation errors, limits, audit and results.

Models are trained on SYNTHETIC data (conftest); scores mean nothing about quality.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pandas as pd
import pytest
from conftest import STRONG_PASSWORD
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from threat_ml import schema
from threat_ml.synthetic import generate

from threat_api import config
from threat_api.db.models import AuditLog, User
from threat_api.inference.provider import LoadedModel
from threat_api.main import API_PREFIX, create_app

SCHEMA = f"{API_PREFIX}/detections/schema"
ONE = f"{API_PREFIX}/detections/analyze/flow"
BATCH = f"{API_PREFIX}/detections/analyze"


def flow_dicts(rows: int, seed: int = 9) -> list[dict[str, Any]]:
    frame = generate(rows, seed=seed)[schema.ALL_FEATURES]
    return [
        {**record, "flow_id": f"flow-{i}"}
        for i, record in enumerate(json.loads(frame.to_json(orient="records")))
    ]


def login(client: TestClient, username: str) -> dict[str, str]:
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


@pytest.fixture()
def client(use_model_tree: Path, users: None) -> Iterator[TestClient]:
    with TestClient(create_app()) as api:
        yield api


@pytest.fixture()
def analyst(client: TestClient) -> dict[str, str]:
    return login(client, "ana")


def audits(db: Session) -> list[AuditLog]:
    db.expire_all()
    return list(
        db.scalars(
            select(AuditLog).where(AuditLog.action == "detection.analyze").order_by(AuditLog.id)
        )
    )


# --- access ---------------------------------------------------------------------


@pytest.mark.parametrize(("username", "expected"), [("ada", 200), ("ana", 200), ("vic", 403)])
def test_scoring_needs_the_analyst_role(
    client: TestClient, username: str, expected: int
) -> None:
    headers = login(client, username)
    one = client.post(ONE, json={"flow": flow_dicts(1)[0]}, headers=headers)
    batch = client.post(BATCH, json={"flows": flow_dicts(2)}, headers=headers)
    assert (one.status_code, batch.status_code) == (expected, expected)
    assert client.get(SCHEMA, headers=headers).status_code == 200  # viewers may read the schema


@pytest.mark.parametrize("path", [ONE, BATCH])
def test_authentication_comes_before_validation(client: TestClient, path: str) -> None:
    response = client.post(path, json={"nonsense": True})
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "not_authenticated"
    assert client.get(SCHEMA).status_code == 401


def test_a_pending_password_change_blocks_scoring(
    client: TestClient, make_user: Callable[..., User]
) -> None:
    make_user("newbie", role="analyst", must_change_password=True)
    response = client.post(ONE, json={"flow": flow_dicts(1)[0]}, headers=login(client, "newbie"))
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "password_change_required"


# --- results ----------------------------------------------------------------------


def test_batch_results(client: TestClient, analyst: dict[str, str]) -> None:
    flows = flow_dicts(40)
    response = client.post(BATCH, json={"flows": flows}, headers=analyst)
    assert response.status_code == 200
    body = response.json()
    summary, results = body["summary"], body["results"]
    assert summary["flows"] == 40 and len(results) == 40
    assert [r["flow_id"] for r in results] == [f["flow_id"] for f in flows]
    assert [r["index"] for r in results] == list(range(40))
    assert sum(summary["verdicts"].values()) == 40
    assert set(results[0]) == {
        "index", "flow_id", "verdict", "attack_score", "predicted_category",
        "category_confidence", "category_reliability", "anomaly_percentile", "is_anomalous",
        "notes",
    }
    assert {r["category_reliability"] for r in results} <= {"normal", "low", "unknown"}
    assert "not confirmed incidents" in summary["interpretation"]
    assert response.headers["cache-control"] == "no-store"


def test_api_results_equal_direct_engine_results(
    client: TestClient, analyst: dict[str, str], model_tree: Path
) -> None:
    from threat_ml.inference import DetectionEngine
    from threat_ml.registry import load_bundle

    flows = flow_dicts(50, seed=21)
    body = client.post(BATCH, json={"flows": flows}, headers=analyst).json()
    frame = pd.DataFrame([{k: v for k, v in f.items() if k != "flow_id"} for f in flows])
    direct = DetectionEngine(load_bundle(model_tree / "models")).analyze(
        frame[schema.ALL_FEATURES]
    )
    got = pd.DataFrame(body["results"])
    for column in ("verdict", "predicted_category", "attack_score", "category_confidence",
                   "anomaly_percentile", "is_anomalous"):
        assert got[column].tolist() == direct[column].tolist(), column


def test_single_flow_matches_its_batch_result(client: TestClient, analyst: dict[str, str]) -> None:
    flows = flow_dicts(5)
    batch = client.post(BATCH, json={"flows": flows}, headers=analyst).json()["results"]
    for position, flow in enumerate(flows):
        single = client.post(ONE, json={"flow": flow}, headers=analyst).json()
        result = single["result"]
        assert result["index"] == 0
        assert {k: v for k, v in result.items() if k != "index"} == {
            k: v for k, v in batch[position].items() if k != "index"
        }
        assert single["model_version"] == client.app.state.model_provider.info.version  # type: ignore[attr-defined]


def test_unused_fields_can_be_omitted(client: TestClient, analyst: dict[str, str]) -> None:
    flow = flow_dicts(1)[0]
    with_values = client.post(ONE, json={"flow": flow}, headers=analyst).json()["result"]
    del flow["stcpb"], flow["dtcpb"]
    without = client.post(ONE, json={"flow": flow}, headers=analyst).json()["result"]
    assert with_values == without  # the model ignores stcpb and dtcpb


def test_unseen_category_values_are_scored_with_a_note(
    client: TestClient, analyst: dict[str, str]
) -> None:
    flow = {**flow_dicts(1)[0], "proto": "never-seen", "state": "FIN"}
    response = client.post(ONE, json={"flow": flow}, headers=analyst)
    assert response.status_code == 200
    notes = response.json()["result"]["notes"]
    assert notes == [
        "proto value was not seen in training; the model treats it as unknown or rare"
    ]
    assert "never-seen" not in response.text


# --- validation errors ------------------------------------------------------------


@pytest.mark.parametrize(
    ("change", "loc"),
    [
        (lambda f: f.update(sbytes="100"), ["body", "flows", "0", "sbytes"]),
        (lambda f: f.update(spkts=2.5), ["body", "flows", "0", "spkts"]),
        (lambda f: f.update(dur=-1), ["body", "flows", "0", "dur"]),
        (lambda f: f.update(rate=True), ["body", "flows", "0", "rate"]),
        (lambda f: f.update(proto=""), ["body", "flows", "0", "proto"]),
        (lambda f: f.pop("sttl"), ["body", "flows", "0", "sttl"]),
        (lambda f: f.update(label=1), ["body", "flows", "0", "label"]),
    ],
)
def test_invalid_flows_are_refused_without_echoing_values(
    client: TestClient, analyst: dict[str, str], db_session: Session, change: Any, loc: list[str]
) -> None:
    flow = flow_dicts(1)[0]
    flow["sbytes"] = 987654
    change(flow)
    response = client.post(BATCH, json={"flows": [flow]}, headers=analyst)
    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "validation_error"
    assert [d["loc"] for d in error["details"]] == [loc]
    assert "987654" not in response.text and "flow-0" not in response.text
    assert audits(db_session) == []  # rejected before scoring: nothing scored, nothing audited


def test_raw_nan_and_infinity_json_tokens_are_refused(
    client: TestClient, analyst: dict[str, str]
) -> None:
    body = json.dumps({"flows": [flow_dicts(1)[0]]})
    for token in ("NaN", "Infinity", "-Infinity"):
        raw = body.replace('"sload": ', f'"sload": {token}, "_x": ', 1)
        raw = raw.replace(', "_x": ', ', "x_": ', 1)
        data = json.loads(raw)
        data["flows"][0].pop("x_")
        sent = json.dumps(data, allow_nan=True)
        assert token in sent
        response = client.post(
            BATCH, content=sent, headers={**analyst, "Content-Type": "application/json"}
        )
        assert response.status_code == 422, token
        assert response.json()["error"]["details"][0]["loc"][-1] == "sload"


def test_malformed_json_and_wrong_content_type(client: TestClient, analyst: dict[str, str]) -> None:
    broken = client.post(
        BATCH, content=b'{"flows": [', headers={**analyst, "Content-Type": "application/json"}
    )
    assert broken.status_code == 422
    form = client.post(BATCH, data={"flows": "x"}, headers=analyst)
    assert form.status_code == 422


def test_empty_batch(client: TestClient, analyst: dict[str, str]) -> None:
    response = client.post(BATCH, json={"flows": []}, headers=analyst)
    assert response.status_code == 422


def test_more_than_100_errors_are_truncated(client: TestClient, analyst: dict[str, str]) -> None:
    flows = flow_dicts(60)
    for flow in flows:
        flow["sbytes"] = "x"
        flow["dbytes"] = -1
    response = client.post(BATCH, json={"flows": flows}, headers=analyst)
    assert response.status_code == 422
    error = response.json()["error"]
    assert len(error["details"]) == 100
    assert error["details_truncated"] is True and error["error_count"] == 120


def test_exactly_100_errors_are_not_marked_truncated(
    client: TestClient, analyst: dict[str, str]
) -> None:
    flows = flow_dicts(50)
    for flow in flows:
        flow["sbytes"] = "x"
        flow["dbytes"] = -1
    error = client.post(BATCH, json={"flows": flows}, headers=analyst).json()["error"]
    assert len(error["details"]) == 100
    assert "details_truncated" not in error and "error_count" not in error


# --- limits ---------------------------------------------------------------------


def test_configured_batch_limit(
    use_model_tree: Path, users: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("THREAT_API_DETECTION_MAX_BATCH_FLOWS", "10")
    config.get_settings.cache_clear()
    with TestClient(create_app()) as api:
        headers = login(api, "ana")
        assert api.post(BATCH, json={"flows": flow_dicts(10)}, headers=headers).status_code == 200
        response = api.post(BATCH, json={"flows": flow_dicts(11)}, headers=headers)
    assert response.status_code == 422
    assert response.json()["error"] == {
        "code": "batch_too_large",
        "message": "A batch may contain at most 10 flows.",
        "request_id": response.headers["x-request-id"],
    }


def test_default_batch_of_500_fits_and_501_is_refused(
    client: TestClient, analyst: dict[str, str]
) -> None:
    flows = flow_dicts(501)
    ok = client.post(BATCH, json={"flows": flows[:500]}, headers=analyst)
    assert ok.status_code == 200 and ok.json()["summary"]["flows"] == 500
    too_many = client.post(BATCH, json={"flows": flows}, headers=analyst)
    assert too_many.status_code == 422 and too_many.json()["error"]["code"] == "batch_too_large"


def test_the_request_size_limit_still_applies(
    use_model_tree: Path, users: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("THREAT_API_DETECTION_MAX_BATCH_FLOWS", "1000")
    monkeypatch.setenv("THREAT_API_MAX_REQUEST_BYTES", "65536")
    config.get_settings.cache_clear()
    with TestClient(create_app()) as api:
        response = api.post(BATCH, json={"flows": flow_dicts(200)}, headers=login(api, "ana"))
    assert response.status_code == 413  # larger than the request limit: never parsed


def test_detection_is_rate_limited_per_user(
    use_model_tree: Path, users: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("THREAT_API_DETECTION_RATE_LIMIT", "3")
    config.get_settings.cache_clear()
    with TestClient(create_app()) as api:
        ana, ada = login(api, "ana"), login(api, "ada")
        body = {"flow": flow_dicts(1)[0]}
        assert [api.post(ONE, json=body, headers=ana).status_code for _ in range(3)] == [200] * 3
        limited = api.post(BATCH, json={"flows": [body["flow"]]}, headers=ana)
        assert limited.status_code == 429
        assert limited.json()["error"]["code"] == "too_many_requests"
        assert 1 <= int(limited.headers["retry-after"]) <= 60
        assert api.post(ONE, json=body, headers=ada).status_code == 200  # per user


# --- model and inference failures -------------------------------------------------


def test_no_model_gives_503(migrated_db: Path, users: None, db_session: Session) -> None:
    with TestClient(create_app()) as api:  # the test models folder does not exist
        headers = login(api, "ana")
        response = api.post(ONE, json={"flow": flow_dicts(1)[0]}, headers=headers)
        schema_body = api.get(SCHEMA, headers=headers).json()
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "model_unavailable"
    entry = audits(db_session)[-1]
    assert entry.outcome == "failed"
    assert entry.details == {"mode": "single", "flows": 1, "reason": "model_unavailable"}
    assert schema_body["model_version"] is None and schema_body["known_categories"] is None


def test_engine_failure_gives_a_generic_500(
    client: TestClient, analyst: dict[str, str], monkeypatch: pytest.MonkeyPatch,
    db_session: Session,
) -> None:
    provider = client.app.state.model_provider  # type: ignore[attr-defined]
    assert isinstance(provider, LoadedModel)

    def explode(frame: pd.DataFrame) -> pd.DataFrame:
        raise RuntimeError("C:\\secret\\model\\path exploded")

    monkeypatch.setattr(provider.engine, "analyze", explode)
    response = client.post(BATCH, json={"flows": flow_dicts(3)}, headers=analyst)
    assert response.status_code == 500
    assert response.json()["error"]["code"] == "inference_failed"
    assert "secret" not in response.text and "RuntimeError" not in response.text
    assert audits(db_session)[-1].details == {
        "mode": "batch", "flows": 3, "reason": "inference_failed"
    }


def test_invalid_model_output_gives_500(
    client: TestClient, analyst: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    provider = client.app.state.model_provider  # type: ignore[attr-defined]
    monkeypatch.setattr(
        provider.engine, "analyze", lambda frame: pd.DataFrame({"verdict": ["x"] * len(frame)})
    )
    response = client.post(ONE, json={"flow": flow_dicts(1)[0]}, headers=analyst)
    assert response.status_code == 500
    assert response.json()["error"]["code"] == "model_output_invalid"


# --- audit -----------------------------------------------------------------------


def test_audit_holds_counts_only(
    client: TestClient, analyst: dict[str, str], db_session: Session, migrated_db: Path
) -> None:
    flows = flow_dicts(12)
    flows[0]["sbytes"] = 31415926
    body = client.post(BATCH, json={"flows": flows}, headers=analyst).json()
    entry = audits(db_session)[-1]
    assert entry.outcome == "success" and entry.username_snapshot == "ana"
    verdicts = body["summary"]["verdicts"]
    assert entry.details == {
        "mode": "batch", "flows": 12, "model_version": body["summary"]["model_version"],
        **verdicts,
    }
    raw = b"".join(p.read_bytes() for p in migrated_db.parent.iterdir() if p.is_file())
    assert b"31415926" not in raw and b"flow-0" not in raw  # no feature values, no flow ids


# --- schema endpoint -------------------------------------------------------------


def test_schema_endpoint(client: TestClient, analyst: dict[str, str]) -> None:
    body = client.get(SCHEMA, headers=login(client, "vic")).json()
    fields = {f["name"]: f for f in body["fields"]}
    assert [f["name"] for f in body["fields"]] == schema.ALL_FEATURES
    assert fields["proto"]["kind"] == "categorical" and fields["proto"]["minimum"] is None
    assert fields["spkts"]["kind"] == "count" and fields["dur"]["kind"] == "continuous"
    assert fields["stcpb"] == {
        "name": "stcpb", "kind": "count", "required": False, "used_by_model": False,
        "minimum": 0.0, "maximum": 1e13,
    }
    assert sum(f["used_by_model"] for f in body["fields"]) == 40
    assert sum(not f["required"] for f in body["fields"]) == 2
    assert body["max_batch_flows"] == 500 and body["max_request_bytes"] == 1_048_576
    assert set(body["known_categories"]) == {"proto", "service", "state"}
    assert "none" in body["known_categories"]["service"]
    assert body["model_version"] == client.app.state.model_provider.info.version  # type: ignore[attr-defined]
