"""HTTP tests for CSV upload, detection history, records and export (stage B5).

Models are trained on SYNTHETIC data (conftest); scores mean nothing about quality.
"""

from __future__ import annotations

import csv
import hashlib
import io
from collections import namedtuple
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from conftest import STRONG_PASSWORD, synthetic_csv
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from threat_api import config
from threat_api.db.models import AuditLog, DetectionRun, User
from threat_api.db.types import utc_now
from threat_api.main import API_PREFIX, create_app
from threat_api.services import spool as spool_module
from threat_api.storage import fileops
from threat_api.storage import results_file as results_module
from threat_api.storage.accounting import placeholder_size
from threat_api.storage.fileops import cluster_size

RUNS = f"{API_PREFIX}/detections/runs"
Usage = namedtuple("Usage", "total used free")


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


def upload(client: TestClient, headers: dict[str, str], content: bytes, *,
           name: str = "flows.csv", allow_duplicate: str | None = None) -> Any:
    data = {"allow_duplicate": allow_duplicate} if allow_duplicate is not None else None
    return client.post(RUNS, headers=headers, files={"file": (name, content, "text/csv")},
                       data=data)


def finished(client: TestClient, headers: dict[str, str], run_id: str) -> dict[str, Any]:
    assert client.app.state.run_worker.wait_idle(60)  # type: ignore[attr-defined]
    body = client.get(f"{RUNS}/{run_id}", headers=headers).json()
    assert body["status"] in ("completed", "failed")
    return dict(body)


def spool_files(client: TestClient) -> list[Path]:
    folder = client.app.state.upload_spool.directory  # type: ignore[attr-defined]
    return list(folder.iterdir()) if folder.exists() else []


def runs_dir() -> Path:
    url = config.get_settings().database_url
    return Path(url.removeprefix("sqlite:///")).parent / "runs"


def stored_feature_order(run_id: str) -> list[str]:
    import json
    import sqlite3

    connection = sqlite3.connect(runs_dir() / f"run-{run_id}.db")
    try:
        return list(json.loads(connection.execute(
            "SELECT value FROM meta WHERE key = 'feature_order'").fetchone()[0]))
    finally:
        connection.close()


def stored_records(run_id: str) -> list[dict[str, Any]]:
    """The run's records, read straight from its published results file."""
    import sqlite3

    connection = sqlite3.connect(runs_dir() / f"run-{run_id}.db")
    connection.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in connection.execute("SELECT * FROM records ORDER BY row_number")]
    finally:
        connection.close()


def audits(db: Session, action: str) -> list[AuditLog]:
    db.expire_all()
    return list(db.scalars(select(AuditLog).where(AuditLog.action == action)
                           .order_by(AuditLog.id)))


# --- upload and processing --------------------------------------------------------


def test_upload_is_accepted_and_processed(client: TestClient, analyst: dict[str, str],
                                          db_session: Session) -> None:
    content = synthetic_csv(250, seed=3)
    response = upload(client, analyst, content)
    assert response.status_code == 202
    accepted = response.json()
    assert accepted["status"] in ("pending", "running", "completed")
    assert response.headers["location"] == f"{RUNS}/{accepted['id']}"
    assert accepted["filename"] == "flows.csv" and accepted["file_bytes"] == len(content)
    assert accepted["rows_received"] == 250 and accepted["has_ground_truth"] is True
    run = finished(client, analyst, accepted["id"])
    assert run["status"] == "completed" and run["rows_scored"] == 250
    assert run["attack_count"] + run["suspicious_count"] + run["benign_count"] == 250
    assert run["labelled_summary"]["rows_with_label"] == 250
    assert run["model_version"] == client.app.state.model_provider.info.version  # type: ignore[attr-defined]
    assert spool_files(client) == []  # the spool file is gone
    upload_audit = audits(db_session, "detection.upload")[-1]
    assert upload_audit.outcome == "success" and upload_audit.target_id == accepted["id"]
    assert set(upload_audit.details or {}) == {
        "bytes", "sha256", "rows_received", "rows_rejected", "allow_duplicate", "model_version"
    }


@pytest.mark.parametrize(("username", "expected"), [("ada", 202), ("ana", 202), ("vic", 403)])
def test_uploading_needs_the_analyst_role(client: TestClient, username: str,
                                          expected: int) -> None:
    response = upload(client, login(client, username), synthetic_csv(20, seed=hash(username) % 99))
    assert response.status_code == expected
    client.app.state.run_worker.wait_idle(60)  # type: ignore[attr-defined]


def test_everything_needs_sign_in(client: TestClient) -> None:
    assert client.post(RUNS, files={"file": ("a.csv", b"x", "text/csv")}).status_code == 401
    for path in (RUNS, f"{RUNS}/00000000-0000-0000-0000-000000000000",
                 f"{RUNS}/00000000-0000-0000-0000-000000000000/records",
                 f"{RUNS}/00000000-0000-0000-0000-000000000000/records/1",
                 f"{RUNS}/00000000-0000-0000-0000-000000000000/export.csv"):
        assert client.get(path).status_code == 401, path


def test_rejected_rows_are_reported(client: TestClient, analyst: dict[str, str]) -> None:
    lines = synthetic_csv(100, seed=4).decode().splitlines()
    header = lines[0].split(",")
    index = header.index("sbytes")
    for row_number in (3, 7):
        cells = lines[row_number].split(",")
        cells[index] = "-1234"
        lines[row_number] = ",".join(cells)
    content = ("\n".join(lines) + "\n").encode()
    accepted = upload(client, analyst, content).json()
    run = finished(client, analyst, accepted["id"])
    assert run["rows_received"] == 100 and run["rows_rejected"] == 2 and run["rows_scored"] == 98
    assert run["rejection_summary"]["by_field"] == {"sbytes": {"negative": 2}}
    assert run["rejection_summary"]["first_rejected_rows"] == [3, 7]
    assert "1234" not in str(run)


# --- refusals --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("content", "name", "code"),
    [
        (b"proto,service\ntcp,dns\n", "a.csv", "missing_columns"),
        (b"", "a.csv", "invalid_csv"),
        (synthetic_csv(5), "flows.txt", "invalid_file_type"),
        (synthetic_csv(5), ".csv", "invalid_file_type"),
        (synthetic_csv(5).replace(b"tcp", b"t\x00p", 1), "a.csv", "invalid_upload"),
        ("é".encode("latin-1") + synthetic_csv(5), "a.csv", "invalid_encoding"),
    ],
)
def test_bad_files_are_refused_and_audited(
    client: TestClient, analyst: dict[str, str], db_session: Session,
    content: bytes, name: str, code: str,
) -> None:
    response = upload(client, analyst, content, name=name)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == code
    entry = audits(db_session, "detection.upload")[-1]
    assert entry.outcome == "failed" and (entry.details or {})["reason"] == code
    assert db_session.scalars(select(DetectionRun)).all() == []
    assert spool_files(client) == []


def test_multipart_is_required(client: TestClient, analyst: dict[str, str]) -> None:
    response = client.post(RUNS, headers={**analyst, "Content-Type": "text/csv"},
                           content=synthetic_csv(5))
    assert response.status_code == 422 and response.json()["error"]["code"] == "invalid_upload"
    two = client.post(RUNS, headers=analyst, files=[("file", ("a.csv", b"x", "text/csv")),
                                                    ("file", ("b.csv", b"y", "text/csv"))])
    assert two.status_code == 422


def test_size_limit_applies_to_uploads_only(
    use_model_tree: Path, users: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("THREAT_API_UPLOAD_MAX_BYTES", str(40_000))
    config.get_settings.cache_clear()
    with TestClient(create_app()) as api:
        headers = login(api, "ana")
        small = upload(api, headers, synthetic_csv(30, seed=1))
        assert small.status_code == 202
        api.app.state.run_worker.wait_idle(60)  # type: ignore[attr-defined]
        big = upload(api, headers, synthetic_csv(400, seed=2))
        assert big.status_code == 413
        assert spool_files(api) == []
        # every other route still has the normal 1 MiB limit
        huge_json = b'{"flows": [' + b"0," * 600_000 + b"0]}"
        other = api.post(f"{API_PREFIX}/detections/analyze", content=huge_json,
                         headers={**headers, "Content-Type": "application/json"})
        assert other.status_code == 413


def test_the_row_limit(use_model_tree: Path, users: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("THREAT_API_UPLOAD_MAX_ROWS", "50")
    config.get_settings.cache_clear()
    with TestClient(create_app()) as api:
        response = upload(api, login(api, "ana"), synthetic_csv(51))
    assert response.status_code == 422 and response.json()["error"]["code"] == "too_many_rows"


def test_duplicates_need_explicit_permission(client: TestClient, analyst: dict[str, str],
                                             db_session: Session) -> None:
    content = synthetic_csv(40, seed=6)
    first = upload(client, analyst, content).json()
    finished(client, analyst, first["id"])
    again = upload(client, analyst, content)
    assert again.status_code == 409
    error = again.json()["error"]
    assert error["code"] == "duplicate_upload" and error["existing_run_id"] == first["id"]
    allowed = upload(client, analyst, content, allow_duplicate="true")
    assert allowed.status_code == 202 and allowed.json()["allow_duplicate"] is True
    finished(client, analyst, allowed.json()["id"])
    assert len(db_session.scalars(select(DetectionRun)).all()) == 2


def test_only_one_upload_at_a_time(client: TestClient, analyst: dict[str, str],
                                   db_session: Session, make_user: Callable[..., User]) -> None:
    ana = db_session.scalars(select(User).where(User.username == "ana")).one()
    db_session.add(DetectionRun(
        id="11111111-1111-1111-1111-111111111111", source="upload", status="running",
        filename="busy.csv", file_sha256="c" * 64, file_bytes=1, allow_duplicate=False,
        rows_received=1, rows_scored=0, rows_rejected=0, has_ground_truth=False,
        model_version="x", attack_threshold=0.5, anomaly_threshold_percentile=95.0,
        created_by=ana.id, created_at=utc_now(),
    ))
    db_session.commit()
    response = upload(client, analyst, synthetic_csv(10))
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "upload_in_progress"
    assert response.headers["retry-after"] == "30"
    # Refused before the body was read: no size or hash was ever computed.
    assert audits(db_session, "detection.upload")[-1].details == {"reason": "upload_in_progress"}


def test_a_busy_worker_refuses_new_uploads(client: TestClient, analyst: dict[str, str]) -> None:
    import threading

    release = threading.Event()
    client.app.state.run_worker.submit(lambda stop: release.wait(10))  # type: ignore[attr-defined]
    try:
        response = upload(client, analyst, synthetic_csv(10))
        assert response.status_code == 409
        assert response.json()["error"]["code"] == "upload_in_progress"
    finally:
        release.set()
        client.app.state.run_worker.wait_idle(10)  # type: ignore[attr-defined]


def test_no_model_means_no_upload(migrated_db: Path, users: None) -> None:
    with TestClient(create_app()) as api:  # the test models folder does not exist
        response = upload(api, login(api, "ana"), synthetic_csv(10))
    assert response.status_code == 503 and response.json()["error"]["code"] == "model_unavailable"


def test_low_disk_space_is_refused_before_reading(
    client: TestClient, analyst: dict[str, str], monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(spool_module.shutil, "disk_usage", lambda _: Usage(0, 0, 10_000))
    response = upload(client, analyst, synthetic_csv(10))
    assert response.status_code == 507
    assert response.json()["error"]["code"] == "insufficient_storage"
    assert spool_files(client) == []


def test_spool_limit_is_enforced(client: TestClient, analyst: dict[str, str]) -> None:
    folder = client.app.state.upload_spool.directory  # type: ignore[attr-defined]
    folder.mkdir(parents=True, exist_ok=True)
    leftover = folder / f"upload-{'f' * 32}.part"
    with open(leftover, "wb") as handle:  # pretend 90 MB of spool is already in use
        handle.truncate(90 * 1024 * 1024)
    response = upload(client, analyst, synthetic_csv(10))
    assert response.status_code == 507
    assert response.json()["error"]["code"] == "spool_limit_reached"
    leftover.unlink()


# --- disk limits reached while writing -------------------------------------------------


def run_count(db: Session) -> int:
    db.expire_all()
    return len(list(db.scalars(select(DetectionRun))))


def assert_refused_cleanly(client: TestClient, db: Session, response: Any, status: int,
                           code: str) -> None:
    assert response.status_code == status, response.text
    assert response.json()["error"]["code"] == code
    assert spool_files(client) == []  # the partly written temporary file is gone
    assert run_count(db) == 0  # nothing was accepted, so nothing can be shown
    assert client.app.state.upload_spool._in_use == 0  # type: ignore[attr-defined]
    entry = audits(db, "detection.upload")[-1]
    assert entry.outcome == "failed" and (entry.details or {})["reason"] == code


def test_the_per_file_limit_is_enforced_while_writing(
    use_model_tree: Path, users: None, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("THREAT_API_UPLOAD_MAX_BYTES", str(40_000))
    config.get_settings.cache_clear()
    content = synthetic_csv(250, seed=40)
    # under the request limit (40,000 + 64 KiB), so the body reaches the spool writer
    assert 40_000 < len(content) < 40_000 + 60_000
    with TestClient(create_app()) as api:
        response = upload(api, login(api, "ana"), content)
        assert_refused_cleanly(api, db_session, response, 413, "upload_too_large")


def test_the_total_spool_limit_is_enforced_while_writing(
    client: TestClient, analyst: dict[str, str], db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spool = client.app.state.upload_spool  # type: ignore[attr-defined]
    real_write = spool_module.SpoolFile.write
    taken = {"bytes": 0}

    def other_writer_takes_the_room(self: Any, data: bytes) -> None:
        if not taken["bytes"]:  # after the up-front check passed, the room is used up
            taken["bytes"] = spool.max_total_bytes - spool._in_use - 10
            spool.reserve(taken["bytes"])
        real_write(self, data)

    monkeypatch.setattr(spool_module.SpoolFile, "write", other_writer_takes_the_room)
    response = upload(client, analyst, synthetic_csv(200, seed=41))
    spool.release(taken["bytes"])
    assert_refused_cleanly(client, db_session, response, 507, "spool_limit_reached")


def test_free_space_running_low_while_writing_is_refused(
    client: TestClient, analyst: dict[str, str], db_session: Session,
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(spool_module, "FREE_SPACE_CHECK_BYTES", 4096)
    plenty = Usage(10**13, 0, 10**13)
    calls = {"n": 0}

    def shrinking(_: Any) -> Usage:
        calls["n"] += 1
        return plenty if calls["n"] <= 2 else Usage(10**13, 10**13, 1_000)  # pre-checks pass

    monkeypatch.setattr(spool_module.shutil, "disk_usage", shrinking)
    response = upload(client, analyst, synthetic_csv(200, seed=42))
    assert calls["n"] > 2  # refused by the check made during the write
    # Stage B6: with 1,000 bytes free, even the refusal's audit entry cannot be admitted
    # (its reserve does not fit), so it is logged and not written; everything else is
    # refused cleanly as before.
    assert response.status_code == 507, response.text
    assert response.json()["error"]["code"] == "insufficient_storage"
    assert spool_files(client) == [] and run_count(db_session) == 0
    assert client.app.state.upload_spool._in_use == 0  # type: ignore[attr-defined]
    assert audits(db_session, "detection.upload") == []
    assert "audit entry detection.upload not recorded: insufficient_storage_reserve" in \
        caplog.text


def test_no_room_for_the_reservation_is_refused_before_processing(
    client: TestClient, analyst: dict[str, str], db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = config.get_settings()
    database_folder = str(Path(str(settings.database_url).removeprefix("sqlite:///")).parent)
    needed = placeholder_size(cluster_size(Path(database_folder))) + settings.min_free_disk_bytes

    def by_drive(path: Any) -> Usage:
        if str(path) == database_folder:  # room for the reserve, but not for the run
            return Usage(10**13, 10**13, needed - 1)
        return Usage(10**13, 0, 10**13)

    monkeypatch.setattr(spool_module.shutil, "disk_usage", by_drive)
    parsed: list[Any] = []
    monkeypatch.setattr("threat_api.api.v1.runs.parse_csv", lambda *a, **k: parsed.append(a))
    response = upload(client, analyst, synthetic_csv(20, seed=43))
    assert parsed == []  # the file was never parsed
    assert_refused_cleanly(client, db_session, response, 507, "insufficient_storage")


def test_uploads_are_rate_limited(use_model_tree: Path, users: None,
                                  monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("THREAT_API_UPLOAD_RATE_LIMIT", "2")
    config.get_settings.cache_clear()
    with TestClient(create_app()) as api:
        headers = login(api, "ana")
        for seed in (1, 2):
            assert upload(api, headers, synthetic_csv(10, seed=seed)).status_code == 202
            api.app.state.run_worker.wait_idle(60)  # type: ignore[attr-defined]
        limited = upload(api, headers, synthetic_csv(10, seed=3))
    assert limited.status_code == 429 and "retry-after" in limited.headers


def test_start_up_cleans_the_spool_and_recovers_runs(
    use_model_tree: Path, users: None, db_session: Session
) -> None:
    app = create_app()
    folder = app.state.upload_spool.directory
    folder.mkdir(parents=True, exist_ok=True)
    stale = folder / f"upload-{'9' * 32}.part"
    stale.write_bytes(b"left by a crash")
    other = folder / "keep.txt"
    other.write_text("not ours")
    ana = db_session.scalars(select(User).where(User.username == "ana")).one()
    db_session.add(DetectionRun(
        id="22222222-2222-2222-2222-222222222222", source="upload", status="pending",
        filename="x.csv", file_sha256="d" * 64, file_bytes=1, allow_duplicate=False,
        rows_received=1, rows_scored=0, rows_rejected=0, has_ground_truth=False,
        model_version="x", attack_threshold=0.5, anomaly_threshold_percentile=95.0,
        created_by=ana.id, created_at=utc_now(),
    ))
    db_session.commit()
    with TestClient(app):
        assert not stale.exists() and other.exists()
    db_session.expire_all()
    run = db_session.get(DetectionRun, "22222222-2222-2222-2222-222222222222")
    assert run is not None and run.status == "failed" and run.error_code == "interrupted"


def test_start_up_without_a_database_creates_nothing(
    use_model_tree: Path, isolated_settings: Path
) -> None:
    with TestClient(create_app()):
        pass
    assert not isolated_settings.exists()


# --- history ------------------------------------------------------------------------


@pytest.fixture()
def three_runs(client: TestClient, analyst: dict[str, str]) -> list[dict[str, Any]]:
    out = []
    for seed, name in ((11, "alpha.csv"), (12, "beta_50%.csv"), (13, "gamma.csv")):
        accepted = upload(client, analyst, synthetic_csv(60, seed=seed), name=name).json()
        out.append(finished(client, analyst, accepted["id"]))
    return out


def test_list_runs_paging_and_sorting(client: TestClient, three_runs: list[dict[str, Any]]) -> None:
    viewer = login(client, "vic")
    body = client.get(RUNS, headers=viewer, params={"page_size": 2}).json()
    assert body["total"] == 3 and body["page"] == 1 and len(body["items"]) == 2
    assert [r["id"] for r in body["items"]] == [three_runs[2]["id"], three_runs[1]["id"]]
    second = client.get(RUNS, headers=viewer, params={"page_size": 2, "page": 2}).json()
    assert [r["id"] for r in second["items"]] == [three_runs[0]["id"]]
    by_name = client.get(RUNS, headers=viewer, params={"sort": "filename", "order": "asc"}).json()
    assert [r["filename"] for r in by_name["items"]] == ["alpha.csv", "beta_50%.csv", "gamma.csv"]


def test_list_runs_filters(client: TestClient, three_runs: list[dict[str, Any]]) -> None:
    viewer = login(client, "vic")

    def ids(**params: Any) -> list[str]:
        return [r["id"] for r in client.get(RUNS, headers=viewer, params=params).json()["items"]]

    assert ids(filename="50%") == [three_runs[1]["id"]]  # % is matched literally
    assert ids(filename="_") == [three_runs[1]["id"]]  # so is _
    assert ids(filename="%") == [three_runs[1]["id"]]
    assert len(ids(status="completed")) == 3 and ids(status="failed") == []
    assert len(ids(created_by="ANA")) == 3 and ids(created_by="vic") == []
    assert len(ids(has_ground_truth=True)) == 3
    assert ids(**{"from": "2099-01-01T00:00:00"}) == []
    assert len(ids(**{"to": "2099-01-01T00:00:00Z"})) == 3


@pytest.mark.parametrize(
    "params",
    [{"sort": "password_hash"}, {"order": "sideways"}, {"page": 0}, {"page_size": 201},
     {"status": "deleted"}, {"filename": ""}, {"filename": "x" * 65}, {"from": "yesterday"}],
)
def test_list_runs_refuses_bad_parameters(client: TestClient, params: dict[str, Any]) -> None:
    response = client.get(RUNS, headers=login(client, "vic"), params=params)
    assert response.status_code == 422


def test_unknown_or_malformed_run_ids(client: TestClient) -> None:
    viewer = login(client, "vic")
    for run_id in ("00000000-0000-0000-0000-000000000000", "nope", "1;DROP TABLE users"):
        for suffix in ("", "/records"):
            response = client.get(f"{RUNS}/{run_id}{suffix}", headers=viewer)
            assert response.status_code == 404
            assert response.json()["error"]["code"] == "run_not_found"
    missing = f"{RUNS}/00000000-0000-0000-0000-000000000000/records/1"
    assert client.get(missing, headers=viewer).json()["error"]["code"] == "run_not_found"


def test_records_filtering_sorting_and_detail(client: TestClient,
                                              three_runs: list[dict[str, Any]]) -> None:
    viewer = login(client, "vic")
    run = three_runs[0]
    path = f"{RUNS}/{run['id']}/records"
    first = client.get(path, headers=viewer, params={"page_size": 10}).json()
    assert first["total"] == 60 and [r["row_number"] for r in first["items"]] == list(range(1, 11))
    assert "features" not in first["items"][0]
    by_score = client.get(path, headers=viewer,
                          params={"sort": "attack_score", "order": "desc", "page_size": 60}).json()
    scores = [r["attack_score"] for r in by_score["items"]]
    assert scores == sorted(scores, reverse=True)
    for verdict in ("attack", "suspicious", "benign"):
        body = client.get(path, headers=viewer, params={"verdict": verdict, "page_size": 200})
        assert {r["verdict"] for r in body.json()["items"]} <= {verdict}
        assert body.json()["total"] == run[f"{verdict}_count"]
    high = client.get(path, headers=viewer, params={"min_score": 0.5, "page_size": 200}).json()
    assert all(r["attack_score"] >= 0.5 for r in high["items"])
    flagged = next(r for r in by_score["items"] if r["verdict"] != "benign")
    detail = client.get(f"{path}/{flagged['row_number']}", headers=viewer).json()
    assert detail["features"] is not None and len(detail["features"]) == 42
    assert detail["row_number"] == flagged["row_number"] and "id" not in detail
    assert list(detail["features"]) == list(stored_feature_order(run["id"]))
    for row in (0, 61, 10**12):
        response = client.get(f"{path}/{row}", headers=viewer)
        assert response.status_code in (404, 422)
    for bad in ({"sort": "features"}, {"min_score": 2}, {"verdict": "maybe"},
                {"predicted_category": "a b"}):
        assert client.get(path, headers=viewer, params=bad).status_code == 422


# --- export --------------------------------------------------------------------------


def test_export(client: TestClient, analyst: dict[str, str], db_session: Session) -> None:
    lines = synthetic_csv(30, seed=21).decode().splitlines()
    header = lines[0].split(",") + ["flow_id"]
    lines = [",".join(header)] + [
        line + (",=HYPERLINK(1)" if i == 0 else ",-cmd" if i == 1 else f",f{i}")
        for i, line in enumerate(lines[1:])
    ]
    # flow ids cannot contain '=' (invalid row), but may start with '-'
    content = ("\n".join(lines) + "\n").encode()
    accepted = upload(client, analyst, content, name="export.csv").json()
    run = finished(client, analyst, accepted["id"])
    assert run["rows_rejected"] == 1
    response = client.get(f"{RUNS}/{run['id']}/export.csv", headers=analyst)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert response.headers["content-disposition"] == f'attachment; filename="run-{run["id"]}.csv"'
    rows = list(csv.reader(io.StringIO(response.text)))
    assert rows[0][:3] == ["row_number", "flow_id", "verdict"] and len(rows) == 30
    flow_ids = [row[1] for row in rows[1:]]
    assert flow_ids[0] == "'-cmd"  # formula-like text is neutralised
    services = {row[11] for row in rows[1:]}
    assert all(not s.startswith(("=", "+", "-", "@")) for s in services)
    entry = audits(db_session, "detection.export")[-1]
    assert entry.details == {"rows": 29} and entry.target_id == run["id"]
    viewer = client.get(f"{RUNS}/{run['id']}/export.csv", headers=login(client, "vic"))
    assert viewer.status_code == 403


def test_a_large_export_is_complete_ordered_and_sent_in_pieces(
    client: TestClient, analyst: dict[str, str], db_session: Session
) -> None:
    accepted = upload(client, analyst, synthetic_csv(5000, seed=22), name="large.csv").json()
    run = finished(client, analyst, accepted["id"])
    assert run["status"] == "completed" and run["rows_scored"] == 5000
    with client.stream("GET", f"{RUNS}/{run['id']}/export.csv", headers=analyst) as response:
        assert response.status_code == 200
        pieces = [piece for piece in response.iter_text() if piece]
    text = "".join(pieces)
    assert 1 < len(pieces) < 100  # batched, not one piece per row
    rows = list(csv.reader(io.StringIO(text)))
    assert len(rows) == 5001 and rows[0][0] == "row_number"
    stored = stored_records(run["id"])
    assert [int(row[0]) for row in rows[1:]] == [r["row_number"] for r in stored]
    assert [row[2] for row in rows[1:]] == [r["verdict"] for r in stored]
    assert [float(row[3]) for row in rows[1:]] == [r["attack_score"] for r in stored]


def test_only_completed_runs_can_be_exported(client: TestClient, analyst: dict[str, str],
                                             db_session: Session) -> None:
    ana = db_session.scalars(select(User).where(User.username == "ana")).one()
    db_session.add(DetectionRun(
        id="33333333-3333-3333-3333-333333333333", source="upload", status="failed",
        error_code="processing_failed", filename="x.csv", file_sha256="e" * 64, file_bytes=1,
        allow_duplicate=False, rows_received=1, rows_scored=0, rows_rejected=0,
        has_ground_truth=False, model_version="x", attack_threshold=0.5,
        anomaly_threshold_percentile=95.0, created_by=ana.id,
        created_at=utc_now(),
    ))
    db_session.commit()
    response = client.get(f"{RUNS}/33333333-3333-3333-3333-333333333333/export.csv",
                          headers=analyst)
    assert response.status_code == 409 and response.json()["error"]["code"] == "run_not_completed"


def test_no_feature_values_in_audit_entries(client: TestClient, analyst: dict[str, str],
                                            db_session: Session, migrated_db: Path) -> None:
    lines = synthetic_csv(40, seed=31).decode().splitlines()
    index = lines[0].split(",").index("sbytes")
    cells = lines[1].split(",")
    cells[index] = "271828183"
    lines[1] = ",".join(cells)
    accepted = upload(client, analyst, ("\n".join(lines) + "\n").encode()).json()
    run = finished(client, analyst, accepted["id"])
    client.get(f"{RUNS}/{run['id']}/export.csv", headers=analyst)
    db_session.expire_all()
    for entry in db_session.scalars(select(AuditLog)):
        assert "271828183" not in str(entry.details)
    stored = stored_records(run["id"])[0]
    assert stored["sbytes"] == 271828183  # the value is stored only as detection data


def test_uploads_larger_than_the_normal_request_limit_are_accepted(
    client: TestClient, analyst: dict[str, str]
) -> None:
    content = synthetic_csv(6_000, seed=41)
    assert len(content) > 1_048_576  # bigger than every other route allows
    response = upload(client, analyst, content)
    assert response.status_code == 202, response.text
    run = finished(client, analyst, response.json()["id"])
    assert run["status"] == "completed" and run["rows_scored"] == 6_000


# --- results files ---------------------------------------------------------------------


def test_a_completed_run_has_exactly_its_published_file(
    client: TestClient, analyst: dict[str, str], db_session: Session
) -> None:
    import hashlib

    accepted = upload(client, analyst, synthetic_csv(300, seed=50)).json()
    run = finished(client, analyst, accepted["id"])
    assert run["status"] == "completed"
    names = sorted(p.name for p in runs_dir().iterdir())
    assert names == ["quarantine", f"run-{run['id']}.db"]  # no .building, .reserve or journal
    db_session.expire_all()
    row = db_session.get(DetectionRun, run["id"])
    assert row is not None and row.results_file == f"run-{run['id']}.db"
    data = (runs_dir() / row.results_file).read_bytes()
    assert row.results_bytes == len(data) and row.results_sha256 == hashlib.sha256(data).hexdigest()
    assert row.results_pages == len(data) // 4096 and row.results_schema_version == 1
    assert row.main_db_page_growth is not None and 0 <= row.main_db_page_growth <= 128
    assert len(stored_records(run["id"])) == 300


def test_records_are_not_readable_while_a_run_is_in_progress(
    client: TestClient, analyst: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import threading
    import time

    gate = threading.Event()
    seen: dict[str, Any] = {}
    real = results_module.ResultsWriter.write

    def slow(self: Any, rows: Any, limit: int) -> None:
        real(self, rows, limit)
        if not gate.is_set():
            gate.set()
            time.sleep(1.0)

    monkeypatch.setattr(results_module.ResultsWriter, "write", slow)
    accepted = upload(client, analyst, synthetic_csv(6000, seed=51)).json()
    assert gate.wait(60)
    for suffix in ("/records", "/records/1", "/export.csv"):
        response = client.get(f"{RUNS}/{accepted['id']}{suffix}", headers=analyst)
        seen[suffix] = (response.status_code, response.json()["error"]["code"])
    run = finished(client, analyst, accepted["id"])
    assert run["status"] == "completed"
    assert all(v == (409, "run_not_completed") for v in seen.values()), seen


def test_offsets_beyond_the_last_possible_record_are_refused(
    client: TestClient, three_runs: list[dict[str, Any]]
) -> None:
    viewer = login(client, "vic")
    path = f"{RUNS}/{three_runs[0]['id']}/records"
    for allowed in ({"page": 500, "page_size": 200}, {"page": 100_000, "page_size": 1}):
        # offsets 99,800 and 99,999: the last possible record is still reachable
        assert client.get(path, headers=viewer, params=allowed).status_code == 200
    for params in ({"page": 501, "page_size": 200}, {"page": 50_001, "page_size": 2}):
        response = client.get(path, headers=viewer, params=params)
        assert response.status_code == 422
        assert response.json()["error"]["code"] == "page_out_of_range"
    too_far = client.get(path, headers=viewer, params={"page": 100_001, "page_size": 1})
    assert too_far.status_code == 422  # refused by parameter validation


def test_storage_disabled_refuses_uploads_and_reads(
    client: TestClient, analyst: dict[str, str], three_runs: list[dict[str, Any]]
) -> None:
    client.app.state.results_storage_problem = "simulated: TEMP_STORE=0"  # type: ignore[attr-defined]
    response = upload(client, analyst, synthetic_csv(20, seed=52))
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "results_storage_unsupported"
    read = client.get(f"{RUNS}/{three_runs[0]['id']}/records", headers=analyst)
    assert read.status_code == 503


TAMPERING = ("flip", "append", "truncate", "replace", "delete")


def tamper(path: Path, other: Path, damage: str) -> None:
    import shutil

    data = bytearray(path.read_bytes())
    if damage == "flip":
        data[len(data) // 2] ^= 0xFF
        path.write_bytes(bytes(data))
    elif damage == "append":
        path.write_bytes(bytes(data) + b"x")
    elif damage == "truncate":
        path.write_bytes(bytes(data[:-4096]))
    elif damage == "replace":
        shutil.copyfile(other, path)
    else:
        path.unlink()


@pytest.mark.parametrize("damage", TAMPERING)
def test_a_changed_or_missing_results_file_is_never_served(
    client: TestClient, analyst: dict[str, str], db_session: Session, damage: str
) -> None:
    first = finished(client, analyst,
                     upload(client, analyst, synthetic_csv(80, seed=53)).json()["id"])
    other = finished(client, analyst,
                     upload(client, analyst, synthetic_csv(80, seed=54)).json()["id"])
    path = runs_dir() / f"run-{first['id']}.db"
    other_path = runs_dir() / f"run-{other['id']}.db"
    if fileops.IS_WINDOWS:  # pragma: no cover - Windows only
        # The server keeps each published file open with read-only sharing: no other
        # handle may write, truncate, replace or delete it while it is held.
        catalog = client.app.state.results_catalog  # type: ignore[attr-defined]
        run = db_session.get(DetectionRun, first["id"])
        assert run is not None and run.results_sha256
        try:
            for suffix in ("/records", "/records/1", "/export.csv"):  # locked by serving
                assert client.get(f"{RUNS}/{first['id']}{suffix}",
                                  headers=analyst).status_code == 200
            for operation in TAMPERING:
                with pytest.raises(PermissionError):
                    tamper(path, other_path, operation)
            assert hashlib.sha256(path.read_bytes()).hexdigest() == run.results_sha256
            assert path.stat().st_size == run.results_bytes
            for suffix in ("/records", "/records/1", "/export.csv"):  # still intact
                assert client.get(f"{RUNS}/{first['id']}{suffix}",
                                  headers=analyst).status_code == 200
        finally:
            catalog.forget()  # release every held handle, also when an assertion fails
    tamper(path, other_path, damage)
    expected = "run_data_missing" if damage == "delete" else "run_data_integrity_error"
    for suffix in ("/records", "/records/1", "/export.csv"):
        response = client.get(f"{RUNS}/{first['id']}{suffix}", headers=analyst)
        assert response.status_code == 500 and response.json()["error"]["code"] == expected
    assert client.get(f"{RUNS}/{other['id']}/records", headers=analyst).status_code == 200


def test_reads_are_limited_to_eight_at_once(
    client: TestClient, analyst: dict[str, str], three_runs: list[dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    catalog = client.app.state.results_catalog  # type: ignore[attr-defined]
    monkeypatch.setattr(results_module, "SLOT_WAIT_SECONDS", 0.2)
    path = f"{RUNS}/{three_runs[0]['id']}/records"
    for _ in range(results_module.READ_SLOTS):
        assert catalog.reads.acquire(timeout=1)
    try:
        response = client.get(path, headers=analyst)
        assert response.status_code == 503 and response.json()["error"]["code"] == "server_busy"
        assert response.headers["retry-after"] == "5"
    finally:
        for _ in range(results_module.READ_SLOTS):
            catalog.reads.release()
    for _ in range(results_module.EXPORT_SLOTS):
        assert catalog.exports.acquire(timeout=1)
    try:
        response = client.get(f"{RUNS}/{three_runs[0]['id']}/export.csv", headers=analyst)
        assert response.status_code == 503
    finally:
        for _ in range(results_module.EXPORT_SLOTS):
            catalog.exports.release()
    assert client.get(path, headers=analyst).status_code == 200


def test_the_main_database_is_never_locked_while_results_are_written(
    client: TestClient, analyst: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import sqlite3
    import threading
    import time

    in_batch = threading.Event()
    real = results_module.ResultsWriter.write
    calls = {"n": 0}

    def slow(self: Any, rows: Any, limit: int) -> None:
        calls["n"] += 1
        if calls["n"] == 2:  # hold a results transaction open for 1.5 s
            from threat_api.storage.sqlite_caps import set_max_page_count

            set_max_page_count(self._connection, limit)
            self._connection.execute("BEGIN")
            self._connection.executemany(
                f"INSERT INTO records VALUES ({','.join('?' * 21)})", rows)
            in_batch.set()
            time.sleep(1.5)
            self._connection.execute("COMMIT")
            for row in rows:
                self.digest.update(results_module._line(row))
            return
        real(self, rows, limit)

    monkeypatch.setattr(results_module.ResultsWriter, "write", slow)
    accepted = upload(client, analyst, synthetic_csv(12_000, seed=55)).json()
    assert in_batch.wait(60)
    database = config.get_settings().database_url.removeprefix("sqlite:///")
    started = time.perf_counter()
    writer = sqlite3.connect(database, timeout=0.2, isolation_level=None)
    writer.execute("BEGIN IMMEDIATE")  # the main write lock is free during the batch
    writer.execute("ROLLBACK")
    writer.close()
    lock_seconds = time.perf_counter() - started
    started = time.perf_counter()
    response = client.post(f"{API_PREFIX}/auth/login",
                           data={"username": "vic", "password": STRONG_PASSWORD})
    login_seconds = time.perf_counter() - started
    run = finished(client, analyst, accepted["id"])
    assert response.status_code == 200 and run["status"] == "completed"
    assert lock_seconds < 0.5 and login_seconds < 1.4  # never waited for the 1.5 s batch


def test_a_failure_while_writing_leaves_nothing_behind(
    client: TestClient, analyst: dict[str, str], db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real = results_module.ResultsWriter.write
    calls = {"n": 0}

    def failing(self: Any, rows: Any, limit: int) -> None:
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("simulated I/O error")
        real(self, rows, limit)

    monkeypatch.setattr(results_module.ResultsWriter, "write", failing)
    accepted = upload(client, analyst, synthetic_csv(6000, seed=56)).json()
    run = finished(client, analyst, accepted["id"])
    assert run["status"] == "failed" and run["error_code"] == "processing_failed"
    assert sorted(p.name for p in runs_dir().iterdir()) == ["quarantine"]
    response = client.get(f"{RUNS}/{run['id']}/records", headers=analyst)
    assert response.status_code == 409
    entry = audits(db_session, "detection.run")[-1]
    assert entry.outcome == "failed" and entry.details == {"reason": "processing_failed"}


def test_the_results_page_cap_stops_a_run_and_keeps_nothing(
    client: TestClient, analyst: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from threat_api.services import runs as runs_service

    monkeypatch.setattr(results_module, "N_MAX", 60)
    monkeypatch.setattr(runs_service, "N_MAX", 60)
    accepted = upload(client, analyst, synthetic_csv(6000, seed=57)).json()
    run = finished(client, analyst, accepted["id"])
    assert run["status"] == "failed" and run["error_code"] == "storage_limit_reached"
    assert sorted(p.name for p in runs_dir().iterdir()) == ["quarantine"]


def test_start_up_recovers_results_storage(
    use_model_tree: Path, users: None, db_session: Session
) -> None:
    folder = runs_dir()
    folder.mkdir(parents=True, exist_ok=True)
    ana = db_session.scalars(select(User).where(User.username == "ana")).one()
    rid = "44444444-4444-4444-4444-444444444444"
    db_session.add(DetectionRun(
        id=rid, source="upload", status="running", filename="x.csv", file_sha256="f" * 64,
        file_bytes=1, allow_duplicate=False, rows_received=1, rows_scored=0, rows_rejected=0,
        has_ground_truth=False, model_version="x", attack_threshold=0.5,
        anomaly_threshold_percentile=95.0, created_by=ana.id, created_at=utc_now(),
    ))
    db_session.commit()
    (folder / f"run-{rid}.building").write_bytes(b"torn")
    (folder / f"run-{rid}.reserve").write_bytes(b"\0" * 10)
    (folder / f"run-{rid}.db").write_bytes(b"published before the crash")
    orphan = "55555555-5555-5555-5555-555555555555"
    (folder / f"run-{orphan}.db").write_bytes(b"no run")
    (folder / "notes.txt").write_text("not ours")
    with TestClient(create_app()) as api:
        headers = login(api, "ana")
        run = api.get(f"{RUNS}/{rid}", headers=headers).json()
        assert run["status"] == "failed" and run["error_code"] == "interrupted"
        assert api.get(f"{RUNS}/{rid}/records", headers=headers).status_code == 409
    names = sorted(p.name for p in folder.iterdir())
    assert names == ["notes.txt", "quarantine"]
    quarantined = sorted(p.name for p in (folder / "quarantine").iterdir()
                         if p.name.endswith(".quarantined"))
    assert len(quarantined) == 2  # the failed run's published file is kept, not deleted
    records = sorted(p.name for p in (folder / "quarantine").iterdir()
                     if p.name.endswith(".json"))
    assert records == [f"{name}.json" for name in quarantined]
    reasons = {e.details["original"]: e.details["reason"]
               for e in audits(db_session, "quarantine.moved") if e.details}
    assert reasons == {f"run-{orphan}.db": "orphan",
                       f"run-{rid}.db": "completion_not_recorded"}


def test_a_second_server_on_the_same_database_is_refused(
    use_model_tree: Path, users: None
) -> None:
    from threat_api.core.process_lock import LockHeld

    with TestClient(create_app()):
        with pytest.raises(LockHeld), TestClient(create_app()):
            pass
    with TestClient(create_app()):  # released at shutdown
        pass
