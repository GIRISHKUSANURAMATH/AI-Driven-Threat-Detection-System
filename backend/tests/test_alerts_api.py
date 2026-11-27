"""Stage B6 integration: upload -> scoring -> alerts -> members -> workflow, through the API.

The model is the synthetic test model; its scores are then replaced by a fixed
pattern so every band and several groups appear. Nothing here measures detection
quality: the data and scores are synthetic.
"""

from __future__ import annotations

import dataclasses
import threading
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from conftest import STRONG_PASSWORD, fixture_engine, synthetic_csv
from fastapi.testclient import TestClient
from sqlalchemy import select

from threat_api import config
from threat_api.db.models import Alert, AlertEvent, AuditLog, User
from threat_api.main import API_PREFIX, create_app
from threat_api.services import runs as runs_service
from threat_api.storage import admission
from threat_api.storage import state as st

RUNS = f"{API_PREFIX}/detections/runs"
ALERTS = f"{API_PREFIX}/alerts"
SCORES = (0.2, 0.96, 0.985, 0.995, 0.9995, 0.9999)


def login(client: TestClient, username: str) -> dict[str, str]:
    response = client.post(f"{API_PREFIX}/auth/login",
                           data={"username": username, "password": STRONG_PASSWORD})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def _replace(result: Any, **changes: Any) -> Any:
    if dataclasses.is_dataclass(result) and not isinstance(result, type):
        return dataclasses.replace(result, **changes)
    return result.model_copy(update=changes)


@pytest.fixture()
def forced_scores(monkeypatch: pytest.MonkeyPatch) -> None:
    real = runs_service.detect_frame

    def scored(provider: Any, chunk: Any, ids: Any, reliability: Any) -> Any:
        detection = real(provider, chunk, ids, reliability)
        results = []
        for result in detection.results:
            score = SCORES[result.index % len(SCORES)]
            verdict = "attack" if score >= 0.5 else "benign"
            if result.index % 11 == 0:
                verdict = "suspicious"  # never eligible, whatever the score
            results.append(_replace(result, attack_score=score, verdict=verdict))
        return dataclasses.replace(detection, results=results)

    monkeypatch.setattr(runs_service, "detect_frame", scored)


@pytest.fixture()
def team(make_user: Callable[..., User]) -> dict[str, User]:
    return {"ada": make_user("ada", role="admin"), "ana": make_user("ana", role="analyst"),
            "bob": make_user("bob", role="analyst"), "vic": make_user("vic", role="viewer"),
            "old": make_user("old", role="analyst")}


@pytest.fixture()
def client(use_model_tree: Path, team: dict[str, User], forced_scores: None
           ) -> Iterator[TestClient]:
    with TestClient(create_app()) as api:
        yield api


@pytest.fixture()
def run_id(client: TestClient) -> str:
    headers = login(client, "ana")
    response = client.post(RUNS, headers=headers,
                           files={"file": ("flows.csv", synthetic_csv(600, seed=7), "text/csv")})
    assert response.status_code == 202, response.text
    assert client.app.state.run_worker.wait_idle(60)  # type: ignore[attr-defined]
    body = client.get(f"{RUNS}/{response.json()['id']}", headers=headers).json()
    assert body["status"] == "completed", body
    return str(body["id"])


def alerts_of(client: TestClient, run_id: str, headers: dict[str, str]) -> dict[str, Any]:
    response = client.get(f"{RUNS}/{run_id}/alerts", headers=headers)
    assert response.status_code == 200, response.text
    return dict(response.json())


def act(client: TestClient, headers: dict[str, str], alert_id: int, **body: Any) -> Any:
    return client.post(f"{ALERTS}/{alert_id}/actions", headers=headers, json=body)


# --- generation ------------------------------------------------------------------------


def test_a_completed_run_has_its_alerts(client: TestClient, run_id: str) -> None:
    viewer = login(client, "vic")
    run = client.get(f"{RUNS}/{run_id}", headers=viewer).json()
    body = alerts_of(client, run_id, viewer)
    assert run["alerts_generated"] is True and body["alerts_generated"] is True
    assert run["alert_count"] == body["alert_count"] == len(body["items"]) > 0
    assert {a["band"] for a in body["items"]} == {"low", "medium", "high"}
    eligible = sum(1 for i in range(600) if SCORES[i % len(SCORES)] >= 0.95 and i % 11)
    assert run["alert_eligible_flows"] == eligible
    assert sum(a["member_count"] for a in body["items"]) == eligible
    assert [a["rank"] for a in body["items"]] == list(range(1, len(body["items"]) + 1))
    assert all(a["verdict"] == "attack" and a["status"] == "new" and a["row_version"] == 1
               for a in body["items"])


def test_members_page_through_every_flow_of_an_alert(client: TestClient, run_id: str) -> None:
    viewer = login(client, "vic")
    for alert in alerts_of(client, run_id, viewer)["items"][:4]:
        seen: list[int] = []
        params: dict[str, Any] = {"limit": 7}
        while True:
            page = client.get(f"{ALERTS}/{alert['id']}/members", headers=viewer,
                              params=params).json()
            seen += [m["row_number"] for m in page["items"]]
            assert all(m["verdict"] == "attack" and m["attack_score"] >= 0.95
                       for m in page["items"])
            if page["next_after_row"] is None:
                break
            params = {"limit": 7, "after_score": page["next_after_score"],
                      "after_row": page["next_after_row"]}
        assert len(seen) == len(set(seen)) == alert["member_count"]


def test_member_paging_parameters_are_checked(client: TestClient, run_id: str) -> None:
    viewer = login(client, "vic")
    alert = alerts_of(client, run_id, viewer)["items"][0]
    assert client.get(f"{ALERTS}/{alert['id']}/members", headers=viewer,
                      params={"after_score": 0.99}).status_code == 422
    assert client.get(f"{ALERTS}/{alert['id']}/members", headers=viewer,
                      params={"limit": 101}).status_code == 422
    assert client.get(f"{ALERTS}/999999/members", headers=viewer).status_code == 404


def test_a_run_before_b6_reports_no_alerts(client: TestClient, run_id: str) -> None:
    with fixture_engine().begin() as connection:  # what a B5 run looks like after 0003
        connection.exec_driver_sql("DROP TRIGGER alerts_no_delete")
        connection.exec_driver_sql("DELETE FROM alerts")
        connection.exec_driver_sql(
            "UPDATE detection_runs SET alert_policy_id = NULL, alert_count = NULL, "
            "alert_overflow_count = NULL, alert_eligible_flows = NULL")
    viewer = login(client, "vic")
    body = alerts_of(client, run_id, viewer)
    assert body["alerts_generated"] is False and body["items"] == []
    assert client.get(f"{RUNS}/{run_id}", headers=viewer).json()["alerts_generated"] is False


def test_a_policy_mismatch_stops_uploads_but_not_reads(use_model_tree: Path,
                                                        team: dict[str, User],
                                                        forced_scores: None) -> None:
    from threat_api.db.migrate import upgrade_to_head

    upgrade_to_head(config.get_settings().database_url)
    with fixture_engine().begin() as connection:
        connection.exec_driver_sql("DROP TRIGGER alert_policies_no_update")
        connection.exec_driver_sql("UPDATE alert_policies SET policy_hash = "
                                   "'0000000000000000000000000000000000000000000000000000000000000000'")
    with TestClient(create_app()) as client:
        headers = login(client, "ana")
        response = client.post(RUNS, headers=headers,
                               files={"file": ("f.csv", synthetic_csv(50), "text/csv")})
        assert response.status_code == 503
        assert response.json()["error"]["code"] == "alert_policy_mismatch"
        assert client.get(RUNS, headers=headers).status_code == 200
        ready = client.get(f"{API_PREFIX}/health/ready", headers=login(client, "ada")).json()
        assert ready["alert_policy"] == "mismatch" and ready["status"] == "not_ready"


# --- workflow ------------------------------------------------------------------------


@pytest.fixture()
def alert(client: TestClient, run_id: str) -> dict[str, Any]:
    return dict(alerts_of(client, run_id, login(client, "vic"))["items"][0])


def events(alert_id: int) -> list[AlertEvent]:
    with fixture_engine().connect() as connection:
        from sqlalchemy.orm import Session

        with Session(bind=connection) as session:
            return list(session.scalars(select(AlertEvent).where(AlertEvent.alert_id == alert_id)
                                        .order_by(AlertEvent.seq)))


def test_the_full_lifecycle(client: TestClient, alert: dict[str, Any], team: dict[str, User]
                            ) -> None:
    ana = login(client, "ana")
    a = alert["id"]
    r = act(client, ana, a, action="acknowledge", row_version=1)
    assert r.status_code == 200 and r.json()["changed"] is True
    assert r.json()["alert"]["status"] == "investigating" and r.json()["alert"]["row_version"] == 2
    r = act(client, ana, a, action="assign", row_version=2, assignee_id=team["bob"].id)
    assert r.json()["alert"]["assignee_id"] == team["bob"].id
    r = act(client, ana, a, action="note", row_version=3, note="looked at the flows")
    assert r.json()["alert"]["row_version"] == 4
    r = act(client, ana, a, action="resolve", row_version=4, disposition="false_positive")
    assert r.json()["alert"]["status"] == "resolved"
    assert r.json()["alert"]["disposition"] == "false_positive"
    r = act(client, ana, a, action="reopen", row_version=5)
    assert r.json()["alert"]["status"] == "investigating"
    assert r.json()["alert"]["disposition"] is None
    r = act(client, ana, a, action="unassign", row_version=6)
    assert r.json()["alert"]["assignee_id"] is None
    r = act(client, ana, a, action="resolve", row_version=7, disposition="true_positive")
    assert r.status_code == 200
    history = client.get(f"{ALERTS}/{a}/events", headers=login(client, "vic")).json()["items"]
    assert [e["action"] for e in history] == ["acknowledge", "assign", "note", "resolve",
                                              "reopen", "unassign", "resolve"]
    assert [e["seq"] for e in history] == list(range(1, 8))
    assert [e["row_version"] for e in history] == list(range(2, 9))
    assert history[2]["note"] == "looked at the flows"
    with fixture_engine().connect() as connection:
        actions = [r[0] for r in connection.exec_driver_sql(
            "SELECT action FROM audit_logs WHERE action LIKE 'alert.%' ORDER BY id")]
    assert actions == [f"alert.{e['action']}" for e in history]


@pytest.mark.parametrize(("setup", "action", "extra"), [
    ([], "reopen", {}),  # new -> reopen
    ([("resolve", {"disposition": "benign"})], "acknowledge", {}),
    ([("resolve", {"disposition": "benign"})], "assign", {"assignee_id": "bob"}),
    ([("resolve", {"disposition": "benign"})], "unassign", {}),
    ([("resolve", {"disposition": "benign"})], "resolve", {"disposition": "inconclusive"}),
])
def test_impossible_transitions_are_refused(client: TestClient, alert: dict[str, Any],
                                            team: dict[str, User], setup: list[Any],
                                            action: str, extra: dict[str, Any]) -> None:
    ana = login(client, "ana")
    version = 1
    for name, body in setup:
        assert act(client, ana, alert["id"], action=name, row_version=version,
                   **body).status_code == 200
        version += 1
    if extra.get("assignee_id") == "bob":
        extra = {"assignee_id": team["bob"].id}
    if action == "unassign":  # resolved, unassigned: still refused as a transition
        pass
    before = len(events(alert["id"]))
    r = act(client, ana, alert["id"], action=action, row_version=version, **extra)
    assert r.status_code == 409 and r.json()["error"]["code"] == "invalid_transition"
    assert len(events(alert["id"])) == before


@pytest.mark.parametrize(("setup", "action", "extra"), [
    ([("acknowledge", {})], "acknowledge", {}),
    ([("acknowledge", {})], "reopen", {}),
    ([], "unassign", {}),
    ([("resolve", {"disposition": "benign"})], "resolve", {"disposition": "benign"}),
])
def test_no_op_requests_write_nothing(client: TestClient, alert: dict[str, Any],
                                      setup: list[Any], action: str, extra: dict[str, Any]
                                      ) -> None:
    ana = login(client, "ana")
    version = 1
    for name, body in setup:
        assert act(client, ana, alert["id"], action=name, row_version=version,
                   **body).status_code == 200
        version += 1
    before = (len(events(alert["id"])), _audit_count())
    r = act(client, ana, alert["id"], action=action, row_version=version, **extra)
    assert r.status_code == 200 and r.json()["changed"] is False
    assert r.json()["alert"]["row_version"] == version
    assert (len(events(alert["id"])), _audit_count()) == before


def _audit_count() -> int:
    with fixture_engine().connect() as connection:
        return int(connection.exec_driver_sql("SELECT count(*) FROM audit_logs").scalar() or 0)


def test_assigning_the_same_person_again_is_a_no_op(client: TestClient, alert: dict[str, Any],
                                                     team: dict[str, User]) -> None:
    ana = login(client, "ana")
    assert act(client, ana, alert["id"], action="assign", row_version=1,
               assignee_id=team["bob"].id).json()["changed"] is True
    r = act(client, ana, alert["id"], action="assign", row_version=2, assignee_id=team["bob"].id)
    assert r.json()["changed"] is False and len(events(alert["id"])) == 1


def test_a_stale_row_version_is_refused(client: TestClient, alert: dict[str, Any]) -> None:
    ana = login(client, "ana")
    assert act(client, ana, alert["id"], action="acknowledge", row_version=1).status_code == 200
    r = act(client, ana, alert["id"], action="note", row_version=1, note="late")
    assert r.status_code == 409 and r.json()["error"]["code"] == "alert_version_conflict"
    assert len(events(alert["id"])) == 1


def test_two_concurrent_changes_one_wins(client: TestClient, alert: dict[str, Any]) -> None:
    ana, bob = login(client, "ana"), login(client, "bob")
    results: list[int] = []
    barrier = threading.Barrier(2)

    def go(headers: dict[str, str], note: str) -> None:
        barrier.wait()
        results.append(act(client, headers, alert["id"], action="note", row_version=1,
                           note=note).status_code)

    threads = [threading.Thread(target=go, args=(h, n)) for h, n in ((ana, "a"), (bob, "b"))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(results) == [200, 409] and len(events(alert["id"])) == 1


def test_viewers_read_but_cannot_act(client: TestClient, alert: dict[str, Any]) -> None:
    vic = login(client, "vic")
    assert client.get(f"{ALERTS}/{alert['id']}", headers=vic).status_code == 200
    r = act(client, vic, alert["id"], action="acknowledge", row_version=1)
    assert r.status_code == 403 and len(events(alert["id"])) == 0
    assert act(client, login(client, "ada"), alert["id"], action="acknowledge",
               row_version=1).status_code == 200  # admins act too


@pytest.mark.parametrize("who", ["vic", "inactive", "missing"])
def test_only_active_analysts_and_admins_can_be_assigned(client: TestClient,
                                                         alert: dict[str, Any],
                                                         team: dict[str, User], who: str
                                                         ) -> None:
    if who == "inactive":
        with fixture_engine().begin() as connection:
            connection.exec_driver_sql(
                f"UPDATE users SET is_active = 0 WHERE id = {team['old'].id}")
        target = team["old"].id
    elif who == "vic":
        target = team["vic"].id
    else:
        target = 99_999
    r = act(client, login(client, "ana"), alert["id"], action="assign", row_version=1,
            assignee_id=target)
    assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_workflow_request"
    assert len(events(alert["id"])) == 0


@pytest.mark.parametrize("body", [
    {"action": "note", "row_version": 1},
    {"action": "note", "row_version": 1, "note": "   "},
    {"action": "note", "row_version": 1, "note": "x" * 2001},
    {"action": "resolve", "row_version": 1},
    {"action": "resolve", "row_version": 1, "disposition": "maybe"},
    {"action": "acknowledge", "row_version": 1, "disposition": "benign"},
    {"action": "assign", "row_version": 1},
    {"action": "delete", "row_version": 1},
    {"action": "note", "row_version": 0, "note": "x"},
    {"action": "note", "row_version": 1, "note": "x", "extra": 1},
])
def test_malformed_requests_are_refused(client: TestClient, alert: dict[str, Any],
                                        body: dict[str, Any]) -> None:
    r = act(client, login(client, "ana"), alert["id"], **body)
    assert r.status_code == 422 and len(events(alert["id"])) == 0


def test_a_2000_character_note_is_accepted(client: TestClient, alert: dict[str, Any]) -> None:
    r = act(client, login(client, "ana"), alert["id"], action="note", row_version=1,
            note="n" * 2000)
    assert r.status_code == 200 and events(alert["id"])[0].note == "n" * 2000


def test_an_alert_takes_at_most_200_events(client: TestClient, alert: dict[str, Any]) -> None:
    with fixture_engine().begin() as connection:  # 199 events already recorded
        connection.exec_driver_sql(f"UPDATE alerts SET event_count = 199, row_version = 2 "
                                   f"WHERE id = {alert['id']}")
    ana = login(client, "ana")
    assert act(client, ana, alert["id"], action="note", row_version=2, note="x").status_code == 200
    r = act(client, ana, alert["id"], action="note", row_version=3, note="y")
    assert r.status_code == 409 and r.json()["error"]["code"] == "alert_event_limit"


def test_workflow_actions_are_rate_limited_per_user(use_model_tree: Path,
                                                     team: dict[str, User],
                                                     forced_scores: None,
                                                     monkeypatch: pytest.MonkeyPatch,
                                                     caplog: pytest.LogCaptureFixture) -> None:
    import logging

    caplog.set_level(logging.INFO, logger="threat_api.api.v1.alerts")
    monkeypatch.setenv("THREAT_API_ALERT_ACTION_RATE_LIMIT", "3")
    config.get_settings.cache_clear()
    with TestClient(create_app()) as client:
        headers = login(client, "ana")
        response = client.post(RUNS, headers=headers,
                               files={"file": ("f.csv", synthetic_csv(120, seed=3), "text/csv")})
        assert client.app.state.run_worker.wait_idle(60)  # type: ignore[attr-defined]
        run = response.json()["id"]
        first = alerts_of(client, run, headers)["items"][0]["id"]
        codes = [act(client, headers, first, action="note", row_version=v, note="n").status_code
                 for v in (1, 2, 3, 4)]
        assert codes == [200, 200, 200, 429]
        other = login(client, "bob")  # another user has their own allowance
        assert act(client, other, first, action="note", row_version=4, note="n").status_code == 200
    assert "alert action refused: rate limit" in caplog.text
    with fixture_engine().connect() as connection:  # refusals are not recorded
        assert connection.exec_driver_sql(
            "SELECT count(*) FROM audit_logs WHERE action LIKE 'alert.%'").scalar() == 4


def test_a_stopped_workflow_class_refuses_actions_but_reads_continue(
        client: TestClient, alert: dict[str, Any]) -> None:
    database = Path(config.get_settings().database_url.removeprefix("sqlite:///"))
    import sqlite3

    c = sqlite3.connect(database, isolation_level=None)
    c.execute(f"PRAGMA user_version={st.encode({st.write_class('workflow').code}, set())}")
    c.close()
    r = act(client, login(client, "ana"), alert["id"], action="acknowledge", row_version=1)
    assert r.status_code == 503 and r.json()["error"]["code"] == "storage_write_refused"
    assert client.get(f"{ALERTS}/{alert['id']}", headers=login(client, "vic")).status_code == 200
    ready = client.get(f"{API_PREFIX}/health/ready", headers=login(client, "ada")).json()
    assert ready["storage"] == "degraded" and ready["storage_blocked"] == ["workflow"]
    assert len(events(alert["id"])) == 0


def test_workflow_writes_are_admitted_as_their_class(client: TestClient,
                                                     alert: dict[str, Any]) -> None:
    act(client, login(client, "ana"), alert["id"], action="acknowledge", row_version=1)
    database = Path(config.get_settings().database_url.removeprefix("sqlite:///"))
    last = admission.last_results(database)["workflow"]
    assert last["outcome"] == "verified" and last["net_pages"] <= 8
    assert last["bound"]["S"] == 65


def test_alert_rows_cannot_be_deleted_through_the_application(client: TestClient,
                                                              alert: dict[str, Any]) -> None:
    with fixture_engine().connect() as connection:
        from sqlalchemy.orm import Session

        with Session(bind=connection) as session:
            row = session.get(Alert, alert["id"])
            session.delete(row)
            with pytest.raises(Exception, match="cannot be deleted"):
                session.flush()
    _ = AuditLog


def test_a_no_op_found_under_the_write_lock_writes_nothing(
        client: TestClient, alert: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    """The read-only pre-check saw a change; under the write lock (another request won
    the race) it is a no-op. The admitted transaction rolls back: no event, no audit
    entry, no pending bit and no follow-up header write."""
    from threat_api.services import alert_workflow

    ana = login(client, "ana")
    assert act(client, ana, alert["id"], action="acknowledge", row_version=1).status_code == 200
    real = alert_workflow._plan
    calls = {"n": 0}

    def stale_first(a: Alert, req: alert_workflow.WorkflowRequest) -> Any:
        calls["n"] += 1
        return {"status": "investigating"} if calls["n"] == 1 else real(a, req)

    monkeypatch.setattr(alert_workflow, "_plan", stale_first)
    db = Path(config.get_settings().database_url.removeprefix("sqlite:///"))
    wal = db.with_name(db.name + "-wal")
    wal_before = wal.stat().st_size if wal.exists() else 0
    admission._LAST.clear()
    before = (len(events(alert["id"])), _audit_count())
    r = act(client, ana, alert["id"], action="acknowledge", row_version=2)
    assert r.status_code == 200 and r.json()["changed"] is False
    assert calls["n"] == 2
    assert (len(events(alert["id"])), _audit_count()) == before
    assert "workflow" not in admission.last_results(db)  # no commit, no follow-up
    assert (wal.stat().st_size if wal.exists() else 0) == wal_before  # no frame written
    with fixture_engine().connect() as connection:
        raw = int(connection.exec_driver_sql("PRAGMA user_version").scalar() or 0)
    assert st.decode(raw).pending == frozenset() and st.decode(raw).blocked == frozenset()
