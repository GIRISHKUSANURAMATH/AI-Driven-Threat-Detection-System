"""Stage B7 dashboard support: cross-run alert list, summary, assignable users.

Every figure is checked against what the run itself reports, and the endpoints are
checked to write nothing.
"""
# The alert-API fixtures are imported and requested by name, which Ruff reports as
# redefinitions (F811); that is how pytest fixtures are shared between modules.
# ruff: noqa: F811

from __future__ import annotations

import json
from typing import Any

from conftest import fixture_engine
from fastapi.testclient import TestClient
from test_alerts_api import (  # noqa: F401  (fixtures)
    ALERTS,
    RUNS,
    act,
    alert,
    alerts_of,
    client,
    forced_scores,
    login,
    run_id,
    team,
)

from threat_api.db.models import User
from threat_api.inference import catalog
from threat_api.main import API_PREFIX
from threat_api.services import alert_workflow

SUMMARY = f"{API_PREFIX}/dashboard/summary"
ASSIGNABLE = f"{API_PREFIX}/users/assignable"


def _db_state() -> tuple[int, int, int]:
    with fixture_engine().connect() as c:
        return (int(c.exec_driver_sql("SELECT count(*) FROM audit_logs").scalar() or 0),
                int(c.exec_driver_sql("SELECT count(*) FROM alert_events").scalar() or 0),
                int(c.exec_driver_sql("PRAGMA user_version").scalar() or 0))


def test_summary_matches_the_run_and_its_alerts(client: TestClient, run_id: str) -> None:
    viewer = login(client, "vic")
    run = client.get(f"{RUNS}/{run_id}", headers=viewer).json()
    alerts = alerts_of(client, run_id, viewer)["items"]
    body = client.get(SUMMARY, headers=viewer).json()
    assert body["runs_total"] == 1 and body["runs_by_status"] == {"completed": 1}
    assert body["flows_scored"] == run["rows_scored"]
    assert body["verdicts"] == {"attack": run["attack_count"],
                                "suspicious": run["suspicious_count"],
                                "benign": run["benign_count"]}
    assert body["alerts_total"] == len(alerts)
    assert sum(body["alerts_by_band"].values()) == len(alerts)
    for band in ("low", "medium", "high"):
        assert body["alerts_by_band"][band] == sum(1 for a in alerts if a["band"] == band)
    assert body["alerts_by_status"] == {"new": len(alerts), "investigating": 0, "resolved": 0}
    assert body["alerts_open"] == len(alerts) and body["alerts_open_assigned_to_me"] == 0
    assert body["alerts_high_volume"] == sum(1 for a in alerts if a["high_volume"])
    assert sum(body["alert_categories"].values()) <= len(alerts)
    assert len(body["timeline"]) == 14
    today = body["timeline"][-1]
    assert today["alerts"] == len(alerts) and today["runs_completed"] == 1
    assert today["attack_flows"] == run["attack_count"]
    assert [r["id"] for r in body["recent_runs"]] == [run_id]
    assert body["recent_runs"][0]["alerts_generated"] is True
    assert body["runs_without_alerts"] == 0 and body["attack_verdicts_without_alerts"] == 0
    assert body["alert_eligible_flows"] == run["alert_eligible_flows"]
    assert sum(a["member_count"] for a in alerts) == run["alert_eligible_flows"]
    assert body["alert_min_score"] == 0.95


def test_summary_explains_attack_verdicts_from_runs_before_alerting(
        client: TestClient, run_id: str) -> None:
    """Regression (owner's PC after migration 0003): a run scored before B6 keeps its
    verdicts but has no alerts and is never backfilled. The summary must say so, so the
    overview does not show attack verdicts beside 0 alerts unexplained. No alert is
    created and the policy threshold is unchanged."""
    viewer = login(client, "vic")
    run = client.get(f"{RUNS}/{run_id}", headers=viewer).json()
    with fixture_engine().begin() as connection:  # what a B5 run looks like after 0003
        connection.exec_driver_sql("DROP TRIGGER alerts_no_delete")
        connection.exec_driver_sql("DELETE FROM alerts")
        connection.exec_driver_sql(
            "UPDATE detection_runs SET alert_policy_id = NULL, alert_count = NULL, "
            "alert_overflow_count = NULL, alert_eligible_flows = NULL")
    before = _db_state()
    body = client.get(SUMMARY, headers=viewer).json()
    assert body["verdicts"]["attack"] == run["attack_count"] > 0
    assert body["alerts_total"] == 0 and body["alerts_open"] == 0
    assert body["runs_without_alerts"] == 1
    assert body["attack_verdicts_without_alerts"] == run["attack_count"]
    assert body["alert_eligible_flows"] == 0 and body["alert_min_score"] == 0.95
    assert body["recent_runs"][0]["alerts_generated"] is False
    assert _db_state() == before  # reading the summary wrote nothing


def test_summary_on_an_empty_database(client: TestClient) -> None:
    body = client.get(SUMMARY, headers=login(client, "vic")).json()
    assert body["runs_total"] == 0 and body["alerts_total"] == 0 and body["flows_scored"] == 0
    assert body["alerts_by_band"] == {"low": 0, "medium": 0, "high": 0}
    assert body["recent_runs"] == [] and len(body["timeline"]) == 14
    assert body["runs_without_alerts"] == 0 and body["attack_verdicts_without_alerts"] == 0
    assert body["alert_eligible_flows"] == 0


def test_alert_list_pages_without_gaps_or_repeats(client: TestClient, run_id: str) -> None:
    viewer = login(client, "vic")
    expected = sorted((a["id"] for a in alerts_of(client, run_id, viewer)["items"]),
                      reverse=True)
    seen: list[int] = []
    before = None
    while True:
        params: dict[str, Any] = {"limit": 2}
        if before is not None:
            params["before_id"] = before
        page = client.get(ALERTS, headers=viewer, params=params).json()
        seen += [a["id"] for a in page["items"]]
        before = page["next_before_id"]
        if before is None:
            break
    assert seen == expected


def test_alert_list_filters(client: TestClient, run_id: str, team: dict[str, User]) -> None:
    ana = login(client, "ana")
    items = alerts_of(client, run_id, ana)["items"]
    first = items[0]
    assert act(client, ana, first["id"], action="assign", row_version=1,
               assignee_id=team["ana"].id).status_code == 200
    assert act(client, ana, first["id"], action="resolve", row_version=2,
               disposition="benign").status_code == 200

    def ids(**params: Any) -> set[int]:
        found: set[int] = set()
        before = None
        while True:
            query = {"limit": 100, **params} | ({"before_id": before} if before else {})
            r = client.get(ALERTS, headers=ana, params=query)
            assert r.status_code == 200, r.text
            found |= {a["id"] for a in r.json()["items"]}
            before = r.json()["next_before_id"]
            if before is None:
                return found

    everything = {a["id"] for a in items}
    assert ids() == everything
    assert ids(status="resolved") == {first["id"]}
    assert ids(status="open") == everything - {first["id"]}
    assert ids(assignee="me") == {first["id"]}
    assert ids(assignee=str(team["ana"].id)) == {first["id"]}
    assert ids(assignee="unassigned") == everything - {first["id"]}
    assert ids(band="high") == {a["id"] for a in items if a["band"] == "high"}
    assert ids(run_id=run_id) == everything
    assert ids(run_id="0" * 36) == set()
    summary = client.get(SUMMARY, headers=ana).json()
    assert summary["alerts_by_status"]["resolved"] == 1
    assert summary["alerts_open_assigned_to_me"] == 0  # resolved alerts are not open


def test_alert_list_rejects_bad_parameters(client: TestClient) -> None:
    viewer = login(client, "vic")
    for params in ({"limit": 0}, {"limit": 101}, {"status": "closed"}, {"band": "x"},
                   {"assignee": "someone"}, {"before_id": 0}, {"run_id": "short"}):
        assert client.get(ALERTS, headers=viewer, params=params).status_code == 422, params


def test_dashboard_endpoints_write_nothing(client: TestClient, run_id: str) -> None:
    viewer = login(client, "vic")
    before = _db_state()
    for _ in range(3):
        assert client.get(SUMMARY, headers=viewer).status_code == 200
        assert client.get(ALERTS, headers=viewer).status_code == 200
    assert client.get(ASSIGNABLE, headers=login(client, "ana")).status_code == 200
    after = _db_state()
    assert after[1:] == before[1:]
    # the only audit entries added are the two logins'
    assert after[0] - before[0] <= 1


def test_assignable_users_are_active_analysts_and_admins(client: TestClient,
                                                          team: dict[str, User]) -> None:
    with fixture_engine().begin() as c:
        c.exec_driver_sql("UPDATE users SET is_active = 0 WHERE username = 'old'")
    body = client.get(ASSIGNABLE, headers=login(client, "ana")).json()
    assert [u["username"] for u in body] == ["ada", "ana", "bob"]
    assert {u["role"] for u in body} == {"admin", "analyst"}
    assert set(body[0]) == {"id", "username", "role"}  # no other account details
    assert client.get(ASSIGNABLE, headers=login(client, "vic")).status_code == 403


def test_events_name_their_actor_and_time(client: TestClient, alert: dict[str, Any]) -> None:
    ana = login(client, "ana")
    assert act(client, ana, alert["id"], action="note", row_version=1,
               note="looked at it").status_code == 200
    events = client.get(f"{ALERTS}/{alert['id']}/events", headers=ana).json()["items"]
    assert events[0]["actor_username"] == "ana" and events[0]["occurred_at"]
    got = client.get(f"{ALERTS}/{alert['id']}", headers=ana).json()
    assert got["created_at"] and got["updated_at"] >= got["created_at"]
    assert alert_workflow.ACTIONS  # the workflow module is the one the API uses


def test_events_name_the_assignee_for_every_reader(client: TestClient, alert: dict[str, Any],
                                                  team: dict[str, User]) -> None:
    """bob never acts on the alert, yet the assign event names him, also for a viewer."""
    ana = login(client, "ana")
    assert act(client, ana, alert["id"], action="assign", row_version=1,
               assignee_id=team["bob"].id).status_code == 200
    assert act(client, ana, alert["id"], action="unassign", row_version=2).status_code == 200
    events = client.get(f"{ALERTS}/{alert['id']}/events", headers=login(client, "vic")).json()
    assign, unassign = events["items"]
    assert (assign["assignee_id"], assign["assignee_username"]) == (team["bob"].id, "bob")
    assert (unassign["assignee_id"], unassign["assignee_username"]) == (None, None)
    assert {assign["actor_username"], unassign["actor_username"]} == {"ana"}


def test_confusion_matrix_is_validated() -> None:
    good = {"confusion_matrix": {"labels": ["a", "b"],
                                 "rows_true_cols_predicted": [[1, 2], [3, 4]]},
            "per_class": {"a": {"precision": 0.5, "recall": 0.25, "f1": 0.3, "support": 3}}}
    assert catalog._confusion(good) == good["confusion_matrix"]
    assert catalog._test_categories(good) == {
        "a": {"precision": 0.5, "recall": 0.25, "f1": 0.3, "support": 3}}
    bad: object
    for bad in ({"labels": ["a"], "rows_true_cols_predicted": [[1, 2]]},
                {"labels": ["a", "b"], "rows_true_cols_predicted": [[1, 2], [3]]},
                {"labels": ["a", "b"], "rows_true_cols_predicted": [[1, -2], [3, 4]]},
                {"labels": ["a", "b"], "rows_true_cols_predicted": [[1, True], [3, 4]]},
                {"labels": [1, "b"], "rows_true_cols_predicted": [[1, 2], [3, 4]]},
                {"labels": [], "rows_true_cols_predicted": []}, "nope"):
        assert catalog._confusion({"confusion_matrix": bad}) is None
    assert catalog._confusion("x") is None and catalog._test_categories(None) == {}


def test_admin_audit_log_pages_filters_and_writes_nothing(client: TestClient,
                                                         team: dict[str, User]) -> None:
    """Stage B8: the audit view is admin only, newest first, keyset paged, filtered by
    exact action, action prefix, outcome and username; it shows no secrets and writes
    nothing."""
    admin_name = next(n for n, u in team.items() if u.role == "admin")
    admin = login(client, admin_name)
    for _ in range(3):
        client.post(f"{API_PREFIX}/auth/login",
                    data={"username": admin_name, "password": "wrong-password-typed"})
    before = _db_state()
    page = client.get(f"{API_PREFIX}/admin/audit", params={"limit": 2}, headers=admin).json()
    assert len(page["items"]) == 2 and page["next_before_id"] == page["items"][-1]["id"]
    assert page["items"][0]["id"] > page["items"][1]["id"]
    rest = client.get(f"{API_PREFIX}/admin/audit",
                      params={"before_id": page["next_before_id"], "limit": 100},
                      headers=admin).json()
    assert all(i["id"] < page["next_before_id"] for i in rest["items"])
    failures = client.get(f"{API_PREFIX}/admin/audit",
                          params={"action": "auth.login", "outcome": "failed"},
                          headers=admin).json()["items"]
    assert len(failures) == 3 and {i["action"] for i in failures} == {"auth.login"}
    prefix = client.get(f"{API_PREFIX}/admin/audit", params={"action": "auth."},
                        headers=admin).json()["items"]
    assert prefix and all(i["action"].startswith("auth.") for i in prefix)
    mine = client.get(f"{API_PREFIX}/admin/audit", params={"username": admin_name.upper()},
                      headers=admin).json()["items"]
    assert mine and all(i["username_snapshot"] == admin_name for i in mine)
    assert client.get(f"{API_PREFIX}/admin/audit", params={"action": "auth%"},
                      headers=admin).status_code == 422
    text = json.dumps(client.get(f"{API_PREFIX}/admin/audit", params={"limit": 100},
                                 headers=admin).json())
    assert "wrong-password-typed" not in text and "$argon2" not in text
    users = client.get(f"{API_PREFIX}/admin/users", headers=admin).json()
    assert {u["username"] for u in users} == set(team)
    assert all("password_hash" not in u for u in users)
    assert _db_state() == before  # the reads wrote no audit entry, event or state
