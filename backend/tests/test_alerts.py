"""Stage B6b: alert policy v1, grouping, overflow, persistence rules and member queries.

The flows here are synthetic: they exercise the rules, not detection quality.
"""

from __future__ import annotations

import json
import random
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from conftest import fixture_engine
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from threat_api.db.models import Alert, AlertPolicy, DetectionRun, User
from threat_api.db.types import utc_now
from threat_api.services import alert_policy
from threat_api.services import alerts as svc
from threat_api.storage import results_file
from threat_api.storage.results_file import COLUMNS, QueryPlanRejected

CATEGORIES = ("DoS", "Exploits", "Fuzzers", "Generic", "Reconnaissance")


def row(n: int, score: float, verdict: str = "attack", category: str = "DoS",
        proto: str = "tcp", service: str = "http", state: str = "FIN") -> tuple[Any, ...]:
    return (n, f"f{n}", verdict, category, "normal", score, 0.9, 50.0, 0, None, proto,
            service, state, 0.1, 1, 1, 100, 100, None, None, None)


def grouped(rows: list[tuple[Any, ...]], **kwargs: Any) -> svc.AlertPlan:
    g = svc.AlertGrouper(**kwargs)
    g.add_rows(rows)
    return g.plan()


# --- policy ----------------------------------------------------------------------------


def test_policy_v1_is_canonical_and_frozen_in_its_migration() -> None:
    from threat_api.migrations.versions import v0003_alerts as m

    assert m.POLICY_V1_PARAMS == alert_policy.PARAMS_JSON
    assert m.POLICY_V1_HASH == alert_policy.POLICY_HASH
    assert json.loads(alert_policy.PARAMS_JSON)["version"] == 1
    assert alert_policy.canonical(json.loads(alert_policy.PARAMS_JSON)) == alert_policy.PARAMS_JSON
    from threat_api.db.models import alert as model

    assert m.OVERFLOW_SHAPE == model.OVERFLOW_SHAPE and m.RESOLVED_SHAPE == model.RESOLVED_SHAPE


def test_the_stored_policy_matches(db_session: Any) -> None:
    result = alert_policy.check(db_session)
    assert result.ok and result.policy_id is not None
    stored = db_session.scalars(select(AlertPolicy)).one()
    assert stored.version == 1 and stored.policy_hash == alert_policy.POLICY_HASH


# --- eligibility and bands ---------------------------------------------------------------


@pytest.mark.parametrize(("score", "band"), [
    (0.9499999999, None), (0.95, "low"), (0.9899999, "low"), (0.99, "medium"),
    (0.9989999, "medium"), (0.999, "high"), (1.0, "high"), (float("nan"), None),
])
def test_band_boundaries(score: float, band: str | None) -> None:
    assert svc.band_of(score) == band


def test_only_attack_verdicts_at_or_above_095_are_eligible() -> None:
    plan = grouped([row(1, 0.99, "suspicious"), row(2, 0.999, "benign"), row(3, 0.94),
                    row(4, 0.95), row(5, 0.97)])
    assert plan.eligible == 2 and len(plan.alerts) == 1
    (alert,) = plan.alerts
    assert alert.band == "low" and alert.member_count == 2 and alert.top_row_number == 5


def test_groups_split_by_band_and_key() -> None:
    plan = grouped([row(1, 0.96), row(2, 0.995), row(3, 0.9995), row(4, 0.9995, proto="udp"),
                    row(5, 0.96, category="Exploits")])
    assert len(plan.alerts) == 5 and plan.eligible == 5
    assert [a.band for a in plan.alerts] == ["high", "high", "medium", "low", "low"]


def test_ranking_is_deterministic_whatever_the_order() -> None:
    rng = random.Random(4)
    rows = [row(n, rng.choice([0.951, 0.995, 0.9991, 1.0]), category=rng.choice(CATEGORIES),
                proto=rng.choice(["tcp", "udp"])) for n in range(1, 2000)]
    first = grouped(rows).alerts
    for seed in range(3):
        shuffled = rows[:]
        random.Random(seed).shuffle(shuffled)
        assert grouped(shuffled).alerts == first
    keys = [(-a.max_score, -a.member_count) for a in first]
    assert keys == sorted(keys)


def test_high_volume_needs_50_high_band_members() -> None:
    high = [row(n, 0.9995) for n in range(1, 51)]
    assert grouped(high[:49]).alerts[0].high_volume is False
    assert grouped(high).alerts[0].high_volume is True
    assert grouped([row(n, 0.995) for n in range(1, 80)]).alerts[0].high_volume is False


# --- the 400 cap and overflow ------------------------------------------------------


def many_groups(count: int, bands: tuple[float, ...] = (0.96, 0.995, 0.9995)) -> list[Any]:
    rows = []
    n = 0
    for i in range(count):
        n += 1
        rows.append(row(n, bands[i % len(bands)] - (i // len(bands)) * 1e-9,
                        proto=f"p{i % 97}", service=f"s{i // 97}"))
    return rows


@pytest.mark.parametrize("groups", [399, 400, 401, 450, 1200, 5000])
def test_never_more_than_400_alerts_and_every_flow_is_represented(groups: int) -> None:
    plan = grouped(many_groups(groups))
    overflow = [a for a in plan.alerts if a.is_overflow]
    assert len(plan.alerts) <= 400 and len(overflow) <= 3
    assert sum(a.member_count for a in plan.alerts) == plan.eligible == groups
    if groups <= 400:
        assert not overflow and len(plan.alerts) == groups
    else:
        assert 397 <= len(plan.alerts) - len(overflow) <= 399
        assert len({a.band for a in overflow}) == len(overflow)  # one per band
        assert all(not a.high_volume and a.key is None for a in overflow)
    assert [a.rank for a in plan.alerts] == list(range(1, len(plan.alerts) + 1))


def test_overflow_in_one_band_keeps_399_groups() -> None:
    plan = grouped(many_groups(600, bands=(0.96,)))
    overflow = [a for a in plan.alerts if a.is_overflow]
    assert len(overflow) == 1 and overflow[0].band == "low"
    assert len(plan.alerts) == 400 and overflow[0].member_count == 600 - 399


def test_tracked_group_memory_is_bounded() -> None:
    """Keys first seen after the tracking limit go to their band's overflow alert."""
    plan = grouped(many_groups(300), tracked_limit=100)
    assert plan.groups == 100 and plan.untracked == 200
    assert sum(a.member_count for a in plan.alerts) == 300
    assert sum(1 for a in plan.alerts if a.is_overflow) == 3


def test_memory_for_100000_distinct_groups_stays_within_budget() -> None:
    """Approved budget: 128 MiB for grouping. Measured here with tracemalloc (Python
    heap only); the Windows figure is measured by the verification guide."""
    import tracemalloc

    tracemalloc.start()
    g = svc.AlertGrouper()
    for i in range(100_000):
        g.add_row(row(i + 1, 0.96 + (i % 39) / 1000, proto=f"p{i % 400}", service=f"s{i // 400}",
                      state=f"t{i % 7}"))
    plan = g.plan()
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert plan.groups == 100_000 and len(plan.alerts) == 400
    assert peak < 128 * 1024 * 1024, peak


# --- persistence rules (migration 0003) ---------------------------------------------


@pytest.fixture()
def run_row(db_session: Any, make_user: Callable[..., User]) -> DetectionRun:
    user = make_user("ana")
    run = DetectionRun(
        id="0b0e2c3a-1111-4222-8333-444455556666", source="upload", status="failed",
        error_code="x", filename="f.csv", file_sha256="a" * 64, file_bytes=1,
        allow_duplicate=False, rows_received=1, rows_scored=0, rows_rejected=0,
        has_ground_truth=False, model_version="m", attack_threshold=0.5,
        anomaly_threshold_percentile=95.0, created_by=user.id, created_at=utc_now())
    db_session.add(run)
    db_session.commit()
    return run


def insert(db_session: Any, run: DetectionRun, plan: svc.AlertPlan) -> list[Alert]:
    policy = alert_policy.require(db_session)
    rows = svc.alert_rows(plan, run_id=run.id, policy_id=policy, at=utc_now())
    db_session.add_all(rows)
    db_session.commit()
    return rows


def test_duplicate_alert_keys_are_refused(db_session: Any, run_row: DetectionRun) -> None:
    plan = grouped([row(1, 0.96)])
    insert(db_session, run_row, plan)
    with pytest.raises(IntegrityError):
        insert(db_session, run_row, plan)
    db_session.rollback()


def test_one_overflow_alert_per_band(db_session: Any, run_row: DetectionRun) -> None:
    plan = grouped(many_groups(600, bands=(0.96,)))
    insert(db_session, run_row, plan)
    overflow = [a for a in plan.alerts if a.is_overflow][0]
    extra = svc.AlertPlan([svc.PlannedAlert(rank=1, band=overflow.band, is_overflow=True,
                                            key=None, member_count=1, max_score=0.96,
                                            min_score=0.96, top_row_number=1,
                                            high_volume=False)], 1, 0, 0)
    with pytest.raises(IntegrityError):
        insert(db_session, run_row, extra)
    db_session.rollback()


@pytest.mark.parametrize("statement", [
    "DELETE FROM alerts",
    "UPDATE alerts SET band = 'high', row_version = row_version + 1",
    "UPDATE alerts SET member_count = 7, row_version = row_version + 1",
    "UPDATE alerts SET status = 'investigating'",  # row_version not raised
    "UPDATE alerts SET status = 'investigating', row_version = row_version + 2",
    "UPDATE alert_policies SET params = '{}'",
    "DELETE FROM alert_policies",
    "UPDATE alerts SET verdict = 'suspicious', row_version = row_version + 1",
    "UPDATE alerts SET status = 'resolved', row_version = row_version + 1",  # no disposition
])
def test_prohibited_changes_are_refused_by_sqlite(db_session: Any, run_row: DetectionRun,
                                                  statement: str) -> None:
    insert(db_session, run_row, grouped([row(1, 0.96)]))
    with fixture_engine().connect() as connection:
        with pytest.raises(Exception, match="cannot|append-only|row_version|CHECK|constraint"):
            connection.exec_driver_sql(statement)
            connection.commit()


def test_events_are_append_only(db_session: Any, run_row: DetectionRun) -> None:
    (alert,) = insert(db_session, run_row, grouped([row(1, 0.96)]))
    with fixture_engine().begin() as connection:
        connection.exec_driver_sql(
            "INSERT INTO alert_events(alert_id, seq, actor_id, action, from_status, to_status, "
            f"row_version, occurred_at) VALUES ({alert.id}, 1, 1, 'note', 'new', 'new', 1, "
            "'2026-11-21 00:00:00')")
    for statement in ("UPDATE alert_events SET note = 'x'", "DELETE FROM alert_events"):
        with fixture_engine().connect() as connection:
            with pytest.raises(Exception, match="append-only"):
                connection.exec_driver_sql(statement)


def test_a_policy_mismatch_is_detected(db_session: Any) -> None:
    with fixture_engine().begin() as connection:
        connection.exec_driver_sql("DROP TRIGGER alert_policies_no_update")
        connection.exec_driver_sql("UPDATE alert_policies SET params = params || ' '")
    result = alert_policy.check(db_session)
    assert not result.ok and result.problem == "params_differ"
    with pytest.raises(alert_policy.AlertPolicyMismatch):
        alert_policy.require(db_session)


# --- member queries ----------------------------------------------------------------------


@pytest.fixture()
def results_db(tmp_path: Path) -> tuple[sqlite3.Connection, list[tuple[Any, ...]]]:
    path = tmp_path / "results.db"
    c = sqlite3.connect(path, isolation_level=None)
    c.execute("PRAGMA page_size=4096")
    for statement in results_file._SCHEMA:
        c.execute(statement)
    rng = random.Random(9)
    rows = [row(n, rng.choice([0.5, 0.96, 0.97, 0.995, 0.9995, 0.9999]),
                verdict=rng.choice(["attack", "attack", "suspicious"]),
                category=rng.choice(CATEGORIES[:2]), proto=rng.choice(["tcp", "udp"]),
                service=rng.choice(["http", "dns"])) for n in range(1, 5001)]
    c.execute("BEGIN")
    c.executemany(f"INSERT INTO records({', '.join(COLUMNS)}) VALUES "
                  f"({', '.join('?' * len(COLUMNS))})", rows)
    c.execute("COMMIT")
    c.close()
    ro = sqlite3.connect(f"{path.as_uri()}?mode=ro&immutable=1", uri=True)
    ro.execute("PRAGMA query_only=1")
    return ro, rows


def _as_alerts(plan: svc.AlertPlan) -> list[Alert]:
    return svc.alert_rows(plan, run_id="r", policy_id=1, at=utc_now())


def _all_pages(connection: sqlite3.Connection, alert: Alert, siblings: list[Alert],
               limit: int = 37) -> list[int]:
    seen: list[int] = []
    after = None
    while True:
        page = svc.list_members(connection, alert, run_alerts=siblings, after=after,
                                limit=limit)
        seen += [r["row_number"] for r in page]
        if len(page) < limit:
            return seen
        after = (page[-1]["attack_score"], page[-1]["row_number"])


def test_members_of_every_alert_partition_the_eligible_flows(results_db: Any) -> None:
    connection, rows = results_db
    plan = grouped(rows, tracked_limit=3)  # force overflow alerts in several bands
    alerts = _as_alerts(plan)
    union: list[int] = []
    for alert in alerts:
        members = _all_pages(connection, alert, alerts)
        assert len(members) == alert.member_count
        union += members
    eligible = sorted(r[0] for r in rows if r[2] == "attack" and r[5] >= 0.95)
    assert sorted(union) == eligible and len(union) == len(set(union))


def test_member_pages_are_ordered_by_score_then_row(results_db: Any) -> None:
    connection, rows = results_db
    alerts = _as_alerts(grouped(rows))
    top = alerts[0]
    page = svc.list_members(connection, top, run_alerts=alerts, after=None, limit=100)
    order = [(-r["attack_score"], -r["row_number"]) for r in page]
    assert order == sorted(order) and page[0]["row_number"] == max(
        r["row_number"] for r in page if r["attack_score"] == page[0]["attack_score"])


@pytest.mark.parametrize("overflow", [False, True])
@pytest.mark.parametrize("keyset", [False, True])
def test_member_query_plans_pass_the_strict_check(results_db: Any, overflow: bool,
                                                  keyset: bool) -> None:
    connection, rows = results_db
    alerts = _as_alerts(grouped(rows, tracked_limit=3))
    alert = next(a for a in alerts if bool(a.is_overflow) == overflow)
    sql, params = svc.member_query(alert, run_alerts=alerts,
                                   after=(0.97, 100) if keyset else None, limit=10)
    plan = " | ".join(str(r[-1]) for r in connection.execute("EXPLAIN QUERY PLAN " + sql, params))
    assert "ix_score" in plan and "TEMP B-TREE" not in plan.upper()
    ops = {r[1] for r in connection.execute("EXPLAIN " + sql, params)}
    assert not ops & svc.FORBIDDEN_OPCODES
    svc.checked_strict(connection, sql, params)


def test_the_strict_check_rejects_ephemeral_tables_and_sorters(results_db: Any) -> None:
    connection, _rows = results_db
    with pytest.raises(QueryPlanRejected):  # NOT IN builds an ephemeral table
        svc.checked_strict(connection, "SELECT row_number FROM records INDEXED BY ix_score "
                           "WHERE attack_score >= 0.95 AND proto NOT IN (SELECT value FROM "
                           "json_each('[\"a\"]')) ORDER BY attack_score DESC LIMIT 5", [])
    with pytest.raises(QueryPlanRejected):  # a sort in a temporary B-tree
        svc.checked_strict(connection, "SELECT row_number FROM records ORDER BY proto", [])


def test_runs_before_b6_have_no_alerts(db_session: Any, run_row: DetectionRun) -> None:
    assert run_row.alert_policy_id is None and run_row.alerts_generated is False
    assert db_session.scalars(select(Alert)).all() == []
    with fixture_engine().connect() as connection:
        assert connection.execute(text("SELECT count(*) FROM alerts")).scalar() == 0


def test_keys_longer_than_32_characters_go_to_the_band_overflow() -> None:
    """Bounded alert rows (the T3 page gate): a long model category is not grouped."""
    plan = grouped([row(1, 0.96, category="C" * 33), row(2, 0.96), row(3, 0.9995,
                    category="C" * 40)])
    kept = [a for a in plan.alerts if not a.is_overflow]
    overflow = {a.band: a.member_count for a in plan.alerts if a.is_overflow}
    assert [a.key for a in kept] == [("DoS", "tcp", "http", "FIN")]
    assert overflow == {"low": 1, "high": 1} and plan.eligible == 3


def test_sqlite_refuses_an_alert_key_longer_than_32(db_session: Any, run_row: DetectionRun
                                                    ) -> None:
    plan = svc.AlertPlan([svc.PlannedAlert(rank=1, band="low", is_overflow=False,
                                           key=("C" * 33, "tcp", "http", "FIN"), member_count=1,
                                           max_score=0.96, min_score=0.96, top_row_number=1,
                                           high_volume=False)], 1, 1, 0)
    with pytest.raises(IntegrityError, match="CHECK"):
        insert(db_session, run_row, plan)
    db_session.rollback()
