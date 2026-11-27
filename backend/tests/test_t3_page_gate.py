"""Stage B6 (D5) T3 worst-case page gate.

T3 stores the completed run and its alerts in one admitted transaction (64-page hard
limit from ``max_page_count``; the gate requires at most 56 so there is headroom).
Worst case used here, every field at its schema maximum:

* 400 alerts: 397 groups plus 3 overflow alerts, category, proto, service and state
  32 characters each (the CHECK limits; real values are much shorter);
* the run row with a maximal rejection summary (50 row numbers, 10 column names of
  64 characters and the "more" note), 10 category counts, the labelled summary;
* the audit entry at its 4,096-byte detail cap;
* on a database that already holds earlier runs and alerts (deeper B-trees).

Measured: page growth (the gate), net page use (D15), frames written vs the bound.
"""

from __future__ import annotations

import sqlite3
import uuid
from collections.abc import Callable
from pathlib import Path

import pytest
from conftest import fixture_engine
from sqlalchemy import update

from threat_api import config
from threat_api.db.models import DetectionRun, User
from threat_api.db.types import utc_now
from threat_api.services import alert_policy, audit
from threat_api.services import alerts as svc
from threat_api.storage import admission
from threat_api.storage.accounting import limited_transaction

GATE_PAGES = 56
HARD_LIMIT = 64


def worst_plan() -> svc.AlertPlan:
    alerts = []
    for i in range(397):
        alerts.append(svc.PlannedAlert(
            rank=i + 1, band=("high", "medium", "low")[i % 3], is_overflow=False,
            key=(f"{i:04d}".ljust(32, "c"), f"{i:04d}".ljust(32, "p"), f"{i:04d}".ljust(32, "s"),
                 f"{i:04d}".ljust(32, "t")),
            member_count=10**6 + i, max_score=0.9999999999 - i * 1e-12,
            min_score=0.95 + 1e-13 * i, top_row_number=10**6 + i, high_volume=i % 3 == 0))
    for j, band in enumerate(("high", "medium", "low")):
        alerts.append(svc.PlannedAlert(
            rank=398 + j, band=band, is_overflow=True, key=None, member_count=10**6,
            max_score=0.97, min_score=0.95, top_row_number=1, high_volume=False))
    return svc.AlertPlan(alerts, eligible=10**7, groups=10**5, untracked=0)


def new_run(user_id: int, status: str = "running") -> str:
    run_id = str(uuid.uuid4())
    summary = {"reasons": {f"reason_{k}": 10**6 for k in range(8)},
               "rejected_rows": list(range(999_950, 1_000_000)),
               "unknown_columns": ["u" * 64] * 10 + ["... and 999 more"],
               "missing_columns": ["m" * 64] * 10}
    with fixture_engine().begin() as connection:
        from sqlalchemy.orm import Session

        with Session(bind=connection) as session:
            session.add(DetectionRun(
                id=run_id, source="upload", status=status, filename="f" * 120,
                file_sha256="a" * 64, file_bytes=25 * 2**20, allow_duplicate=True,
                rows_received=100_000, rows_scored=0, rows_rejected=10_000,
                rejection_summary=summary, has_ground_truth=True, model_version="v" * 64,
                attack_threshold=0.5, anomaly_threshold_percentile=95.0, created_by=user_id,
                created_at=utc_now(), started_at=utc_now()))
            session.flush()
    return run_id


def t3(run_id: str) -> tuple[int, admission.Admission]:
    settings = config.get_settings()
    plan = worst_plan()
    seen: dict[str, admission.Admission] = {}
    real = admission._verify_and_follow_up

    def capture(raw: sqlite3.Connection, info: admission.Admission, busy: int) -> None:
        seen["info"] = info
        real(raw, info, busy)

    admission._verify_and_follow_up = capture  # type: ignore[assignment]
    try:
        with limited_transaction(settings.database_url, "T3", full_sync=True, run_id=run_id,
                                 busy_timeout_ms=5000) as (db, stats):
            policy_id = alert_policy.require(db)
            db.execute(update(DetectionRun).where(DetectionRun.id == run_id).values(
                status="completed", rows_scored=100_000, attack_count=10**5,
                suspicious_count=10**5, benign_count=10**5,
                category_counts={f"category_{k}".ljust(20, "x"): 10**5 for k in range(10)},
                labelled_summary={"note": "n" * 120, "rows_with_label": 100_000,
                                  "verdict_by_label": {"0": {"attack": 1, "benign": 2,
                                                             "suspicious": 3},
                                                       "1": {"attack": 1, "benign": 2,
                                                             "suspicious": 3}},
                                  "attack_category_agreement": {"compared": 1, "matching": 1}},
                finished_at=utc_now(), duration_ms=10**7, results_file=f"run-{run_id}.db",
                results_bytes=248 * 2**20, results_sha256="b" * 64,
                results_content_sha256="c" * 64, results_schema_version=1,
                results_pages=63_488, allocation_model_exact=True, main_db_page_growth=128,
                main_wal_growth_bytes=10**7, alert_policy_id=policy_id,
                alert_count=len(plan.alerts), alert_overflow_count=3,
                alert_eligible_flows=plan.eligible))
            db.add_all(svc.alert_rows(plan, run_id=run_id, policy_id=policy_id, at=utc_now()))
            audit.record(db, action="detection.run", outcome="success",
                         target_type="detection_run", target_id=run_id,
                         details={"padding": "p" * 4000})
    finally:
        admission._verify_and_follow_up = real  # type: ignore[assignment]
    return stats.page_growth, seen["info"]


@pytest.mark.parametrize("earlier_runs", [0, 3])
def test_t3_worst_case_stays_within_the_gate(migrated_db: Path,
                                             make_user: Callable[..., User],
                                             earlier_runs: int, capsys: pytest.CaptureFixture[str]
                                             ) -> None:
    user = make_user("ana")
    for _ in range(earlier_runs):
        t3(new_run(user.id))
    growth, info = t3(new_run(user.id))
    assert info.outcome == "verified", info.outcome
    assert info.bound is not None
    assert growth <= GATE_PAGES, f"T3 grew {growth} pages (gate {GATE_PAGES})"
    assert info.net_pages <= HARD_LIMIT and info.measured <= info.bound.reserve
    print(f"T3 worst case after {earlier_runs} earlier runs: page growth {growth}, "
          f"net pages {info.net_pages}, measured {info.measured} bytes, "
          f"bound {info.bound.describe()}")
    with capsys.disabled():
        print(f"\n[T3 page gate] earlier_runs={earlier_runs} growth={growth} "
              f"net={info.net_pages} measured={info.measured} reserve={info.bound.reserve}")


def test_t3_beyond_the_hard_limit_rolls_back_whole(migrated_db: Path,
                                                   make_user: Callable[..., User]) -> None:
    """800 alerts cannot fit in 64 pages: SQLite stops it, nothing is kept."""
    from threat_api.storage.accounting import StorageLimitReached

    user = make_user("ana")
    run_id = new_run(user.id)
    plan = worst_plan()
    doubled = [*plan.alerts, *[a.__class__(**{**a.__dict__, "rank": a.rank, "band": a.band,
                                              "key": (a.key[0][:28] + "dup!", *a.key[1:])
                                              if a.key else None})
                               for a in plan.alerts if not a.is_overflow]]
    with pytest.raises(StorageLimitReached):
        with limited_transaction(config.get_settings().database_url, "T3", full_sync=True,
                                 run_id=run_id, busy_timeout_ms=5000) as (db, _stats):
            policy_id = alert_policy.require(db)
            rows = svc.alert_rows(svc.AlertPlan(doubled, 1, 1, 0), run_id=run_id,
                                  policy_id=policy_id, at=utc_now())
            for row_ in rows:
                row_.rank = min(row_.rank, 400)
            db.add_all(rows[:400])
            db.flush()
            for row_ in rows[400:]:
                row_.rank = 400
                row_.band = "low"
            db.add_all(rows[400:])
    with fixture_engine().connect() as connection:
        assert connection.exec_driver_sql("SELECT count(*) FROM alerts").scalar() == 0
        assert connection.exec_driver_sql(
            f"SELECT status FROM detection_runs WHERE id = '{run_id}'").scalar() == "running"
