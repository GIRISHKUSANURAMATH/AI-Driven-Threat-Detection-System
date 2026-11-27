"""Dashboard support (stage B7): cross-run alert list, summary, assignable users.

    GET /alerts                 alerts across runs, newest first, with filters (viewer)
    GET /dashboard/summary      counts for the overview page (viewer)
    GET /users/assignable       active analysts and admins, for assignment (analyst)

Every figure comes from the database; nothing is estimated or simulated. Every query
is bounded: list pages hold at most 100 alerts (keyset paging on ``id``), the summary
uses fixed-size aggregates (GROUP BY on small domains) and the 10 most recent runs,
and the time series covers the last 14 days. Aggregates scan the ``alerts`` and
``detection_runs`` tables; both are bounded by the upload rate and the 400-alert cap
per run. All of this is read-only: no endpoint here writes.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...db.models import Alert, DetectionRun, User
from ...db.types import utc_now
from ...services import alert_policy
from ..deps import get_db, require_role
from .alerts import AlertOut, _out

router = APIRouter(tags=["dashboard"])

MAX_PAGE = 100
TIMELINE_DAYS = 14
RECENT_RUNS = 10
ASSIGNABLE_LIMIT = 500


class AlertPageOut(BaseModel):
    model_config = ConfigDict(extra="forbid")
    items: list[AlertOut]
    next_before_id: int | None


@router.get("/alerts", response_model=AlertPageOut)
def list_alerts(
    user: Annotated[User, Depends(require_role("viewer"))],
    db: Annotated[Session, Depends(get_db)],
    status: Literal["new", "investigating", "resolved", "open"] | None = None,
    band: Literal["low", "medium", "high"] | None = None,
    run_id: Annotated[str | None, Query(min_length=36, max_length=36)] = None,
    assignee: Annotated[str | None, Query(pattern=r"^(me|unassigned|[1-9][0-9]{0,9})$")] = None,
    before_id: Annotated[int | None, Query(ge=1)] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE)] = 50,
) -> AlertPageOut:
    """``status=open`` means new or investigating. ``assignee`` is ``me``,
    ``unassigned`` or a user id. Pass ``next_before_id`` to get the next page."""
    query = select(Alert)
    if status == "open":
        query = query.where(Alert.status.in_(("new", "investigating")))
    elif status is not None:
        query = query.where(Alert.status == status)
    if band is not None:
        query = query.where(Alert.band == band)
    if run_id is not None:
        query = query.where(Alert.run_id == run_id)
    if assignee == "me":
        query = query.where(Alert.assignee_id == user.id)
    elif assignee == "unassigned":
        query = query.where(Alert.assignee_id.is_(None))
    elif assignee is not None:
        query = query.where(Alert.assignee_id == int(assignee))
    if before_id is not None:
        query = query.where(Alert.id < before_id)
    rows = list(db.scalars(query.order_by(Alert.id.desc()).limit(limit + 1)))
    more = len(rows) > limit
    rows = rows[:limit]
    return AlertPageOut(items=[_out(a) for a in rows],
                        next_before_id=rows[-1].id if more and rows else None)


class RecentRunOut(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    filename: str
    status: str
    created_at: datetime
    finished_at: datetime | None
    rows_scored: int
    attack_count: int | None
    suspicious_count: int | None
    benign_count: int | None
    alert_count: int | None
    alerts_generated: bool
    model_version: str


class DayOut(BaseModel):
    model_config = ConfigDict(extra="forbid")
    day: str
    alerts: int
    attack_flows: int
    runs_completed: int


class SummaryOut(BaseModel):
    model_config = ConfigDict(extra="forbid")
    generated_at: datetime
    runs_total: int
    runs_by_status: dict[str, int]
    flows_scored: int
    verdicts: dict[str, int]
    # Completed runs that have no alerts because they finished before alerting existed
    # (stage B6; never backfilled), and the attack verdicts inside them. Lets the
    # overview explain attack verdicts that can have no alert.
    runs_without_alerts: int
    attack_verdicts_without_alerts: int
    # Flows of alerted runs that met the alert policy (attack verdict, score >= the
    # policy's min_score); the policy's threshold itself.
    alert_eligible_flows: int
    alert_min_score: float
    alerts_total: int
    alerts_by_band: dict[str, int]
    alerts_by_status: dict[str, int]
    alerts_open: int
    alerts_open_assigned_to_me: int
    alerts_high_volume: int
    alert_categories: dict[str, int]
    timeline: list[DayOut]
    recent_runs: list[RecentRunOut]


def _grouped(db: Session, column: object, *where: object) -> dict[str, int]:
    query = select(column, func.count()).select_from(Alert)  # type: ignore[call-overload]
    for clause in where:
        query = query.where(clause)
    return {str(k): int(v) for k, v in db.execute(query.group_by(column))}


@router.get("/dashboard/summary", response_model=SummaryOut)
def summary(
    user: Annotated[User, Depends(require_role("viewer"))],
    db: Annotated[Session, Depends(get_db)],
) -> SummaryOut:
    now = utc_now()
    runs_by_status = {str(k): int(v) for k, v in db.execute(
        select(DetectionRun.status, func.count()).group_by(DetectionRun.status))}
    totals = db.execute(select(
        func.coalesce(func.sum(DetectionRun.rows_scored), 0),
        func.coalesce(func.sum(DetectionRun.attack_count), 0),
        func.coalesce(func.sum(DetectionRun.suspicious_count), 0),
        func.coalesce(func.sum(DetectionRun.benign_count), 0),
    ).where(DetectionRun.status == "completed")).one()
    unalerted = db.execute(select(
        func.count(), func.coalesce(func.sum(DetectionRun.attack_count), 0),
    ).where(DetectionRun.status == "completed", DetectionRun.alert_policy_id.is_(None))).one()
    eligible = db.scalar(select(func.coalesce(func.sum(DetectionRun.alert_eligible_flows), 0))
                         .where(DetectionRun.status == "completed",
                                DetectionRun.alert_policy_id.is_not(None))) or 0
    by_band = {b: 0 for b in ("low", "medium", "high")} | _grouped(db, Alert.band)
    by_status = {s: 0 for s in ("new", "investigating", "resolved")} | \
        _grouped(db, Alert.status)
    open_filter = Alert.status.in_(("new", "investigating"))
    mine = db.scalar(select(func.count()).select_from(Alert).where(
        open_filter, Alert.assignee_id == user.id)) or 0
    high_volume = db.scalar(select(func.count()).select_from(Alert).where(
        Alert.high_volume == 1)) or 0
    categories = _grouped(db, func.coalesce(Alert.predicted_category, "(overflow)"))
    categories = dict(sorted(categories.items(), key=lambda kv: (-kv[1], kv[0]))[:12])

    start = (now - timedelta(days=TIMELINE_DAYS - 1)).replace(hour=0, minute=0, second=0,
                                                              microsecond=0)
    days = [(start + timedelta(days=i)).date().isoformat() for i in range(TIMELINE_DAYS)]
    alert_days = {str(k): int(v) for k, v in db.execute(
        select(func.date(Alert.created_at), func.count()).where(Alert.created_at >= start)
        .group_by(func.date(Alert.created_at)))}
    run_days: dict[str, tuple[int, int]] = {}
    for day, count, attacks in db.execute(
            select(func.date(DetectionRun.finished_at), func.count(),
                   func.coalesce(func.sum(DetectionRun.attack_count), 0))
            .where(DetectionRun.status == "completed", DetectionRun.finished_at >= start)
            .group_by(func.date(DetectionRun.finished_at))):
        run_days[str(day)] = (int(count), int(attacks))
    timeline = [DayOut(day=d, alerts=alert_days.get(d, 0),
                       attack_flows=run_days.get(d, (0, 0))[1],
                       runs_completed=run_days.get(d, (0, 0))[0]) for d in days]

    recent = db.scalars(select(DetectionRun).order_by(DetectionRun.created_at.desc())
                        .limit(RECENT_RUNS))
    return SummaryOut(
        generated_at=now,
        runs_total=sum(runs_by_status.values()),
        runs_by_status=runs_by_status,
        flows_scored=int(totals[0] or 0),
        verdicts={"attack": int(totals[1] or 0), "suspicious": int(totals[2] or 0),
                  "benign": int(totals[3] or 0)},
        runs_without_alerts=int(unalerted[0] or 0),
        attack_verdicts_without_alerts=int(unalerted[1] or 0),
        alert_eligible_flows=int(eligible),
        alert_min_score=float(alert_policy.PARAMS["min_score"]),
        alerts_total=sum(by_status.values()),
        alerts_by_band=by_band,
        alerts_by_status=by_status,
        alerts_open=by_status.get("new", 0) + by_status.get("investigating", 0),
        alerts_open_assigned_to_me=int(mine or 0),
        alerts_high_volume=int(high_volume or 0),
        alert_categories=categories,
        timeline=timeline,
        recent_runs=[RecentRunOut(
            id=r.id, filename=r.filename, status=r.status, created_at=r.created_at,
            finished_at=r.finished_at, rows_scored=r.rows_scored, attack_count=r.attack_count,
            suspicious_count=r.suspicious_count, benign_count=r.benign_count,
            alert_count=r.alert_count, alerts_generated=r.alert_policy_id is not None,
            model_version=r.model_version) for r in recent],
    )


class AssignableUserOut(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: int
    username: str
    role: Literal["analyst", "admin"]


@router.get("/users/assignable", response_model=list[AssignableUserOut])
def assignable_users(
    _user: Annotated[User, Depends(require_role("analyst"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[AssignableUserOut]:
    rows = db.scalars(select(User).where(User.is_active.is_(True),
                                         User.role.in_(("analyst", "admin")))
                      .order_by(User.username).limit(ASSIGNABLE_LIMIT))
    return [AssignableUserOut.model_validate({"id": u.id, "username": u.username, "role": u.role})
            for u in rows]
