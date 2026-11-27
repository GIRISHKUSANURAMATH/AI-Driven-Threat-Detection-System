"""Alerts and their workflow (stage B6).

    GET  /detections/runs/{run_id}/alerts      a run's alerts, by rank (viewer)
    GET  /alerts/{alert_id}                    one alert (viewer)
    GET  /alerts/{alert_id}/members            the alert's flows, by score (viewer)
    GET  /alerts/{alert_id}/events             the alert's history (viewer)
    POST /alerts/{alert_id}/actions            acknowledge, assign, unassign, resolve,
                                               reopen, note (analyst or admin)

Alerts are model output to be triaged, not confirmed incidents. A run completed
before stage B6 reports ``alerts_generated: false`` and has no alerts; they are never
backfilled.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from ...core.errors import AppError
from ...db.models import Alert, AlertEvent, User
from ...db.models.alert import DISPOSITIONS, MAX_NOTE_CHARS
from ...services import alert_workflow as workflow
from ...services import alerts as alerts_service
from ...services import runs as runs_service
from ...storage import results_file as results
from ..deps import client_ip, get_db, get_settings_dep, require_role
from .runs import _checked_run_id, _completed_run

logger = logging.getLogger(__name__)
router = APIRouter(tags=["alerts"])


class _Out(BaseModel):
    model_config = ConfigDict(extra="forbid", from_attributes=True)


class AlertOut(_Out):
    id: int
    run_id: str
    policy_id: int
    rank: int
    band: Literal["low", "medium", "high"]
    is_overflow: bool
    verdict: Literal["attack"]
    predicted_category: str | None
    proto: str | None
    service: str | None
    state: str | None
    member_count: int
    max_score: float
    min_score: float
    top_row_number: int
    high_volume: bool
    status: Literal["new", "investigating", "resolved"]
    disposition: str | None
    assignee_id: int | None
    row_version: int
    event_count: int
    created_at: datetime
    updated_at: datetime


class RunAlertsOut(_Out):
    run_id: str
    alerts_generated: bool
    alert_policy_id: int | None
    alert_count: int
    alert_overflow_count: int
    alert_eligible_flows: int | None
    items: list[AlertOut]


class EventOut(_Out):
    seq: int
    actor_id: int
    actor_username: str | None = None
    action: str
    from_status: str
    to_status: str
    assignee_id: int | None
    # The assigned account's current username (assign events), so the history and the
    # alert's assignee can be named for every reader, viewers included.
    assignee_username: str | None = None
    disposition: str | None
    note: str | None
    row_version: int
    occurred_at: datetime


class EventListOut(_Out):
    alert_id: int
    items: list[EventOut]


class MemberOut(_Out):
    row_number: int
    flow_id: str | None
    verdict: Literal["attack"]
    predicted_category: str
    category_reliability: str
    attack_score: float
    category_confidence: float
    anomaly_percentile: float
    is_anomalous: bool
    notes: list[str] | None
    proto: str
    service: str
    state: str
    dur: float
    spkts: int
    dpkts: int
    sbytes: int
    dbytes: int
    ground_truth_category: str | None
    ground_truth_label: int | None


class MemberPageOut(_Out):
    alert_id: int
    items: list[MemberOut]
    next_after_score: float | None
    next_after_row: int | None


class ActionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["acknowledge", "assign", "unassign", "resolve", "reopen", "note"]
    row_version: int = Field(ge=1)
    assignee_id: int | None = Field(default=None, ge=1)
    disposition: Literal[DISPOSITIONS] | None = None  # type: ignore[valid-type]
    note: str | None = Field(default=None, max_length=MAX_NOTE_CHARS)


class ActionOut(_Out):
    changed: bool
    alert: AlertOut


class TooManyAlertActions(AppError):
    def __init__(self, retry_after: str) -> None:
        super().__init__(429, "too_many_requests",
                         "Too many alert actions. Wait and try again.",
                         headers={"Retry-After": retry_after})


def _out(alert: Alert) -> AlertOut:
    return AlertOut.model_validate({
        **{c: getattr(alert, c) for c in AlertOut.model_fields},
        "is_overflow": bool(alert.is_overflow), "high_volume": bool(alert.high_volume)})


def _event_out(event: AlertEvent, names: dict[int, str] | None = None) -> EventOut:
    out = EventOut.model_validate(event)
    out.actor_username = (names or {}).get(event.actor_id)
    if event.assignee_id is not None:
        out.assignee_username = (names or {}).get(event.assignee_id)
    return out


@router.get("/detections/runs/{run_id}/alerts", response_model=RunAlertsOut)
def run_alerts(
    run_id: str,
    _user: Annotated[User, Depends(require_role("viewer"))],
    db: Annotated[Session, Depends(get_db)],
) -> RunAlertsOut:
    run = runs_service.get_run(db, _checked_run_id(run_id))
    items = workflow.run_alerts(db, run.id) if run.alert_policy_id is not None else []
    return RunAlertsOut(
        run_id=run.id, alerts_generated=run.alert_policy_id is not None,
        alert_policy_id=run.alert_policy_id, alert_count=len(items),
        alert_overflow_count=sum(1 for a in items if a.is_overflow),
        alert_eligible_flows=run.alert_eligible_flows, items=[_out(a) for a in items])


@router.get("/alerts/{alert_id}", response_model=AlertOut)
def get_alert(
    alert_id: int,
    _user: Annotated[User, Depends(require_role("viewer"))],
    db: Annotated[Session, Depends(get_db)],
) -> AlertOut:
    return _out(workflow.get_alert(db, alert_id))


@router.get("/alerts/{alert_id}/events", response_model=EventListOut)
def alert_events(
    alert_id: int,
    _user: Annotated[User, Depends(require_role("viewer"))],
    db: Annotated[Session, Depends(get_db)],
) -> EventListOut:
    events = workflow.events(db, alert_id)
    ids = {e.actor_id for e in events} | {e.assignee_id for e in events
                                          if e.assignee_id is not None}
    names = {u.id: u.username for u in db.query(User).filter(User.id.in_(ids))} if ids else {}
    return EventListOut(alert_id=alert_id, items=[_event_out(e, names) for e in events])


@router.get("/alerts/{alert_id}/members", response_model=MemberPageOut)
def alert_members(
    alert_id: int,
    request: Request,
    _user: Annotated[User, Depends(require_role("viewer"))],
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=alerts_service.MAX_MEMBER_PAGE)] = 50,
    after_score: Annotated[float | None, Query(ge=0.0, le=1.0)] = None,
    after_row: Annotated[int | None, Query(ge=1)] = None,
) -> MemberPageOut:
    """Keyset pagination: pass the previous page's ``next_after_score`` and
    ``next_after_row`` to get the next page."""
    if (after_score is None) != (after_row is None):
        raise workflow.InvalidWorkflowRequest("after_score and after_row go together")
    alert = workflow.get_alert(db, alert_id)
    run = _completed_run(db, request, alert.run_id)
    siblings = workflow.run_alerts(db, run.id) if alert.is_overflow else [alert]
    catalog: results.ResultsCatalog = request.app.state.results_catalog
    after = (after_score, after_row) if after_score is not None and after_row is not None \
        else None
    with catalog.open(run) as opened:
        rows = alerts_service.list_members(opened.connection, alert, run_alerts=siblings,
                                           after=after, limit=limit)
    last = rows[-1] if len(rows) == limit else None
    return MemberPageOut(
        alert_id=alert.id, items=[MemberOut.model_validate(r) for r in rows],
        next_after_score=last["attack_score"] if last else None,
        next_after_row=last["row_number"] if last else None)


@router.post("/alerts/{alert_id}/actions", response_model=ActionOut,
             responses={404: {}, 409: {}, 422: {}, 429: {}, 503: {}, 507: {}})
def alert_action(
    alert_id: int,
    body: ActionIn,
    request: Request,
    user: Annotated[User, Depends(require_role("analyst"))],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[object, Depends(get_settings_dep)],
) -> ActionOut:
    limiter = request.app.state.alert_action_limiter
    retry = limiter.hit(f"alert-action:{user.id}")
    if retry is not None:
        logger.info("alert action refused: rate limit (user %s)", user.id)
        raise TooManyAlertActions(limiter.retry_after_header(retry))
    try:
        outcome = workflow.apply(
            db, settings, alert_id=alert_id, actor=user,  # type: ignore[arg-type]
            request=workflow.WorkflowRequest(body.action, body.row_version, body.assignee_id,
                                             body.disposition, body.note),
            client_ip=client_ip(request))
    except AppError as exc:
        if exc.status_code in (409, 422):
            logger.info("alert action refused: %s (alert %s, user %s)", exc.code, alert_id,
                        user.id)
        raise
    return ActionOut(changed=outcome.changed, alert=_out(outcome.alert))
