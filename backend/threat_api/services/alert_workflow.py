"""Alert workflow (stage B6c): status, assignment, disposition, notes, history.

Statuses: ``new`` -> ``investigating`` -> ``resolved``; ``reopen`` returns a resolved
alert to ``investigating`` and clears its disposition.

=============  ==========================  ==================================
action         allowed from                result
=============  ==========================  ==================================
acknowledge    new                         investigating
assign         new, investigating          assignee set (status unchanged)
unassign       new, investigating          assignee cleared
resolve        new, investigating          resolved, with a disposition
reopen         resolved                    investigating, disposition cleared
note           any                         a note event only
=============  ==========================  ==================================

Rules:

* optimistic concurrency: the request names the ``row_version`` it saw; a different
  stored version is refused (409) and nothing is written;
* a request that would change nothing (acknowledging an investigating alert,
  assigning the current assignee, resolving with the current disposition, reopening
  an investigating alert) writes nothing and returns the alert unchanged;
* an alert has at most 200 events; notes are 1-2,000 characters;
* only active analysts and admins can be assigned; viewers can read but not act;
* every change is one admitted transaction of class ``workflow`` (at most 8 new
  pages): the alert row (``row_version`` + 1), one event, one audit entry. Refused
  requests (409, 422, 429) are logged, not recorded in the database.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import Settings
from ..core.errors import AppError
from ..db.models import Alert, AlertEvent, User
from ..db.models.alert import DISPOSITIONS, MAX_EVENTS_PER_ALERT, MAX_NOTE_CHARS
from ..db.types import utc_now
from ..storage import admission
from . import audit

logger = logging.getLogger(__name__)

ACTIONS = ("acknowledge", "assign", "unassign", "resolve", "reopen", "note")
ASSIGNABLE_ROLES = ("analyst", "admin")


class AlertNotFound(AppError):
    def __init__(self) -> None:
        super().__init__(404, "alert_not_found", "No alert with that id.")


class AlertVersionConflict(AppError):
    def __init__(self, current: int) -> None:
        super().__init__(409, "alert_version_conflict",
                         "The alert was changed by someone else. Reload it and try again.")
        self.current = current


class InvalidTransition(AppError):
    def __init__(self, action: str, status: str) -> None:
        super().__init__(409, "invalid_transition",
                         f"'{action}' is not possible while the alert is {status}.")


class AlertEventLimit(AppError):
    def __init__(self) -> None:
        super().__init__(409, "alert_event_limit",
                         f"This alert already has {MAX_EVENTS_PER_ALERT} events; no more "
                         "changes can be recorded for it.")


class InvalidWorkflowRequest(AppError):
    def __init__(self, message: str) -> None:
        super().__init__(422, "invalid_workflow_request", message)


class _NoChange(Exception):
    """Raised inside the admitted transaction when, under the write lock, the request
    turns out to change nothing: the transaction rolls back, so nothing is written (not
    even the pending bit or its follow-up)."""

    def __init__(self, alert: Alert) -> None:
        super().__init__("no change")
        self.alert = alert


@dataclass(frozen=True)
class WorkflowRequest:
    action: str
    row_version: int
    assignee_id: int | None = None
    disposition: str | None = None
    note: str | None = None


@dataclass(frozen=True)
class Outcome:
    alert: Alert
    changed: bool
    event: AlertEvent | None


def validate(req: WorkflowRequest) -> WorkflowRequest:
    if req.action not in ACTIONS:
        raise InvalidWorkflowRequest(f"action must be one of {ACTIONS}")
    note = req.note.strip() if req.note is not None else None
    if req.action == "note":
        if not note:
            raise InvalidWorkflowRequest("a note needs text")
    if note is not None and len(note) > MAX_NOTE_CHARS:
        raise InvalidWorkflowRequest(f"notes are limited to {MAX_NOTE_CHARS} characters")
    if req.action == "resolve" and req.disposition not in DISPOSITIONS:
        raise InvalidWorkflowRequest(f"resolve needs a disposition: one of {DISPOSITIONS}")
    if req.action != "resolve" and req.disposition is not None:
        raise InvalidWorkflowRequest("disposition is only used with resolve")
    if req.action == "assign" and req.assignee_id is None:
        raise InvalidWorkflowRequest("assign needs assignee_id")
    if req.action != "assign" and req.assignee_id is not None:
        raise InvalidWorkflowRequest("assignee_id is only used with assign")
    return WorkflowRequest(req.action, req.row_version, req.assignee_id, req.disposition,
                           note or None)


def _plan(alert: Alert, req: WorkflowRequest) -> dict[str, Any] | None:
    """The changed fields, or None for a no-op. Raises for an impossible transition."""
    status = alert.status
    if req.action == "note":
        return {}
    if req.action == "acknowledge":
        if status == "investigating":
            return None
        if status != "new":
            raise InvalidTransition(req.action, status)
        return {"status": "investigating"}
    if req.action in ("assign", "unassign"):
        if status == "resolved":
            raise InvalidTransition(req.action, status)
        target = req.assignee_id if req.action == "assign" else None
        return None if alert.assignee_id == target else {"assignee_id": target}
    if req.action == "resolve":
        if status == "resolved":
            if alert.disposition == req.disposition:
                return None
            raise InvalidTransition(req.action, status)
        return {"status": "resolved", "disposition": req.disposition}
    # reopen
    if status == "investigating":
        return None
    if status != "resolved":
        raise InvalidTransition(req.action, status)
    return {"status": "investigating", "disposition": None}


def _check_assignee(session: Session, assignee_id: int) -> None:
    user = session.get(User, assignee_id)
    if user is None or not user.is_active or user.role not in ASSIGNABLE_ROLES:
        raise InvalidWorkflowRequest("the assignee must be an active analyst or admin")


def get_alert(session: Session, alert_id: int) -> Alert:
    alert = session.get(Alert, alert_id)
    if alert is None:
        raise AlertNotFound()
    return alert


def apply(session: Session, settings: Settings, *, alert_id: int, actor: User,
          request: WorkflowRequest, client_ip: str | None) -> Outcome:
    req = validate(request)
    # Read-only first: a stale version or a no-op is answered without a write.
    alert = get_alert(session, alert_id)
    if alert.row_version != req.row_version:
        raise AlertVersionConflict(alert.row_version)
    if _plan(alert, req) is None:
        session.rollback()
        return Outcome(alert, False, None)
    if req.action == "assign":
        assert req.assignee_id is not None
        _check_assignee(session, req.assignee_id)
    actor_id, actor_name = actor.id, actor.username
    session.rollback()
    try:
        return _apply_admitted(settings, alert_id=alert_id, actor_id=actor_id,
                               actor_name=actor_name, req=req, client_ip=client_ip)
    except _NoChange as nothing:
        return Outcome(nothing.alert, False, None)


def _apply_admitted(settings: Settings, *, alert_id: int, actor_id: int, actor_name: str,
                    req: WorkflowRequest, client_ip: str | None) -> Outcome:
    with admission.write(settings, "workflow") as tx:
        alert = get_alert(tx, alert_id)  # again, under the write lock
        if alert.row_version != req.row_version:
            raise AlertVersionConflict(alert.row_version)
        changes = _plan(alert, req)
        if changes is None:
            raise _NoChange(alert)  # rolls back: a no-op writes nothing
        if alert.event_count >= MAX_EVENTS_PER_ALERT:
            raise AlertEventLimit()
        if req.action == "assign":
            assert req.assignee_id is not None
            _check_assignee(tx, req.assignee_id)
        at = utc_now()
        before = alert.status
        for name, value in changes.items():
            setattr(alert, name, value)
        alert.row_version += 1
        alert.event_count += 1
        alert.updated_at = at
        event = AlertEvent(
            alert_id=alert.id, seq=alert.event_count, actor_id=actor_id, action=req.action,
            from_status=before, to_status=alert.status,
            assignee_id=alert.assignee_id if req.action in ("assign", "unassign") else None,
            disposition=alert.disposition if req.action == "resolve" else None,
            note=req.note, row_version=alert.row_version, occurred_at=at)
        tx.add(event)
        audit.record(
            tx,
            action=f"alert.{req.action}",
            outcome="success",
            user_id=actor_id,
            username=actor_name,
            target_type="alert",
            target_id=str(alert.id),
            client_ip=client_ip,
            details={"run_id": alert.run_id, "from": before, "to": alert.status,
                     "row_version": alert.row_version,
                     "assignee_id": event.assignee_id, "disposition": event.disposition,
                     "note_chars": len(req.note) if req.note else 0},
        )
    return Outcome(alert, True, event)


def events(session: Session, alert_id: int) -> list[AlertEvent]:
    get_alert(session, alert_id)
    return list(session.scalars(select(AlertEvent).where(AlertEvent.alert_id == alert_id)
                                .order_by(AlertEvent.seq)))


def run_alerts(session: Session, run_id: str) -> list[Alert]:
    return list(session.scalars(select(Alert).where(Alert.run_id == run_id)
                                .order_by(Alert.rank)))
