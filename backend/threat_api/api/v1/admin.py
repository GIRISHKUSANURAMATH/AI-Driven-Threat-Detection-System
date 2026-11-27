"""Administration views (stage B8): read only, admin role.

    GET /admin/audit    the audit log, newest first (keyset paging on ``id``)
    GET /admin/users    every account (no password data)

Accounts are changed only from the CLI with the server stopped (``create-user``,
``set-role``, ``deactivate-user``, ``activate-user``, ``reset-password``): the web
interface has no endpoint that creates, changes or deletes accounts or audit entries.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.orm import Session

from ...db.models import AuditLog, User
from ..deps import get_db, require_role

router = APIRouter(prefix="/admin", tags=["admin"])

MAX_PAGE = 100


class AuditOut(BaseModel):
    model_config = ConfigDict(extra="forbid", from_attributes=True)
    id: int
    occurred_at: datetime
    user_id: int | None
    username_snapshot: str | None
    action: str
    target_type: str | None
    target_id: str | None
    outcome: str
    request_id: str | None
    client_ip: str | None
    details: dict[str, Any] | None


class AuditPageOut(BaseModel):
    model_config = ConfigDict(extra="forbid")
    items: list[AuditOut]
    next_before_id: int | None


@router.get("/audit", response_model=AuditPageOut)
def audit_log(
    _user: Annotated[User, Depends(require_role("admin"))],
    db: Annotated[Session, Depends(get_db)],
    action: Annotated[str | None, Query(pattern=r"^[a-z_]{1,32}(\.[a-z_]{1,32}){0,3}\.?$")] = None,
    outcome: Annotated[str | None, Query(pattern=r"^[a-z_]{1,16}$")] = None,
    username: Annotated[str | None, Query(min_length=1, max_length=32)] = None,
    before_id: Annotated[int | None, Query(ge=1)] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE)] = 50,
) -> AuditPageOut:
    """``action`` matches exactly, or as a prefix when it ends with a dot
    (``auth.`` = every sign-in event)."""
    query = select(AuditLog)
    if action is not None:
        if action.endswith("."):
            query = query.where(AuditLog.action.startswith(action, autoescape=True))
        else:
            query = query.where(AuditLog.action == action)
    if outcome is not None:
        query = query.where(AuditLog.outcome == outcome)
    if username is not None:
        query = query.where(AuditLog.username_snapshot == username.strip().lower())
    if before_id is not None:
        query = query.where(AuditLog.id < before_id)
    rows = list(db.scalars(query.order_by(AuditLog.id.desc()).limit(limit + 1)))
    more = len(rows) > limit
    rows = rows[:limit]
    return AuditPageOut(items=[AuditOut.model_validate(r) for r in rows],
                        next_before_id=rows[-1].id if more and rows else None)


class AccountOut(BaseModel):
    model_config = ConfigDict(extra="forbid", from_attributes=True)
    id: int
    username: str
    role: Literal["admin", "analyst", "viewer"]
    is_active: bool
    must_change_password: bool
    locked_until: datetime | None
    last_login_at: datetime | None
    created_at: datetime


@router.get("/users", response_model=list[AccountOut])
def accounts(
    _user: Annotated[User, Depends(require_role("admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[AccountOut]:
    rows = db.scalars(select(User).order_by(User.username).limit(1000))
    return [AccountOut.model_validate(u) for u in rows]
