"""Readiness: is the API able to do its job? (admin only)

    GET /health/ready   200 when the database answers and the model is loaded, else 503.

The public /health endpoint stays a bare liveness check. Readiness is restricted
to admins because it describes the system's internal state. It still never
includes file paths, exception messages or secrets: only status names, problem
codes, fixed messages and the outcome of each model check.
"""

from __future__ import annotations

import logging
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from ...db.models import User
from ...inference.provider import ModelProvider
from ...schemas.models import CheckOut, ReadinessResponse
from ..deps import get_db, get_model_provider, require_role
from .models import model_status

logger = logging.getLogger(__name__)
router = APIRouter(tags=["health"])


def _storage(request: Request) -> tuple[str, list[str], list[str]]:
    from ...db.migrate import sqlite_file
    from ...storage import admission

    try:
        database = sqlite_file(request.app.state.settings.database_url)
        if database is None:
            return "unknown", [], []
        status = admission.status(database)
    except Exception as exc:  # report, never raise
        logger.error("Readiness: storage state check failed: %s", type(exc).__name__)
        return "unknown", [], []
    state = status["state"] or {}
    blocked = list(state.get("blocked") or []) + list(status["blocked_in_memory"])
    pending = list(state.get("pending") or [])
    if str(status["writes"]).startswith("refused"):
        return "refused", sorted(set(blocked)), pending
    return ("degraded" if blocked or pending else "ok"), sorted(set(blocked)), pending


@router.get(
    "/health/ready",
    response_model=ReadinessResponse,
    responses={503: {"model": ReadinessResponse}},
)
def ready(
    request: Request,
    _user: Annotated[User, Depends(require_role("admin"))],
    db: Annotated[Session, Depends(get_db)],
    provider: Annotated[ModelProvider, Depends(get_model_provider)],
) -> JSONResponse:
    try:
        db.execute(text("SELECT 1"))
        database = "ok"
    except Exception as exc:  # report, never raise: this endpoint describes failures
        logger.error("Readiness: database check failed: %s", type(exc).__name__)
        database = "error"
    storage, blocked, pending = _storage(request)
    policy_problem = getattr(request.app.state, "alert_policy_problem", "unknown")
    policy = "ok" if policy_problem is None else (
        "unknown" if policy_problem == "the server has not started" else "mismatch")
    ok = database == "ok" and provider.ready and storage != "refused" and policy == "ok"
    body = ReadinessResponse(
        status="ready" if ok else "not_ready",
        database=database,  # type: ignore[arg-type]
        model=model_status(provider),
        model_checks=[
            CheckOut(name=c.name, passed=c.passed, detail=c.detail) for c in provider.checks
        ],
        storage=storage,  # type: ignore[arg-type]
        storage_blocked=blocked,
        storage_pending=pending,
        alert_policy=policy,  # type: ignore[arg-type]
    )
    return JSONResponse(body.model_dump(), status_code=200 if body.status == "ready" else 503)
