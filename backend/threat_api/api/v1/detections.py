"""Detection endpoints.

    GET  /detections/schema        the accepted flow fields and limits         (viewer)
    POST /detections/analyze/flow  score one flow     {"flow": {...}}          (analyst)
    POST /detections/analyze       score 1..N flows   {"flows": [...]}         (analyst)

Scoring needs the analyst role because inference is CPU-heavy. Each user is
rate-limited. Results are returned, not stored. One audit entry is written per
request, holding counts and the model version only, never feature values or
flow ids.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from ...config import Settings
from ...core.errors import AppError
from ...db.models import User
from ...inference.provider import ModelProvider
from ...schemas.detection import (
    CATEGORICAL_FIELDS,
    CONTINUOUS_FIELDS,
    COUNT_FIELDS,
    MAX_FEATURE_VALUE,
    UNUSED_FIELDS,
    AnalyzeBatchRequest,
    AnalyzeBatchResponse,
    AnalyzeFlowRequest,
    AnalyzeFlowResponse,
    DetectionSchemaResponse,
    FieldSpec,
)
from ...services import audit
from ...services import detection as detection_service
from ..deps import client_ip, get_db, get_model_provider, get_settings_dep, require_role

router = APIRouter(prefix="/detections", tags=["detections"])

NORMALISATION = (
    "proto, service and state are normalised exactly as in training: surrounding "
    "spaces removed, lower-cased, and service '-' read as 'none'. Values not seen "
    "in training are accepted and scored, and each such flow gets a note."
)


class BatchTooLarge(AppError):
    def __init__(self, limit: int) -> None:
        super().__init__(
            422, "batch_too_large", f"A batch may contain at most {limit} flows."
        )


class TooManyDetections(AppError):
    def __init__(self, retry_after: str) -> None:
        super().__init__(
            429,
            "too_many_requests",
            "Too many detection requests. Wait and try again.",
            headers={"Retry-After": retry_after},
        )


def _limit(request: Request, user: User) -> None:
    limiter = request.app.state.detection_limiter
    retry = limiter.hit(f"detect:{user.id}")
    if retry is not None:
        raise TooManyDetections(limiter.retry_after_header(retry))


def _run(
    request: Request,
    db: Session,
    user: User,
    provider: ModelProvider,
    flows: list[Any],
    mode: str,
) -> detection_service.Detection:
    """Score flows and audit the outcome (counts only)."""

    def record(outcome: str, details: dict[str, Any]) -> None:
        # Stage B6: class audit_only. If the entry cannot be recorded the request is
        # refused (503), so no analysis is returned unrecorded.
        audit.write(
            request.app.state.settings,
            action="detection.analyze",
            outcome=outcome,
            user_id=user.id,
            username=user.username,
            client_ip=client_ip(request),
            details={"mode": mode, "flows": len(flows), **details},
        )

    try:
        result = detection_service.detect(
            provider, flows, request.app.state.category_reliability
        )
    except AppError as exc:
        record("failed", {"reason": exc.code})
        raise
    record(
        "success",
        {
            "model_version": result.model_version,
            "attack": result.summary.verdicts.attack,
            "suspicious": result.summary.verdicts.suspicious,
            "benign": result.summary.verdicts.benign,
        },
    )
    return result


@router.get("/schema", response_model=DetectionSchemaResponse)
def detection_schema(
    _user: Annotated[User, Depends(require_role("viewer"))],
    settings: Annotated[Settings, Depends(get_settings_dep)],
    provider: Annotated[ModelProvider, Depends(get_model_provider)],
) -> DetectionSchemaResponse:
    """The flow fields the detection endpoints accept, and the request limits."""
    from threat_ml import schema

    kinds = {name: "categorical" for name in CATEGORICAL_FIELDS}
    kinds.update({name: "count" for name in COUNT_FIELDS})
    kinds.update({name: "continuous" for name in CONTINUOUS_FIELDS})
    info = provider.info
    known = (
        {column: sorted(values) for column, values in info.known_categories}
        if info is not None and info.known_categories
        else None
    )
    return DetectionSchemaResponse(
        fields=[
            FieldSpec(
                name=name,
                kind=kinds[name],  # type: ignore[arg-type]
                required=name not in UNUSED_FIELDS,
                used_by_model=name in schema.MODEL_FEATURES,
                minimum=None if kinds[name] == "categorical" else 0.0,
                maximum=None if kinds[name] == "categorical" else MAX_FEATURE_VALUE,
            )
            for name in schema.ALL_FEATURES
        ],
        known_categories=known,
        max_batch_flows=settings.detection_max_batch_flows,
        max_request_bytes=settings.max_request_bytes,
        model_version=info.version if info else None,
        normalisation=NORMALISATION,
    )


@router.post("/analyze/flow", response_model=AnalyzeFlowResponse)
def analyze_flow(
    request: Request,
    body: AnalyzeFlowRequest,
    user: Annotated[User, Depends(require_role("analyst"))],
    db: Annotated[Session, Depends(get_db)],
    provider: Annotated[ModelProvider, Depends(get_model_provider)],
) -> AnalyzeFlowResponse:
    """Score one flow."""
    _limit(request, user)
    result = _run(request, db, user, provider, [body.flow], "single")
    return AnalyzeFlowResponse(
        model_version=result.model_version,
        attack_threshold=result.info.attack_threshold,
        anomaly_threshold_percentile=result.info.anomaly_threshold_percentile,
        interpretation=result.summary.interpretation,
        result=result.results[0],
    )


@router.post("/analyze", response_model=AnalyzeBatchResponse)
def analyze_batch(
    request: Request,
    body: AnalyzeBatchRequest,
    user: Annotated[User, Depends(require_role("analyst"))],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
    provider: Annotated[ModelProvider, Depends(get_model_provider)],
) -> AnalyzeBatchResponse:
    """Score a batch of flows. Results keep the request order."""
    if len(body.flows) > settings.detection_max_batch_flows:
        raise BatchTooLarge(settings.detection_max_batch_flows)
    _limit(request, user)
    result = _run(request, db, user, provider, list(body.flows), "batch")
    return AnalyzeBatchResponse(summary=result.summary, results=result.results)
