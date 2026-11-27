"""Read-only model information.

    GET /models            versions found on disk, which is active and which is loaded  (viewer)
    GET /models/active     the loaded model: threshold, classes, category reliability  (viewer)
    GET /models/{version}  one version's metadata and offline evaluation summary        (viewer)

Nothing here loads a bundle, changes models/current.json or reveals file paths.
There is no endpoint that uploads, activates or deletes a model.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends
from fastapi import Path as PathParam

from ...config import Settings
from ...core.errors import AppError
from ...db.models import User
from ...inference import catalog
from ...inference.provider import PROBLEMS, ModelProvider, ModelUnavailable, active_version_or_none
from ...schemas.models import (
    ActiveModelResponse,
    ModelDetailResponse,
    ModelListResponse,
    ModelStatusOut,
    ModelSummary,
)
from ..deps import get_model_provider, get_settings_dep, require_role

router = APIRouter(prefix="/models", tags=["models"])

VERSION_REGEX = r"^[0-9]{8}-[0-9]{6}-[a-z0-9_]{1,40}$"
INTERPRETATION = (
    "Verdicts are model predictions, not confirmed incidents. attack_score ranks flows "
    "(1 - P(Normal)); it is not the probability that a real attack happened. Categories "
    "marked 'low' reliability are often wrong and should be treated as hints."
)


class ModelVersionNotFound(AppError):
    def __init__(self) -> None:
        super().__init__(404, "model_version_not_found", "No model version with that name.")


def model_status(provider: ModelProvider) -> ModelStatusOut:
    info = provider.info
    problem = provider.problem
    return ModelStatusOut(
        status=provider.status,
        version=info.version if info else None,
        problem=problem,
        message=PROBLEMS.get(problem) if problem else None,
    )


def _summary(raw: dict[str, Any], active: str | None, provider: ModelProvider) -> ModelSummary:
    loaded = provider.info.version if provider.info else None
    return ModelSummary(
        **raw, is_active=raw["version"] == active, is_loaded=raw["version"] == loaded
    )


@router.get("", response_model=ModelListResponse)
def list_models(
    _user: Annotated[User, Depends(require_role("viewer"))],
    settings: Annotated[Settings, Depends(get_settings_dep)],
    provider: Annotated[ModelProvider, Depends(get_model_provider)],
) -> ModelListResponse:
    active = active_version_or_none(settings.models_dir)
    return ModelListResponse(
        active_version=active,
        model=model_status(provider),
        items=[
            _summary(raw, active, provider) for raw in catalog.list_versions(settings.models_dir)
        ],
    )


@router.get("/active", response_model=ActiveModelResponse)
def active_model(
    _user: Annotated[User, Depends(require_role("viewer"))],
    settings: Annotated[Settings, Depends(get_settings_dep)],
    provider: Annotated[ModelProvider, Depends(get_model_provider)],
) -> ActiveModelResponse:
    """The model the API is using right now. 503 if no model is loaded."""
    info = provider.info
    if info is None:
        raise ModelUnavailable()
    return ActiveModelResponse(
        version=info.version,
        selected_model=info.selected_model,
        created_at_utc=info.created_at_utc,
        data_source=info.data_source,
        attack_threshold=info.attack_threshold,
        anomaly_threshold_percentile=info.anomaly_threshold_percentile,
        class_names=list(info.class_names),
        input_feature_count=len(info.input_features),
        model_input_column_count=info.model_input_column_count,
        environment_matches_training=not info.environment_differences,
        environment_differences=list(info.environment_differences),
        load_seconds=info.load_seconds,
        interpretation=INTERPRETATION,
        evaluation=catalog.evaluation(  # type: ignore[arg-type]
            settings.reports_dir, info.version, settings.category_reliability_min_precision
        ),
    )


@router.get("/{version}", response_model=ModelDetailResponse)
def model_details(
    version: Annotated[str, PathParam(pattern=VERSION_REGEX, max_length=56)],
    _user: Annotated[User, Depends(require_role("viewer"))],
    settings: Annotated[Settings, Depends(get_settings_dep)],
    provider: Annotated[ModelProvider, Depends(get_model_provider)],
) -> ModelDetailResponse:
    status, metadata = catalog.read_metadata(settings.models_dir, version)
    if status == "missing":
        raise ModelVersionNotFound()
    active = active_version_or_none(settings.models_dir)
    summary = _summary(catalog.summarize(version, status, metadata), active, provider)
    return ModelDetailResponse(
        summary=summary,
        details=catalog.details(metadata or {}),  # type: ignore[arg-type]
        evaluation=catalog.evaluation(  # type: ignore[arg-type]
            settings.reports_dir, version, settings.category_reliability_min_precision
        )
        if status == "ok"
        else None,
    )
