"""Response models for /models and /health/ready. None of them carries a file path."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

ModelStatusName = Literal["not_loaded", "ready", "unavailable", "closed"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", protected_namespaces=())


class CheckOut(_Strict):
    name: str
    passed: bool
    detail: str


class ModelStatusOut(_Strict):
    status: ModelStatusName
    version: str | None
    problem: str | None
    message: str | None


class ReadinessResponse(_Strict):
    status: Literal["ready", "not_ready"]
    database: Literal["ok", "error"]
    model: ModelStatusOut
    model_checks: list[CheckOut]
    # Stage B6: "ok", "degraded" (some write classes stopped; see storage status) or
    # "refused" (every write refused: invalid state, pending migration, unsupported
    # SQLite). Reads keep working in every case.
    storage: Literal["ok", "degraded", "refused", "unknown"] = "unknown"
    storage_blocked: list[str] = []
    storage_pending: list[str] = []
    alert_policy: Literal["ok", "mismatch", "unknown"] = "unknown"


class ModelSummary(_Strict):
    version: str
    metadata_status: Literal["ok", "unreadable", "version_mismatch"]
    created_at_utc: str | None
    selected_model: str | None
    data_source: str | None
    test_macro_f1: float | None
    is_active: bool
    is_loaded: bool


class ModelListResponse(_Strict):
    active_version: str | None
    model: ModelStatusOut
    items: list[ModelSummary]


class CategoryReliability(_Strict):
    validation_precision: float | None
    validation_recall: float | None
    validation_support: int | None
    reliability: Literal["normal", "low", "unknown"]


class BinaryMetrics(_Strict):
    threshold: float | None
    precision: float | None
    recall: float | None
    false_positive_rate: float | None
    false_negative_rate: float | None
    f1: float | None = None
    accuracy: float | None = None
    roc_auc: float | None = None


class CategoryTestMetrics(_Strict):
    precision: float | None
    recall: float | None
    f1: float | None
    support: int | None


class ConfusionMatrixOut(_Strict):
    labels: list[str]
    rows_true_cols_predicted: list[list[int]]


class EvaluationOut(_Strict):
    source: str
    reliability_rule: str
    validation_macro_f1: float | None
    test_macro_f1: float | None
    test_accuracy: float | None
    test_binary_at_threshold: BinaryMetrics
    categories: dict[str, CategoryReliability]
    # Stage B7 (model page): the test partition's per-class metrics and confusion
    # matrix, copied from the offline report (at most 64 classes; absent if missing).
    test_categories: dict[str, CategoryTestMetrics] = {}
    test_confusion_matrix: ConfusionMatrixOut | None = None


class TrainingRows(_Strict):
    train_fit_rows: int | None = None
    validation_rows: int | None = None
    test_rows: int | None = None


class ModelDetails(_Strict):
    selection_rule: str | None
    attack_threshold: float | None
    anomaly_threshold_percentile: float | None
    class_names: list[str]
    input_features: list[str]
    model_input_column_count: int | None
    features_dropped_by_selection: list[str]
    excluded_features: list[str]
    training_rows: TrainingRows


class ModelDetailResponse(_Strict):
    summary: ModelSummary
    details: ModelDetails
    evaluation: EvaluationOut | None


class ActiveModelResponse(_Strict):
    version: str
    selected_model: str
    created_at_utc: str
    data_source: str
    attack_threshold: float
    anomaly_threshold_percentile: float
    class_names: list[str]
    input_feature_count: int
    model_input_column_count: int
    environment_matches_training: bool
    environment_differences: list[str]
    load_seconds: float
    interpretation: str
    evaluation: EvaluationOut | None
