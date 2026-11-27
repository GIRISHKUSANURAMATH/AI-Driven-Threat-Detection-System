"""Response models for detection runs and records (stage B5)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict


class _Out(BaseModel):
    model_config = ConfigDict(extra="forbid", from_attributes=True, protected_namespaces=())


class RunOut(_Out):
    id: str
    source: Literal["upload"]
    status: Literal["pending", "running", "completed", "failed"]
    error_code: str | None
    filename: str
    file_sha256: str
    file_bytes: int
    allow_duplicate: bool
    rows_received: int
    rows_scored: int
    rows_rejected: int
    rejection_summary: dict[str, Any] | None
    has_ground_truth: bool
    labelled_summary: dict[str, Any] | None
    model_version: str
    attack_threshold: float
    anomaly_threshold_percentile: float
    attack_count: int | None
    suspicious_count: int | None
    benign_count: int | None
    category_counts: dict[str, int] | None
    created_by: int
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    duration_ms: int | None
    # Stage B6: False for runs completed before B6 (never backfilled) and for runs
    # that did not complete.
    alerts_generated: bool
    alert_count: int | None
    alert_overflow_count: int | None
    alert_eligible_flows: int | None


class RunListOut(_Out):
    items: list[RunOut]
    page: int
    page_size: int
    total: int


class RecordOut(_Out):
    # Row numbers are scoped to the run; there is no global record id.
    run_id: str
    row_number: int
    flow_id: str | None
    verdict: Literal["attack", "suspicious", "benign"]
    predicted_category: str
    category_reliability: Literal["normal", "low", "unknown"]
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


class RecordDetailOut(RecordOut):
    features: dict[str, Any] | None


class RecordListOut(_Out):
    items: list[RecordOut]
    page: int
    page_size: int
    total: int
