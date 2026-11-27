"""Detection runs, one per uploaded CSV (stage B5).

A run's scored records are not in this database: they are in its own results file,
``runs/run-<id>.db``, which becomes readable only when the run is ``completed``
(see ``threat_api.storage``). The constraints below make an inconsistent reference
impossible through normal operation; ``id`` and ``status`` are NOT NULL because a
SQLite CHECK passes when its expression is NULL. Results are model predictions,
not confirmed incidents.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from ..base import Base
from ..types import UTCDateTime

RUN_STATUSES = ("pending", "running", "completed", "failed")
VERDICTS = ("attack", "suspicious", "benign")
_HEX = "[0-9a-f]"
ID_GLOB = "-".join(_HEX * n for n in (8, 4, 4, 4, 12))
ID_FORMAT = f"length(id) = 36 AND id GLOB '{ID_GLOB}'"
RESULTS_FILE_NAME = "results_file IS NULL OR results_file = 'run-' || id || '.db'"
RESULTS_FILE_STATUS = (
    "(status = 'completed' AND results_file IS NOT NULL) "
    "OR (status <> 'completed' AND results_file IS NULL)"
)


class DetectionRun(Base):
    __tablename__ = "detection_runs"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'running', 'completed', 'failed')", name="status_valid"
        ),
        CheckConstraint("source IN ('upload')", name="source_valid"),
        CheckConstraint(
            "rows_received >= 0 AND rows_scored >= 0 AND rows_rejected >= 0",
            name="row_counts_non_negative",
        ),
        CheckConstraint("length(file_sha256) = 64", name="file_sha256_length"),
        CheckConstraint(ID_FORMAT, name="id_format"),
        CheckConstraint(RESULTS_FILE_NAME, name="results_file_name"),
        CheckConstraint(RESULTS_FILE_STATUS, name="results_file_status"),
        Index(
            "uq_detection_runs_results_file", "results_file", unique=True,
            sqlite_where=text("results_file IS NOT NULL"),
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, nullable=False)
    source: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Display label only: never used to open, write or name a file.
    filename: Mapped[str] = mapped_column(String(120), nullable=False)
    file_sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    file_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    allow_duplicate: Mapped[bool] = mapped_column(Boolean, nullable=False)
    rows_received: Mapped[int] = mapped_column(Integer, nullable=False)
    rows_scored: Mapped[int] = mapped_column(Integer, nullable=False)
    rows_rejected: Mapped[int] = mapped_column(Integer, nullable=False)
    rejection_summary: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    has_ground_truth: Mapped[bool] = mapped_column(Boolean, nullable=False)
    labelled_summary: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    model_version: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    attack_threshold: Mapped[float] = mapped_column(Float, nullable=False)
    anomaly_threshold_percentile: Mapped[float] = mapped_column(Float, nullable=False)
    attack_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    suspicious_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    benign_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    category_counts: Mapped[dict[str, int] | None] = mapped_column(JSON, nullable=True)
    # RESTRICT: a user who created runs cannot be deleted (deactivate instead).
    created_by: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, index=True)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # The published results file (set only together with status = completed).
    results_file: Mapped[str | None] = mapped_column(String(64), nullable=True)
    results_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    results_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    results_content_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    results_schema_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    results_pages: Mapped[int | None] = mapped_column(Integer, nullable=True)
    allocation_model_exact: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    # Main-database page-count growth from T1-T3 (enforced <= 64 each) and the WAL
    # size change observed around T1-T2 (an estimate, never a limit).
    main_db_page_growth: Mapped[int | None] = mapped_column(Integer, nullable=True)
    main_wal_growth_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Stage B6 (migration 0003): the alert policy the run's alerts were generated with.
    # NULL means no alerts were generated (every run completed before B6, and runs that
    # did not complete). Runs from before B6 are never backfilled.
    alert_policy_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("alert_policies.id", ondelete="RESTRICT"), nullable=True
    )
    alert_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    alert_overflow_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    alert_eligible_flows: Mapped[int | None] = mapped_column(Integer, nullable=True)

    @property
    def alerts_generated(self) -> bool:
        return self.alert_policy_id is not None
