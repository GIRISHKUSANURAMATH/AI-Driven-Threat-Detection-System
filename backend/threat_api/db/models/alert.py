"""Alerts and their workflow history (stage B6).

An alert groups a completed run's eligible scored flows (policy version 1: verdict
``attack`` and ``attack_score >= 0.95``) by score band and by the flows' predicted
category, protocol, service and state. A run has at most 400 alerts; flows of groups
that do not fit are represented by at most one overflow alert per band. Alerts are
model output to be triaged, not confirmed incidents.

Integrity rules (enforced by SQLite, from migration 0003):

* alerts are never deleted; the grouping fields never change after insertion; every
  update must raise ``row_version`` by exactly one (optimistic concurrency);
* events and policies are append-only (no UPDATE, no DELETE);
* ``status = 'resolved'`` if and only if a disposition is set;
* the full grouping key is UNIQUE per run (normal alerts), and a run has at most one
  overflow alert per band (partial UNIQUE index).
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import CheckConstraint, Float, ForeignKey, Index, Integer, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column

from ..base import Base
from ..types import UTCDateTime

BANDS = ("low", "medium", "high")
ALERT_STATUSES = ("new", "investigating", "resolved")
DISPOSITIONS = ("true_positive", "false_positive", "benign", "inconclusive")
EVENT_ACTIONS = ("acknowledge", "assign", "unassign", "resolve", "reopen", "note")
MAX_EVENTS_PER_ALERT = 200
MAX_NOTE_CHARS = 2000

KEY_COLUMNS = ("predicted_category", "proto", "service", "state")
KEY_MAX_CHARS = 32  # CSV values are 1-32 characters; longer categories are not grouped
KEY_LENGTHS = " AND ".join(f"({c} IS NULL OR length({c}) <= 32)" for c in KEY_COLUMNS)
OVERFLOW_SHAPE = (
    "(is_overflow = 0 AND predicted_category IS NOT NULL AND proto IS NOT NULL "
    "AND service IS NOT NULL AND state IS NOT NULL) OR "
    "(is_overflow = 1 AND predicted_category IS NULL AND proto IS NULL "
    "AND service IS NULL AND state IS NULL AND high_volume = 0)"
)
RESOLVED_SHAPE = "(status = 'resolved') = (disposition IS NOT NULL)"


class AlertPolicy(Base):
    __tablename__ = "alert_policies"
    __table_args__ = (
        CheckConstraint("length(policy_hash) = 64", name="policy_hash_length"),
        CheckConstraint("version >= 1", name="version_positive"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, unique=True)
    params: Mapped[str] = mapped_column(Text, nullable=False)  # canonical JSON
    policy_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (
        CheckConstraint("band IN ('low', 'medium', 'high')", name="band_valid"),
        CheckConstraint("is_overflow IN (0, 1)", name="is_overflow_valid"),
        CheckConstraint("verdict = 'attack'", name="verdict_attack"),
        CheckConstraint(OVERFLOW_SHAPE, name="overflow_shape"),
        CheckConstraint(KEY_LENGTHS, name="key_lengths"),
        CheckConstraint("high_volume IN (0, 1)", name="high_volume_valid"),
        CheckConstraint("rank BETWEEN 1 AND 400", name="rank_range"),
        CheckConstraint("member_count >= 1", name="member_count_positive"),
        CheckConstraint("max_score >= 0.95 AND max_score <= 1.0 AND min_score >= 0.95 "
                        "AND min_score <= max_score", name="score_range"),
        CheckConstraint("status IN ('new', 'investigating', 'resolved')", name="status_valid"),
        CheckConstraint("disposition IS NULL OR disposition IN ('true_positive', "
                        "'false_positive', 'benign', 'inconclusive')", name="disposition_valid"),
        CheckConstraint(RESOLVED_SHAPE, name="resolved_shape"),
        CheckConstraint("row_version >= 1", name="row_version_positive"),
        CheckConstraint("event_count BETWEEN 0 AND 200", name="event_count_range"),
        Index("uq_alerts_key", "run_id", "band", *KEY_COLUMNS, unique=True),
        Index("uq_alerts_overflow_band", "run_id", "band", unique=True,
              sqlite_where=text("is_overflow = 1")),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("detection_runs.id", ondelete="RESTRICT"), nullable=False
    )
    policy_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("alert_policies.id", ondelete="RESTRICT"), nullable=False
    )
    band: Mapped[str] = mapped_column(String(8), nullable=False)
    is_overflow: Mapped[int] = mapped_column(Integer, nullable=False)
    verdict: Mapped[str] = mapped_column(String(16), nullable=False)
    predicted_category: Mapped[str | None] = mapped_column(String(32), nullable=True)
    proto: Mapped[str | None] = mapped_column(String(32), nullable=True)
    service: Mapped[str | None] = mapped_column(String(32), nullable=True)
    state: Mapped[str | None] = mapped_column(String(32), nullable=True)
    rank: Mapped[int] = mapped_column(Integer, nullable=False)
    member_count: Mapped[int] = mapped_column(Integer, nullable=False)
    max_score: Mapped[float] = mapped_column(Float, nullable=False)
    min_score: Mapped[float] = mapped_column(Float, nullable=False)
    top_row_number: Mapped[int] = mapped_column(Integer, nullable=False)
    high_volume: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    disposition: Mapped[str | None] = mapped_column(String(16), nullable=True)
    assignee_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    row_version: Mapped[int] = mapped_column(Integer, nullable=False)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)


class AlertEvent(Base):
    __tablename__ = "alert_events"
    __table_args__ = (
        CheckConstraint("action IN ('acknowledge', 'assign', 'unassign', 'resolve', "
                        "'reopen', 'note')", name="action_valid"),
        CheckConstraint("seq BETWEEN 1 AND 200", name="seq_range"),
        CheckConstraint("note IS NULL OR length(note) <= 2000", name="note_length"),
        Index("uq_alert_events_seq", "alert_id", "seq", unique=True),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    alert_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("alerts.id", ondelete="RESTRICT"), nullable=False
    )
    seq: Mapped[int] = mapped_column(Integer, nullable=False)
    actor_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    action: Mapped[str] = mapped_column(String(16), nullable=False)
    from_status: Mapped[str] = mapped_column(String(16), nullable=False)
    to_status: Mapped[str] = mapped_column(String(16), nullable=False)
    assignee_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    disposition: Mapped[str | None] = mapped_column(String(16), nullable=True)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    row_version: Mapped[int] = mapped_column(Integer, nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
