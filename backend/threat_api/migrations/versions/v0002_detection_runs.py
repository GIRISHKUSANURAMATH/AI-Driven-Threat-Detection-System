"""Detection history: the detection_runs table (stage B5).

Adds one table. Scored records live in per-run results files, not in this database.
Existing tables, rows and the audit-log triggers are untouched.

Revision ID: 0002_detection_runs
Revises: 0001_baseline
Create Date: 2026-11-19
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

# Frozen copies of the model's constraint text (a migration must not change later;
# tests/test_migrations.py checks they equal the model's).
ID_FORMAT = "length(id) = 36 AND id GLOB '" + "-".join(
    "[0-9a-f]" * n for n in (8, 4, 4, 4, 12)
) + "'"
RESULTS_FILE_NAME = "results_file IS NULL OR results_file = 'run-' || id || '.db'"
RESULTS_FILE_STATUS = (
    "(status = 'completed' AND results_file IS NOT NULL) "
    "OR (status <> 'completed' AND results_file IS NULL)"
)

revision = "0002_detection_runs"
down_revision = "0001_baseline"
branch_labels = None
depends_on = None

_TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "detection_runs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("source", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("error_code", sa.String(length=64), nullable=True),
        sa.Column("filename", sa.String(length=120), nullable=False),
        sa.Column("file_sha256", sa.String(length=64), nullable=False),
        sa.Column("file_bytes", sa.Integer(), nullable=False),
        sa.Column("allow_duplicate", sa.Boolean(), nullable=False),
        sa.Column("rows_received", sa.Integer(), nullable=False),
        sa.Column("rows_scored", sa.Integer(), nullable=False),
        sa.Column("rows_rejected", sa.Integer(), nullable=False),
        sa.Column("rejection_summary", sa.JSON(), nullable=True),
        sa.Column("has_ground_truth", sa.Boolean(), nullable=False),
        sa.Column("labelled_summary", sa.JSON(), nullable=True),
        sa.Column("model_version", sa.String(length=64), nullable=False),
        sa.Column("attack_threshold", sa.Float(), nullable=False),
        sa.Column("anomaly_threshold_percentile", sa.Float(), nullable=False),
        sa.Column("attack_count", sa.Integer(), nullable=True),
        sa.Column("suspicious_count", sa.Integer(), nullable=True),
        sa.Column("benign_count", sa.Integer(), nullable=True),
        sa.Column("category_counts", sa.JSON(), nullable=True),
        sa.Column("created_by", sa.Integer(), nullable=False),
        sa.Column("created_at", _TS, nullable=False),
        sa.Column("started_at", _TS, nullable=True),
        sa.Column("finished_at", _TS, nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("results_file", sa.String(length=64), nullable=True),
        sa.Column("results_bytes", sa.Integer(), nullable=True),
        sa.Column("results_sha256", sa.String(length=64), nullable=True),
        sa.Column("results_content_sha256", sa.String(length=64), nullable=True),
        sa.Column("results_schema_version", sa.Integer(), nullable=True),
        sa.Column("results_pages", sa.Integer(), nullable=True),
        sa.Column("allocation_model_exact", sa.Boolean(), nullable=True),
        sa.Column("main_db_page_growth", sa.Integer(), nullable=True),
        sa.Column("main_wal_growth_bytes", sa.Integer(), nullable=True),
        sa.CheckConstraint(
            "status IN ('pending', 'running', 'completed', 'failed')",
            name=op.f("ck_detection_runs_status_valid"),
        ),
        sa.CheckConstraint("source IN ('upload')", name=op.f("ck_detection_runs_source_valid")),
        sa.CheckConstraint(
            "rows_received >= 0 AND rows_scored >= 0 AND rows_rejected >= 0",
            name=op.f("ck_detection_runs_row_counts_non_negative"),
        ),
        sa.CheckConstraint(
            "length(file_sha256) = 64", name=op.f("ck_detection_runs_file_sha256_length")
        ),
        sa.CheckConstraint(ID_FORMAT, name=op.f("ck_detection_runs_id_format")),
        sa.CheckConstraint(RESULTS_FILE_NAME, name=op.f("ck_detection_runs_results_file_name")),
        sa.CheckConstraint(
            RESULTS_FILE_STATUS, name=op.f("ck_detection_runs_results_file_status")
        ),
        sa.ForeignKeyConstraint(
            ["created_by"], ["users.id"], name=op.f("fk_detection_runs_created_by_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_detection_runs")),
    )  # fmt: skip
    for column in ("status", "file_sha256", "model_version", "created_by", "created_at"):
        op.create_index(
            op.f(f"ix_detection_runs_{column}"), "detection_runs", [column], unique=False
        )

    op.create_index(
        "uq_detection_runs_results_file", "detection_runs", ["results_file"], unique=True,
        sqlite_where=sa.text("results_file IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("uq_detection_runs_results_file", table_name="detection_runs")
    for column in ("status", "file_sha256", "model_version", "created_by", "created_at"):
        op.drop_index(op.f(f"ix_detection_runs_{column}"), table_name="detection_runs")
    op.drop_table("detection_runs")
