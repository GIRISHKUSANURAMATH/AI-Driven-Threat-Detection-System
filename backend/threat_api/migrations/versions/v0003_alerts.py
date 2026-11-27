"""Alerts: alert_policies, alerts, alert_events; alert columns on detection_runs (B6).

Adds three tables (with append-only and immutability triggers) and four nullable
columns on detection_runs (ALTER TABLE ADD COLUMN: existing rows are not rewritten;
they read NULL, meaning "no alerts were generated" - runs from before B6 are never
backfilled). Seeds alert policy version 1. Existing tables and rows are untouched.

Downgrade refuses while any alert exists: removing alerts would delete triage
history. Rolling back after alerts exist means restoring the pre-migration backup.

Revision ID: 0003_alerts
Revises: 0002_detection_runs
Create Date: 2026-11-21
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0003_alerts"
down_revision = "0002_detection_runs"
branch_labels = None
depends_on = None

# Frozen copies (a migration must not change later; tests/test_alerts.py checks they
# equal the application's policy and the model's constraint text).
POLICY_V1_PARAMS = (
    '{"bands":[["low",0.95,0.99],["medium",0.99,0.999],["high",0.999,null]],'
    '"eligible_verdict":"attack","group_key":["band","predicted_category","proto",'
    '"service","state"],"high_volume":{"band":"high","min_members":50,"overflow":false},'
    '"max_alerts":400,"max_overflow_alerts":3,"min_score":0.95,"overflow":"one alert per '
    'band for every eligible flow not in a kept group","ranking":["max_score desc",'
    '"member_count desc","band desc","predicted_category asc","proto asc","service asc",'
    '"state asc"],"tracked_groups":100000,"version":1}'
)
POLICY_V1_HASH = "3772782ec7cbbbd8d9c1ac8f166d78bf0429b1e2209ed7414f3bb6f7fe55e138"
OVERFLOW_SHAPE = (
    "(is_overflow = 0 AND predicted_category IS NOT NULL AND proto IS NOT NULL "
    "AND service IS NOT NULL AND state IS NOT NULL) OR "
    "(is_overflow = 1 AND predicted_category IS NULL AND proto IS NULL "
    "AND service IS NULL AND state IS NULL AND high_volume = 0)"
)
RESOLVED_SHAPE = "(status = 'resolved') = (disposition IS NOT NULL)"
KEY_LENGTHS = " AND ".join(f"({c} IS NULL OR length({c}) <= 32)" for c in (
    "predicted_category", "proto", "service", "state"))
IMMUTABLE_ALERT_COLUMNS = (
    "id", "run_id", "policy_id", "band", "is_overflow", "verdict", "predicted_category",
    "proto", "service", "state", "rank", "member_count", "max_score", "min_score",
    "top_row_number", "high_volume", "created_at",
)

_TS = sa.DateTime(timezone=True)

TRIGGERS = (
    "CREATE TRIGGER alert_policies_no_update BEFORE UPDATE ON alert_policies "
    "BEGIN SELECT RAISE(ABORT, 'alert_policies is append-only'); END",
    "CREATE TRIGGER alert_policies_no_delete BEFORE DELETE ON alert_policies "
    "BEGIN SELECT RAISE(ABORT, 'alert_policies is append-only'); END",
    "CREATE TRIGGER alerts_no_delete BEFORE DELETE ON alerts "
    "BEGIN SELECT RAISE(ABORT, 'alerts cannot be deleted'); END",
    "CREATE TRIGGER alerts_grouping_immutable BEFORE UPDATE OF "
    + ", ".join(IMMUTABLE_ALERT_COLUMNS) + " ON alerts "
    "BEGIN SELECT RAISE(ABORT, 'alert grouping fields cannot change'); END",
    "CREATE TRIGGER alerts_row_version BEFORE UPDATE ON alerts "
    "WHEN NEW.row_version IS NOT OLD.row_version + 1 "
    "BEGIN SELECT RAISE(ABORT, 'row_version must increase by one'); END",
    "CREATE TRIGGER alert_events_no_update BEFORE UPDATE ON alert_events "
    "BEGIN SELECT RAISE(ABORT, 'alert_events is append-only'); END",
    "CREATE TRIGGER alert_events_no_delete BEFORE DELETE ON alert_events "
    "BEGIN SELECT RAISE(ABORT, 'alert_events is append-only'); END",
)
TRIGGER_NAMES = tuple(t.split()[2] for t in TRIGGERS)
RUN_COLUMNS = ("alert_policy_id", "alert_count", "alert_overflow_count", "alert_eligible_flows")


def upgrade() -> None:
    op.create_table(
        "alert_policies",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("params", sa.Text(), nullable=False),
        sa.Column("policy_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", _TS, nullable=False),
        sa.CheckConstraint("length(policy_hash) = 64",
                           name=op.f("ck_alert_policies_policy_hash_length")),
        sa.CheckConstraint("version >= 1", name=op.f("ck_alert_policies_version_positive")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_alert_policies")),
        sa.UniqueConstraint("version", name=op.f("uq_alert_policies_version")),
    )
    op.execute(sa.text(
        "INSERT INTO alert_policies (version, params, policy_hash, created_at) "
        "VALUES (1, :params, :hash, strftime('%Y-%m-%d %H:%M:%f000', 'now'))"
    ).bindparams(params=POLICY_V1_PARAMS, hash=POLICY_V1_HASH))
    op.create_table(
        "alerts",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("run_id", sa.String(length=36), nullable=False),
        sa.Column("policy_id", sa.Integer(), nullable=False),
        sa.Column("band", sa.String(length=8), nullable=False),
        sa.Column("is_overflow", sa.Integer(), nullable=False),
        sa.Column("verdict", sa.String(length=16), nullable=False),
        sa.Column("predicted_category", sa.String(length=32), nullable=True),
        sa.Column("proto", sa.String(length=32), nullable=True),
        sa.Column("service", sa.String(length=32), nullable=True),
        sa.Column("state", sa.String(length=32), nullable=True),
        sa.Column("rank", sa.Integer(), nullable=False),
        sa.Column("member_count", sa.Integer(), nullable=False),
        sa.Column("max_score", sa.Float(), nullable=False),
        sa.Column("min_score", sa.Float(), nullable=False),
        sa.Column("top_row_number", sa.Integer(), nullable=False),
        sa.Column("high_volume", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("disposition", sa.String(length=16), nullable=True),
        sa.Column("assignee_id", sa.Integer(), nullable=True),
        sa.Column("row_version", sa.Integer(), nullable=False),
        sa.Column("event_count", sa.Integer(), nullable=False),
        sa.Column("created_at", _TS, nullable=False),
        sa.Column("updated_at", _TS, nullable=False),
        sa.CheckConstraint("band IN ('low', 'medium', 'high')", name=op.f("ck_alerts_band_valid")),
        sa.CheckConstraint("is_overflow IN (0, 1)", name=op.f("ck_alerts_is_overflow_valid")),
        sa.CheckConstraint("verdict = 'attack'", name=op.f("ck_alerts_verdict_attack")),
        sa.CheckConstraint(OVERFLOW_SHAPE, name=op.f("ck_alerts_overflow_shape")),
        sa.CheckConstraint(KEY_LENGTHS, name=op.f("ck_alerts_key_lengths")),
        sa.CheckConstraint("high_volume IN (0, 1)", name=op.f("ck_alerts_high_volume_valid")),
        sa.CheckConstraint("rank BETWEEN 1 AND 400", name=op.f("ck_alerts_rank_range")),
        sa.CheckConstraint("member_count >= 1", name=op.f("ck_alerts_member_count_positive")),
        sa.CheckConstraint("max_score >= 0.95 AND max_score <= 1.0 AND min_score >= 0.95 "
                           "AND min_score <= max_score", name=op.f("ck_alerts_score_range")),
        sa.CheckConstraint("status IN ('new', 'investigating', 'resolved')",
                           name=op.f("ck_alerts_status_valid")),
        sa.CheckConstraint("disposition IS NULL OR disposition IN ('true_positive', "
                           "'false_positive', 'benign', 'inconclusive')",
                           name=op.f("ck_alerts_disposition_valid")),
        sa.CheckConstraint(RESOLVED_SHAPE, name=op.f("ck_alerts_resolved_shape")),
        sa.CheckConstraint("row_version >= 1", name=op.f("ck_alerts_row_version_positive")),
        sa.CheckConstraint("event_count BETWEEN 0 AND 200",
                           name=op.f("ck_alerts_event_count_range")),
        sa.ForeignKeyConstraint(["run_id"], ["detection_runs.id"],
                                name=op.f("fk_alerts_run_id_detection_runs"), ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["policy_id"], ["alert_policies.id"],
                                name=op.f("fk_alerts_policy_id_alert_policies"),
                                ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["assignee_id"], ["users.id"],
                                name=op.f("fk_alerts_assignee_id_users"), ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_alerts")),
    )  # fmt: skip
    op.create_index("uq_alerts_key", "alerts",
                    ["run_id", "band", "predicted_category", "proto", "service", "state"],
                    unique=True)
    op.create_index("uq_alerts_overflow_band", "alerts", ["run_id", "band"], unique=True,
                    sqlite_where=sa.text("is_overflow = 1"))
    op.create_table(
        "alert_events",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("alert_id", sa.Integer(), nullable=False),
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column("actor_id", sa.Integer(), nullable=False),
        sa.Column("action", sa.String(length=16), nullable=False),
        sa.Column("from_status", sa.String(length=16), nullable=False),
        sa.Column("to_status", sa.String(length=16), nullable=False),
        sa.Column("assignee_id", sa.Integer(), nullable=True),
        sa.Column("disposition", sa.String(length=16), nullable=True),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("row_version", sa.Integer(), nullable=False),
        sa.Column("occurred_at", _TS, nullable=False),
        sa.CheckConstraint("action IN ('acknowledge', 'assign', 'unassign', 'resolve', "
                           "'reopen', 'note')", name=op.f("ck_alert_events_action_valid")),
        sa.CheckConstraint("seq BETWEEN 1 AND 200", name=op.f("ck_alert_events_seq_range")),
        sa.CheckConstraint("note IS NULL OR length(note) <= 2000",
                           name=op.f("ck_alert_events_note_length")),
        sa.ForeignKeyConstraint(["alert_id"], ["alerts.id"],
                                name=op.f("fk_alert_events_alert_id_alerts"), ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["actor_id"], ["users.id"],
                                name=op.f("fk_alert_events_actor_id_users"), ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_alert_events")),
    )  # fmt: skip
    op.create_index("uq_alert_events_seq", "alert_events", ["alert_id", "seq"], unique=True)
    # Plain ALTER TABLE ADD COLUMN (no batch rebuild): existing run rows are not
    # rewritten and read NULL.
    op.execute(
        "ALTER TABLE detection_runs ADD COLUMN alert_policy_id INTEGER "
        "CONSTRAINT fk_detection_runs_alert_policy_id_alert_policies "
        "REFERENCES alert_policies (id) ON DELETE RESTRICT")
    for name in RUN_COLUMNS[1:]:
        op.add_column("detection_runs", sa.Column(name, sa.Integer(), nullable=True))
    for statement in TRIGGERS:
        op.execute(statement)


def downgrade() -> None:
    bind = op.get_bind()
    alerts = bind.execute(sa.text("SELECT count(*) FROM alerts")).scalar()
    if alerts:
        raise RuntimeError(
            f"refusing to downgrade: {alerts} alert(s) exist and their triage history would "
            "be lost. Restore the backup taken before the migration instead.")
    for name in TRIGGER_NAMES:
        op.execute(f"DROP TRIGGER IF EXISTS {name}")
    with op.batch_alter_table("detection_runs") as batch:
        for name in reversed(RUN_COLUMNS):
            batch.drop_column(name)
    op.drop_index("uq_alert_events_seq", table_name="alert_events")
    op.drop_table("alert_events")
    op.drop_index("uq_alerts_overflow_band", table_name="alerts")
    op.drop_index("uq_alerts_key", table_name="alerts")
    op.drop_table("alerts")
    op.drop_table("alert_policies")
