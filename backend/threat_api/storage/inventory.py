"""Declared operations of every admitted write class (stage B6).

Each class's reserve is computed from these operations and the live schema's B-tree
counts (storage.reserve). A class must declare at least the worst case of every path
that runs inside it (tests/test_admission.py and tests/test_admission_coverage.py).

``OPS`` holds each class's static worst case (status reports and pre-checks). Login
and password change are admitted with their eviction and revocation counts read from
the stored tokens inside the transaction, under the same write lock as the writes:
the declared counts then equal the work that follows, instead of assuming that every
one of a user's 20 possible sessions is touched.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from datetime import UTC, datetime

from .reserve import Op

MAX_ACTIVE_SESSIONS = 20  # equals services.auth.MAX_ACTIVE_SESSIONS (checked by a test)
MAX_ALERTS_PER_RUN = 400  # equals services.alerts.MAX_ALERTS (checked by a test)
WORKFLOW_AUDITS = 1

OPS: dict[str, tuple[Op, ...]] = {
    # an upload's main-database writes (services.runs)
    "T1": (Op("insert", "detection_runs"), Op("insert", "audit_logs", 1)),
    "T2": (Op("update", "detection_runs"),),
    "T3": (Op("update", "detection_runs"), Op("insert", "audit_logs", 1),
           Op("insert", "alerts", MAX_ALERTS_PER_RUN)),
    "failed_run": (Op("update", "detection_runs"), Op("insert", "audit_logs", 2)),
    "T3_interrupted": (Op("update", "detection_runs"), Op("insert", "audit_logs", 2)),
    # alert workflow (services.alert_workflow): one alert, one event, one audit entry
    "workflow": (Op("update", "alerts"), Op("insert", "alert_events"),
                 Op("insert", "audit_logs", WORKFLOW_AUDITS)),
    # authentication (services.auth)
    "login_success": (Op("update", "users", 2), Op("insert", "refresh_tokens"),
                      Op("update", "refresh_tokens", MAX_ACTIVE_SESSIONS),
                      Op("insert", "audit_logs", 1 + MAX_ACTIVE_SESSIONS)),
    "login_failure": (Op("update", "users"), Op("insert", "audit_logs", 2)),
    "audit_only": (Op("insert", "audit_logs"),),
    "refresh": (Op("insert", "refresh_tokens"), Op("update", "refresh_tokens", 2),
                Op("insert", "audit_logs")),
    "logout": (Op("update", "refresh_tokens", 2), Op("insert", "audit_logs")),
    "password_change": (Op("update", "users"),
                        Op("update", "refresh_tokens", MAX_ACTIVE_SESSIONS),
                        Op("insert", "refresh_tokens"), Op("insert", "audit_logs", 2)),
    "create_admin": (Op("insert", "users"), Op("insert", "audit_logs")),
}


def ops_for(name: str) -> tuple[Op, ...]:
    return OPS[name]


def _active_sessions(raw: sqlite3.Connection, user_id: int) -> int:
    row = raw.execute(
        "SELECT count(*) FROM refresh_tokens WHERE user_id = ? AND revoked_at IS NULL "
        "AND expires_at > ?", (user_id, datetime.now(UTC).replace(tzinfo=None)
                               .isoformat(sep=" "))).fetchone()
    return int(row[0])


def login_success_ops(user_id: int) -> Callable[[sqlite3.Connection], tuple[Op, ...]]:
    """A login evicts ``max(active - (limit - 1), 0)`` sessions: one token update and one
    audit entry each (counted from the stored tokens, under the write lock)."""
    def ops(raw: sqlite3.Connection) -> tuple[Op, ...]:
        evict = max(_active_sessions(raw, user_id) - (MAX_ACTIVE_SESSIONS - 1), 0)
        return (Op("update", "users", 2), Op("insert", "refresh_tokens"),
                Op("update", "refresh_tokens", evict), Op("insert", "audit_logs", 1 + evict))
    return ops


def password_change_ops(user_id: int) -> Callable[[sqlite3.Connection], tuple[Op, ...]]:
    """A password change revokes every active session (r token updates)."""
    def ops(raw: sqlite3.Connection) -> tuple[Op, ...]:
        r = _active_sessions(raw, user_id)
        return (Op("update", "users"), Op("update", "refresh_tokens", r),
                Op("insert", "refresh_tokens"), Op("insert", "audit_logs", 2))
    return ops


def account_update_ops(user_id: int) -> Callable[[sqlite3.Connection], tuple[Op, ...]]:
    """Account administration (role, active flag, temporary password): one user row,
    at most r session revocations (the active sessions), one audit entry."""
    def ops(raw: sqlite3.Connection) -> tuple[Op, ...]:
        r = _active_sessions(raw, user_id)
        return (Op("update", "users"), Op("update", "refresh_tokens", r),
                Op("insert", "audit_logs"))
    return ops
