"""Connection settings for main-database write transactions, and their read-back.

Stage B6-0 introduced ``immediate_transaction`` here; stage B6 replaced it with the
admitted transaction (storage.admission), which applies these settings, issues
``BEGIN IMMEDIATE`` and reads every setting back before anything is written. If any
of them is not what is required, nothing is written and ``DatabaseSettingsInvalid``
(503) is raised. Tests replace ``apply_settings`` to check that refusal.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from ..core.errors import AppError


class DatabaseSettingsInvalid(AppError):
    def __init__(self, detail: str) -> None:
        super().__init__(503, "database_settings_invalid",
                         "The database connection is not in a safe state. Nothing was saved.")
        self.detail = detail


def apply_settings(raw: sqlite3.Connection, busy_timeout_ms: int) -> None:
    """The connection settings, as in session.make_engine (tests replace this)."""
    raw.execute("PRAGMA journal_mode=WAL").fetchall()
    raw.execute("PRAGMA foreign_keys=ON").fetchall()
    raw.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)}").fetchall()
    raw.execute("PRAGMA synchronous=NORMAL").fetchall()


def required_settings(busy_timeout_ms: int) -> dict[str, Any]:
    return {"journal_mode": "wal", "foreign_keys": 1, "busy_timeout": int(busy_timeout_ms),
            "synchronous": 1}


def verify_settings(raw: sqlite3.Connection, busy_timeout_ms: int) -> None:
    """Read every required setting back inside the open transaction."""
    for pragma, wanted in required_settings(busy_timeout_ms).items():
        got = raw.execute(f"PRAGMA {pragma}").fetchone()[0]
        if (got.lower() if isinstance(got, str) else got) != wanted:
            raise DatabaseSettingsInvalid(f"{pragma} reads back {got!r}, expected {wanted!r}")
