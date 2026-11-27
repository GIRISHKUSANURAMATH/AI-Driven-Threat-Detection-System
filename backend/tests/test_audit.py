from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from conftest import fixture_engine
from sqlalchemy import select
from sqlalchemy.orm import Session

from threat_api.config import get_settings
from threat_api.core.context import request_id_var
from threat_api.db.migrate import upgrade_to_head
from threat_api.db.models import AuditLog
from threat_api.db.session import session_factory
from threat_api.services import audit


@pytest.fixture()
def db(isolated_settings: Path) -> Session:
    settings = get_settings()
    upgrade_to_head(settings.database_url)
    return session_factory(fixture_engine())()


def test_sensitive_values_are_redacted_recursively() -> None:
    clean = audit.sanitize(
        {
            "username": "alice",
            "password": "hunter2",
            "new_password": "x",
            "Authorization": "Bearer abc",
            "nested": {"refresh_token": "t", "api-key": "k", "rows": 10},
            "items": [{"session_id": "s", "ok": True}],
        }
    )
    assert clean == {
        "username": "alice",
        "password": audit.REDACTED,
        "new_password": audit.REDACTED,
        "Authorization": audit.REDACTED,
        "nested": {"refresh_token": audit.REDACTED, "api-key": audit.REDACTED, "rows": 10},
        "items": [{"session_id": audit.REDACTED, "ok": True}],
    }


def test_non_json_values_are_refused() -> None:
    with pytest.raises(TypeError):
        audit.sanitize({"when": object()})


def test_record_stores_a_sanitised_entry_with_request_id(db: Session) -> None:
    token = request_id_var.set("req-12345678")
    try:
        audit.record(
            db,
            action="auth.login",
            outcome="failed",
            username="alice",
            client_ip="127.0.0.1",
            details={"password": "hunter2", "reason": "bad"},
        )
        db.commit()
    finally:
        request_id_var.reset(token)
    entry = db.scalars(select(AuditLog)).one()
    assert entry.request_id == "req-12345678"
    assert entry.details == {"password": audit.REDACTED, "reason": "bad"}
    assert entry.username_snapshot == "alice" and entry.occurred_at.tzinfo is not None
    raw = db.connection().exec_driver_sql("SELECT details FROM audit_logs").scalar()
    assert "hunter2" not in str(raw)


def test_large_details_are_truncated(db: Session) -> None:
    audit.record(db, action="data.upload", outcome="success",
                 details={f"k{i}": "v" * 100 for i in range(100)})  # fmt: skip
    db.commit()
    details = db.scalars(select(AuditLog)).one().details
    assert details is not None and details["truncated"] is True


@pytest.mark.parametrize(
    "kwargs",
    [
        {"action": "Login", "outcome": "success"},
        {"action": "a", "outcome": "success"},
        {"action": "auth.login; drop table", "outcome": "success"},
        {"action": "auth.login", "outcome": "ok"},
    ],
)
def test_invalid_action_or_outcome_is_refused(db: Session, kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        audit.record(db, **kwargs)
