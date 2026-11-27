"""Writing audit-log entries.

Details are sanitised before storage: values under keys that look like secrets
(password, token, secret, authorization, cookie, ...) are replaced by
"[REDACTED]", and the serialised details are capped in size.
"""

from __future__ import annotations

import json
import re
from typing import Any

from sqlalchemy.orm import Session

from ..core.context import current_request_id
from ..db.models import AUDIT_OUTCOMES, AuditLog

REDACTED = "[REDACTED]"
MAX_DETAILS_BYTES = 4096
_SENSITIVE_KEY = re.compile(
    r"pass(word|wd|phrase)?|secret|token|authori[sz]ation|cookie|credential|api[_-]?key|"
    r"private[_-]?key|session",
    re.IGNORECASE,
)
_ACTION = re.compile(r"^[a-z][a-z0-9_.]{2,63}$")


def sanitize(value: Any, *, depth: int = 0) -> Any:
    """Copy of ``value`` with sensitive keys redacted. Only JSON-compatible types pass."""
    if depth > 6:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        clean: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            clean[key_text] = (
                REDACTED if _SENSITIVE_KEY.search(key_text) else sanitize(item, depth=depth + 1)
            )
        return clean
    if isinstance(value, list | tuple):
        return [sanitize(item, depth=depth + 1) for item in value]
    if value is None or isinstance(value, bool | int | float | str):
        return value
    raise TypeError(f"audit details must be JSON-compatible, got {type(value).__name__}")


def record(
    session: Session,
    *,
    action: str,
    outcome: str,
    user_id: int | None = None,
    username: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    client_ip: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Add an audit entry to ``session``. The caller commits."""
    if not _ACTION.match(action):
        raise ValueError(f"invalid audit action name: {action!r}")
    if outcome not in AUDIT_OUTCOMES:
        raise ValueError(f"outcome must be one of {AUDIT_OUTCOMES}")
    clean = sanitize(details) if details is not None else None
    if clean is not None and len(json.dumps(clean)) > MAX_DETAILS_BYTES:
        clean = {"truncated": True, "keys": sorted(clean)[:50]}
    entry = AuditLog(
        action=action,
        outcome=outcome,
        user_id=user_id,
        username_snapshot=username[:32] if username else None,
        target_type=target_type,
        target_id=target_id,
        request_id=current_request_id(),
        client_ip=client_ip,
        details=clean,
    )
    session.add(entry)
    return entry


def write(settings: Any, **fields: Any) -> None:
    """Record one entry in its own admitted transaction (class audit_only, stage B6)."""
    from ..storage import admission

    with admission.write(settings, "audit_only") as session:
        record(session, **fields)


def write_or_log(settings: Any, **fields: Any) -> bool:
    """``write``, but a refused or failed write is logged instead of raised (for audit
    entries of requests that are refused anyway). Never writes about its own failure."""
    import logging

    from ..core.errors import AppError

    try:
        write(settings, **fields)
        return True
    except AppError as exc:
        logging.getLogger(__name__).warning(
            "audit entry %s not recorded: %s", fields.get("action"), exc.code)
        return False
