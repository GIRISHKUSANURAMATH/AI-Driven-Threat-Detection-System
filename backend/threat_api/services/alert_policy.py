"""Alert policy version 1 (stage B6) and its integrity check.

The policy's parameters are a canonical JSON document; its SHA-256 is the policy
hash. Migration 0003 stores version 1 (append-only table ``alert_policies``). At
start-up and before every alert generation the stored row must equal this code's
policy exactly; if it does not, alert generation is refused, and so are uploads
(which depend on it). Read-only operations continue.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..core.errors import AppError
from ..db.models import AlertPolicy

POLICY_VERSION = 1
PARAMS: dict[str, Any] = {
    "version": 1,
    "eligible_verdict": "attack",
    "min_score": 0.95,
    "bands": [["low", 0.95, 0.99], ["medium", 0.99, 0.999], ["high", 0.999, None]],
    "group_key": ["band", "predicted_category", "proto", "service", "state"],
    "max_alerts": 400,
    "max_overflow_alerts": 3,
    "overflow": "one alert per band for every eligible flow not in a kept group",
    "ranking": ["max_score desc", "member_count desc", "band desc",
                "predicted_category asc", "proto asc", "service asc", "state asc"],
    "high_volume": {"band": "high", "min_members": 50, "overflow": False},
    "tracked_groups": 100000,
}


def canonical(params: dict[str, Any]) -> str:
    return json.dumps(params, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False)


PARAMS_JSON = canonical(PARAMS)
POLICY_HASH = hashlib.sha256(PARAMS_JSON.encode("ascii")).hexdigest()


class AlertPolicyMismatch(AppError):
    def __init__(self, detail: str = "") -> None:
        super().__init__(503, "alert_policy_mismatch",
                         "The stored alert policy does not match this version of the "
                         "application. Uploads are stopped; existing results can be read.")
        self.detail = detail


@dataclass(frozen=True)
class PolicyCheck:
    ok: bool
    policy_id: int | None
    problem: str | None


def check(session: Session) -> PolicyCheck:
    row = session.scalars(select(AlertPolicy).where(AlertPolicy.version == POLICY_VERSION)
                          ).one_or_none()
    if row is None:
        return PolicyCheck(False, None, "policy_missing")
    if row.params != PARAMS_JSON:
        return PolicyCheck(False, row.id, "params_differ")
    if row.policy_hash != POLICY_HASH or \
            hashlib.sha256(row.params.encode("utf-8")).hexdigest() != row.policy_hash:
        return PolicyCheck(False, row.id, "hash_mismatch")
    return PolicyCheck(True, row.id, None)


def require(session: Session) -> int:
    result = check(session)
    if not result.ok or result.policy_id is None:
        raise AlertPolicyMismatch(result.problem or "")
    return result.policy_id
