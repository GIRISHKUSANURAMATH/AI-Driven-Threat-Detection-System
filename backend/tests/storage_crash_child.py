"""Child process for tests/test_pending_recovery.py: one admitted write, killed with
os._exit at a chosen point (a real process end: no clean-up, no atexit, no flush)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from threat_api.db.models import AuditLog  # noqa: E402
from threat_api.storage import admission  # noqa: E402
from threat_api.storage import reserve as rsv  # noqa: E402

POINTS = ("before_commit", "after_commit", "during_clear", "before_block", "after_block")


def main() -> None:
    url, point = sys.argv[1], sys.argv[2]
    assert point in POINTS
    if point in ("before_block", "after_block"):
        rsv.Bound.reserve = property(lambda self: 0)  # type: ignore[assignment,method-assign]
    if point == "after_commit":
        admission._verify_and_follow_up = (  # type: ignore[assignment]
            lambda *a, **k: os._exit(9))
    if point in ("during_clear", "before_block"):
        admission._before_follow_up_commit = (  # type: ignore[assignment]
            lambda block: os._exit(9))
    with admission.admitted_transaction(url, "audit_only", ops=(rsv.Op("insert", "audit_logs"),),
                                        limits=admission.Limits()) as (session, _info):
        session.add(AuditLog(action="test.crash", outcome="success"))
        if point == "before_commit":
            session.flush()
            os._exit(9)
    if point == "after_block":
        os._exit(9)  # the block was committed; the process ends without clean-up
    sys.exit(0)


if __name__ == "__main__":
    main()
