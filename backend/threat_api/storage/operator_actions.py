"""Operator storage commands (stage B6, D16 and D23) and header-only state changes.

These are the reviewed exception to admission: they are the way out of a pending,
blocked or invalid state, so that state cannot refuse them. They run only from the
command line, with the server stopped (the CLI holds the database process lock).

Every state change and its audit row are one SQLite transaction (synchronous=FULL):
if the audit row cannot be written, nothing changes. Audit details always say
``within_reserve_established: false``: clearing a pending class records that an
operator reviewed it, never that the original write was within its reserve.

Space: an operator transaction is admitted if ``U0 + R_op <= min(L + E, U0 + free)``,
``E`` = 4 MiB of emergency space beyond the limit. On a full disk it fails with
nothing changed; free space first.
"""

from __future__ import annotations

import getpass
import json
import sqlite3
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import admission
from . import reserve as rsv
from . import state as st

OPERATOR_PAGES = 8
ACTIONS = ("pending-to-block", "pending-clear", "unblock", "resolve-invalid")
MAX_REASON = 500
MAX_OPERATOR = 64


class OperatorRefused(Exception):
    """The command was refused; nothing changed."""


@dataclass(frozen=True)
class OperatorResult:
    action: str
    previous: int
    new: int

    def describe(self) -> dict[str, Any]:
        return {"action": self.action, "previous_state": f"0x{self.previous & 0xFFFFFFFF:08x}",
                "new_state": f"0x{self.new & 0xFFFFFFFF:08x}"}


def os_user() -> str:
    try:
        return getpass.getuser()[:24]
    except Exception:  # pragma: no cover - no user name available
        return "unknown"


def _connect(database: Path, busy_timeout_ms: int) -> sqlite3.Connection:
    if not database.is_file():
        raise OperatorRefused("the database does not exist")
    raw = sqlite3.connect(f"{database.resolve().as_uri()}?mode=rw", uri=True,
                          isolation_level=None)
    admission.apply_connection_settings(raw, busy_timeout_ms=busy_timeout_ms, full_sync=True)
    admission.verify_connection_settings(raw, busy_timeout_ms=busy_timeout_ms, full_sync=True)
    return raw


def _check_space(raw: sqlite3.Connection, database: Path, *, pages: int, limit: int,
                 audit_rows: int) -> None:
    page_count = int(raw.execute("PRAGMA page_count").fetchone()[0])
    ops = [rsv.Op("insert", "audit_logs", audit_rows)] if audit_rows else []
    b = rsv.bound(raw, pages=pages, ops=ops, overflow=0, full_sync=True,
                  page_count=page_count)
    used = admission.usage(database, page_count)
    available = min(limit + rsv.EMERGENCY_SPACE, used + admission.free_disk(database)) - used
    if b.reserve > available:
        raise OperatorRefused(f"not enough space: needs {b.reserve} bytes, {available} available")
    admission.set_page_ceiling(raw, page_count + pages)


def _audit_row(raw: sqlite3.Connection, *, action: str, operator: str, details: dict[str, Any]
               ) -> None:
    raw.execute(
        "INSERT INTO audit_logs(occurred_at, user_id, username_snapshot, action, target_type, "
        "target_id, outcome, request_id, client_ip, details) "
        "VALUES (?, NULL, ?, ?, 'storage', ?, 'success', NULL, NULL, ?)",
        (datetime.now(UTC).replace(tzinfo=None).isoformat(sep=" "), f"cli:{os_user()}",
         f"storage.{action.replace('-', '_')}", details.get("class") or "all",
         json.dumps({"operator": operator, **details}, sort_keys=True)))


def change(database: Path, *, action: str, class_name: str | None, operator: str,
           reason: str, confirm_reviewed: bool = False, busy_timeout_ms: int = 5000,
           limit: int = rsv.DEFAULT_LIMIT) -> OperatorResult:
    if action not in ACTIONS:
        raise OperatorRefused(f"unknown action {action!r}")
    operator, reason = (operator or "").strip(), (reason or "").strip()
    if not operator or not reason:
        raise OperatorRefused("--operator and --reason are required")
    if len(operator) > MAX_OPERATOR or len(reason) > MAX_REASON:
        raise OperatorRefused(f"--operator is limited to {MAX_OPERATOR} characters and "
                              f"--reason to {MAX_REASON}")
    if action in ("pending-clear", "unblock") and not confirm_reviewed:
        raise OperatorRefused("--confirm-reviewed is required")
    if action == "resolve-invalid":
        if class_name is not None:
            raise OperatorRefused("resolve-invalid applies to every class; omit --class")
        cls = None
    else:
        if class_name is None:
            raise OperatorRefused("--class is required")
        try:
            cls = st.write_class(class_name)
        except ValueError as exc:
            raise OperatorRefused(str(exc)) from None
    raw = _connect(database, busy_timeout_ms)
    try:
        raw.execute("BEGIN IMMEDIATE")
        try:
            previous = int(raw.execute("PRAGMA user_version").fetchone()[0])
            current = st.decode(previous)
            if action == "resolve-invalid":
                if current.valid:
                    raise OperatorRefused("the storage state is valid; nothing to resolve")
                new = st.all_blocked()
            else:
                assert cls is not None
                if not current.valid:
                    raise OperatorRefused("the storage state is invalid; run resolve-invalid "
                                          "first (it blocks every class)")
                if action == "pending-to-block":
                    if cls.code not in current.pending:
                        raise OperatorRefused(f"{cls.name} is not pending")
                    new = st.with_changes(current, add_blocked={cls.code},
                                          remove_pending={cls.code})
                elif action == "pending-clear":
                    if cls.code not in current.pending:
                        raise OperatorRefused(f"{cls.name} is not pending")
                    new = st.with_changes(current, remove_pending={cls.code})
                else:
                    if cls.code not in current.blocked:
                        raise OperatorRefused(f"{cls.name} is not blocked")
                    new = st.with_changes(current, remove_blocked={cls.code})
            try:
                _check_space(raw, database, pages=OPERATOR_PAGES, limit=limit, audit_rows=1)
            except ValueError as exc:  # no audit_logs table: nothing can be recorded
                raise OperatorRefused(f"the audit log is not available ({exc}); nothing "
                                      "changed") from None
            _audit_row(raw, action=action, operator=operator, details={
                "class": cls.name if cls else None,
                "previous_state": f"0x{previous & 0xFFFFFFFF:08x}",
                "new_state": f"0x{new & 0xFFFFFFFF:08x}",
                "previous_problem": current.problem,
                "reason": reason,
                "within_reserve_established": False,
            })
            raw.execute(f"PRAGMA user_version={new}")
            raw.execute("COMMIT")
            return OperatorResult(action, previous, new)
        except BaseException:
            if raw.in_transaction:
                raw.execute("ROLLBACK")
            raise
    except sqlite3.DatabaseError as exc:
        raise OperatorRefused(f"nothing changed: {type(exc).__name__}: {exc}") from exc
    finally:
        raw.close()


def header_change(database: Path, *, add_pending: AbstractSet[int] = frozenset(),
                  remove_pending: AbstractSet[int] = frozenset(),
                  busy_timeout_ms: int = 5000, create: bool = False) -> int:
    """A FULL-sync transaction that changes only the state bits (no page may be added,
    except page 1 of a database being created). Returns the new value."""
    if not database.is_file() and not create:
        raise OperatorRefused("the database does not exist")
    database.parent.mkdir(parents=True, exist_ok=True)
    raw = sqlite3.connect(database, isolation_level=None)
    try:
        admission.apply_connection_settings(raw, busy_timeout_ms=busy_timeout_ms,
                                            full_sync=True)
        admission.verify_connection_settings(raw, busy_timeout_ms=busy_timeout_ms,
                                             full_sync=True)
        raw.execute("BEGIN IMMEDIATE")
        try:
            pages = int(raw.execute("PRAGMA page_count").fetchone()[0])
            admission.set_page_ceiling(raw, max(pages, 1))
            current = st.decode(int(raw.execute("PRAGMA user_version").fetchone()[0]))
            if not current.valid:
                raise OperatorRefused("the storage state is invalid; run storage resolve-invalid")
            new = st.with_changes(current, add_pending=set(add_pending),
                                  remove_pending=set(remove_pending))
            raw.execute(f"PRAGMA user_version={new}")
            raw.execute("COMMIT")
            return new
        except BaseException:
            if raw.in_transaction:
                raw.execute("ROLLBACK")
            raise
    finally:
        raw.close()
