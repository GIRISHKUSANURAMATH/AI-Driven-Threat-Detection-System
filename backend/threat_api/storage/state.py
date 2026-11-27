"""Persistent storage state kept in the main database header (``PRAGMA user_version``).

Stage B6 (decision D16). ``user_version`` is a 32-bit signed integer in the database
header (offset 60). Layout 1:

* ``0``: a fresh database, no state (every database created before B6 reads 0);
* bits 0-13: blocked classes, bit ``code - 1``;
* bits 14-27: pending-verification classes, bit ``14 + code - 1``;
* bits 28-30: layout version, which must be 1; bit 31 (the sign bit) must be 0.

A pending bit is written in the same SQLite transaction as the write it covers and
is cleared only after the write's storage use was measured and found within its
reserve (or converted into a block if it was not). A class that is pending or
blocked is refused. Any value that is not a valid layout-1 value (another layout,
negative, unknown bits) blocks every class: ``StorageState.valid`` is False.

Alembic records the schema revision in its own table (``alembic_version``) and never
reads or writes ``user_version``; neither does SQLAlchemy. ``VACUUM`` keeps it
(vacuum.c 342-348). A restored backup brings back the state that the backup had.
"""

from __future__ import annotations

from collections.abc import Set as AbstractSet
from dataclasses import dataclass

LAYOUT = 1
LAYOUT_SHIFT = 28
PENDING_SHIFT = 14
MAX_CLASSES = 14


@dataclass(frozen=True)
class WriteClass:
    code: int
    name: str
    security: bool  # admitted from the security reserve (see storage.reserve)
    full_sync: bool
    pages: int  # N: net new pages allowed (D15) and the max_page_count margin
    description: str
    global_scope: bool = False  # pending or blocked refuses every class


# Durability (B6-FS). FULL: the commit is synced to disk before it is reported, for
# every class that writes an audit entry, a security decision (sessions, revocation,
# lockout, passwords, accounts) or a run's final outcome. NORMAL only for T2 (a run
# marked running: if a power cut loses it, the run is still pending and start-up
# recovery handles it; it writes no audit entry). The pending-clear follow-up is
# NORMAL too (losing it re-blocks the class: safe); the block follow-up, operator
# commands and migration state changes are FULL. FULL is what SQLite asks of the OS;
# it is not a guarantee of power-loss durability (see docs/SECURITY_AND_LIMITATIONS.md).
CLASSES: tuple[WriteClass, ...] = (
    WriteClass(1, "T1", False, True, 64, "upload registration (pending run)"),
    WriteClass(2, "T2", False, False, 64, "run start (running)"),
    WriteClass(3, "T3", False, True, 64, "results and alerts (completed run)"),
    WriteClass(4, "failed_run", False, True, 64, "failed-run record"),
    WriteClass(5, "T3_interrupted", False, True, 64, "interrupted run marked failed at start-up"),
    WriteClass(6, "workflow", False, True, 8, "alert workflow action"),
    WriteClass(7, "login_success", True, True, 16, "successful login"),
    WriteClass(8, "login_failure", True, True, 8, "failed login and lockout counters"),
    WriteClass(9, "audit_only", True, True, 8, "an audit entry and nothing else"),
    WriteClass(10, "refresh", True, True, 8, "refresh-token rotation or refusal"),
    WriteClass(11, "logout", True, True, 8, "logout (session revocation)"),
    WriteClass(12, "password_change", True, True, 16, "password change"),
    WriteClass(13, "create_admin", False, True, 8, "account creation (create-admin)"),
    WriteClass(14, "migration", False, True, 0, "schema migration", global_scope=True),
)
BY_NAME = {c.name: c for c in CLASSES}
BY_CODE = {c.code: c for c in CLASSES}
assert len(CLASSES) == MAX_CLASSES and set(BY_CODE) == set(range(1, MAX_CLASSES + 1))

_KNOWN_MASK = ((1 << MAX_CLASSES) - 1) | (((1 << MAX_CLASSES) - 1) << PENDING_SHIFT)


def write_class(name: str) -> WriteClass:
    try:
        return BY_NAME[name]
    except KeyError:
        raise ValueError(f"unknown write class {name!r}") from None


@dataclass(frozen=True)
class StorageState:
    raw: int
    valid: bool
    blocked: frozenset[int]
    pending: frozenset[int]
    problem: str | None = None

    @property
    def fresh(self) -> bool:
        return self.raw == 0

    def global_refusal(self) -> str | None:
        if not self.valid:
            return "storage_state_invalid"
        for code in self.pending | self.blocked:
            if BY_CODE[code].global_scope:
                return "migration_pending" if code in self.pending else "migration_blocked"
        return None

    def refusal(self, cls: WriteClass) -> str | None:
        """Why ``cls`` may not write now, or None."""
        reason = self.global_refusal()
        if reason:
            return reason
        if cls.code in self.pending:
            return "pending_verification"
        if cls.code in self.blocked:
            return "blocked"
        return None

    def names(self, codes: frozenset[int]) -> list[str]:
        return [BY_CODE[c].name for c in sorted(codes)]

    def describe(self) -> dict[str, object]:
        return {
            "user_version": f"0x{self.raw & 0xFFFFFFFF:08x}",
            "valid": self.valid,
            "fresh": self.fresh,
            "problem": self.problem,
            "blocked": self.names(self.blocked) if self.valid else [],
            "pending": self.names(self.pending) if self.valid else [],
        }


def decode(value: int) -> StorageState:
    if value == 0:
        return StorageState(0, True, frozenset(), frozenset())
    if value < 0 or value > 0x7FFFFFFF:
        return StorageState(value, False, frozenset(), frozenset(), "negative or out of range")
    layout = value >> LAYOUT_SHIFT
    if layout != LAYOUT:
        return StorageState(value, False, frozenset(), frozenset(), f"unknown layout {layout}")
    if value & ~(_KNOWN_MASK | (LAYOUT << LAYOUT_SHIFT)):
        return StorageState(value, False, frozenset(), frozenset(), "unknown bits set")
    blocked = frozenset(i + 1 for i in range(MAX_CLASSES) if value >> i & 1)
    pending = frozenset(i + 1 for i in range(MAX_CLASSES) if value >> (PENDING_SHIFT + i) & 1)
    return StorageState(value, True, blocked, pending)


def encode(blocked: AbstractSet[int], pending: AbstractSet[int]) -> int:
    for code in (*blocked, *pending):
        if code not in BY_CODE:
            raise ValueError(f"unknown class code {code}")
    value = LAYOUT << LAYOUT_SHIFT
    for code in blocked:
        value |= 1 << (code - 1)
    for code in pending:
        value |= 1 << (PENDING_SHIFT + code - 1)
    return value


def with_changes(state: StorageState, *, add_blocked: AbstractSet[int] = frozenset(),
                 remove_blocked: AbstractSet[int] = frozenset(),
                 add_pending: AbstractSet[int] = frozenset(),
                 remove_pending: AbstractSet[int] = frozenset()) -> int:
    """The new raw value; built from the stored bits, so other classes keep theirs."""
    if not state.valid:
        raise ValueError("cannot change an invalid storage state")
    return encode((state.blocked | add_blocked) - remove_blocked,
                  (state.pending | add_pending) - remove_pending)


def all_blocked() -> int:
    return encode({c.code for c in CLASSES}, set())
