"""Storage reserves for admitted main-database writes (stage B6, decisions D5, D12, D15).

Every admitted write declares its operations (``Op``). Its worst-case cost is bounded
from SQLite 3.45.1's B-tree code (frames written to the WAL) and checked before the
transaction writes anything. The bound is an engineering bound derived from the
source and assumption A1 below; it is not a hard physical cap on the disk, and the
measured use is checked after every commit (D16).

Frame bound (one WAL frame per page written; a page is written once per commit, so
this bounds page writes)::

    F = N + 2*O + S*d + 2 + P

* ``N``: net new pages allowed (D15; also the ``max_page_count`` margin);
* ``O``: overflow pages of the cells the transaction replaces or deletes, taken from
  the stored rows inside the transaction (``record_payload`` / ``overflow_pages``);
* ``S``: operation units (below) and ``d = 1 + floor(log2(P0 + N))``, the B-tree depth
  bound for a database of ``P0 + N`` pages (assumption A1: every interior page holds
  at least two children);
* ``2``: page 1 (header and the free-list head) and at most one existing free-list
  trunk page (the free-list lemma ``1 + O``, D12: a commit touches at most the first
  trunk, plus one leaf or trunk per page taken or freed, and those are counted in N, O
  or S already);
* ``P``: 16 padding frames for FULL-sync commits (pager.c MAX_SECTOR_SIZE / WAL
  padding when POWERSAFE_OVERWRITE is absent; always included for FULL sync).

Operation units per row, from btree.c (``balance`` 8948-9071 touches at most 5 pages
per level for an insert; ``sqlite3BtreeDelete`` 9656 runs two rebalancing passes):

* insert: 5 per B-tree (the table and each index);
* update: the table 5, each index 10 (delete) + 5 (insert) - a conservative bound
  that also covers SQLite rewriting every index when a foreign key refers to the
  table itself (fkey.c 1143-1183: refresh_tokens.replaced_by_id);
* delete: the table 5, each index 10.

The B-tree count of each table is read from the live schema inside the transaction,
so a new index automatically raises the bound.

Reserve in bytes (main file growth + WAL growth + WAL-index growth)::

    R = N*4096 + F*4120 + 32 + ceil(F/4062)*32768

4120 = 24-byte frame header + 4096-byte page; 32 = WAL header; the WAL-index grows in
32 KiB blocks of 4062 frames (wal.c 1707-1725).
"""

from __future__ import annotations

import math
import sqlite3
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

PAGE = 4096
FRAME = PAGE + 24
WAL_HEADER = 32
SHM_BLOCK = 32_768
FRAMES_PER_SHM_BLOCK = 4062
FULL_SYNC_PADDING = 16
MIB = 1024 * 1024
GIB = 1024 * MIB

SECURITY_RESERVE = 64 * MIB  # R_sec: kept free for security writes (login, refresh...)
EMERGENCY_SPACE = 4 * MIB  # E: operator commands may use this beyond the limit
DEFAULT_LIMIT = 2 * GIB  # L: operational limit on the main database (+WAL, -shm)
MAX_LIMIT = 16 * GIB

# Table B-tree page (intkey leaf) and index page payload limits, usable size 4096
# (btree.c 3378-3381, btreePayloadToLocal 1165-1177).
USABLE = PAGE
TABLE_MAX_LOCAL = USABLE - 35
TABLE_MIN_LOCAL = (USABLE - 12) * 32 // 255 - 23
INDEX_MAX_LOCAL = (USABLE - 12) * 64 // 255 - 23


@dataclass(frozen=True)
class Op:
    kind: str  # insert | update | delete
    table: str
    count: int = 1

    def __post_init__(self) -> None:
        if self.kind not in ("insert", "update", "delete") or self.count < 0:
            raise ValueError(f"bad operation {self}")


def btree_count(raw: sqlite3.Connection, table: str) -> int:
    """The table's own B-tree plus every index on it (including UNIQUE autoindexes)."""
    row = raw.execute(
        "SELECT count(*) FROM sqlite_schema WHERE tbl_name = ? AND type IN ('table', 'index') "
        "AND rootpage > 0", (table,)).fetchone()
    count = int(row[0])
    if count < 1:
        raise ValueError(f"table {table!r} does not exist")
    return count


def op_units(op: Op, btrees: int) -> int:
    indexes = btrees - 1
    if op.kind == "insert":
        per_row = 5 * btrees
    elif op.kind == "update":
        per_row = 5 + 15 * indexes
    else:
        per_row = 5 + 10 * indexes
    return per_row * op.count


def operation_units(raw: sqlite3.Connection, ops: Iterable[Op]) -> int:
    cache: dict[str, int] = {}
    total = 0
    for op in ops:
        if op.table not in cache:
            cache[op.table] = btree_count(raw, op.table)
        total += op_units(op, cache[op.table])
    return total


def depth(pages: int) -> int:
    return 1 + int(math.floor(math.log2(max(pages, 1))))


def frames(*, pages: int, overflow: int, units: int, d: int, full_sync: bool) -> int:
    return pages + 2 * overflow + units * d + 2 + (FULL_SYNC_PADDING if full_sync else 0)


def reserve_bytes(pages: int, frame_count: int) -> int:
    return (pages * PAGE + frame_count * FRAME + WAL_HEADER
            + math.ceil(frame_count / FRAMES_PER_SHM_BLOCK) * SHM_BLOCK)


FOLLOW_UP_BLOCK = reserve_bytes(0, frames(pages=0, overflow=0, units=0, d=1, full_sync=True))
FOLLOW_UP_CLEAR = reserve_bytes(0, frames(pages=0, overflow=0, units=0, d=1, full_sync=False))
assert (FOLLOW_UP_BLOCK, FOLLOW_UP_CLEAR) == (106_960, 41_040)


# --- record payload and overflow pages (exact record format) ---------------------------


def _varint_len(value: int) -> int:
    length = 1
    while value >= 0x80 and length < 9:
        value >>= 7
        length += 1
    return length


def _serial(value: Any) -> tuple[int, int]:
    """(serial type, body bytes) as SQLite stores ``value`` (file format 4)."""
    if value is None:
        return 0, 0
    if isinstance(value, bool):
        value = int(value)
    if isinstance(value, int):
        if value in (0, 1):
            return 8 + value, 0
        for serial, size, limit in ((1, 1, 1 << 7), (2, 2, 1 << 15), (3, 3, 1 << 23),
                                    (4, 4, 1 << 31), (5, 6, 1 << 47)):
            if -limit <= value < limit:
                return serial, size
        return 6, 8
    if isinstance(value, float):
        return 7, 8  # stored as REAL (may be stored as an integer: never larger)
    if isinstance(value, bytes | bytearray | memoryview):
        n = len(bytes(value))
        return 12 + 2 * n, n
    n = len(str(value).encode("utf-8"))
    return 13 + 2 * n, n


def record_payload(values: Sequence[Any]) -> int:
    """Bytes of SQLite's record for ``values`` (header + body)."""
    serials = [_serial(v) for v in values]
    header_body = sum(_varint_len(s) for s, _ in serials)
    header = header_body + 1
    while header_body + _varint_len(header) != header:
        header = header_body + _varint_len(header)
    return header + sum(size for _, size in serials)


def overflow_pages(payload: int, *, index: bool = False) -> int:
    max_local = INDEX_MAX_LOCAL if index else TABLE_MAX_LOCAL
    min_local = TABLE_MIN_LOCAL
    if payload <= max_local:
        return 0
    surplus = min_local + (payload - min_local) % (USABLE - 4)
    local = surplus if surplus <= max_local else min_local
    return math.ceil((payload - local) / (USABLE - 4))


def stored_row_overflow(raw: sqlite3.Connection, table: str, where: str,
                        params: Sequence[Any]) -> int:
    """Overflow pages of the stored rows that match (read inside the transaction)."""
    total = 0
    for row in raw.execute(f"SELECT * FROM {table} WHERE {where}", tuple(params)):
        total += overflow_pages(record_payload(row))
    return total


# --- one class's bound ------------------------------------------------------------------


@dataclass(frozen=True)
class Bound:
    pages: int
    overflow: int
    units: int
    d: int
    full_sync: bool

    @property
    def frames(self) -> int:
        return frames(pages=self.pages, overflow=self.overflow, units=self.units, d=self.d,
                      full_sync=self.full_sync)

    @property
    def reserve(self) -> int:
        return reserve_bytes(self.pages, self.frames)

    def describe(self) -> dict[str, int | bool]:
        return {"N": self.pages, "O": self.overflow, "S": self.units, "d": self.d,
                "P": FULL_SYNC_PADDING if self.full_sync else 0, "F": self.frames,
                "R": self.reserve}


def bound(raw: sqlite3.Connection, *, pages: int, ops: Iterable[Op], overflow: int,
          full_sync: bool, page_count: int) -> Bound:
    return Bound(pages, overflow, operation_units(raw, ops), depth(page_count + pages),
                 full_sync)
