"""Alert generation (stage B6, policy version 1) and alert member queries.

Generation runs while a run is scored, in one pass over the rows as they are written
to the results file (nothing is read back):

* eligible: ``verdict == 'attack'`` and ``attack_score >= 0.95`` (suspicious and benign
  flows never alert);
* band: low [0.95, 0.99), medium [0.99, 0.999), high [0.999, 1];
* group key: (band, predicted_category, proto, service, state) - the values exactly as
  stored in the results file, so a group's members can be selected again from it;
* memory is bounded: at most ``TRACKED_GROUPS`` (100,000) distinct keys are tracked.
  A flow whose key is first seen after that is counted only in its band's
  untracked total and is represented by that band's overflow alert; so is a flow
  whose key has a value longer than 32 characters (alert rows stay bounded);
* ranking (deterministic): highest max score, then most members, then higher band,
  then the key fields in ascending order;
* at most 400 alerts: the top ``k`` groups are kept and every other eligible flow is
  represented by one overflow alert per band (at most 3), with
  ``k = 400 - j`` for the smallest ``j`` in 0..3 such that the bands needing an
  overflow alert number at most ``j``. So a run has 397-400 alerts when overflow
  occurs, and every eligible flow belongs to exactly one alert;
* ``high_volume``: a kept group in the high band with at least 50 members (never an
  overflow alert).

Members are read from the run's verified results file with ``INDEXED BY ix_score``,
newest-first by score, with keyset pagination (no OFFSET scans). Every member query's
plan and bytecode are checked: a plan using a temporary B-tree, or bytecode opening an
ephemeral table, a sorter or an automatic index, is refused.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from ..db.models import Alert
from ..db.models.alert import BANDS, KEY_MAX_CHARS
from ..storage.results_file import LIST_COLUMNS, QueryPlanRejected
from .alert_policy import PARAMS

MIN_SCORE = 0.95
BAND_LIMITS = {"low": (0.95, 0.99), "medium": (0.99, 0.999), "high": (0.999, None)}
BAND_ORDER = {"low": 0, "medium": 1, "high": 2}
MAX_ALERTS = 400
MAX_OVERFLOW = 3
HIGH_VOLUME_MEMBERS = 50
TRACKED_GROUPS = 100_000
assert PARAMS["max_alerts"] == MAX_ALERTS and PARAMS["tracked_groups"] == TRACKED_GROUPS
assert PARAMS["high_volume"]["min_members"] == HIGH_VOLUME_MEMBERS
assert [b[0] for b in PARAMS["bands"]] == list(BANDS)

# Positions in a results-file row (storage.results_file.COLUMNS order).
ROW_NUMBER, VERDICT, CATEGORY, SCORE, PROTO, SERVICE, STATE = 0, 2, 3, 5, 10, 11, 12

Key = tuple[str, str, str, str, str]  # band, category, proto, service, state


def band_of(score: float) -> str | None:
    if not score >= MIN_SCORE:  # also False for NaN
        return None
    if score < 0.99:
        return "low"
    if score < 0.999:
        return "medium"
    return "high"


@dataclass
class _Group:
    count: int
    max_score: float
    min_score: float
    top_row: int  # row with the highest score (lowest row number on a tie)


@dataclass
class _Overflow:
    count: int = 0
    max_score: float = -1.0
    min_score: float = 2.0
    top_row: int = 0

    def add(self, count: int, max_score: float, min_score: float, top_row: int) -> None:
        if count <= 0:
            return
        if max_score > self.max_score or (max_score == self.max_score and top_row < self.top_row):
            self.max_score, self.top_row = max_score, top_row
        self.min_score = min(self.min_score, min_score)
        self.count += count


@dataclass(frozen=True)
class PlannedAlert:
    rank: int
    band: str
    is_overflow: bool
    key: tuple[str, str, str, str] | None  # category, proto, service, state
    member_count: int
    max_score: float
    min_score: float
    top_row_number: int
    high_volume: bool


@dataclass
class AlertPlan:
    alerts: list[PlannedAlert]
    eligible: int
    groups: int
    untracked: int

    @property
    def overflow_count(self) -> int:
        return sum(1 for a in self.alerts if a.is_overflow)


@dataclass
class AlertGrouper:
    """Streaming, memory-bounded grouping of one run's eligible flows."""

    tracked_limit: int = TRACKED_GROUPS
    groups: dict[Key, _Group] = field(default_factory=dict)
    untracked: dict[str, _Overflow] = field(default_factory=lambda: {b: _Overflow() for b in BANDS})
    eligible: int = 0

    def add_row(self, row: Sequence[Any]) -> None:
        if row[VERDICT] != "attack":
            return
        score = float(row[SCORE])
        band = band_of(score)
        if band is None:
            return
        self.eligible += 1
        key = (band, row[CATEGORY], row[PROTO], row[SERVICE], row[STATE])
        row_number = int(row[ROW_NUMBER])
        group = self.groups.get(key)
        if group is None:
            if len(self.groups) >= self.tracked_limit or not _storable(key):
                self.untracked[band].add(1, score, score, row_number)
                return
            self.groups[key] = _Group(1, score, score, row_number)
            return
        group.count += 1
        if score > group.max_score or (score == group.max_score and row_number < group.top_row):
            group.max_score, group.top_row = score, row_number
        if score < group.min_score:
            group.min_score = score

    def add_rows(self, rows: Sequence[Sequence[Any]]) -> None:
        for row in rows:
            self.add_row(row)

    def plan(self) -> AlertPlan:
        ranked = sorted(self.groups.items(), key=_rank_key)
        untracked = sum(o.count for o in self.untracked.values())
        keep = len(ranked)
        if len(ranked) > MAX_ALERTS or untracked:
            for j in range(MAX_OVERFLOW + 1):
                k = min(MAX_ALERTS - j, len(ranked))
                bands = {key[0] for key, _g in ranked[k:]} | \
                    {b for b, o in self.untracked.items() if o.count}
                if len(bands) <= j:
                    keep = k
                    break
        alerts: list[PlannedAlert] = []
        for rank, (key, group) in enumerate(ranked[:keep], start=1):
            alerts.append(PlannedAlert(
                rank=rank, band=key[0], is_overflow=False, key=key[1:],
                member_count=group.count, max_score=group.max_score,
                min_score=group.min_score, top_row_number=group.top_row,
                high_volume=key[0] == "high" and group.count >= HIGH_VOLUME_MEMBERS))
        overflow = {b: _Overflow() for b in BANDS}
        for key, group in ranked[keep:]:
            overflow[key[0]].add(group.count, group.max_score, group.min_score, group.top_row)
        for band, extra in self.untracked.items():
            overflow[band].add(extra.count, extra.max_score, extra.min_score, extra.top_row)
        rank = len(alerts)
        for band in reversed(BANDS):  # high, medium, low
            o = overflow[band]
            if o.count:
                rank += 1
                alerts.append(PlannedAlert(
                    rank=rank, band=band, is_overflow=True, key=None, member_count=o.count,
                    max_score=o.max_score, min_score=o.min_score, top_row_number=o.top_row,
                    high_volume=False))
        assert len(alerts) <= MAX_ALERTS
        assert sum(a.member_count for a in alerts) == self.eligible
        return AlertPlan(alerts, self.eligible, len(self.groups), untracked)


def _storable(key: Key) -> bool:
    """Key values longer than 32 characters are not grouped (bounded alert rows: the
    T3 page gate). CSV values are 1-32 characters already; this applies to a model
    category name longer than 32 characters. Such flows go to the band's overflow."""
    return all(len(value) <= KEY_MAX_CHARS for value in key[1:])


def _rank_key(item: tuple[Key, _Group]) -> tuple[Any, ...]:
    key, group = item
    return (-group.max_score, -group.count, -BAND_ORDER[key[0]], key[1], key[2], key[3], key[4])


def alert_rows(plan: AlertPlan, *, run_id: str, policy_id: int, at: datetime) -> list[Alert]:
    rows = []
    for a in plan.alerts:
        category, proto, service, state = a.key if a.key else (None, None, None, None)
        rows.append(Alert(
            run_id=run_id, policy_id=policy_id, band=a.band, is_overflow=int(a.is_overflow),
            verdict="attack", predicted_category=category, proto=proto, service=service,
            state=state, rank=a.rank, member_count=a.member_count, max_score=a.max_score,
            min_score=a.min_score, top_row_number=a.top_row_number,
            high_volume=int(a.high_volume), status="new", disposition=None, assignee_id=None,
            row_version=1, event_count=0, created_at=at, updated_at=at))
    return rows


# --- member queries --------------------------------------------------------------------

FORBIDDEN_OPCODES = frozenset({"OpenEphemeral", "SorterOpen", "OpenAutoindex"})
MAX_MEMBER_PAGE = 100


def checked_strict(connection: sqlite3.Connection, sql: str,
                   params: Sequence[Any]) -> sqlite3.Cursor:
    """Run ``sql`` only if neither its plan nor its bytecode builds a temporary table,
    sorter or automatic index."""
    plan = connection.execute("EXPLAIN QUERY PLAN " + sql, params).fetchall()
    if any("TEMP B-TREE" in str(row[-1]).upper() for row in plan):
        raise QueryPlanRejected()
    opcodes = {row[1] for row in connection.execute("EXPLAIN " + sql, params)}
    if opcodes & FORBIDDEN_OPCODES:
        raise QueryPlanRejected()
    return connection.execute(sql, params)


def _score_range(band: str) -> tuple[str, list[Any]]:
    low, high = BAND_LIMITS[band]
    if high is None:
        return "attack_score >= ?", [low]
    return "attack_score >= ? AND attack_score < ?", [low, high]


def kept_keys(alerts: Sequence[Alert], band: str) -> str:
    """JSON list of a band's kept keys, each joined by U+001F (not allowed in values)."""
    return json.dumps(sorted("\x1f".join((a.predicted_category or "", a.proto or "",
                                          a.service or "", a.state or ""))
                             for a in alerts if not a.is_overflow and a.band == band))


def member_query(alert: Alert, *, run_alerts: Sequence[Alert], after: tuple[float, int] | None,
                 limit: int) -> tuple[str, list[Any]]:
    cols = ", ".join(LIST_COLUMNS)
    where, params = _score_range(alert.band)
    clauses = [where, "verdict = 'attack'"]
    if alert.is_overflow:
        clauses.append("NOT EXISTS (SELECT 1 FROM json_each(?) WHERE value = "
                       "(predicted_category || char(31) || proto || char(31) || service "
                       "|| char(31) || state))")
        params.append(kept_keys(run_alerts, alert.band))
    else:
        clauses.append("predicted_category = ? AND proto = ? AND service = ? AND state = ?")
        params += [alert.predicted_category, alert.proto, alert.service, alert.state]
    if after is not None:
        # A row-value comparison: one range on ix_score (attack_score, row_number). The
        # OR form makes SQLite use a MULTI-INDEX OR plan with a temporary B-tree sort.
        clauses.append("(attack_score, row_number) < (?, ?)")
        params += [after[0], after[1]]
    sql = (f"SELECT {cols} FROM records INDEXED BY ix_score WHERE {' AND '.join(clauses)} "
           "ORDER BY attack_score DESC, row_number DESC LIMIT ?")
    return sql, [*params, int(limit)]


def list_members(connection: sqlite3.Connection, alert: Alert, *, run_alerts: Sequence[Alert],
                 after: tuple[float, int] | None, limit: int) -> list[dict[str, Any]]:
    if not 1 <= limit <= MAX_MEMBER_PAGE:
        raise ValueError("limit out of range")
    sql, params = member_query(alert, run_alerts=run_alerts, after=after, limit=limit)
    rows = checked_strict(connection, sql, params).fetchall()
    out = []
    for row in rows:
        record = dict(zip(LIST_COLUMNS, row, strict=True))
        record["is_anomalous"] = bool(record["is_anomalous"])
        record["notes"] = json.loads(record["notes"]) if record["notes"] else None
        out.append(record)
    return out
