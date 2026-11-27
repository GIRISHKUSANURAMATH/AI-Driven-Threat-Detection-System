"""Per-run results files: writing, the publication gate, publication and serving.

Layout: ``<database folder>/runs/run-<uuid>.building`` while being written, renamed
to ``run-<uuid>.db`` when published. Schema version 1:

* ``meta(key, value)``: schema_version, run_id, model_version, feature_order (the
  exact 42 feature names, JSON), feature_count, row_count, created_at;
* ``records``: keyed by ``row_number``; features stored as a compact JSON array in
  the stored ``feature_order`` (reads always use the stored order);
* indexes ``ix_score`` and ``ix_anomaly``, one per sort order that needs one.

Guarantees (see the B5 design):

* page count <= ``N_MAX`` (248 MiB, including the schema pages) and <= 4,096 new
  pages per batch, enforced by SQLite's ``max_page_count`` and read back each time;
* no journal, WAL, SHM or temporary file (``journal_mode=OFF``, ``temp_store=2``,
  read back); a failed build is never rolled back, retried or reused - it is deleted;
* only a ``VerifiedBuild`` from ``verify_build`` (integrity check, content checks
  against the in-memory digest, flush, hash) can be published, once;
* serving checks the run's reference, size and SHA-256 before SQLite opens the file,
  and every query plan is checked: a plan that would sort in a temporary B-tree is
  refused.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
from collections import OrderedDict
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.errors import AppError
from . import fileops
from .sqlite_caps import CapabilityError, apply_settings, page_count, set_max_page_count

PAGE_SIZE = 4096
N_MAX = 63_488  # 248 MiB, schema pages included
BATCH_PAGES = 4_096  # 16 MiB per batch
INIT_PAGES = 64
INSERT_BATCH = 2_500
SCHEMA_VERSION = "1"
READ_SLOTS = 8
EXPORT_SLOTS = 2
SLOT_WAIT_SECONDS = 5.0
VERIFIED_CACHE = 64
RUN_FILE = re.compile(r"run-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.db")

COLUMNS = (
    "row_number", "flow_id", "verdict", "predicted_category", "category_reliability",
    "attack_score", "category_confidence", "anomaly_percentile", "is_anomalous", "notes",
    "proto", "service", "state", "dur", "spkts", "dpkts", "sbytes", "dbytes",
    "ground_truth_category", "ground_truth_label", "features",
)  # fmt: skip
LIST_COLUMNS = COLUMNS[:-1]  # features are never part of a list page

_SCHEMA = (
    "CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID",
    """CREATE TABLE records(
        row_number INTEGER PRIMARY KEY, flow_id TEXT,
        verdict TEXT NOT NULL CHECK (verdict IN ('attack','suspicious','benign')),
        predicted_category TEXT NOT NULL, category_reliability TEXT NOT NULL,
        attack_score REAL NOT NULL, category_confidence REAL NOT NULL,
        anomaly_percentile REAL NOT NULL, is_anomalous INTEGER NOT NULL, notes TEXT,
        proto TEXT NOT NULL, service TEXT NOT NULL, state TEXT NOT NULL, dur REAL NOT NULL,
        spkts INTEGER NOT NULL, dpkts INTEGER NOT NULL, sbytes INTEGER NOT NULL,
        dbytes INTEGER NOT NULL, ground_truth_category TEXT, ground_truth_label INTEGER,
        features TEXT)""",
    "CREATE INDEX ix_score ON records(attack_score, row_number)",
    "CREATE INDEX ix_anomaly ON records(anomaly_percentile, row_number)",
)
WRITER_SETTINGS: dict[str, Any] = {
    "page_size": PAGE_SIZE, "journal_mode": "OFF", "temp_store": 2, "cache_size": -16384,
    "mmap_size": 0, "locking_mode": "EXCLUSIVE", "synchronous": 0,
    "ignore_check_constraints": 0,
}  # fmt: skip
READER_SETTINGS: dict[str, Any] = {
    "temp_store": 2, "query_only": 1, "cache_size": -4096, "mmap_size": 0,
}


class ResultsFileUnavailable(AppError):
    """SQLite could not open the file at all (SQLITE_CANTOPEN): an access or sharing
    problem, not a property of the file's content."""

    def __init__(self, detail: str = "") -> None:
        super().__init__(500, "results_file_unavailable",
                         "The results file could not be opened and was not used.")
        self.detail = detail


def _open_for_reading(path: Path) -> sqlite3.Connection:
    try:
        return readonly_connection(path)
    except sqlite3.OperationalError as exc:
        if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_CANTOPEN:
            raise ResultsFileUnavailable(str(exc)) from exc
        raise


class ResultsIntegrityFailed(AppError):
    def __init__(self, detail: str = "") -> None:
        super().__init__(500, "results_integrity_failed",
                         "The results did not pass verification and were not kept.")
        self.detail = detail


class RunDataIntegrityError(AppError):
    def __init__(self) -> None:
        super().__init__(500, "run_data_integrity_error",
                         "This run's stored results failed verification and are not served.")


class RunDataMissing(AppError):
    def __init__(self) -> None:
        super().__init__(500, "run_data_missing", "This run's stored results are missing.")


class QueryPlanRejected(AppError):
    def __init__(self) -> None:
        super().__init__(500, "query_plan_rejected", "The query could not be run safely.")


class ServerBusy(AppError):
    def __init__(self) -> None:
        super().__init__(503, "server_busy", "The server is busy. Try again shortly.",
                         headers={"Retry-After": "5"})


def building_path(runs_dir: Path, run_id: str) -> Path:
    return runs_dir / f"run-{run_id}.building"


def final_name(run_id: str) -> str:
    return f"run-{run_id}.db"


def readonly_connection(path: Path) -> sqlite3.Connection:
    uri = path.resolve().as_uri() + "?mode=ro&immutable=1"
    connection = sqlite3.connect(uri, uri=True, check_same_thread=False)
    try:
        apply_settings(connection, READER_SETTINGS)
    except BaseException:
        connection.close()
        raise
    return connection


def _line(row: Sequence[Any]) -> bytes:
    return json.dumps(list(row), separators=(",", ":"), allow_nan=False).encode() + b"\n"


# --- writing ---------------------------------------------------------------------------


class ResultsWriter:
    """Writes one run's records into a new ``.building`` file. Never rolls back."""

    def __init__(self, path: Path, *, run_id: str, model_version: str,
                 feature_order: Sequence[str], row_count: int, created_at: str) -> None:
        self.path = path
        self.digest = hashlib.sha256()
        fileops.create_empty(path)
        self._connection = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        apply_settings(self._connection, WRITER_SETTINGS)
        self.meta = {
            "schema_version": SCHEMA_VERSION, "run_id": run_id, "model_version": model_version,
            "feature_order": json.dumps(list(feature_order)),
            "feature_count": str(len(feature_order)), "row_count": str(row_count),
            "created_at": created_at,
        }  # fmt: skip

    @property
    def pages(self) -> int:
        return page_count(self._connection)

    def initialize(self) -> None:
        set_max_page_count(self._connection, INIT_PAGES)
        self._connection.execute("BEGIN")
        for statement in _SCHEMA:
            self._connection.execute(statement)
        self._connection.executemany("INSERT INTO meta VALUES (?, ?)", sorted(self.meta.items()))
        self._connection.execute("COMMIT")

    def batch_limit(self) -> int:
        return min(N_MAX, self.pages + BATCH_PAGES)

    def write(self, rows: Sequence[Sequence[Any]], limit: int) -> None:
        set_max_page_count(self._connection, limit)
        placeholders = ",".join("?" * len(COLUMNS))
        self._connection.execute("BEGIN")
        self._connection.executemany(f"INSERT INTO records VALUES ({placeholders})", rows)
        self._connection.execute("COMMIT")
        for row in rows:
            self.digest.update(_line(row))

    def close(self) -> None:
        # With journal_mode=OFF a still-open transaction cannot be rolled back
        # meaningfully; a failed file is deleted right after this, never reused.
        try:
            self._connection.close()
        except sqlite3.Error:
            pass


def side_files(path: Path) -> list[str]:
    """Anything next to ``path`` sharing its name (journal, WAL, SHM, temporary)."""
    return sorted(p.name for p in path.parent.glob(path.name + "*") if p.name != path.name)


# --- the publication gate -------------------------------------------------------------------

_TOKEN = object()


@dataclass
class Expected:
    run_id: str
    model_version: str
    feature_order: list[str]
    row_numbers: list[int]
    digest: str
    verdicts: dict[str, int]


@dataclass
class VerifiedBuild:
    """Proof that a file passed the gate. Only ``verify_build`` can create one."""

    _token: object
    guard: fileops.Guard
    run_id: str
    sha256: str
    size: int
    content_sha256: str
    _used: bool = field(default=False)

    def __post_init__(self) -> None:
        if self._token is not _TOKEN:
            raise TypeError("a VerifiedBuild can only come from verify_build")

    def use(self, run_id: str) -> None:
        if self._used or run_id != self.run_id:
            raise ResultsIntegrityFailed("verification token reused or for another run")
        self._used = True


def verify_build(path: Path, expected: Expected) -> VerifiedBuild:
    """Check the finished file, then hold it for publication.

    Two handles, one after the other. The checks run under a handle that may write but
    not delete: on Windows a handle with delete access forces every later opener to
    share deletion, which SQLite never does, so SQLite could not open the file. After
    the checks that handle is closed and the file is opened again with delete access
    (needed for the rename); identity, size and SHA-256 must then be unchanged, so a
    change between the two handles is refused.
    """
    guard = fileops.Guard(path, write=True, share_read_only=True)
    try:
        guard.check_plain_file()
        guard.flush()
        connection = _open_for_reading(path)
        try:
            pages = page_count(connection)
            if connection.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise ResultsIntegrityFailed("integrity_check failed")
            meta = dict(connection.execute("SELECT key, value FROM meta"))
            wanted = {
                "schema_version": SCHEMA_VERSION, "run_id": expected.run_id,
                "model_version": expected.model_version,
                "feature_count": str(len(expected.feature_order)),
                "row_count": str(len(expected.row_numbers)),
            }  # fmt: skip
            if any(meta.get(k) != v for k, v in wanted.items()) or \
                    json.loads(meta.get("feature_order", "null")) != expected.feature_order:
                raise ResultsIntegrityFailed("metadata does not match")
            digest = hashlib.sha256()
            verdicts: dict[str, int] = {}
            numbers = iter(expected.row_numbers)
            features_at = COLUMNS.index("features")
            width = len(expected.feature_order)
            for row in connection.execute(
                f"SELECT {', '.join(COLUMNS)} FROM records NOT INDEXED ORDER BY row_number"
            ):
                if row[0] != next(numbers, None):
                    raise ResultsIntegrityFailed("row numbers do not match")
                if row[features_at] is not None and len(json.loads(row[features_at])) != width:
                    raise ResultsIntegrityFailed("stored features have the wrong length")
                verdicts[row[2]] = verdicts.get(row[2], 0) + 1
                digest.update(_line(row))
            if next(numbers, None) is not None:
                raise ResultsIntegrityFailed("rows are missing")
            if digest.hexdigest() != expected.digest or verdicts != {
                k: v for k, v in expected.verdicts.items() if v
            }:
                raise ResultsIntegrityFailed("content does not match what was scored")
        except sqlite3.DatabaseError as exc:  # a malformed file is a failed check, not a crash
            raise ResultsIntegrityFailed(f"the file could not be read: {exc}") from exc
        finally:
            connection.close()
        size = guard.size()
        if size != pages * PAGE_SIZE:
            raise ResultsIntegrityFailed("file length does not match its page count")
        identity, sha = guard.identity(), guard.sha256()
        guard.close()
        guard = fileops.Guard(path, write=True, delete=True, share_read_only=True)
        if guard.identity() != identity or guard.size() != size or guard.sha256() != sha:
            raise ResultsIntegrityFailed("the file changed after it was checked")
        return VerifiedBuild(_TOKEN, guard, expected.run_id, sha, size, expected.digest)
    except sqlite3.DatabaseError as exc:  # e.g. a damaged header when opening
        guard.close()
        raise ResultsIntegrityFailed(f"the file could not be read: {exc}") from exc
    except BaseException:
        guard.close()
        raise


def publish(verified: VerifiedBuild, final_path: Path) -> None:
    """Rename the verified file to its final name (never replacing anything), flush,
    and verify it again. Raises FileExistsError on a name conflict."""
    verified.use(verified.run_id)
    guard = verified.guard
    guard.rename_noreplace(final_path)
    guard.flush()
    if fileops.IS_WINDOWS:  # pragma: no cover
        if not guard.final_path().lower().endswith(final_path.name.lower()):
            raise ResultsIntegrityFailed("the published name does not match")
    if fileops.identity_of(final_path) != guard.identity():
        raise ResultsIntegrityFailed("the published name refers to a different file")
    if guard.links() != 1 or guard.size() != verified.size or guard.sha256() != verified.sha256:
        raise ResultsIntegrityFailed("the published file changed")


# --- serving -------------------------------------------------------------------------------


@dataclass
class Opened:
    connection: sqlite3.Connection
    feature_order: list[str]


class ResultsCatalog:
    """Verified, concurrency-limited access to completed runs' results files."""

    def __init__(self, runs_dir: Path) -> None:
        self.runs_dir = runs_dir
        self.reads = threading.BoundedSemaphore(READ_SLOTS)
        self.exports = threading.BoundedSemaphore(EXPORT_SLOTS)
        self._guards: OrderedDict[str, fileops.Guard] = OrderedDict()
        self._lock = threading.Lock()

    def adopt(self, run_id: str, guard: fileops.Guard) -> None:
        """Make sure a published file's publication guard is released (process_run closes
        it right after the rename, before T3). That guard has delete access, under which
        SQLite cannot open the file on Windows, and under which a read-only guard cannot
        be opened either. The first read verifies size and SHA-256 under the serving
        guard, which (Windows) then stays open and blocks writes, renames and deletion."""
        guard.close()

    def _remember(self, run_id: str, guard: fileops.Guard) -> None:  # pragma: no cover
        old = self._guards.pop(run_id, None)
        if old is not None and old is not guard:
            old.close()
        self._guards[run_id] = guard
        while len(self._guards) > VERIFIED_CACHE:
            _, evicted = self._guards.popitem(last=False)
            evicted.close()

    def forget(self) -> None:
        with self._lock:
            for guard in self._guards.values():
                guard.close()
            self._guards.clear()

    def _verify(self, run: Any) -> Path:
        name = final_name(run.id)
        if run.status != "completed" or run.results_file != name or not run.results_sha256:
            raise RunDataIntegrityError()
        path = self.runs_dir / name
        try:
            st = path.lstat()
        except FileNotFoundError:
            raise RunDataMissing() from None
        import stat as _stat

        if not _stat.S_ISREG(st.st_mode) or path.parent != self.runs_dir:
            raise RunDataIntegrityError()
        with self._lock:
            cached = self._guards.get(run.id) if fileops.IS_WINDOWS else None
            if cached is not None:  # pragma: no cover - Windows: locked since verification
                self._guards.move_to_end(run.id)
                return path
        try:
            guard = fileops.Guard(path, share_read_only=True)
        except FileNotFoundError:
            raise RunDataMissing() from None
        except OSError as exc:  # e.g. a sharing violation: not evidence of bad content
            raise ResultsFileUnavailable(f"{type(exc).__name__}: {exc}") from None
        try:
            if guard.size() != run.results_bytes or guard.sha256() != run.results_sha256:
                raise RunDataIntegrityError()
        except BaseException:
            guard.close()
            raise
        if fileops.IS_WINDOWS:  # pragma: no cover
            with self._lock:
                self._remember(run.id, guard)
        else:
            guard.close()  # POSIX: verified again on every access
        return path

    @contextmanager
    def open(self, run: Any, *, export: bool = False) -> Iterator[Opened]:
        if export and not self.exports.acquire(timeout=SLOT_WAIT_SECONDS):
            raise ServerBusy()
        try:
            if not self.reads.acquire(timeout=SLOT_WAIT_SECONDS):
                raise ServerBusy()
            try:
                path = self._verify(run)
                try:
                    connection = _open_for_reading(path)
                except (sqlite3.Error, CapabilityError):
                    raise RunDataIntegrityError() from None
                try:
                    meta = dict(connection.execute("SELECT key, value FROM meta"))
                    order = json.loads(meta.get("feature_order", "null"))
                    if meta.get("schema_version") != SCHEMA_VERSION \
                            or meta.get("run_id") != run.id or not isinstance(order, list) \
                            or str(len(order)) != meta.get("feature_count"):
                        raise RunDataIntegrityError()
                    yield Opened(connection, order)
                except sqlite3.DatabaseError:
                    raise RunDataIntegrityError() from None
                finally:
                    connection.close()
            finally:
                self.reads.release()
        finally:
            if export:
                self.exports.release()


SORTS = {
    "row_number": ("NOT INDEXED", ("row_number",)),
    "attack_score": ("INDEXED BY ix_score", ("attack_score", "row_number")),
    "anomaly_percentile": ("INDEXED BY ix_anomaly", ("anomaly_percentile", "row_number")),
}


def _where(filters: dict[str, Any]) -> tuple[str, list[Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    for column in ("verdict", "predicted_category", "ground_truth_category"):
        if filters.get(column) is not None:
            clauses.append(f"{column} = ?")
            params.append(filters[column])
    if filters.get("min_score") is not None:
        clauses.append("attack_score >= ?")
        params.append(filters["min_score"])
    if filters.get("max_score") is not None:
        clauses.append("attack_score <= ?")
        params.append(filters["max_score"])
    if filters.get("is_anomalous") is not None:
        clauses.append("is_anomalous = ?")
        params.append(1 if filters["is_anomalous"] else 0)
    if filters.get("has_notes") is not None:
        clauses.append("notes IS NOT NULL" if filters["has_notes"] else "notes IS NULL")
    return (" AND ".join(clauses) or "1"), params


def checked(connection: sqlite3.Connection, sql: str, params: Sequence[Any]) -> sqlite3.Cursor:
    """Run ``sql`` only if its plan uses no temporary B-tree (no sort or grouping)."""
    plan = connection.execute("EXPLAIN QUERY PLAN " + sql, params).fetchall()
    if any("TEMP B-TREE" in str(row[-1]).upper() for row in plan):
        raise QueryPlanRejected()
    return connection.execute(sql, params)


def _record(row: Sequence[Any], names: Sequence[str], order: list[str] | None) -> dict[str, Any]:
    record = dict(zip(names, row, strict=True))
    record["is_anomalous"] = bool(record["is_anomalous"])
    record["notes"] = json.loads(record["notes"]) if record["notes"] else None
    if order is not None:
        values = json.loads(record["features"]) if record.get("features") else None
        if values is not None and len(values) != len(order):
            raise RunDataIntegrityError()
        record["features"] = dict(zip(order, values, strict=True)) if values else None
    return record


def list_records(opened: Opened, *, filters: dict[str, Any], sort: str, order: str,
                 offset: int, limit: int) -> tuple[list[dict[str, Any]], int]:
    hint, keys = SORTS[sort]
    direction = "DESC" if order == "desc" else "ASC"
    where, params = _where(filters)
    order_by = ", ".join(f"{key} {direction}" for key in keys)
    sql = (f"SELECT {', '.join(LIST_COLUMNS)} FROM records {hint} WHERE {where} "
           f"ORDER BY {order_by} LIMIT ? OFFSET ?")
    rows = checked(opened.connection, sql, [*params, limit, offset]).fetchall()
    total = checked(opened.connection,
                    f"SELECT count(*) FROM records NOT INDEXED WHERE {where}", params).fetchone()[0]
    return [_record(row, LIST_COLUMNS, None) for row in rows], int(total)


def get_record(opened: Opened, row_number: int) -> dict[str, Any] | None:
    row = checked(opened.connection,
                  f"SELECT {', '.join(COLUMNS)} FROM records WHERE row_number = ?",
                  [row_number]).fetchone()
    return _record(row, COLUMNS, opened.feature_order) if row else None


def iter_rows(opened: Opened, columns: Sequence[str]) -> Iterator[tuple[Any, ...]]:
    sql = f"SELECT {', '.join(columns)} FROM records NOT INDEXED ORDER BY row_number"
    yield from checked(opened.connection, sql, [])
