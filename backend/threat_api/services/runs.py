"""Detection runs: accept an uploaded CSV, score it in the background, store results.

Lifecycle of a run::

    request: reserve disk space (verified placeholder), then T1: create 'pending'
    worker:  T2: mark 'running'
             write the results file runs/run-<id>.building batch by batch
             (page limits enforced by SQLite; reservation released and restored per
             batch; measured allocation checked)
             verification gate -> publish as runs/run-<id>.db
             T3: mark 'completed' with the file's size and hashes
    any failure: the results file is deleted (quarantined if already published), then
             T3: mark 'failed' with an error code. Nothing partial is ever readable.
    start-up: runs left 'pending'/'running' become 'failed: interrupted'.

T1-T3 are the upload's only main-database writes. Each runs under BEGIN IMMEDIATE with
page-count growth limited to 64 pages by SQLite (see storage.accounting). Only one run
is processed at a time. Audit entries hold ids, counts, hashes and codes, never
feature values or row contents.
"""

from __future__ import annotations

import errno
import json
import logging
import os
import sqlite3
import threading
import time
import uuid
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import Select, func, select, update
from sqlalchemy.orm import Session

from ..config import Settings
from ..core.errors import AppError
from ..db.models import DetectionRun, User
from ..db.types import utc_now
from ..inference.provider import ModelProvider
from ..storage import fileops
from ..storage.accounting import (
    InsufficientStorageDuringRun,
    Reservation,
    StorageAllocationUnverified,
    StorageLimitReached,
    TransactionStats,
    limited_transaction,
)
from ..storage.layout import runs_dir_for
from ..storage.recovery import quarantine_file
from ..storage.results_file import (
    INIT_PAGES,
    INSERT_BATCH,
    N_MAX,
    PAGE_SIZE,
    SCHEMA_VERSION,
    Expected,
    Opened,
    ResultsCatalog,
    ResultsWriter,
    building_path,
    final_name,
    iter_rows,
    publish,
    side_files,
    verify_build,
)
from . import alert_policy, audit
from . import alerts as alerts_service
from .csv_upload import ParsedUpload
from .detection import detect_frame

logger = logging.getLogger(__name__)

CHUNK_ROWS = 5_000  # rows scored at a time (bounds memory)
ACTIVE_STATUSES = ("pending", "running")
SUMMARY_FEATURES = ("proto", "service", "state", "dur", "spkts", "dpkts", "sbytes", "dbytes")
LABELLED_NOTE = (
    "Computed on the labels in the uploaded file. This is not an independent "
    "evaluation of the model."
)


class DuplicateUpload(AppError):
    def __init__(self, run_id: str) -> None:
        super().__init__(
            409,
            "duplicate_upload",
            f"This file was already scored by the active model (run {run_id}). "
            "Send allow_duplicate=true to score it again.",
        )
        self.run_id = run_id


class UploadInProgress(AppError):
    def __init__(self) -> None:
        super().__init__(
            409,
            "upload_in_progress",
            "Another upload is being processed. Try again shortly.",
            headers={"Retry-After": "30"},
        )


class RunNotFound(AppError):
    def __init__(self) -> None:
        super().__init__(404, "run_not_found", "No detection run with that id.")


class RecordNotFound(AppError):
    def __init__(self) -> None:
        super().__init__(404, "record_not_found", "No detection record with that id.")


class RunNotCompleted(AppError):
    def __init__(self) -> None:
        super().__init__(
            409, "run_not_completed", "Records are available only for completed runs."
        )


class ResultsPublishConflict(AppError):
    def __init__(self) -> None:
        super().__init__(500, "results_publish_conflict",
                         "A results file with this run's name already exists.")


class ResultsSyncFailed(AppError):
    def __init__(self) -> None:
        super().__init__(500, "results_sync_failed", "The results could not be saved safely.")


class ResultsPublishUnsupported(AppError):
    def __init__(self) -> None:
        super().__init__(500, "results_publish_unsupported",
                         "This file system cannot publish results safely (no hard links).")


class PageOutOfRange(AppError):
    def __init__(self) -> None:
        super().__init__(422, "page_out_of_range",
                         "Pages beyond the 100,000th record cannot be requested.")


class RunCancelled(Exception):
    """The server is shutting down; the run is abandoned and marked interrupted."""


# --- accepting ----------------------------------------------------------------


def active_run_exists(session: Session) -> bool:
    return (
        session.scalar(
            select(func.count()).select_from(DetectionRun).where(
                DetectionRun.status.in_(ACTIVE_STATUSES)
            )
        )
        or 0
    ) > 0


def find_duplicate(session: Session, sha256: str, model_version: str) -> str | None:
    """Id of a completed or active run of the same file by the same model, if any."""
    return session.scalar(
        select(DetectionRun.id)
        .where(
            DetectionRun.file_sha256 == sha256,
            DetectionRun.model_version == model_version,
            DetectionRun.status.in_(("completed", *ACTIVE_STATUSES)),
        )
        .order_by(DetectionRun.created_at.desc())
        .limit(1)
    )


def create_run(
    session: Session,
    *,
    user: User,
    filename: str,
    sha256: str,
    size: int,
    allow_duplicate: bool,
    parsed: ParsedUpload,
    provider: ModelProvider,
    client_ip: str | None,
    run_id: str | None = None,
) -> DetectionRun:
    info = provider.info
    assert info is not None
    run = DetectionRun(
        id=run_id or str(uuid.uuid4()),
        source="upload",
        status="pending",
        filename=filename,
        file_sha256=sha256,
        file_bytes=size,
        allow_duplicate=allow_duplicate,
        rows_received=parsed.rows_received,
        rows_scored=0,
        rows_rejected=parsed.rows_rejected,
        rejection_summary=parsed.rejection_summary,
        has_ground_truth=parsed.has_ground_truth,
        model_version=info.version,
        attack_threshold=info.attack_threshold,
        anomaly_threshold_percentile=info.anomaly_threshold_percentile,
        created_by=user.id,
        created_at=utc_now(),
    )
    session.add(run)
    session.flush()
    audit.record(
        session,
        action="detection.upload",
        outcome="success",
        user_id=user.id,
        username=user.username,
        target_type="detection_run",
        target_id=run.id,
        client_ip=client_ip,
        details={
            "bytes": size,
            "sha256": sha256,
            "rows_received": parsed.rows_received,
            "rows_rejected": parsed.rows_rejected,
            "allow_duplicate": allow_duplicate,
            "model_version": info.version,
        },
    )
    return run  # the caller's limited transaction (T1) commits


def audit_refused_upload(
    settings: Settings, *, user_id: int, username: str, client_ip: str | None, reason: str,
    details: Mapping[str, Any]
) -> None:
    """Record a refused upload (class audit_only); a refused write is only logged."""
    audit.write_or_log(
        settings,
        action="detection.upload",
        outcome="failed",
        user_id=user_id,
        username=username,
        client_ip=client_ip,
        details={"reason": reason, **details},
    )


class _LabelTally:
    """Verdicts against the file's own labels, counted chunk by chunk (counts only)."""

    def __init__(self, parsed: ParsedUpload) -> None:
        self._parsed = parsed
        self._table = {v: {"0": 0, "1": 0} for v in ("attack", "suspicious", "benign")}
        self._with_label = 0
        self._compared = 0
        self._matching = 0

    def add(self, start: int, verdicts: Sequence[str], categories: Sequence[str]) -> None:
        parsed = self._parsed
        stop = start + len(verdicts)
        if parsed.ground_truth_label is not None:
            for verdict, label in zip(
                verdicts, parsed.ground_truth_label[start:stop], strict=True
            ):
                if label is not None:
                    self._table[verdict][str(label)] += 1
                    self._with_label += 1
        if parsed.ground_truth_category is not None:
            for verdict, predicted, actual in zip(
                verdicts, categories, parsed.ground_truth_category[start:stop], strict=True
            ):
                if verdict == "attack" and actual is not None and actual != "Normal":
                    self._compared += 1
                    self._matching += predicted == actual

    def summary(self) -> dict[str, Any] | None:
        parsed = self._parsed
        if not parsed.has_ground_truth:
            return None
        summary: dict[str, Any] = {"note": LABELLED_NOTE}
        if parsed.ground_truth_label is not None:
            summary["rows_with_label"] = self._with_label
            summary["verdict_by_label"] = self._table
        if parsed.ground_truth_category is not None:
            summary["attack_category_agreement"] = {
                "compared": self._compared,
                "matching": self._matching,
            }
        return summary


def labelled_summary(
    verdicts: Sequence[str],
    categories: Sequence[str],
    parsed: ParsedUpload,
) -> dict[str, Any] | None:
    """Verdicts against the file's own labels (counts only)."""
    tally = _LabelTally(parsed)
    tally.add(0, verdicts, categories)
    return tally.summary()


# --- processing ----------------------------------------------------------------------


def _row(parsed: ParsedUpload, position: int, result: Any, values: Sequence[Any],
         feature_names: Sequence[str], store_features: str) -> tuple[Any, ...]:
    """One record in results-file column order, as plain Python values."""
    keep = store_features == "all" or (
        store_features == "flagged" and result.verdict in ("attack", "suspicious")
    )
    plain = [v.item() if hasattr(v, "item") else v for v in values]
    summary = dict(zip(feature_names, plain, strict=True))
    return (
        parsed.row_numbers[position],
        parsed.flow_ids[position],
        result.verdict,
        result.predicted_category,
        result.category_reliability,
        float(result.attack_score),
        float(result.category_confidence),
        float(result.anomaly_percentile),
        1 if result.is_anomalous else 0,
        json.dumps(list(result.notes)) if result.notes else None,
        str(summary["proto"]), str(summary["service"]), str(summary["state"]),
        float(summary["dur"]), int(summary["spkts"]), int(summary["dpkts"]),
        int(summary["sbytes"]), int(summary["dbytes"]),
        parsed.ground_truth_category[position] if parsed.ground_truth_category else None,
        parsed.ground_truth_label[position] if parsed.ground_truth_label else None,
        json.dumps(plain, separators=(",", ":"), allow_nan=False) if keep else None,
    )


def _failure_code(exc: BaseException) -> str:
    if isinstance(exc, RunCancelled):
        return "interrupted"
    if isinstance(exc, AppError):
        return exc.code
    return "processing_failed"


@dataclass
class Job:
    settings: Settings
    run_id: str
    parsed: ParsedUpload
    provider: ModelProvider
    reliability: Mapping[str, str]
    store_features: str
    reservation: Reservation
    catalog: ResultsCatalog
    t1: TransactionStats


def _write_batch(writer: ResultsWriter, reservation: Reservation, rows: Sequence[Any],
                 allocated: int) -> int:
    if writer.pages >= N_MAX:
        raise StorageLimitReached()
    limit = writer.batch_limit()
    reservation.before_batch(allocated, limit)
    try:
        writer.write(rows, limit)
    except sqlite3.OperationalError as exc:
        if "full" in str(exc).lower():
            # SQLite reports its page limit and a full disk the same way; with free space
            # left for the whole batch, it was the page limit.
            room = fileops.has_free_space(writer.path.parent, (limit + 1) * PAGE_SIZE)
            raise (StorageLimitReached() if room else InsufficientStorageDuringRun()) from exc
        raise
    return _after_write(writer, reservation, limit)


def _after_write(writer: ResultsWriter, reservation: Reservation, limit: int) -> int:
    pages = writer.pages
    if os.path.getsize(writer.path) != pages * PAGE_SIZE:
        raise StorageAllocationUnverified("file length does not match its page count")
    if side_files(writer.path):
        raise StorageAllocationUnverified("a journal or temporary file appeared")
    allocated = fileops.allocated_size(writer.path)
    reservation.after_batch(allocated, pages, limit)
    return allocated


def process_run(job: Job, stop: threading.Event) -> None:
    """Process one accepted run. Never raises; the outcome is written to the run."""
    from threat_ml import schema

    settings, run_id, parsed = job.settings, job.run_id, job.parsed
    runs_dir = runs_dir_for(settings)
    building = building_path(runs_dir, run_id)
    final = runs_dir / final_name(run_id)
    started = time.perf_counter()
    writer: ResultsWriter | None = None
    verified = None
    published = False
    t2 = TransactionStats("T2")
    try:
        job.reservation.release_transaction("T2")
        with limited_transaction(settings.database_url, "T2", run_id=run_id,
                                 busy_timeout_ms=settings.sqlite_busy_timeout_ms) as (db, t2):
            db.execute(update(DetectionRun).where(DetectionRun.id == run_id)
                       .values(status="running", started_at=utc_now()))
        info = job.provider.info
        assert info is not None
        names = list(schema.ALL_FEATURES)
        writer = ResultsWriter(building, run_id=run_id, model_version=info.version,
                               feature_order=names, row_count=parsed.rows_valid,
                               created_at=utc_now().isoformat())
        job.reservation.before_batch(0, INIT_PAGES)
        writer.initialize()
        allocated = _after_write(writer, job.reservation, INIT_PAGES)
        verdicts: Counter[str] = Counter()
        categories: Counter[str] = Counter()
        tally = _LabelTally(parsed)
        grouper = alerts_service.AlertGrouper()  # stage B6: alerts, in the same pass
        frame = parsed.frame
        for start in range(0, len(frame), CHUNK_ROWS):
            if stop.is_set():
                raise RunCancelled()
            chunk = frame.iloc[start : start + CHUNK_ROWS]
            ids = parsed.flow_ids[start : start + CHUNK_ROWS]
            results = detect_frame(job.provider, chunk, ids, job.reliability).results
            values = chunk[names].to_numpy(dtype=object)
            rows = [_row(parsed, start + i, r, values[i], names, job.store_features)
                    for i, r in enumerate(results)]
            for offset in range(0, len(rows), INSERT_BATCH):
                allocated = _write_batch(writer, job.reservation,
                                         rows[offset : offset + INSERT_BATCH], allocated)
            grouper.add_rows(rows)
            batch_verdicts = [r.verdict for r in results]
            batch_categories = [r.predicted_category for r in results]
            verdicts.update(batch_verdicts)
            categories.update(batch_categories)
            tally.add(start, batch_verdicts, batch_categories)
            del rows, results, values
        pages = writer.pages
        digest = writer.digest.hexdigest()
        writer.close()
        writer = None
        if side_files(building):
            raise StorageAllocationUnverified("a journal or temporary file appeared")
        expected = Expected(run_id, info.version, names, list(parsed.row_numbers), digest,
                            dict(verdicts))
        verified = verify_build(building, expected)
        try:
            publish(verified, final)
            # Released before T3 commits: once the run is completed a read may come at
            # any moment, and its serving guard (and SQLite) cannot open the file while
            # this delete-access handle is held. The first read re-verifies size and
            # SHA-256 against what T3 records, so a change after this point is refused.
            verified.guard.close()
        except FileExistsError:
            raise ResultsPublishConflict() from None
        except OSError as exc:
            if exc.errno in (errno.EPERM, errno.EOPNOTSUPP, getattr(errno, "ENOTSUP", 95),
                             errno.EXDEV, errno.EMLINK):
                raise ResultsPublishUnsupported() from exc
            raise ResultsSyncFailed() from exc
        published = True
        plan = grouper.plan()
        del grouper
        duration = int((time.perf_counter() - started) * 1000)
        job.reservation.release_transaction("T3")
        with limited_transaction(settings.database_url, "T3", full_sync=True, run_id=run_id,
                                 busy_timeout_ms=settings.sqlite_busy_timeout_ms) as (db, _t3):
            # Stage B6: the run's alerts are stored in the same transaction as its
            # completion; the stored policy must equal this code's version 1 exactly.
            policy_id = alert_policy.require(db)
            db.execute(update(DetectionRun).where(DetectionRun.id == run_id).values(
                status="completed", rows_scored=len(parsed.row_numbers),
                attack_count=verdicts["attack"], suspicious_count=verdicts["suspicious"],
                benign_count=verdicts["benign"],
                category_counts=dict(sorted(categories.items())),
                labelled_summary=tally.summary(), finished_at=utc_now(), duration_ms=duration,
                results_file=final.name, results_bytes=verified.size,
                results_sha256=verified.sha256, results_content_sha256=digest,
                results_schema_version=int(SCHEMA_VERSION), results_pages=pages,
                allocation_model_exact=job.reservation.exact,
                main_db_page_growth=job.t1.page_growth + t2.page_growth,
                main_wal_growth_bytes=job.t1.wal_growth + t2.wal_growth,
                alert_policy_id=policy_id, alert_count=len(plan.alerts),
                alert_overflow_count=plan.overflow_count, alert_eligible_flows=plan.eligible,
            ))
            db.add_all(alerts_service.alert_rows(plan, run_id=run_id, policy_id=policy_id,
                                                 at=utc_now()))
            audit.record(db, action="detection.run", outcome="success",
                         target_type="detection_run", target_id=run_id,
                         details={"rows_scored": len(parsed.row_numbers),
                                  "attack": verdicts["attack"],
                                  "suspicious": verdicts["suspicious"],
                                  "benign": verdicts["benign"], "duration_ms": duration,
                                  "results_bytes": verified.size,
                                  "alerts": len(plan.alerts),
                                  "alert_overflow": plan.overflow_count})
        job.catalog.adopt(run_id, verified.guard)
        verified = None
        logger.info("Detection run %s completed: %d rows", run_id, len(parsed.row_numbers))
    except Exception as exc:
        code = _failure_code(exc)
        if code == "processing_failed":
            logger.exception("Detection run %s failed", run_id)
        else:
            logger.error("Detection run %s failed: %s %s", run_id, code,
                         getattr(exc, "detail", "") or "")
        if writer is not None:
            writer.close()
        if verified is not None:
            verified.guard.close()
        _discard(settings, run_id, building, final, published)
        mark_failed(settings, run_id, code, started, job.reservation)
    finally:
        job.reservation.delete()


def _discard(settings: Settings, run_id: str, building: Path, final: Path,
             published: bool) -> None:
    """Remove a failed run's files; a published file is quarantined, never deleted."""
    try:
        if building.exists():
            os.unlink(building)
        if published and final.exists():
            quarantine_file(settings, final, "completion_not_recorded")
        fileops.fsync_folder(building.parent)
    except Exception:  # noqa: BLE001 - start-up recovery finishes the clean-up
        logger.exception("Could not clean up the files of failed run %s", run_id)


def mark_failed(settings: Settings, run_id: str, code: str, started: float,
                reservation: Reservation | None) -> None:
    """T3-failed. If it cannot commit, the run stays active and start-up recovery
    finishes it (T3-interrupted)."""
    try:
        if reservation is not None:
            reservation.release_transaction("T3")
        # Stage B6 (D21): its own class, so a pending or blocked T3 cannot stop a
        # failure from being recorded.
        with limited_transaction(settings.database_url, "failed_run", full_sync=True,
                                 run_id=run_id,
                                 busy_timeout_ms=settings.sqlite_busy_timeout_ms) as (db, _st):
            db.execute(update(DetectionRun).where(DetectionRun.id == run_id).values(
                status="failed", error_code=code, rows_scored=0, finished_at=utc_now(),
                duration_ms=int((time.perf_counter() - started) * 1000)))
            audit.record(db, action="detection.run", outcome="failed",
                         target_type="detection_run", target_id=run_id,
                         details={"reason": code})
    except Exception:
        logger.exception("Could not mark detection run %s as failed", run_id)


class RunWorker:
    """One background thread that processes accepted runs one at a time."""

    def __init__(self) -> None:
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="detection-run")
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._pending: set[Future[None]] = set()

    @property
    def busy(self) -> bool:
        with self._lock:
            return bool(self._pending)

    def submit(self, job: Callable[[threading.Event], None]) -> None:
        future = self._executor.submit(job, self._stop)
        with self._lock:
            self._pending.add(future)
        future.add_done_callback(self._done)

    def _done(self, future: Future[None]) -> None:
        with self._lock:
            self._pending.discard(future)

    def wait_idle(self, timeout: float = 60.0) -> bool:
        """Wait until no run is being processed (used by tests and shutdown)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not self.busy:
                return True
            time.sleep(0.02)
        return not self.busy

    def shutdown(self, timeout: float = 30.0) -> None:
        """Ask a running job to stop between chunks, then wait for it."""
        self._stop.set()
        self.wait_idle(timeout)
        self._executor.shutdown(wait=False, cancel_futures=True)


# --- queries ----------------------------------------------------------------------

RUN_SORTS: dict[str, Any] = {
    "created_at": DetectionRun.created_at,
    "rows_scored": DetectionRun.rows_scored,
    "attack_count": DetectionRun.attack_count,
    "filename": DetectionRun.filename,
}
@dataclass(frozen=True)
class Page:
    items: list[Any]
    total: int
    page: int
    page_size: int


def escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _paged(
    session: Session, query: Select[Any], page: int, page_size: int
) -> tuple[list[Any], int]:
    total = session.scalar(select(func.count()).select_from(query.order_by(None).subquery())) or 0
    items = list(session.scalars(query.offset((page - 1) * page_size).limit(page_size)))
    return items, int(total)


def list_runs(
    session: Session,
    *,
    page: int,
    page_size: int,
    sort: str,
    order: str,
    status: str | None = None,
    model_version: str | None = None,
    created_by: str | None = None,
    created_from: datetime | None = None,
    created_to: datetime | None = None,
    has_ground_truth: bool | None = None,
    filename: str | None = None,
) -> Page:
    query = select(DetectionRun)
    if status:
        query = query.where(DetectionRun.status == status)
    if model_version:
        query = query.where(DetectionRun.model_version == model_version)
    if created_by:
        query = query.join(User, User.id == DetectionRun.created_by).where(
            User.username == created_by.strip().lower()
        )
    if created_from:
        query = query.where(DetectionRun.created_at >= created_from)
    if created_to:
        query = query.where(DetectionRun.created_at <= created_to)
    if has_ground_truth is not None:
        query = query.where(DetectionRun.has_ground_truth == has_ground_truth)
    if filename:
        query = query.where(
            DetectionRun.filename.like(f"%{escape_like(filename)}%", escape="\\")
        )
    column = RUN_SORTS[sort]
    query = query.order_by(column.desc() if order == "desc" else column.asc(), DetectionRun.id)
    items, total = _paged(session, query, page, page_size)
    return Page(items, total, page, page_size)


def get_run(session: Session, run_id: str) -> DetectionRun:
    run = session.get(DetectionRun, run_id)
    if run is None:
        raise RunNotFound()
    return run


# --- export -------------------------------------------------------------------------

EXPORT_COLUMNS = (
    "row_number", "flow_id", "verdict", "attack_score", "predicted_category",
    "category_confidence", "category_reliability", "anomaly_percentile", "is_anomalous",
    "notes", "proto", "service", "state", "dur", "spkts", "dpkts", "sbytes", "dbytes",
    "ground_truth_category", "ground_truth_label",
)  # fmt: skip
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def spreadsheet_safe(value: Any) -> Any:
    """Text that a spreadsheet would run as a formula gets a leading apostrophe."""
    if isinstance(value, str) and value.startswith(_FORMULA_START):
        return "'" + value
    return value


def export_rows(opened: Opened) -> Iterator[list[Any]]:
    """Yield export rows (header first) in row order from a verified results file."""
    yield list(EXPORT_COLUMNS)
    notes_at = EXPORT_COLUMNS.index("notes")
    for record in iter_rows(opened, EXPORT_COLUMNS):
        values = list(record)
        values[notes_at] = "; ".join(json.loads(values[notes_at])) if values[notes_at] else ""
        yield [spreadsheet_safe(value) for value in values]
