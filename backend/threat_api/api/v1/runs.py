"""Detection runs: CSV upload, history, records and export (stage B5).

    POST /detections/runs                    upload a CSV (multipart 'file')   analyst  -> 202
    GET  /detections/runs                    list runs (paged, filtered)      viewer
    GET  /detections/runs/{run_id}           one run's summary                 viewer
    GET  /detections/runs/{run_id}/records   its scored records (paged)        viewer
    GET  /detections/runs/{run_id}/records/{row_number}  one record (features) viewer
    GET  /detections/runs/{run_id}/export.csv  records as CSV                  analyst

An upload is checked (role, rate limit, one-at-a-time, model, disk space) before
its body is read; the body is streamed into a bounded spool file, parsed and
validated, and the spool file is deleted. Disk space for the run is then reserved
and verified, the run is created (T1), and it is scored in the background; poll
GET /detections/runs/{id} until it is 'completed' or 'failed'. Records are read only
from a completed run's verified results file (see threat_api.storage).
"""

from __future__ import annotations

import csv
import io
import re
import threading
import uuid
from collections.abc import Iterator
from contextlib import ExitStack
from datetime import UTC, datetime
from functools import partial
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.requests import ClientDisconnect

from ...config import Settings
from ...core.errors import AppError, error_body
from ...db.migrate import sqlite_file
from ...db.models import User
from ...db.session import get_engine, session_factory
from ...inference.provider import ModelProvider, ModelUnavailable
from ...schemas.runs import RecordDetailOut, RecordListOut, RecordOut, RunListOut, RunOut
from ...services import alert_policy, audit
from ...services import runs as runs_service
from ...services.csv_upload import parse_csv
from ...services.spool import Spool, check_database_space
from ...services.upload_stream import InvalidUpload, UploadStream, multipart_boundary
from ...storage import admission, fileops
from ...storage import results_file as results
from ...storage.accounting import (
    Reservation,
    ResultsStorageUnsupported,
    TransactionStats,
    limited_transaction,
    placeholder_size,
)
from ...storage.layout import runs_dir_for
from ..deps import client_ip, get_db, get_model_provider, get_settings_dep, require_role

EXPORT_PIECE_CHARS = 64 * 1024
router = APIRouter(prefix="/detections", tags=["detection runs"])

_RUN_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
CATEGORY_FILTER = r"^[A-Za-z]{1,32}$"
MAX_OFFSET = 99_999


class TooManyUploads(AppError):
    def __init__(self, retry_after: str) -> None:
        super().__init__(
            429,
            "too_many_requests",
            "Too many uploads. Wait and try again.",
            headers={"Retry-After": retry_after},
        )


class InvalidFileType(AppError):
    def __init__(self) -> None:
        super().__init__(422, "invalid_file_type", "Upload a .csv file.")


def _utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


# --- upload -----------------------------------------------------------------------


def _pre_checks(request: Request, settings: Settings, provider: ModelProvider) -> None:
    """Checks that need no body: model, one run at a time, disk space."""
    if provider.info is None:
        raise ModelUnavailable()
    _storage_available(request)
    # Stage B6: every write an upload will need must be possible before it starts, and
    # the stored alert policy must match this code (alerts are generated in T3).
    admission.ensure_available(settings.database_url, "T1", "T2", "T3", "failed_run")
    policy_problem = getattr(request.app.state, "alert_policy_problem", None)
    if policy_problem is not None:
        raise alert_policy.AlertPolicyMismatch(policy_problem)
    worker: runs_service.RunWorker = request.app.state.run_worker
    engine = get_engine(settings)
    with session_factory(engine)() as session:
        if worker.busy or runs_service.active_run_exists(session):
            raise runs_service.UploadInProgress()
    spool: Spool = request.app.state.upload_spool
    spool.check_can_accept()
    # The run's whole storage cap must fit above the free-space reserve before it starts;
    # both are enforced again before every write while the run is stored.
    database = sqlite_file(settings.database_url)
    check_database_space(
        database,
        placeholder_size(fileops.cluster_size(database.parent)) if database else 0,
        settings.min_free_disk_bytes,
    )


def _storage_available(request: Request) -> None:
    problem = getattr(request.app.state, "results_storage_problem", None)
    if problem is not None:
        raise ResultsStorageUnsupported(problem)


def _accept(
    settings: Settings,
    user_id: int,
    provider: ModelProvider,
    ip: str | None,
    filename: str,
    sha256: str,
    size: int,
    allow_duplicate: bool,
    parsed: Any,
) -> tuple[runs_service.DetectionRun, Reservation, TransactionStats]:
    """Reserve disk space, then T1: create the run (duplicate and one-at-a-time checks
    inside the transaction, under the write lock)."""
    run_id = str(uuid.uuid4())
    runs_dir = runs_dir_for(settings)
    runs_dir.mkdir(mode=0o700, exist_ok=True)
    reservation = Reservation.create(runs_dir / f"run-{run_id}.reserve")
    try:
        reservation.release_transaction("T1")
        with limited_transaction(settings.database_url, "T1",
                                 busy_timeout_ms=settings.sqlite_busy_timeout_ms) as (db, t1):
            user = db.get(User, user_id)
            assert user is not None
            info = provider.info
            if info is None:
                raise ModelUnavailable()
            if runs_service.active_run_exists(db):
                raise runs_service.UploadInProgress()
            if not allow_duplicate:
                existing = runs_service.find_duplicate(db, sha256, info.version)
                if existing is not None:
                    raise runs_service.DuplicateUpload(existing)
            run = runs_service.create_run(
                db, user=user, filename=filename, sha256=sha256, size=size,
                allow_duplicate=allow_duplicate, parsed=parsed, provider=provider,
                client_ip=ip, run_id=run_id,
            )
        return run, reservation, t1
    except BaseException:
        reservation.delete()
        raise


def _audit_refusal(settings: Settings, user_id: int, ip: str | None, reason: str,
                   details: dict[str, Any]) -> None:
    with session_factory(get_engine(settings))() as session:
        user = session.get(User, user_id)
        assert user is not None
        username = user.username
    runs_service.audit_refused_upload(
        settings, user_id=user_id, username=username, client_ip=ip, reason=reason,
        details=details,
    )


@router.post(
    "/runs",
    status_code=202,
    response_model=RunOut,
    responses={409: {}, 413: {}, 422: {}, 429: {}, 503: {}, 507: {}},
)
async def upload_run(
    request: Request,
    user: Annotated[User, Depends(require_role("analyst"))],
    settings: Annotated[Settings, Depends(get_settings_dep)],
    provider: Annotated[ModelProvider, Depends(get_model_provider)],
) -> JSONResponse:
    """Upload a CSV of flows (multipart field 'file'); it is scored in the background."""
    app = request.app
    ip = client_ip(request)
    limiter = app.state.upload_limiter
    retry = limiter.hit(f"upload:{user.id}")
    if retry is not None:
        raise TooManyUploads(limiter.retry_after_header(retry))
    lock: threading.Lock = app.state.upload_lock
    if not lock.acquire(blocking=False):
        raise runs_service.UploadInProgress()
    details: dict[str, Any] = {}
    try:
        await run_in_threadpool(_pre_checks, request, settings, provider)
        boundary = multipart_boundary(request.headers.get("content-type"))
        spool: Spool = app.state.upload_spool
        with spool.open() as sink:
            stream = UploadStream(boundary, sink)
            async for chunk in request.stream():
                stream.feed(chunk)
            filename, allow_duplicate = stream.finish()
            details = {"bytes": sink.size, "sha256": sink.sha256}
            if not filename.lower().endswith(".csv") or len(filename) < 5:
                raise InvalidFileType()
            if sink.contains_nul:
                raise InvalidUpload("The file contains NUL bytes; it is not a text CSV file.")
            parsed = await run_in_threadpool(
                partial(
                    parse_csv,
                    sink.path,
                    max_rows=settings.upload_max_rows,
                    max_rejected_fraction=settings.upload_max_rejected_fraction,
                )
            )
            size, sha256 = sink.size, sink.sha256
        # The spool file is deleted here: only the validated, typed rows stay in memory.
        run, reservation, t1 = await run_in_threadpool(
            _accept, settings, user.id, provider, ip, filename, sha256, size, allow_duplicate,
            parsed,
        )
        job = runs_service.Job(
            settings=settings, run_id=run.id, parsed=parsed, provider=provider,
            reliability=app.state.category_reliability, store_features=settings.store_features,
            reservation=reservation, catalog=app.state.results_catalog, t1=t1,
        )
        app.state.run_worker.submit(partial(runs_service.process_run, job))
    except AppError as exc:
        await run_in_threadpool(_audit_refusal, settings, user.id, ip, exc.code, details)
        if isinstance(exc, runs_service.DuplicateUpload):
            return _duplicate_response(exc)
        raise
    except StarletteHTTPException as exc:  # body over the size limit (from the middleware)
        if exc.status_code == 413:
            await run_in_threadpool(
                _audit_refusal, settings, user.id, ip, "upload_too_large", details
            )
        raise
    except ClientDisconnect:
        raise
    finally:
        lock.release()
    body = RunOut.model_validate(run).model_dump(mode="json")
    return JSONResponse(
        body, status_code=202, headers={"Location": f"{request.url.path}/{run.id}"}
    )


def _duplicate_response(exc: runs_service.DuplicateUpload) -> JSONResponse:
    """409 in the usual error format, plus the id of the run that already exists."""
    body = error_body(exc.code, exc.message)
    body["error"]["existing_run_id"] = exc.run_id
    return JSONResponse(body, status_code=409)


# --- history -----------------------------------------------------------------------


@router.get("/runs", response_model=RunListOut)
def list_runs(
    _user: Annotated[User, Depends(require_role("viewer"))],
    db: Annotated[Session, Depends(get_db)],
    page: Annotated[int, Query(ge=1, le=100_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
    sort: Literal["created_at", "rows_scored", "attack_count", "filename"] = "created_at",
    order: Literal["asc", "desc"] = "desc",
    status: Literal["pending", "running", "completed", "failed"] | None = None,
    model_version: Annotated[str | None, Query(max_length=64)] = None,
    created_by: Annotated[str | None, Query(max_length=32)] = None,
    created_from: Annotated[datetime | None, Query(alias="from")] = None,
    created_to: Annotated[datetime | None, Query(alias="to")] = None,
    has_ground_truth: bool | None = None,
    filename: Annotated[str | None, Query(min_length=1, max_length=64)] = None,
) -> RunListOut:
    result = runs_service.list_runs(
        db,
        page=page,
        page_size=page_size,
        sort=sort,
        order=order,
        status=status,
        model_version=model_version,
        created_by=created_by,
        created_from=_utc(created_from),
        created_to=_utc(created_to),
        has_ground_truth=has_ground_truth,
        filename=filename,
    )
    return RunListOut(
        items=[RunOut.model_validate(run) for run in result.items],
        page=result.page,
        page_size=result.page_size,
        total=result.total,
    )


@router.get("/runs/{run_id}", response_model=RunOut)
def get_run(
    run_id: str,
    _user: Annotated[User, Depends(require_role("viewer"))],
    db: Annotated[Session, Depends(get_db)],
) -> RunOut:
    return RunOut.model_validate(runs_service.get_run(db, _checked_run_id(run_id)))


def _completed_run(db: Session, request: Request, run_id: str) -> runs_service.DetectionRun:
    _storage_available(request)
    run = runs_service.get_run(db, _checked_run_id(run_id))
    if run.status != "completed":
        raise runs_service.RunNotCompleted()
    refs = db.scalar(
        select(func.count()).select_from(runs_service.DetectionRun)
        .where(runs_service.DetectionRun.results_file == run.results_file)
    )
    if refs != 1:
        raise results.RunDataIntegrityError()
    return run


@router.get("/runs/{run_id}/records", response_model=RecordListOut)
def list_records(
    run_id: str,
    request: Request,
    _user: Annotated[User, Depends(require_role("viewer"))],
    db: Annotated[Session, Depends(get_db)],
    page: Annotated[int, Query(ge=1, le=100_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
    sort: Literal["row_number", "attack_score", "anomaly_percentile"] = "row_number",
    order: Literal["asc", "desc"] = "asc",
    verdict: Literal["attack", "suspicious", "benign"] | None = None,
    predicted_category: Annotated[str | None, Query(pattern=CATEGORY_FILTER)] = None,
    min_score: Annotated[float | None, Query(ge=0.0, le=1.0)] = None,
    max_score: Annotated[float | None, Query(ge=0.0, le=1.0)] = None,
    is_anomalous: bool | None = None,
    has_notes: bool | None = None,
    ground_truth_category: Annotated[str | None, Query(pattern=CATEGORY_FILTER)] = None,
) -> RecordListOut:
    offset = (page - 1) * page_size
    if offset > MAX_OFFSET:
        raise runs_service.PageOutOfRange()
    run = _completed_run(db, request, run_id)
    catalog: results.ResultsCatalog = request.app.state.results_catalog
    filters = {
        "verdict": verdict, "predicted_category": predicted_category,
        "min_score": min_score, "max_score": max_score, "is_anomalous": is_anomalous,
        "has_notes": has_notes, "ground_truth_category": ground_truth_category,
    }  # fmt: skip
    with catalog.open(run) as opened:
        items, total = results.list_records(
            opened, filters=filters, sort=sort, order=order, offset=offset, limit=page_size
        )
    return RecordListOut(
        items=[RecordOut.model_validate({"run_id": run.id, **item}) for item in items],
        page=page,
        page_size=page_size,
        total=total,
    )


@router.get("/runs/{run_id}/records/{row_number}", response_model=RecordDetailOut)
def get_record(
    run_id: str,
    row_number: int,
    request: Request,
    _user: Annotated[User, Depends(require_role("viewer"))],
    db: Annotated[Session, Depends(get_db)],
) -> RecordDetailOut:
    run = _completed_run(db, request, run_id)
    if row_number < 1 or row_number > 1_000_000_000:
        raise runs_service.RecordNotFound()
    catalog: results.ResultsCatalog = request.app.state.results_catalog
    with catalog.open(run) as opened:
        record = results.get_record(opened, row_number)
    if record is None:
        raise runs_service.RecordNotFound()
    return RecordDetailOut.model_validate({"run_id": run.id, **record})


@router.get("/runs/{run_id}/export.csv", response_class=StreamingResponse)
def export_run(
    run_id: str,
    request: Request,
    user: Annotated[User, Depends(require_role("analyst"))],
    db: Annotated[Session, Depends(get_db)],
) -> StreamingResponse:
    """The run's records as CSV. Formula-like text cells get a leading apostrophe."""
    run = _completed_run(db, request, run_id)
    catalog: results.ResultsCatalog = request.app.state.results_catalog
    stack = ExitStack()
    opened = stack.enter_context(catalog.open(run, export=True))  # 503 before any byte
    try:
        # Stage B6: an export is recorded before any byte is sent (class audit_only);
        # if it cannot be recorded, the export is refused.
        audit.write(
            request.app.state.settings,
            action="detection.export",
            outcome="success",
            user_id=user.id,
            username=user.username,
            target_type="detection_run",
            target_id=run.id,
            client_ip=client_ip(request),
            details={"rows": run.rows_scored},
        )
    except BaseException:
        stack.close()
        raise

    def lines() -> Iterator[str]:
        # Sent in pieces of about 64 KB: one piece per row would cost one thread hand-off
        # and one network send per row.
        with stack:
            buffer = io.StringIO()
            writer = csv.writer(buffer, lineterminator="\r\n")
            for row in runs_service.export_rows(opened):
                writer.writerow(row)
                if buffer.tell() >= EXPORT_PIECE_CHARS:
                    yield buffer.getvalue()
                    buffer.seek(0)
                    buffer.truncate(0)
            if buffer.tell():
                yield buffer.getvalue()

    return StreamingResponse(
        lines(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="run-{run.id}.csv"'},
    )


def _checked_run_id(run_id: str) -> str:
    """Unknown and malformed ids both give 404 (ids are UUIDs)."""
    if not _RUN_ID.fullmatch(run_id):
        raise runs_service.RunNotFound()
    return run_id
