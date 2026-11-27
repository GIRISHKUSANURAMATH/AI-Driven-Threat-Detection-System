"""Service tests for processing a run into its results file (stage B5).

Each test runs the real pipeline synchronously: reserve, T1, process_run (T2, writing,
gate, publication, T3). Models are trained on SYNTHETIC data (conftest).
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
from conftest import fixture_engine, synthetic_csv
from sqlalchemy import select
from sqlalchemy.orm import Session

from threat_api import config
from threat_api.core.errors import AppError
from threat_api.db.models import AuditLog, DetectionRun, User
from threat_api.inference.provider import LoadedModel, load_active_model
from threat_api.services import runs as runs_service
from threat_api.services.csv_upload import ParsedUpload, parse_csv
from threat_api.storage import accounting
from threat_api.storage.accounting import Reservation, limited_transaction
from threat_api.storage.layout import ensure_dirs, quarantine_dir_for
from threat_api.storage.results_file import ResultsCatalog


@pytest.fixture()
def model(model_tree: Path) -> LoadedModel:
    loaded = load_active_model(model_tree / "models")
    assert isinstance(loaded, LoadedModel)
    return loaded


@pytest.fixture()
def runs_dir(migrated_db: Path) -> Path:
    return ensure_dirs(config.get_settings())


@pytest.fixture()
def ana(make_user: Callable[..., User]) -> User:
    return make_user("ana", role="analyst")


def parsed_upload(tmp_path: Path, rows: int = 300, seed: int = 5) -> ParsedUpload:
    path = tmp_path / f"upload-{rows}-{seed}.csv"
    path.write_bytes(synthetic_csv(rows, seed))
    return parse_csv(path, max_rows=100_000, max_rejected_fraction=0.1)


def run_pipeline(runs_dir: Path, ana: User, parsed: ParsedUpload, model: LoadedModel,
                 store: str = "flagged", stop: threading.Event | None = None,
                 sha: str = "a" * 64) -> DetectionRun:
    settings = config.get_settings()
    reservation = Reservation.create(runs_dir / "run-reserve-test.reserve")
    reservation.release_transaction("T1")
    with limited_transaction(settings.database_url, "T1",
                             busy_timeout_ms=settings.sqlite_busy_timeout_ms) as (db, t1):
        user = db.get(User, ana.id)
        assert user is not None
        run = runs_service.create_run(db, user=user, filename="f.csv", sha256=sha, size=1,
                                      allow_duplicate=True, parsed=parsed, provider=model,
                                      client_ip=None)
    job = runs_service.Job(settings=settings, run_id=run.id, parsed=parsed, provider=model,
                           reliability={"Normal": "normal"}, store_features=store,
                           reservation=reservation, catalog=ResultsCatalog(runs_dir), t1=t1)
    runs_service.process_run(job, stop or threading.Event())
    with Session(_engine()) as session:
        result = session.get(DetectionRun, run.id)
        assert result is not None
        return result


def _engine() -> Any:

    return fixture_engine()


def stored(runs_dir: Path, run_id: str) -> list[dict[str, Any]]:
    connection = sqlite3.connect(runs_dir / f"run-{run_id}.db")
    connection.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in connection.execute("SELECT * FROM records ORDER BY row_number")]
    finally:
        connection.close()


def leftovers(runs_dir: Path) -> list[str]:
    return sorted(p.name for p in runs_dir.iterdir() if p.name != "quarantine")


# --- results ---------------------------------------------------------------------------


def test_stored_results_equal_the_detection_engine(
    tmp_path: Path, runs_dir: Path, ana: User, model: LoadedModel, model_tree: Path
) -> None:
    from threat_ml.inference import DetectionEngine
    from threat_ml.registry import load_bundle

    parsed = parsed_upload(tmp_path, 12_000, seed=7)  # three scoring chunks, five batches
    run = run_pipeline(runs_dir, ana, parsed, model)
    assert run.status == "completed" and run.rows_scored == 12_000
    rows = stored(runs_dir, run.id)
    direct = DetectionEngine(load_bundle(model_tree / "models")).analyze(parsed.frame)
    assert [r["row_number"] for r in rows] == parsed.row_numbers
    for column in ("verdict", "predicted_category", "attack_score", "category_confidence",
                   "anomaly_percentile"):
        assert [r[column] for r in rows] == direct[column].tolist(), column
    assert [bool(r["is_anomalous"]) for r in rows] == direct["is_anomalous"].tolist()
    assert leftovers(runs_dir) == [f"run-{run.id}.db"]


@pytest.mark.parametrize("store", ["flagged", "all", "none"])
def test_feature_storage_modes_and_stored_order(
    tmp_path: Path, runs_dir: Path, ana: User, model: LoadedModel, store: str
) -> None:
    from threat_ml import schema

    parsed = parsed_upload(tmp_path, 200)
    run = run_pipeline(runs_dir, ana, parsed, model, store)
    connection = sqlite3.connect(runs_dir / f"run-{run.id}.db")
    order = json.loads(connection.execute(
        "SELECT value FROM meta WHERE key='feature_order'").fetchone()[0])
    connection.close()
    assert order == list(schema.ALL_FEATURES)
    for position, record in enumerate(stored(runs_dir, run.id)):
        flagged = record["verdict"] in ("attack", "suspicious")
        keep = store == "all" or (store == "flagged" and flagged)
        assert (record["features"] is not None) is keep
        if keep:
            values = json.loads(record["features"])
            assert len(values) == 42
            assert values[order.index("sbytes")] == record["sbytes"]
            assert values[order.index("sbytes")] == int(parsed.frame.iloc[position]["sbytes"])


def test_labelled_summary_and_audit_hold_counts_only(
    tmp_path: Path, runs_dir: Path, ana: User, model: LoadedModel, db_session: Session
) -> None:
    run = run_pipeline(runs_dir, ana, parsed_upload(tmp_path, 300), model)
    summary = run.labelled_summary
    assert summary is not None and summary["rows_with_label"] == 300
    table = summary["verdict_by_label"]
    assert sum(v for row in table.values() for v in row.values()) == 300
    entry = db_session.scalars(select(AuditLog).where(AuditLog.action == "detection.run")).one()
    assert set(entry.details or {}) == {"rows_scored", "attack", "suspicious", "benign",
                                        "duration_ms", "results_bytes", "alerts",
                                        "alert_overflow"}  # counts only (stage B6)


def test_the_reservation_and_measurements_are_recorded(
    tmp_path: Path, runs_dir: Path, ana: User, model: LoadedModel
) -> None:
    run = run_pipeline(runs_dir, ana, parsed_upload(tmp_path, 3_000), model)
    assert run.status == "completed"
    assert not (runs_dir / "run-reserve-test.reserve").exists()  # placeholder released
    assert run.allocation_model_exact in (True, False)
    assert run.main_db_page_growth is not None and 0 <= run.main_db_page_growth <= 128
    assert run.main_wal_growth_bytes is not None  # observed estimate, not a limit
    assert run.results_pages is not None and run.results_pages >= 5


# --- failures ----------------------------------------------------------------------------


def test_the_publication_guard_is_released_before_the_run_is_marked_completed(
    tmp_path: Path, runs_dir: Path, ana: User, model: LoadedModel,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression: on Windows a read arriving after T3 could not open the file while the
    delete-access publication guard was still held."""
    events: list[str] = []
    real_verify, real_limited = runs_service.verify_build, runs_service.limited_transaction

    def verify(path: Path, expected: Any) -> Any:
        verified = real_verify(path, expected)
        real_close = verified.guard.close

        def close() -> None:
            events.append("publication guard closed")
            real_close()

        verified.guard.close = close  # type: ignore[method-assign]
        return verified

    @contextmanager
    def limited(url: str, name: str, **kwargs: Any) -> Iterator[Any]:
        if name == "T3":
            events.append("T3 begins")
        with real_limited(url, name, **kwargs) as pair:
            yield pair

    monkeypatch.setattr(runs_service, "verify_build", verify)
    monkeypatch.setattr(runs_service, "limited_transaction", limited)
    run = run_pipeline(runs_dir, ana, parsed_upload(tmp_path, 50), model)
    assert run.status == "completed"
    assert events.index("publication guard closed") < events.index("T3 begins")


def test_model_errors_give_their_code_and_leave_nothing(
    tmp_path: Path, runs_dir: Path, ana: User, model: LoadedModel,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Broken(AppError):
        def __init__(self) -> None:
            super().__init__(503, "model_unavailable", "gone")

    def broken(*args: Any, **kwargs: Any) -> Any:
        raise Broken()

    monkeypatch.setattr(runs_service, "detect_frame", broken)
    run = run_pipeline(runs_dir, ana, parsed_upload(tmp_path, 100), model)
    assert run.status == "failed" and run.error_code == "model_unavailable"
    assert run.results_file is None and leftovers(runs_dir) == []


def test_shutdown_stops_between_chunks(
    tmp_path: Path, runs_dir: Path, ana: User, model: LoadedModel,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stop = threading.Event()
    real = runs_service.detect_frame
    calls = {"n": 0}

    def counting(*args: Any) -> Any:
        calls["n"] += 1
        stop.set()  # shutdown requested while the first chunk is scored
        return real(*args)

    monkeypatch.setattr(runs_service, "detect_frame", counting)
    run = run_pipeline(runs_dir, ana, parsed_upload(tmp_path, 12_000), model, stop=stop)
    assert calls["n"] == 1
    assert run.status == "failed" and run.error_code == "interrupted"
    assert leftovers(runs_dir) == []


def test_completion_that_cannot_be_recorded_quarantines_the_published_file(
    tmp_path: Path, runs_dir: Path, ana: User, model: LoadedModel, db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real = runs_service.limited_transaction
    seen = {"T3": 0}

    @contextmanager
    def failing_first_t3(url: str, name: str, **kwargs: Any) -> Iterator[Any]:
        if name == "T3":
            seen["T3"] += 1
            if seen["T3"] == 1:
                raise accounting.StorageLimitReached()
        with real(url, name, **kwargs) as pair:
            yield pair

    monkeypatch.setattr(runs_service, "limited_transaction", failing_first_t3)
    run = run_pipeline(runs_dir, ana, parsed_upload(tmp_path, 300), model)
    assert run.status == "failed" and run.error_code == "storage_limit_reached"
    assert leftovers(runs_dir) == []  # never left published
    quarantined = [p for p in quarantine_dir_for(config.get_settings()).iterdir()
                   if p.name.endswith(".quarantined")]
    assert len(quarantined) == 1 and quarantined[0].name.startswith(f"run-{run.id}.")
    record = json.loads((quarantined[0].parent / f"{quarantined[0].name}.json").read_text())
    assert record["reason"] == "completion_not_recorded"
    assert record["sha256"] == hashlib.sha256(quarantined[0].read_bytes()).hexdigest()
    entry = db_session.scalars(select(AuditLog)
                               .where(AuditLog.action == "quarantine.moved")).one()
    assert entry.details is not None and entry.details["reason"] == "completion_not_recorded"


def test_a_runtime_quarantine_that_fails_is_finished_by_recovery_not_deleted(
    tmp_path: Path, runs_dir: Path, ana: User, model: LoadedModel, db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from threat_api.storage.recovery import recover

    real = runs_service.limited_transaction
    seen = {"T3": 0}

    @contextmanager
    def failing_first_t3(url: str, name: str, **kwargs: Any) -> Iterator[Any]:
        if name == "T3":
            seen["T3"] += 1
            if seen["T3"] == 1:  # completion is not recorded; marking it failed works
                raise accounting.StorageLimitReached()
        with real(url, name, **kwargs) as pair:
            yield pair

    def cannot_move(*args: Any, **kwargs: Any) -> str:
        raise OSError("simulated: the quarantine move failed")

    monkeypatch.setattr(runs_service, "limited_transaction", failing_first_t3)
    monkeypatch.setattr(runs_service, "quarantine_file", cannot_move)
    run = run_pipeline(runs_dir, ana, parsed_upload(tmp_path, 300), model)
    assert run.status == "failed" and run.results_file is None
    published = runs_dir / f"run-{run.id}.db"
    sha = hashlib.sha256(published.read_bytes()).hexdigest()  # left in place, intact
    monkeypatch.undo()
    report = recover(config.get_settings())  # the next start-up
    assert report.deleted == [] and [o for o, _ in report.quarantined] == [published.name]
    assert leftovers(runs_dir) == []
    (moved,) = [p for p in quarantine_dir_for(config.get_settings()).iterdir()
                if p.name.endswith(".quarantined")]
    assert hashlib.sha256(moved.read_bytes()).hexdigest() == sha
    entry = db_session.scalars(select(AuditLog)
                               .where(AuditLog.action == "quarantine.moved")).one()
    assert entry.details is not None and entry.details["reason"] == "completion_not_recorded"
    assert entry.details["original"] == published.name and entry.details["sha256"] == sha


def test_if_t3_failed_cannot_commit_the_run_stays_active_for_recovery(
    tmp_path: Path, runs_dir: Path, ana: User, model: LoadedModel,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from threat_api.storage.recovery import recover

    def broken(*args: Any, **kwargs: Any) -> Any:
        raise OSError("simulated")

    @contextmanager
    def no_t3(url: str, name: str, **kwargs: Any) -> Iterator[Any]:
        if name in ("T3", "failed_run"):  # stage B6: the failed-run record has its own class
            raise accounting.InsufficientStorageDuringRun()
        with limited_transaction(url, name, **kwargs) as pair:
            yield pair

    monkeypatch.setattr(runs_service, "detect_frame", broken)
    monkeypatch.setattr(runs_service, "limited_transaction", no_t3)
    run = run_pipeline(runs_dir, ana, parsed_upload(tmp_path, 100), model)
    assert run.status == "running"  # not silently final: start-up recovery finishes it
    monkeypatch.undo()
    recover(config.get_settings())
    with Session(_engine()) as session:
        finished = session.get(DetectionRun, run.id)
        assert finished is not None and finished.status == "failed"
        assert finished.error_code == "interrupted"


# --- duplicates and helpers -------------------------------------------------------------


def test_duplicate_detection(
    tmp_path: Path, runs_dir: Path, ana: User, model: LoadedModel, db_session: Session
) -> None:
    run = run_pipeline(runs_dir, ana, parsed_upload(tmp_path, 20), model)
    version = model.info.version  # type: ignore[union-attr]
    assert runs_service.find_duplicate(db_session, "a" * 64, version) == run.id  # completed
    assert runs_service.find_duplicate(db_session, "b" * 64, version) is None
    assert runs_service.find_duplicate(db_session, "a" * 64, "20990101-000000-other") is None


@pytest.mark.parametrize(
    ("value", "safe"),
    [("=1+1", "'=1+1"), ("+cmd", "'+cmd"), ("-", "'-"), ("@SUM(A1)", "'@SUM(A1)"),
     ("\tx", "'\tx"), ("\rx", "'\rx"), ("tcp", "tcp"), (5, 5), (None, None), (-1.5, -1.5)],
)
def test_spreadsheet_formula_protection(value: Any, safe: Any) -> None:
    assert runs_service.spreadsheet_safe(value) == safe


def test_like_escaping() -> None:
    assert runs_service.escape_like("50%_a\\b") == "50\\%\\_a\\\\b"


# --- memory bound -------------------------------------------------------------------------


def traced_peak(work: Callable[[], Any]) -> tuple[Any, int]:
    import tracemalloc

    tracemalloc.start()
    try:
        result = work()
        return result, tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def test_memory_while_scoring_and_storing_does_not_grow_with_the_row_count(
    tmp_path: Path, runs_dir: Path, ana: User, model: LoadedModel
) -> None:
    """Results are handled one chunk at a time, so three chunks need no more memory than
    one (traced Python allocations; the parsed input is created before measuring)."""
    peaks = {}
    for rows in (runs_service.CHUNK_ROWS, 3 * runs_service.CHUNK_ROWS):
        parsed = parsed_upload(tmp_path, rows, seed=rows)
        result, peaks[rows] = traced_peak(
            lambda: run_pipeline(runs_dir, ana, parsed, model, sha=f"{rows:064d}")  # noqa: B023
        )
        assert result.status == "completed"
    assert peaks[3 * runs_service.CHUNK_ROWS] < 1.25 * peaks[runs_service.CHUNK_ROWS], peaks


def test_parsing_holds_one_chunk_of_text_at_a_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from threat_api.services import csv_upload

    path = tmp_path / "upload.csv"
    path.write_bytes(synthetic_csv(12_000, seed=60))

    def transient(chunk_rows: int) -> int:
        monkeypatch.setattr(csv_upload, "PARSE_CHUNK_ROWS", chunk_rows)
        import tracemalloc

        tracemalloc.start()
        try:
            parsed = parse_csv(path, max_rows=100_000, max_rejected_fraction=0.1)
            kept, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert parsed.rows_valid == 12_000
        return peak - kept  # memory needed only while parsing

    whole_file, chunked = transient(12_000), transient(1_200)
    assert chunked < 0.6 * whole_file, (chunked, whole_file)
