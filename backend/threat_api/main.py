"""Application factory.

Creating the app has no side effects: it reads settings, but loads no model,
opens no database and writes no file. It refuses to start without a JWT secret.

The model is loaded once, when the server starts (the lifespan below), and
released when it stops. If it cannot be loaded the API still starts; detection
is unavailable (HTTP 503) and /health/ready reports why.

At start-up, when the database exists, the server first takes the database's
exclusive process lock (a second server or a database-changing CLI command is
refused), then checks SQLite's results-storage capabilities and runs results
recovery. If recovery cannot finish an interrupted run, start-up fails
(recovery_incomplete) instead of running with an active run.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.exc import SQLAlchemyError

from . import __version__
from .api.deps import API_PREFIX
from .api.v1 import router as v1_router
from .config import Settings, get_settings
from .core.errors import install_error_handlers
from .core.middleware import REQUEST_ID_HEADER, RequestContextMiddleware
from .core.process_lock import ProcessLock
from .core.rate_limit import SlidingWindowLimiter
from .db.migrate import sqlite_file
from .db.session import get_engine, session_factory
from .inference import catalog
from .inference.provider import ModelProvider, UnavailableModel, load_active_model
from .services.detection import category_reliability
from .services.runs import RunWorker
from .services.spool import Spool
from .storage.layout import ensure_dirs, lock_path_for
from .storage.recovery import RecoveryIncomplete, recover
from .storage.results_file import ResultsCatalog
from .storage.sqlite_caps import CapabilityError, storage_capabilities
from .web import mount_frontend

__all__ = ["API_PREFIX", "create_app"]

logger = logging.getLogger(__name__)

# Room for multipart boundaries and part headers on top of the file itself.
UPLOAD_OVERHEAD_BYTES = 64 * 1024


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Take the process lock, recover results storage, load the model; undo at shutdown."""
    settings: Settings = app.state.settings
    lock = _start_storage(app, settings)
    injected: ModelProvider | None = app.state.injected_model_provider
    if injected is not None:
        provider: ModelProvider = injected
    elif settings.load_model_on_startup:
        logger.info("Loading the active model")
        provider = load_active_model(settings.models_dir)
    else:
        logger.warning("Model loading at start-up is turned off: detection is unavailable")
        provider = UnavailableModel("disabled", (), "unavailable")
    app.state.model_provider = provider
    # Category reliability for the loaded model, read once from the evaluation report.
    app.state.category_reliability = (
        category_reliability(
            catalog.evaluation(
                settings.reports_dir,
                provider.info.version,
                settings.category_reliability_min_precision,
            )
        )
        if provider.info is not None
        else {}
    )
    _recover_uploads(app, settings)
    app.state.run_worker = RunWorker()
    try:
        yield
    finally:
        # Stop background scoring first (it uses the model), then release the model.
        app.state.run_worker.shutdown()
        provider.close()
        app.state.model_provider = UnavailableModel()
        app.state.category_reliability = {}
        app.state.results_catalog.forget()
        if lock is not None:
            lock.release()
        logger.info("Model released")


def _start_storage(app: FastAPI, settings: Settings) -> ProcessLock | None:
    """Lock, capability checks and results recovery (only when the database exists)."""
    database = sqlite_file(settings.database_url)
    if database is None:
        app.state.results_storage_problem = "the database has not been created (run init-db)"
        return None
    # The lock is taken even before the database exists: otherwise a second server, or
    # init-db, could run against the same folder while this server is up.
    lock = ProcessLock(lock_path_for(settings), "server").acquire()  # LockHeld stops start-up
    if not database.is_file():
        app.state.results_storage_problem = "the database has not been created (run init-db)"
        return lock  # nothing to recover or create yet; released at shutdown
    try:
        runs = ensure_dirs(settings)
        app.state.results_catalog = ResultsCatalog(runs)
        try:
            evidence = storage_capabilities(runs)
            app.state.results_storage_problem = None
            logger.info("Results storage checks passed: %s", evidence)
        except CapabilityError as exc:
            app.state.results_storage_problem = str(exc)
            logger.error("Results storage is disabled: %s", exc)
        _log_storage_state(database)
        try:
            recover(settings)
        except RecoveryIncomplete:
            if _recovery_writes_refused(database):
                # Stage B6: the storage state stops the writes recovery needs. The server
                # starts read-only for those classes (uploads stay refused) until an
                # operator resolves the state; nothing is written meanwhile.
                logger.critical("recovery deferred: interrupted runs cannot be marked "
                                "failed while storage writes are refused (storage status)")
            else:
                logger.critical("recovery_incomplete: start-up stopped")
                raise
        except SQLAlchemyError:
            logger.warning("Could not run results recovery (run init-db?)")
        app.state.alert_policy_problem = _alert_policy_problem(settings)
    except BaseException:
        lock.release()
        raise
    return lock


def _log_storage_state(database: Path) -> None:
    from .storage import admission

    status = admission.status(database)  # read only: start-up never changes the state
    level = logging.INFO if status["writes"] == "allowed" else logging.CRITICAL
    logger.log(level, "Storage state: %s; writes %s", status["state"], status["writes"])


def _recovery_writes_refused(database: Path) -> bool:
    from .storage import admission, state

    stored = admission.read_state(database)
    return (not admission.sqlite_supported()) or (
        stored is not None and stored.refusal(state.write_class("T3_interrupted")) is not None)


def _alert_policy_problem(settings: Settings) -> str | None:
    from .services import alert_policy

    try:
        with session_factory(get_engine(settings))() as session:
            result = alert_policy.check(session)
    except SQLAlchemyError:
        return "unreadable"
    if not result.ok:
        logger.critical("Alert policy check failed (%s): uploads are refused", result.problem)
    return result.problem


def _recover_uploads(app: FastAPI, settings: Settings) -> None:
    """Delete upload spool files left by a crash (results recovery is in _start_storage)."""
    try:
        app.state.upload_spool.prepare()
    except OSError:
        logger.error("The upload spool folder is not usable; uploads will be refused")


def create_app(
    settings: Settings | None = None, *, model_provider: ModelProvider | None = None
) -> FastAPI:
    """Build the API. ``model_provider`` replaces model loading (for tests)."""
    settings = settings or get_settings()
    settings.require_jwt_secret()  # raises ConfigurationError if missing
    docs = settings.docs_enabled
    app = FastAPI(
        title="AI-Driven Threat Detection System API",
        version=__version__,
        docs_url="/docs" if docs else None,
        redoc_url="/redoc" if docs else None,
        openapi_url="/openapi.json" if docs else None,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.injected_model_provider = model_provider
    # Until start-up runs (and after shutdown) no model is available.
    app.state.model_provider = UnavailableModel()
    app.state.category_reliability = {}
    app.state.login_limiter = SlidingWindowLimiter(
        settings.login_rate_limit, settings.login_rate_window_seconds
    )
    app.state.refresh_user_limiter = SlidingWindowLimiter(
        settings.refresh_rate_limit, settings.refresh_rate_window_seconds
    )
    app.state.refresh_ip_limiter = SlidingWindowLimiter(
        settings.refresh_ip_rate_limit, settings.refresh_rate_window_seconds
    )
    app.state.detection_limiter = SlidingWindowLimiter(
        settings.detection_rate_limit, settings.detection_rate_window_seconds
    )
    app.state.upload_limiter = SlidingWindowLimiter(
        settings.upload_rate_limit, settings.upload_rate_window_seconds
    )
    app.state.alert_action_limiter = SlidingWindowLimiter(
        settings.alert_action_rate_limit, settings.alert_action_rate_window_seconds
    )
    app.state.alert_policy_problem = "the server has not started"
    app.state.upload_lock = threading.Lock()
    app.state.upload_spool = Spool(
        settings.upload_spool_dir,
        max_total_bytes=settings.upload_spool_max_bytes,
        max_file_bytes=settings.upload_max_bytes,
        min_free_bytes=settings.min_free_disk_bytes,
    )
    app.state.run_worker = RunWorker()  # replaced at start-up; no thread runs until used
    app.state.results_storage_problem = "the server has not started"
    database = sqlite_file(settings.database_url)
    app.state.results_catalog = ResultsCatalog(
        (database.parent if database else settings.upload_spool_dir) / "runs"
    )
    install_error_handlers(app)
    app.include_router(v1_router, prefix=API_PREFIX)
    app_enabled = settings.serve_frontend and mount_frontend(app, settings.frontend_dist_dir)
    # Added last = outermost. CORS wraps everything so error responses carry CORS
    # headers for allowed origins; the request context sits inside it.
    app.add_middleware(
        RequestContextMiddleware,
        allowed_hosts=settings.allowed_hosts,
        max_request_bytes=settings.max_request_bytes,
        docs_enabled=docs,
        app_enabled=app_enabled,
        # Only the CSV upload route may send a larger body (multipart overhead included).
        body_limits={
            ("POST", f"{API_PREFIX}/detections/runs"): settings.upload_max_bytes
            + UPLOAD_OVERHEAD_BYTES
        },
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
        expose_headers=[REQUEST_ID_HEADER],
        max_age=600,
    )
    return app
