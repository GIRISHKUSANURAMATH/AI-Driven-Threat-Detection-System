"""Shared test setup.

Every test runs with an isolated configuration: backend/.env and THREAT_API_*
variables from the real environment are ignored, the database is a temporary
SQLite file, and the test client's Host header ("testserver") is allowed.
A test-only JWT secret is set, and the model and report folders are empty
temporary folders. A session-level check fails the run if the project's real
database folder, backend/.env, models/ or reports/ was touched.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from threat_api import config
from threat_api.db.migrate import upgrade_to_head
from threat_api.db.models import User
from threat_api.db.session import dispose_engines, make_engine, session_factory
from threat_api.storage import admission

TEST_HOSTS = '["127.0.0.1", "localhost", "testserver"]'
TEST_CORS = '["http://localhost:5173", "http://127.0.0.1:5173"]'
# Test-only signing key (random-looking, 48 characters). Never used outside the tests.
TEST_JWT_SECRET = "test-only-9f4c2a7e1b8d6053c4e2f1a9b7d5c3e1f0a8b6"


def _real_database_state() -> list[tuple[str, int, int]]:
    folder = config.DEFAULT_DATABASE_PATH.parent
    if not folder.is_dir():
        return []
    return sorted(
        (p.name, p.stat().st_size, p.stat().st_mtime_ns) for p in folder.iterdir() if p.is_file()
    )


def _real_env_file_state() -> tuple[int, int] | None:
    env_file = config.BACKEND_DIR / ".env"
    if not env_file.exists():
        return None
    return env_file.stat().st_size, env_file.stat().st_mtime_ns


def _real_tree_state(root: Path) -> list[tuple[str, int, int]]:
    """Every file under the real models/ or reports/ folder (name, size, mtime)."""
    if not root.is_dir():
        return []
    return sorted(
        (str(p.relative_to(root)), p.stat().st_size, p.stat().st_mtime_ns)
        for p in root.rglob("*")
        if p.is_file()
    )


@pytest.fixture(scope="session", autouse=True)
def _real_database_untouched() -> Iterator[None]:
    folder_existed = config.DEFAULT_DATABASE_PATH.parent.exists()
    before = _real_database_state()
    env_before = _real_env_file_state()
    models_before = _real_tree_state(config.DEFAULT_MODELS_DIR)
    spool_existed = config.DEFAULT_SPOOL_DIR.exists()
    reports_before = _real_tree_state(config.DEFAULT_REPORTS_DIR)
    yield
    assert _real_tree_state(config.DEFAULT_MODELS_DIR) == models_before, "tests touched models/"
    assert _real_tree_state(config.DEFAULT_REPORTS_DIR) == reports_before, "tests touched reports/"
    if not spool_existed:
        assert not config.DEFAULT_SPOOL_DIR.exists(), "tests created the default spool folder"
    assert config.DEFAULT_DATABASE_PATH.parent.exists() == folder_existed, "tests created data/app"
    assert _real_database_state() == before, "tests modified the real database folder"
    assert _real_env_file_state() == env_before, "tests created or changed backend/.env"


@pytest.fixture(autouse=True)
def isolated_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    for name in list(os.environ):
        if name.startswith("THREAT_API_"):
            monkeypatch.delenv(name)
    monkeypatch.setattr(config, "ENV_FILE", None)
    database = tmp_path / "test db" / "threat.db"  # space in the path on purpose
    monkeypatch.setenv("THREAT_API_DATABASE_URL", f"sqlite:///{database.as_posix()}")
    monkeypatch.setenv("THREAT_API_ALLOWED_HOSTS", TEST_HOSTS)
    # The CORS tests configure a separate dashboard origin explicitly (the default is
    # no cross-origin access; see test_config).
    monkeypatch.setenv("THREAT_API_CORS_ORIGINS", TEST_CORS)
    monkeypatch.setenv("THREAT_API_JWT_SECRET", TEST_JWT_SECRET)
    # Model and report folders that do not exist: no test reads the project's real model.
    monkeypatch.setenv("THREAT_API_MODELS_DIR", str(tmp_path / "no models"))
    monkeypatch.setenv("THREAT_API_REPORTS_DIR", str(tmp_path / "no reports"))
    # Upload spool files go to this test's own folder, never the real system temp folder.
    monkeypatch.setenv("THREAT_API_UPLOAD_SPOOL_DIR", str(tmp_path / "spool"))
    # A built dashboard in the project folder must not change what the API tests see;
    # tests/test_web.py turns it on with its own folder.
    monkeypatch.setenv("THREAT_API_FRONTEND_DIST_DIR", str(tmp_path / "no dashboard"))
    config.get_settings.cache_clear()
    yield database
    config.get_settings.cache_clear()
    dispose_engines()


# --- Authentication fixtures (stage B2) ---------------------------------------

STRONG_PASSWORD = "Correct-Horse-Battery-42"
OTHER_PASSWORD = "Violet-Lantern-Harbour-77"


@pytest.fixture()
def migrated_db(isolated_settings: Path) -> Path:
    """The temporary database, created at the latest schema revision."""
    upgrade_to_head(config.get_settings().database_url)
    return isolated_settings


def fixture_engine() -> Engine:
    """A writer engine for test SET-UP only (stage B6, D20).

    The application's own engine refuses writes outside admitted transactions, and the
    commit guard stays enabled for every test. Tests that arrange data directly (rows
    the API would never write, damaged state) use this engine, which is registered as
    the reviewed ``test-fixture`` exception. tests/test_admission_coverage.py checks
    that nothing outside tests/ registers it.
    """
    settings = config.get_settings()
    key = settings.database_url
    engine = _FIXTURE_ENGINES.get(key)
    if engine is None:
        engine = make_engine(settings.database_url,
                             busy_timeout_ms=settings.sqlite_busy_timeout_ms)
        admission.register_exception(engine, "test-fixture")
        _FIXTURE_ENGINES[key] = engine
    return engine


_FIXTURE_ENGINES: dict[str, Engine] = {}


def fixture_session() -> Session:
    return session_factory(fixture_engine())()


@pytest.fixture(autouse=True)
def _admission_guard_enabled() -> Iterator[None]:
    """The commit guard is on in every test; in-memory blocks never leak between tests."""
    assert admission.guard_installed(), "the D20 commit guard is not installed"
    admission.reset_memory_state()
    yield
    admission.reset_memory_state()
    for engine in _FIXTURE_ENGINES.values():
        engine.dispose()
    _FIXTURE_ENGINES.clear()


@pytest.fixture()
def db_session(migrated_db: Path) -> Iterator[Session]:
    """A session for arranging and inspecting test data (the test-fixture engine)."""
    session = fixture_session()
    yield session
    session.close()


@pytest.fixture()
def make_user(migrated_db: Path) -> Callable[..., User]:
    """Create a user through the same service the create-admin command uses."""
    from threat_api.services import auth as auth_service

    def factory(
        username: str = "alice",
        *,
        role: str = "analyst",
        password: str = STRONG_PASSWORD,
        must_change_password: bool = False,
    ) -> User:
        return auth_service.create_user(
                config.get_settings(),
                username=username,
                password=password,
                role=role,
                must_change_password=must_change_password,
                via="test",
            )

    return factory


@pytest.fixture()
def api(migrated_db: Path) -> Iterator[TestClient]:
    from threat_api.main import create_app

    with TestClient(create_app()) as client:
        yield client


# --- Model fixtures (stage B3) ---------------------------------------------------
# A small model trained on SYNTHETIC data by the ML package's own training code,
# once per test session, in a temporary folder. Its scores mean nothing; it exists
# to exercise loading, checks and delegation with a genuine ModelBundle.


@pytest.fixture(scope="session")
def synthetic_model_tree(tmp_path_factory: pytest.TempPathFactory) -> Path:
    import warnings

    from threat_ml.config import TrainingConfig
    from threat_ml.synthetic import generate
    from threat_ml.train import run_training

    root = tmp_path_factory.mktemp("synthetic model")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # convergence notices from the tiny quick config
        run_training(
            generate(1500, seed=11),
            generate(600, seed=12),
            TrainingConfig.quick(),
            models_dir=root / "models",
            reports_dir=root / "reports",
            data_source="synthetic",
        )
    return root


@pytest.fixture()
def model_tree(synthetic_model_tree: Path, tmp_path: Path) -> Path:
    """A private copy of the synthetic models/ and reports/ folders for one test."""
    import shutil

    target = tmp_path / "project copy"
    shutil.copytree(synthetic_model_tree, target)
    return target


@pytest.fixture()
def model_version(model_tree: Path) -> str:
    import json

    return str(json.loads((model_tree / "models" / "current.json").read_text())["version"])


@pytest.fixture()
def use_model_tree(model_tree: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the API settings at the private synthetic model copy."""
    monkeypatch.setenv("THREAT_API_MODELS_DIR", str(model_tree / "models"))
    monkeypatch.setenv("THREAT_API_REPORTS_DIR", str(model_tree / "reports"))
    config.get_settings.cache_clear()
    return model_tree


# --- CSV fixtures (stage B5) -------------------------------------------------------


def synthetic_csv(rows: int = 200, seed: int = 1, *, labels: bool = True) -> bytes:
    """A synthetic flow file in the UNSW-NB15 partition format (id, 42 features, labels)."""
    from threat_ml import schema
    from threat_ml.synthetic import generate

    frame = generate(rows, seed=seed)
    columns = [schema.ID_COLUMN, *schema.ALL_FEATURES]
    if labels:
        columns += [schema.CATEGORY_COLUMN, schema.LABEL_COLUMN]
    return frame[columns].to_csv(index=False).encode("utf-8")
