from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from threat_api import config
from threat_api.config import Settings, load_settings


def _settings(**values: Any) -> Settings:
    return Settings(_env_file=None, **values)  # type: ignore[call-arg]


def test_defaults_are_the_safe_choice(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("THREAT_API_DATABASE_URL")
    monkeypatch.delenv("THREAT_API_ALLOWED_HOSTS")
    monkeypatch.delenv("THREAT_API_CORS_ORIGINS")
    settings = load_settings()
    assert settings.env == "production" and settings.docs_enabled is False
    assert settings.allowed_hosts == ["127.0.0.1", "localhost"]
    assert settings.cors_origins == []  # stage B8: no cross-origin access by default
    assert settings.max_request_bytes == 1_048_576
    expected = config.PROJECT_ROOT / "data" / "app" / "threat.db"
    assert settings.database_url == f"sqlite:///{expected.as_posix()}"


def test_environment_variables_override_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("THREAT_API_ENV", "development")
    monkeypatch.setenv("THREAT_API_LOG_LEVEL", "DEBUG")
    settings = load_settings()
    assert settings.env == "development" and settings.docs_enabled is True
    assert settings.log_level == "DEBUG"


def test_env_file_is_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("THREAT_API_MAX_REQUEST_BYTES=2048\n", encoding="utf-8")
    monkeypatch.setattr(config, "ENV_FILE", env_file)
    assert load_settings().max_request_bytes == 2048


def test_missing_env_file_is_fine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "ENV_FILE", tmp_path / "absent.env")
    assert load_settings().env == "production"


@pytest.mark.parametrize(
    "field,value",
    [
        ("env", "staging"),
        ("database_url", "mysql://localhost/db"),
        ("database_url", "not-a-url"),
        ("database_url", "sqlite://"),
        ("database_url", "sqlite:///:memory:"),
        ("allowed_hosts", ["*"]),
        ("allowed_hosts", []),
        ("cors_origins", ["*"]),
        ("cors_origins", ["https://*.example.com"]),
        ("cors_origins", ["localhost:5173"]),
        ("max_request_bytes", 10),
        ("log_level", "TRACE"),
    ],
)
def test_invalid_values_are_rejected(field: str, value: object) -> None:
    with pytest.raises(ValidationError):
        _settings(**{field: value})


def test_unknown_settings_are_rejected() -> None:
    with pytest.raises(ValidationError):
        _settings(debug=True)


def test_values_are_normalised() -> None:
    settings = _settings(
        allowed_hosts=[" LocalHost ", "127.0.0.1"], cors_origins=["http://localhost:5173/"]
    )
    assert settings.allowed_hosts == ["localhost", "127.0.0.1"]
    assert settings.cors_origins == ["http://localhost:5173"]


def test_settings_are_immutable() -> None:
    settings = _settings()
    with pytest.raises(ValidationError):
        settings.env = "development"  # type: ignore[misc]


def test_example_env_file_only_contains_comments_or_known_settings() -> None:
    example = config.BACKEND_DIR / ".env.example"
    known = {f"THREAT_API_{name.upper()}" for name in Settings.model_fields}
    for line in example.read_text(encoding="utf-8").splitlines():
        stripped = line.strip().lstrip("#").strip()
        if "=" in stripped and stripped.startswith("THREAT_API_"):
            assert stripped.split("=", 1)[0] in known, line
        else:
            assert line.strip() == "" or line.strip().startswith("#"), line


# --- B5 upload limits -------------------------------------------------------------------


def test_the_b5_row_limit_is_100000_and_is_the_default() -> None:
    assert config.ABSOLUTE_MAX_UPLOAD_ROWS == 100_000
    assert _settings().upload_max_rows == 100_000


@pytest.mark.parametrize("rows", [100_001, 150_000, 200_000, 10**9])
def test_a_row_limit_above_100000_is_refused(rows: int) -> None:
    with pytest.raises(ValidationError) as caught:
        _settings(upload_max_rows=rows)
    assert caught.value.errors()[0]["loc"] == ("upload_max_rows",)


def test_a_row_limit_above_100000_in_the_environment_stops_start_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("THREAT_API_UPLOAD_MAX_ROWS", "200000")
    with pytest.raises(ValidationError):
        load_settings()


@pytest.mark.parametrize("rows", [1, 50_000, 100_000])
def test_row_limits_up_to_100000_are_accepted(rows: int) -> None:
    assert _settings(upload_max_rows=rows).upload_max_rows == rows


def test_the_old_per_run_storage_setting_no_longer_exists() -> None:
    # Results-file limits are fixed by the storage design, not configurable.
    with pytest.raises(ValidationError):
        _settings(run_max_storage_bytes=256 * 1024 * 1024)
