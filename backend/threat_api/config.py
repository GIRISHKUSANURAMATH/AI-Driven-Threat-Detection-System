"""Application settings, read from environment variables and backend/.env.

Every variable has the prefix ``THREAT_API_`` (for example ``THREAT_API_ENV``).
The defaults are the safe choice: production mode (no interactive docs), localhost
only, and a SQLite database inside the project's data/app folder.
"""

from __future__ import annotations

import tempfile
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = BACKEND_DIR.parent
DEFAULT_DATABASE_PATH = PROJECT_ROOT / "data" / "app" / "threat.db"
DEFAULT_MODELS_DIR = PROJECT_ROOT / "models"
DEFAULT_REPORTS_DIR = PROJECT_ROOT / "reports"
DEFAULT_FRONTEND_DIR = PROJECT_ROOT / "frontend" / "dist"
DEFAULT_SPOOL_DIR = Path(tempfile.gettempdir()) / "threat_api_spool"
# Absolute B5 row limit per upload; configuration can lower it but never raise it.
ABSOLUTE_MAX_UPLOAD_ROWS = 100_000
# Read at call time (not class-definition time) so tests can point it elsewhere.
ENV_FILE: Path | None = BACKEND_DIR / ".env"

SUPPORTED_DATABASE_SCHEMES = ("sqlite", "postgresql")
MIN_JWT_SECRET_LENGTH = 32


class ConfigurationError(RuntimeError):
    """Settings that are required to start the API are missing or unusable."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="THREAT_API_",
        env_file_encoding="utf-8",
        extra="forbid",
        frozen=True,
    )

    env: Literal["development", "production", "test"] = "production"
    database_url: str = f"sqlite:///{DEFAULT_DATABASE_PATH.as_posix()}"
    sqlite_busy_timeout_ms: int = Field(default=5000, ge=0, le=60_000)
    # Host header values the API answers to. Guards against DNS-rebinding attacks.
    allowed_hosts: list[str] = Field(default_factory=lambda: ["127.0.0.1", "localhost"])
    # Browser origins (other than the API's own) allowed to call the API with
    # credentials. Empty by default (stage B8): the dashboard is served from the API's
    # own origin, and in development the Vite proxy keeps the browser same-origin. A
    # listed origin, such as http://localhost:5173 (Vite's default port, used by many
    # local projects), could read API responses with the signed-in user's cookie.
    cors_origins: list[str] = Field(default_factory=list)
    # Largest request body accepted by default. Upload routes get their own limit later.
    max_request_bytes: int = Field(default=1_048_576, ge=1024, le=104_857_600)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    # --- Authentication (stage B2) ---
    # Signing key for access tokens. Required to start the API; never has a default.
    # Create one with: python -m threat_api.cli init-secret
    jwt_secret: SecretStr | None = None
    jwt_issuer: str = Field(default="threat-api", min_length=1, max_length=64)
    jwt_audience: str = Field(default="threat-dashboard", min_length=1, max_length=64)
    access_token_minutes: int = Field(default=15, ge=1, le=60)
    # A login session (refresh-token family) ends this many hours after login.
    refresh_token_hours: int = Field(default=8, ge=1, le=24)
    # Send the refresh cookie only over HTTPS. Leave off for http://localhost.
    refresh_cookie_secure: bool = False
    lockout_threshold: int = Field(default=5, ge=3, le=20)
    lockout_minutes: int = Field(default=15, ge=1, le=1440)
    # Login attempts allowed per client address within the window.
    login_rate_limit: int = Field(default=10, ge=1, le=1000)
    login_rate_window_seconds: int = Field(default=60, ge=1, le=3600)
    # Session refreshes allowed within the window: per user (counted once the cookie's
    # token is found, before anything is written) and per client address (counted
    # before the token is looked up). All local clients share one address, so the
    # address limit is higher than the per-user one: one user cannot use up the
    # refreshes of everyone else.
    refresh_rate_limit: int = Field(default=30, ge=1, le=1000)
    refresh_ip_rate_limit: int = Field(default=60, ge=1, le=10_000)
    refresh_rate_window_seconds: int = Field(default=60, ge=1, le=3600)

    # --- Model provider (stage B3) ---
    # Folder holding the trained model versions and current.json (read only; never written).
    # Loading a model bundle runs code from it, so this folder must be trusted.
    models_dir: Path = DEFAULT_MODELS_DIR
    # Folder holding the offline evaluation report of the latest training run (read only).
    reports_dir: Path = DEFAULT_REPORTS_DIR
    # Load the active model when the server starts. Off only for special cases.
    load_model_on_startup: bool = True
    # A predicted category is marked "low" reliability when its validation precision
    # is below this value. Shown to analysts; never used to raise alert severity.
    category_reliability_min_precision: float = Field(default=0.5, ge=0.0, le=1.0)

    # --- Detection API (stage B4) ---
    # Most flows in one batch request. The 1 MiB request-size limit always applies
    # first, so no value here can let a larger request through.
    detection_max_batch_flows: int = Field(default=500, ge=1, le=1000)
    # Detection requests allowed per user within the window (inference is CPU-heavy).
    detection_rate_limit: int = Field(default=60, ge=1, le=10_000)
    detection_rate_window_seconds: int = Field(default=60, ge=1, le=3600)

    # --- CSV upload and detection history (stage B5) ---
    # Largest CSV upload, in bytes. Applies to POST /detections/runs only; every other
    # route keeps max_request_bytes.
    upload_max_bytes: int = Field(default=25 * 1024 * 1024, ge=1024, le=50 * 1024 * 1024)
    # B5 maximum: 100,000 rows, the most measured and verified. Higher values are refused.
    upload_max_rows: int = Field(
        default=ABSOLUTE_MAX_UPLOAD_ROWS, ge=1, le=ABSOLUTE_MAX_UPLOAD_ROWS
    )
    # The whole file is refused when more than this share of rows is invalid.
    upload_max_rejected_fraction: float = Field(default=0.10, ge=0.0, le=1.0)
    upload_rate_limit: int = Field(default=10, ge=1, le=1000)
    upload_rate_window_seconds: int = Field(default=3600, ge=1, le=86_400)
    # Stage B6: alert workflow actions per user (refused requests are logged only).
    alert_action_rate_limit: int = Field(default=60, ge=1, le=10_000)
    alert_action_rate_window_seconds: int = Field(default=60, ge=1, le=3600)
    # Folder for upload spool files. Owned by the API: only files it created (named
    # upload-*.part) are ever deleted there. Defaults to a subfolder of the system
    # temporary folder.
    upload_spool_dir: Path = Field(default_factory=lambda: DEFAULT_SPOOL_DIR)
    # Upper bound on the total size of spool files at any moment.
    upload_spool_max_bytes: int = Field(
        default=100 * 1024 * 1024, ge=1024, le=1024 * 1024 * 1024
    )
    # Free space that must remain on the spool drive and on the database drive.
    min_free_disk_bytes: int = Field(default=512 * 1024 * 1024, ge=0, le=100 * 1024**3)
    # Stage B6: operational limit L on the main database (logical size + WAL + WAL
    # index). Writes are admitted only while their worst-case reserve fits under it
    # and under the free disk space. An operational limit, not a physical disk cap.
    storage_limit_bytes: int = Field(default=2 * 1024**3, ge=256 * 1024**2, le=16 * 1024**3)
    # Which scored flows keep their full 42 features in their results file.
    store_features: Literal["flagged", "all", "none"] = "flagged"
    # Stage B7: serve the built dashboard (frontend\dist) from this origin. When the
    # folder has no index.html, nothing is served and the API works as before.
    serve_frontend: bool = True
    frontend_dist_dir: Path = DEFAULT_FRONTEND_DIR
    @model_validator(mode="after")
    def _check_upload_limits(self) -> Settings:
        if self.upload_spool_max_bytes < self.upload_max_bytes:
            raise ValueError("upload_spool_max_bytes must be at least upload_max_bytes")
        return self

    @property
    def docs_enabled(self) -> bool:
        return self.env == "development"

    @field_validator("jwt_secret")
    @classmethod
    def _check_jwt_secret(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        secret = value.get_secret_value()
        if secret.strip() == "":
            return None  # an empty line in .env counts as "not set"
        if len(secret) < MIN_JWT_SECRET_LENGTH:
            raise ValueError(f"jwt_secret must be at least {MIN_JWT_SECRET_LENGTH} characters")
        if len(set(secret)) < 8:
            raise ValueError("jwt_secret is not random enough")
        if "change" in secret.lower() and "me" in secret.lower():
            raise ValueError("jwt_secret still holds a placeholder value")
        return value

    def require_jwt_secret(self) -> str:
        """The signing key; raises ConfigurationError if it is not configured."""
        if self.jwt_secret is None:
            raise ConfigurationError(
                "THREAT_API_JWT_SECRET is not set. Create one with: "
                "python -m threat_api.cli init-secret"
            )
        return self.jwt_secret.get_secret_value()

    @field_validator("database_url")
    @classmethod
    def _check_database_url(cls, value: str) -> str:
        scheme, separator, rest = value.partition("://")
        if not separator:
            raise ValueError("database_url must look like scheme://...")
        if scheme.split("+")[0] not in SUPPORTED_DATABASE_SCHEMES:
            raise ValueError(f"database_url scheme must be one of {SUPPORTED_DATABASE_SCHEMES}")
        if scheme.startswith("sqlite") and rest.strip("/") in ("", ":memory:"):
            raise ValueError("database_url must name a SQLite database file")
        return value

    @field_validator("allowed_hosts")
    @classmethod
    def _check_hosts(cls, value: list[str]) -> list[str]:
        cleaned = [host.strip().lower() for host in value if host.strip()]
        if not cleaned:
            raise ValueError("allowed_hosts must not be empty")
        if any(host == "*" or "*" in host for host in cleaned):
            raise ValueError("wildcards are not allowed in allowed_hosts")
        return cleaned

    @field_validator("cors_origins")
    @classmethod
    def _check_origins(cls, value: list[str]) -> list[str]:
        cleaned = [origin.strip().rstrip("/") for origin in value if origin.strip()]
        for origin in cleaned:
            if "*" in origin:
                raise ValueError("wildcard CORS origins are not allowed with credentials")
            if not origin.startswith(("http://", "https://")):
                raise ValueError(f"CORS origin must start with http:// or https://: {origin}")
        return cleaned


def load_settings() -> Settings:
    """Build settings from the environment and ENV_FILE (if it exists)."""
    env_file = ENV_FILE if ENV_FILE is not None and ENV_FILE.is_file() else None
    return Settings(_env_file=env_file)  # type: ignore[call-arg]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return load_settings()
