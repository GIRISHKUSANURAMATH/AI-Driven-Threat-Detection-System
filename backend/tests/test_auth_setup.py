"""JWT secret handling, start-up refusal, and the init-secret / create-admin commands."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from conftest import STRONG_PASSWORD
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from threat_api import cli, config, run
from threat_api.config import ConfigurationError, Settings
from threat_api.db.models import AuditLog, User
from threat_api.main import API_PREFIX, create_app


def _settings(**values: Any) -> Settings:
    return Settings(_env_file=None, **values)  # type: ignore[call-arg]


# --- the secret setting ------------------------------------------------------


@pytest.mark.parametrize(
    "secret",
    [
        "too-short-1234567890",
        "a" * 40,
        "abababababababababababababababababab",
        "please-change-me-to-a-long-random-value-0123",
    ],
)
def test_weak_or_placeholder_secrets_are_rejected(secret: str) -> None:
    with pytest.raises(ValidationError) as caught:
        _settings(jwt_secret=secret)
    assert all(secret not in error["msg"] for error in caught.value.errors())


def test_blank_secret_counts_as_missing() -> None:
    assert _settings(jwt_secret="   ").jwt_secret is None


def test_the_secret_is_hidden_in_repr() -> None:
    secret = "k" * 10 + "0123456789abcdefghijklmnopqrstuvwxyz"
    settings = _settings(jwt_secret=secret)
    assert secret not in repr(settings) and secret not in str(settings.model_dump())
    assert settings.require_jwt_secret() == secret


def test_the_app_refuses_to_start_without_a_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("THREAT_API_JWT_SECRET")
    config.get_settings.cache_clear()
    with pytest.raises(ConfigurationError, match="init-secret"):
        create_app()


def test_run_exits_with_a_message_when_the_secret_is_missing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("THREAT_API_JWT_SECRET")
    config.get_settings.cache_clear()
    with pytest.raises(SystemExit) as caught:
        run.main([])
    assert caught.value.code == 2
    assert "init-secret" in capsys.readouterr().err


def test_run_never_prints_an_invalid_secret(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    leaked = "short-secret-value-xyz"
    monkeypatch.setenv("THREAT_API_JWT_SECRET", leaked)
    config.get_settings.cache_clear()
    with pytest.raises(SystemExit):
        run.main([])
    captured = capsys.readouterr()
    assert "THREAT_API_JWT_SECRET" in captured.err
    assert leaked not in captured.err + captured.out


def test_cli_never_prints_an_invalid_secret(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    leaked = "short-secret-value-xyz"
    monkeypatch.setenv("THREAT_API_JWT_SECRET", leaked)
    assert cli.main(["db-status"]) == 2
    captured = capsys.readouterr()
    assert "THREAT_API_JWT_SECRET" in captured.out
    assert leaked not in captured.out + captured.err


def test_tokens_signed_with_another_secret_are_refused(
    make_user: Callable[..., User], monkeypatch: pytest.MonkeyPatch
) -> None:
    make_user()
    with TestClient(create_app()) as first:
        response = first.post(
            f"{API_PREFIX}/auth/login", data={"username": "alice", "password": STRONG_PASSWORD}
        )
        token = response.json()["access_token"]
    monkeypatch.setenv("THREAT_API_JWT_SECRET", "rotated-secret-7d1f3b9e5c2a8f4d6b0e1c3a5f7d9b2e")
    config.get_settings.cache_clear()
    with TestClient(create_app()) as second:
        me = second.get(f"{API_PREFIX}/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 401


# --- init-secret -------------------------------------------------------------


@pytest.fixture()
def env_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    path = tmp_path / "backend" / ".env"
    path.parent.mkdir()
    monkeypatch.setattr(config, "ENV_FILE", path)
    monkeypatch.delenv("THREAT_API_JWT_SECRET")
    yield path


def test_init_secret_creates_the_file_without_printing_the_secret(
    env_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["init-secret"]) == 0
    out = capsys.readouterr().out
    assert "SECRET READY" in out
    match = re.search(r"^THREAT_API_JWT_SECRET=(\S+)$", env_file.read_text("utf-8"), re.M)
    assert match is not None
    secret = match.group(1)
    assert len(secret) == 64 and secret not in out
    # The new file is read at start-up and accepted.
    config.get_settings.cache_clear()
    assert config.load_settings().require_jwt_secret() == secret


def test_init_secret_never_replaces_an_existing_secret(
    env_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["init-secret"]) == 0
    before = env_file.read_bytes()
    assert cli.main(["init-secret"]) == 0
    assert "Nothing changed" in capsys.readouterr().out
    assert env_file.read_bytes() == before


def test_init_secret_does_not_edit_an_existing_file_without_a_secret(
    env_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env_file.write_text("THREAT_API_LOG_LEVEL=DEBUG\n", encoding="utf-8")
    assert cli.main(["init-secret"]) == 1
    assert "was not changed" in capsys.readouterr().out
    assert env_file.read_text("utf-8") == "THREAT_API_LOG_LEVEL=DEBUG\n"


def test_init_secret_respects_an_environment_variable(
    env_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("THREAT_API_JWT_SECRET", "x9" * 20)
    assert cli.main(["init-secret"]) == 0
    assert not env_file.exists()


# --- create-admin ------------------------------------------------------------


@pytest.fixture()
def answers(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Typed answers for the password prompts."""
    queue: list[str] = []
    prompts: list[str] = []

    def fake_prompt(prompt: str) -> str:
        prompts.append(prompt)
        return queue.pop(0)

    monkeypatch.setattr(cli, "prompt_password", fake_prompt)
    return queue


def test_create_admin_needs_the_database(
    isolated_settings: Path, answers: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["create-admin", "--username", "root"]) == 1
    assert "init-db" in capsys.readouterr().out
    assert not isolated_settings.exists()


def test_create_admin_creates_an_audited_admin_who_can_sign_in(
    migrated_db: Path,
    answers: list[str],
    db_session: Session,
    capsys: pytest.CaptureFixture[str],
) -> None:
    answers.extend([STRONG_PASSWORD, STRONG_PASSWORD])
    assert cli.main(["create-admin", "--username", "Girish"]) == 0
    out = capsys.readouterr().out
    assert "ADMIN CREATED: girish" in out and STRONG_PASSWORD not in out
    user = db_session.scalars(select(User)).one()
    assert user.role == "admin" and user.is_active and not user.must_change_password
    assert user.password_hash.startswith("$argon2id$")
    entry = db_session.scalars(select(AuditLog).where(AuditLog.action == "user.create")).one()
    assert entry.details == {"username": "girish", "role": "admin", "via": "cli"}
    with TestClient(create_app()) as api:
        response = api.post(
            f"{API_PREFIX}/auth/login", data={"username": "girish", "password": STRONG_PASSWORD}
        )
    assert response.status_code == 200


@pytest.mark.parametrize(
    ("typed", "message"),
    [
        (["Correct-Horse-Battery-42", "Correct-Horse-Battery-43"], "do not match"),
        (["password123456", "password123456"], "too common"),
        (["short", "short"], "at least 12"),
    ],
)
def test_create_admin_refuses_bad_passwords(
    migrated_db: Path,
    answers: list[str],
    db_session: Session,
    capsys: pytest.CaptureFixture[str],
    typed: list[str],
    message: str,
) -> None:
    answers.extend(typed)
    assert cli.main(["create-admin", "--username", "root"]) == 1
    out = capsys.readouterr().out
    assert message in out and "No account was created" in out
    assert all(value not in out for value in typed)
    assert db_session.scalars(select(User)).all() == []


def test_create_admin_refuses_a_duplicate_or_invalid_username(
    make_user: Callable[..., User], answers: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    make_user("root", role="viewer")
    answers.extend([STRONG_PASSWORD, STRONG_PASSWORD])
    assert cli.main(["create-admin", "--username", "ROOT"]) == 1
    assert "already exists" in capsys.readouterr().out
    assert cli.main(["create-admin", "--username", "no spaces"]) == 1
    assert "Invalid username" in capsys.readouterr().out


def test_create_admin_has_no_password_option() -> None:
    with pytest.raises(SystemExit):
        cli.main(["create-admin", "--username", "root", "--password", STRONG_PASSWORD])
