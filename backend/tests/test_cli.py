from __future__ import annotations

from pathlib import Path

import pytest

from threat_api import cli


def test_status_before_creation(
    isolated_settings: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["db-status"]) == 1
    assert "not created yet" in capsys.readouterr().out
    assert not isolated_settings.exists()  # status never creates the database


def test_init_db_creates_folder_and_schema(
    isolated_settings: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert not isolated_settings.parent.exists()
    assert cli.main(["init-db"]) == 0
    out = capsys.readouterr().out
    assert "DATABASE READY" in out and "0003_alerts" in out
    assert isolated_settings.is_file()
    assert cli.main(["db-status"]) == 0
    assert "up to date" in capsys.readouterr().out


def test_init_db_twice_is_safe(isolated_settings: Path) -> None:
    assert cli.main(["init-db"]) == 0
    size = isolated_settings.stat().st_size
    assert cli.main(["init-db"]) == 0
    assert isolated_settings.stat().st_size == size


def test_unknown_command_is_rejected() -> None:
    with pytest.raises(SystemExit):
        cli.main(["drop-db"])
