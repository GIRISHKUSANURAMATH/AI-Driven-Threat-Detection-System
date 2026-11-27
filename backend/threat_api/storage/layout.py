"""Where results storage lives: next to the main database file."""

from __future__ import annotations

from pathlib import Path

from ..config import Settings
from ..db.migrate import sqlite_file

RUNS_FOLDER = "runs"
QUARANTINE_FOLDER = "quarantine"
LOCK_FILE = "threat_api.lock"


def database_file(settings: Settings) -> Path:
    path = sqlite_file(settings.database_url)
    if path is None:
        raise RuntimeError("results storage needs a SQLite database file")
    return path


def runs_dir_for(settings: Settings) -> Path:
    return database_file(settings).parent / RUNS_FOLDER


def quarantine_dir_for(settings: Settings) -> Path:
    return runs_dir_for(settings) / QUARANTINE_FOLDER


def lock_path_for(settings: Settings) -> Path:
    return database_file(settings).parent / LOCK_FILE


def ensure_dirs(settings: Settings) -> Path:
    runs = runs_dir_for(settings)
    for folder in (runs, runs / QUARANTINE_FOLDER):
        folder.mkdir(mode=0o700, exist_ok=True)
    return runs
