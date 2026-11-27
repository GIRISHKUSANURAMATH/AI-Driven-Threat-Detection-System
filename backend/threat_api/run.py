"""Start the API server on this computer only.

    python -m threat_api.run [--port 8000]

The host is fixed to 127.0.0.1, so the API is never reachable from the local
network. There is deliberately no --host option.

Graceful stop (stage B9): while running, the server writes ``server.pid`` (JSON: pid,
port, start time, a random token) next to the database. ``scripts\\stop.ps1`` asks it
to stop by writing that token into ``server.stop``; the server then finishes its
requests, runs its normal shutdown (the upload worker, the process lock) and exits.
Ctrl+C in its window does the same. A stop file whose token does not match (a stale
one) is ignored. Both files are the server's own control files and are removed when
it exits.

Process identity on Windows: ``.venv\\Scripts\\python.exe`` is CPython's venv
redirector, not the interpreter. It starts the base ``python.exe`` as a child process
and waits for it, passing its exit code through. So the process that a launcher
(``subprocess.Popen``, ``Start-Process``) gets back is the redirector, while this
server runs in its child. ``pid`` in the PID file is always the server's own process
(the one that holds the process lock and the socket); ``parent_pid`` is the process
that started it, which is the redirector when there is one. ``started_utc`` is when the
file was written, after the server had started: a process whose own start time is later
than that cannot be this server (its PID was reused), and ``scripts\\common.ps1``
refuses to treat it as the server.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

import uvicorn
from pydantic import ValidationError

from .config import ConfigurationError, Settings, get_settings
from .core.logging import configure_logging

HOST = "127.0.0.1"
DEFAULT_PORT = 8000


def _port(value: str) -> int:
    port = int(value)
    if not 1024 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1024 and 65535")
    return port


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the threat detection API on 127.0.0.1")
    parser.add_argument("--port", type=_port, default=DEFAULT_PORT)
    return parser.parse_args(argv)


def build_server(port: int) -> uvicorn.Server:
    config = uvicorn.Config(
        "threat_api.main:create_app",
        factory=True,
        host=HOST,
        port=port,
        reload=False,
        workers=1,
        server_header=False,
        # The app writes its own access log, without query strings.
        access_log=False,
        log_level="info",
    )
    return uvicorn.Server(config)


def settings_problems(exc: ValidationError) -> list[str]:
    """Field and reason for each settings error. Submitted values (secrets) are never shown."""
    return [
        f"THREAT_API_{'_'.join(str(part) for part in error['loc']).upper()}: {error['msg']}"
        for error in exc.errors()
    ]


def check_settings() -> Settings:
    """Load settings and confirm the API can start; exit with a clear message if not."""
    try:
        settings = get_settings()
        settings.require_jwt_secret()
    except ValidationError as exc:
        print("Cannot start: invalid settings.", file=sys.stderr)
        for line in settings_problems(exc):
            print(f"  {line}", file=sys.stderr)
        raise SystemExit(2) from None
    except ConfigurationError as exc:
        print(f"Cannot start: {exc}", file=sys.stderr)
        raise SystemExit(2) from None
    return settings


PID_FILE = "server.pid"
STOP_FILE = "server.stop"
POLL_SECONDS = 0.5


def control_dir(settings: Settings) -> Path:
    from .db.migrate import sqlite_file

    database = sqlite_file(settings.database_url)
    return database.parent if database is not None else settings.upload_spool_dir


class StopWatcher:
    """Writes the PID file and sets ``server.should_exit`` when a matching stop request
    appears. The token stops a stale stop file from ending a later server."""

    def __init__(self, folder: Path, port: int) -> None:
        self.folder = folder
        self.token = secrets.token_hex(16)
        self.port = port
        self._done = threading.Event()
        self._written = False

    @property
    def pid_path(self) -> Path:
        return self.folder / PID_FILE

    @property
    def stop_path(self) -> Path:
        return self.folder / STOP_FILE

    def write_pid(self) -> None:
        self.folder.mkdir(parents=True, exist_ok=True)
        body = {"pid": os.getpid(), "parent_pid": os.getppid(), "port": self.port,
                "token": self.token,
                # Milliseconds: compared with the process start time by the scripts.
                "started_utc": datetime.now(UTC).isoformat(timespec="milliseconds")}
        tmp = self.pid_path.with_name(PID_FILE + ".tmp")
        tmp.write_text(json.dumps(body), encoding="utf-8")
        os.replace(tmp, self.pid_path)

    def stop_requested(self) -> bool:
        try:
            return self.stop_path.read_text(encoding="utf-8").strip() == self.token
        except (FileNotFoundError, OSError, UnicodeDecodeError):
            return False

    def watch(self, server: uvicorn.Server) -> None:
        # The PID file is written only once start-up succeeded (process lock taken,
        # socket bound). A second server that fails to start never touches the running
        # server's PID file.
        while not server.started:
            if self._done.wait(POLL_SECONDS / 5):
                return
        self.write_pid()
        self._written = True
        while not self._done.wait(POLL_SECONDS):
            if self.stop_requested():
                print("Stop requested: finishing requests and shutting down.")
                server.should_exit = True
                return

    def cleanup(self) -> None:
        self._done.set()
        if not self._written:
            return  # never started: leave every control file alone
        for path in (self.stop_path, self.pid_path):
            try:
                if path.name == PID_FILE and json.loads(path.read_text(encoding="utf-8")
                                                        ).get("token") != self.token:
                    continue  # another server's file: leave it
                path.unlink()
            except (FileNotFoundError, OSError, ValueError):
                pass


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    settings = check_settings()
    configure_logging(settings.log_level)
    server = build_server(args.port)
    watcher = StopWatcher(control_dir(settings), args.port)
    thread = threading.Thread(target=watcher.watch, args=(server,), name="stop-watcher",
                              daemon=True)
    thread.start()
    print(f"Serving on http://{HOST}:{args.port} (this computer only). "
          "Stop with Ctrl+C or scripts\\stop.ps1.")
    started = time.monotonic()
    try:
        server.run()
    finally:
        watcher.cleanup()
        print(f"Server stopped after {time.monotonic() - started:.0f} s.")


if __name__ == "__main__":
    main()
