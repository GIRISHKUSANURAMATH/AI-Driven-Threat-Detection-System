"""Stage B9: graceful stop of a real server process (PID file + stop request).

Runs ``python -m threat_api.run`` as a child process on a free port, with private
settings. Works on Windows and POSIX: no signals are used to stop it.

Process identity. On Windows ``.venv\\Scripts\\python.exe`` is CPython's venv
redirector: ``subprocess.Popen`` returns the redirector's PID, and the server runs in
the base ``python.exe`` that the redirector starts as its child. The PID file must name
the server process itself (it holds the process lock and the socket). The tests find
that process from the operating system's process tree (``proctree``), independently of
the PID file, and require an exact match. Whether a redirector is expected is decided
up front from the interpreter (``sys._base_executable``), so neither shape of the tree
can pass by accident. A second test puts an explicit launcher in front of the server,
so the launcher case is covered on every platform, not only on Windows.
"""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.request
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import proctree
import pytest
from conftest import TEST_HOSTS, TEST_JWT_SECRET

from threat_api import run

BACKEND = Path(__file__).resolve().parents[1]
SHIM = Path(__file__).resolve().parent / "launcher_shim.py"

pytestmark = pytest.mark.skipif(not proctree.SUPPORTED,
                                reason="needs the OS process tree (Windows or Linux)")


def _venv_redirector_expected() -> bool:
    """True when ``sys.executable`` is a redirector that runs the interpreter in a child
    process: a Windows virtual environment (CPython 3.7.2 and later)."""
    base = getattr(sys, "_base_executable", sys.executable)
    return sys.platform == "win32" and (os.path.normcase(os.path.abspath(base))
                                        != os.path.normcase(os.path.abspath(sys.executable)))


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait(predicate: Callable[[], bool], seconds: float) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.2)
    return False


def _env(tmp_path: Path) -> dict[str, str]:
    app_dir = tmp_path / "app"
    return {**os.environ,
            "THREAT_API_DATABASE_URL": f"sqlite:///{(app_dir / 'threat.db').as_posix()}",
            "THREAT_API_JWT_SECRET": TEST_JWT_SECRET, "THREAT_API_ALLOWED_HOSTS": TEST_HOSTS,
            "THREAT_API_MODELS_DIR": str(tmp_path / "no models"),
            "THREAT_API_REPORTS_DIR": str(tmp_path / "no reports"),
            "THREAT_API_UPLOAD_SPOOL_DIR": str(tmp_path / "spool"),
            "THREAT_API_FRONTEND_DIST_DIR": str(tmp_path / "no dashboard"),
            "THREAT_API_LOAD_MODEL_ON_STARTUP": "false"}


def _start(tmp_path: Path, port: int, log: Path, *, shim: bool = False
           ) -> subprocess.Popen[str]:
    # Output goes to a file, not a pipe: a full pipe would stall the child (and an
    # unread pipe is a leaked handle).
    args = ["-m", "threat_api.run", "--port", str(port)]
    command = [sys.executable, str(SHIM), *args] if shim else [sys.executable, *args]
    with log.open("w", encoding="utf-8") as out:
        return subprocess.Popen(command, cwd=BACKEND, env=_env(tmp_path), stdout=out,
                                stderr=subprocess.STDOUT, text=True)


def _healthy(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/health",
                                    timeout=2) as r:
            return bool(r.status == 200)
    except OSError:
        return False


def _logged_server_pid(log: Path) -> int:
    """The PID uvicorn itself reports from inside the server process."""
    found = re.findall(r"Started server process \[(\d+)\]",
                       log.read_text(encoding="utf-8", errors="replace"))
    assert len(found) == 1, f"expected one 'Started server process' line in {log}"
    return int(found[0])


def _stop_chain(chain: list[int]) -> None:
    """Kill what is left of a launcher chain, the server first, so a failed test never
    leaves a server holding the port and the process lock. Each PID is killed only if
    the OS still shows it as the child of the process above it in the chain (no PID
    that has been reused by another program is touched)."""
    procs = {p.pid: p for p in proctree.snapshot()}
    for i in range(len(chain) - 1, 0, -1):
        p = procs.get(chain[i])
        if p is not None and p.parent_pid == chain[i - 1]:
            proctree.kill(chain[i])


@dataclass
class Running:
    launched: subprocess.Popen[str]
    chain: list[int]          # [launched PID, ..., server PID], from the OS
    app_dir: Path
    port: int
    log: Path

    @property
    def server_pid(self) -> int:
        return self.chain[-1]


def _launch(tmp_path: Path, *, shim: bool, log_name: str = "server.log"
            ) -> Iterator[Running]:
    port = _free_port()
    app_dir = tmp_path / "app"
    log = tmp_path / log_name
    launched = _start(tmp_path, port, log, shim=shim)
    chain = [launched.pid]
    try:
        assert _wait((app_dir / run.PID_FILE).exists, 30), \
            "the server did not write its PID file"
        assert _wait(lambda: _healthy(port), 30), "the server did not answer /health"
        chain = proctree.python_chain(launched.pid)
        yield Running(launched, chain, app_dir, port, log)
    finally:
        if launched.poll() is None:
            _stop_chain(chain if len(chain) > 1 else proctree.python_chain(launched.pid))
            launched.kill()
            launched.wait(10)


@pytest.fixture()
def server(tmp_path: Path) -> Iterator[Running]:
    yield from _launch(tmp_path, shim=False)


@pytest.fixture()
def shimmed_server(tmp_path: Path) -> Iterator[Running]:
    yield from _launch(tmp_path, shim=True)


def _check_identity(srv: Running, *, launchers: int) -> dict[str, object]:
    """The PID file names exactly the server process: the one at the bottom of the
    launcher chain the OS shows, the one uvicorn reports, with its real parent."""
    pid = json.loads((srv.app_dir / run.PID_FILE).read_text(encoding="utf-8"))
    assert len(srv.chain) == launchers + 1, (
        f"expected {launchers} launcher process(es) above the server, the OS shows "
        f"the chain {srv.chain}")
    assert pid["pid"] == srv.server_pid
    assert pid["pid"] == _logged_server_pid(srv.log)
    assert pid["parent_pid"] == proctree.parent_of(srv.server_pid)
    expected_parent = srv.chain[-2] if launchers else os.getpid()
    assert pid["parent_pid"] == expected_parent
    assert pid["port"] == srv.port and len(str(pid["token"])) == 32
    written = datetime.fromisoformat(str(pid["started_utc"]))
    assert written.tzinfo is not None and abs(datetime.now(UTC) - written).total_seconds() < 120
    return pid


def _stop_and_check(srv: Running, pid: dict[str, object]) -> None:
    (srv.app_dir / run.STOP_FILE).write_text("not-the-token", encoding="utf-8")
    time.sleep(2 * run.POLL_SECONDS + 0.5)
    assert srv.launched.poll() is None  # a stale or wrong stop file is ignored
    assert proctree.parent_of(srv.server_pid) is not None  # and the server still runs
    (srv.app_dir / run.STOP_FILE).write_text(str(pid["token"]), encoding="utf-8")
    # The launcher passes the server's exit code through: 0 means a clean shutdown.
    assert srv.launched.wait(30) == 0
    assert proctree.parent_of(srv.server_pid) is None, "the server process is still alive"
    out = srv.log.read_text(encoding="utf-8")
    assert "Stop requested" in out and "Server stopped" in out
    assert not (srv.app_dir / run.PID_FILE).exists()
    assert not (srv.app_dir / run.STOP_FILE).exists()


def test_a_stop_request_with_the_token_stops_the_server_cleanly(server: Running) -> None:
    # Windows venv: Popen -> redirector -> server. Elsewhere: Popen -> server.
    pid = _check_identity(server, launchers=1 if _venv_redirector_expected() else 0)
    _stop_and_check(server, pid)


def test_behind_a_launcher_the_pid_file_names_the_server_and_the_stop_reaches_it(
        shimmed_server: Running) -> None:
    """Regression (Windows): the process a launcher returns is not the server. The PID
    file must still name the server, and the stop request must end the server itself
    (the launcher then exits with the server's code)."""
    launchers = 3 if _venv_redirector_expected() else 1  # redirector(s) + the shim
    pid = _check_identity(shimmed_server, launchers=launchers)
    assert pid["pid"] != shimmed_server.launched.pid
    _stop_and_check(shimmed_server, pid)


def test_a_second_server_on_the_same_database_leaves_the_first_ones_pid_file(
        server: Running, tmp_path: Path) -> None:
    """The second server cannot take the process lock and exits; it never writes or
    deletes the PID file, so stop.ps1 still finds the running server."""
    before = (server.app_dir / run.PID_FILE).read_text(encoding="utf-8")
    second = _start(tmp_path, _free_port(), tmp_path / "second.log")
    try:
        assert second.wait(60) != 0
    finally:
        if second.poll() is None:
            _stop_chain(proctree.python_chain(second.pid))
            second.kill()
            second.wait(10)
    assert (server.app_dir / run.PID_FILE).read_text(encoding="utf-8") == before
    assert server.launched.poll() is None
    assert json.loads(before)["pid"] == server.server_pid


def test_the_pid_file_records_this_process_and_who_started_it(tmp_path: Path) -> None:
    watcher = run.StopWatcher(tmp_path, 8123)
    before = datetime.now(UTC)
    watcher.write_pid()
    body = json.loads(watcher.pid_path.read_text(encoding="utf-8"))
    assert body["pid"] == os.getpid() and body["parent_pid"] == os.getppid()
    assert body["port"] == 8123 and body["token"] == watcher.token
    written = datetime.fromisoformat(body["started_utc"])
    # Millisecond precision: the scripts compare it with the process start time.
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}\+00:00", body["started_utc"])
    assert before.replace(microsecond=before.microsecond // 1000 * 1000) <= written
    assert not watcher.pid_path.with_name(run.PID_FILE + ".tmp").exists()


def test_cleanup_leaves_another_servers_pid_file_and_a_never_started_one_touches_nothing(
        tmp_path: Path) -> None:
    other = {"pid": 1, "parent_pid": 0, "port": 8000, "token": "f" * 32,
             "started_utc": "2026-01-01T00:00:00.000+00:00"}
    pid_path = tmp_path / run.PID_FILE
    pid_path.write_text(json.dumps(other), encoding="utf-8")
    never_started = run.StopWatcher(tmp_path, 8000)
    never_started.cleanup()
    assert json.loads(pid_path.read_text(encoding="utf-8")) == other
    started = run.StopWatcher(tmp_path, 8000)
    started._written = True  # it started, but the file now belongs to another server
    started.cleanup()
    assert json.loads(pid_path.read_text(encoding="utf-8")) == other
