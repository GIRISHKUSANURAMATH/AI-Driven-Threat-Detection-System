"""Stage B9: ``scripts\\stop.ps1`` against real processes.

Runs the real script (Windows PowerShell 5.1 ``powershell.exe`` on Windows; ``pwsh``
elsewhere, when installed) on a copy of the scripts in a temporary project folder, so
the real ``data\\app`` is never touched. Covers the Windows process shape: the process
a launcher gets back is not the server (``proctree``).

* a server behind a launcher is stopped gracefully through its own PID and token;
* a stale PID file whose PID now belongs to another program stops nothing, even with
  ``-Force``, and that program keeps running;
* a PID file naming a process that no longer exists reports "not running".
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import proctree
import pytest
from test_run_stop import SHIM, _env, _free_port, _healthy, _stop_chain, _wait

from threat_api import run

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"


def _powershell() -> list[str] | None:
    if sys.platform == "win32":
        exe = shutil.which("powershell.exe")  # Windows PowerShell 5.1, as the scripts target
    else:
        exe = shutil.which("pwsh")
    if exe is None or not proctree.SUPPORTED:
        return None
    return [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"]


POWERSHELL = _powershell()
pytestmark = pytest.mark.skipif(POWERSHELL is None,
                                reason="needs PowerShell (powershell.exe or pwsh) and the "
                                       "OS process tree")


@pytest.fixture()
def project(tmp_path: Path) -> Path:
    """A throwaway project root with the operating scripts and an empty data\\app."""
    root = tmp_path / "proj"
    (root / "scripts").mkdir(parents=True)
    for name in ("common.ps1", "stop.ps1"):
        shutil.copy2(SCRIPTS / name, root / "scripts" / name)
    (root / "data" / "app").mkdir(parents=True)
    return root


def _stop_ps1(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    assert POWERSHELL is not None
    return subprocess.run([*POWERSHELL, "-File", str(root / "scripts" / "stop.ps1"), *args],
                          capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=120)


def _server_env(root: Path, tmp_path: Path) -> dict[str, str]:
    env = _env(tmp_path)
    env["THREAT_API_DATABASE_URL"] = \
        f"sqlite:///{(root / 'data' / 'app' / 'threat.db').as_posix()}"
    return env


@pytest.fixture()
def sleeper() -> Iterator[list[int]]:
    """An unrelated Python process (``[launched PID, ..., process PID]``)."""
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    chain = [proc.pid]
    try:
        assert _wait(lambda: proctree.parent_of(proc.pid) is not None, 10)
        time.sleep(1.0)  # let a redirector start its child
        chain = proctree.python_chain(proc.pid)
        yield chain
    finally:
        _stop_chain(chain)
        proc.kill()
        proc.wait(10)


def test_stop_ps1_stops_a_server_behind_a_launcher_gracefully(project: Path,
                                                             tmp_path: Path) -> None:
    port = _free_port()
    log = tmp_path / "server.log"
    with log.open("w", encoding="utf-8") as out:
        launched = subprocess.Popen(
            [sys.executable, str(SHIM), "-m", "threat_api.run", "--port", str(port)],
            cwd=SCRIPTS.parent / "backend", env=_server_env(project, tmp_path),
            stdout=out, stderr=subprocess.STDOUT, text=True)
    pid_file = project / "data" / "app" / run.PID_FILE
    chain = [launched.pid]
    try:
        assert _wait(pid_file.exists, 30) and _wait(lambda: _healthy(port), 30)
        chain = proctree.python_chain(launched.pid)
        server_pid = json.loads(pid_file.read_text(encoding="utf-8"))["pid"]
        assert server_pid == chain[-1] != launched.pid

        result = _stop_ps1(project, "-TimeoutSeconds", "60")
        assert result.returncode == 0, result.stdout + result.stderr
        assert f"Asking the server (process {server_pid}) to stop" in result.stdout
        assert "SERVER STOPPED (graceful shutdown)." in result.stdout
        assert launched.wait(30) == 0  # the server's own exit code, passed through
        assert proctree.parent_of(server_pid) is None
        text = log.read_text(encoding="utf-8")
        assert "Stop requested" in text and "Server stopped" in text
        assert not pid_file.exists()
        assert not (project / "data" / "app" / run.STOP_FILE).exists()
    finally:
        if launched.poll() is None:
            _stop_chain(chain)
            launched.kill()
            launched.wait(10)


def test_stop_ps1_never_stops_a_program_that_reused_a_stale_pid(
        project: Path, sleeper: list[int]) -> None:
    """The PID file was written a minute before the process now holding that PID
    started: that process is not the server. Even -Force stops nothing."""
    victim = sleeper[-1]
    written = datetime.now(UTC) - timedelta(minutes=1)
    pid_file = project / "data" / "app" / run.PID_FILE
    pid_file.write_text(json.dumps({
        "pid": victim, "parent_pid": 1, "port": 8000, "token": "a" * 32,
        "started_utc": written.isoformat(timespec="milliseconds")}), encoding="utf-8")

    result = _stop_ps1(project, "-Force", "-TimeoutSeconds", "1")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "NOT RUNNING: data\\app\\server.pid is stale" in result.stdout
    assert "reused the PID" in result.stdout and "Nothing was stopped." in result.stdout
    assert "KILLED" not in result.stdout
    time.sleep(1.0)
    assert proctree.parent_of(victim) is not None, "an unrelated process was stopped"
    assert not (project / "data" / "app" / run.STOP_FILE).exists()  # no stop request sent
    assert pid_file.exists()  # left for the next server to replace


def test_stop_ps1_reports_not_running_for_a_pid_that_no_longer_exists(
        project: Path) -> None:
    gone = subprocess.Popen([sys.executable, "-c", "pass"])
    gone.wait(30)
    pid_file = project / "data" / "app" / run.PID_FILE
    pid_file.write_text(json.dumps({
        "pid": gone.pid, "parent_pid": os.getpid(), "port": 8000, "token": "b" * 32,
        "started_utc": datetime.now(UTC).isoformat(timespec="milliseconds")}),
        encoding="utf-8")
    if proctree.parent_of(gone.pid) is not None:
        pytest.skip("the PID was reused immediately; nothing to test")
    result = _stop_ps1(project, "-Force", "-TimeoutSeconds", "1")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "is stale" in result.stdout and "is not running" in result.stdout
    assert not (project / "data" / "app" / run.STOP_FILE).exists()


def test_the_pid_file_time_is_read_the_same_as_string_or_date(project: Path) -> None:
    """Windows PowerShell 5.1 keeps the JSON time as a string; PowerShell 7 may convert
    it. Both must give the same UTC instant."""
    assert POWERSHELL is not None
    common = project / "scripts" / "common.ps1"
    command = (
        f". '{common}'; "
        "$s = [pscustomobject]@{ started_utc = '2026-11-25T10:20:30.456+00:00' }; "
        "$d = [pscustomobject]@{ started_utc = [datetime]::SpecifyKind("
        "[datetime]'2026-11-25T10:20:30.456', 'Utc') }; "
        "(Get-PidFileWrittenUtc $s).ToString('o'); (Get-PidFileWrittenUtc $d).ToString('o')")
    result = subprocess.run([*POWERSHELL, "-Command", command], capture_output=True,
                            text=True, encoding="utf-8", errors="replace", timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr
    lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    assert lines == ["2026-11-25T10:20:30.4560000Z"] * 2
