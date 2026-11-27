"""``scripts/test_counts.ps1``: the release check compares exact test totals.

Until 1.0.7 ``verify_release.ps1`` printed "expect N passed" but checked only the exit
code. pytest also printed no totals there (``-q`` on top of the projects' ``addopts =
"-q"``), so a wrong expectation went unnoticed: Windows has always run 31 skips, not
30. These tests run the real helper in PowerShell (``powershell.exe`` on Windows,
``pwsh`` elsewhere) on lines copied from real runs, colour codes included.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
ESC = "\x1b"


def _powershell() -> list[str] | None:
    exe = shutil.which("powershell.exe" if sys.platform == "win32" else "pwsh")
    if exe is None:
        return None
    return [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"]


POWERSHELL = _powershell()
pytestmark = pytest.mark.skipif(POWERSHELL is None,
                                reason="needs PowerShell (powershell.exe or pwsh)")


def _counts(lines: list[str], passed: int = 0, skipped: int = 0) -> dict[str, object]:
    """Get-TestCounts on ``lines``, plus Test-ExpectedCounts for (passed, skipped)."""
    assert POWERSHELL is not None
    code = (
        "$ErrorActionPreference = 'Stop'\n"
        f". '{SCRIPTS / 'test_counts.ps1'}'\n"
        "$lines = [Console]::In.ReadToEnd() | ConvertFrom-Json\n"
        "$c = Get-TestCounts ([string[]]$lines)\n"
        f"$ok = Test-ExpectedCounts $c {passed} {skipped}\n"
        "@{ found = $c.found; passed = $c.passed; skipped = $c.skipped; failed = $c.failed;"
        " errors = $c.errors; ok = $ok; text = (Format-TestCounts $c) }"
        " | ConvertTo-Json -Compress\n"
    )
    result = subprocess.run([*POWERSHELL, "-Command", code], input=json.dumps(lines),
                            capture_output=True, text=True, timeout=120, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    return dict(json.loads(result.stdout.strip().splitlines()[-1]))


def test_pytest_totals_from_a_windows_run() -> None:
    lines = ["........ [ 99%]", "SKIPPED [8] tests\\test_crash_recovery.py:44: uses SIGKILL",
             "1905 passed, 31 skipped in 401.22s (0:06:41)"]
    got = _counts(lines, 1905, 31)
    assert (got["found"], got["passed"], got["skipped"], got["ok"]) == (True, 1905, 31, True)
    assert got["text"] == "1905 passed, 31 skipped, 0 failed, 0 errors"


def test_a_wrong_expectation_is_refused() -> None:
    """The old expectation (1906 passed, 30 skipped) against the real Windows totals."""
    assert _counts(["1905 passed, 31 skipped in 401.22s"], 1906, 30)["ok"] is False


def test_failures_and_errors_are_refused_even_with_matching_passes() -> None:
    got = _counts(["2 failed, 1905 passed, 31 skipped, 1 error in 399.10s"], 1905, 31)
    assert (got["failed"], got["errors"], got["ok"]) == (2, 1, False)


def test_no_totals_printed_is_refused() -> None:
    """The silent ``-qq`` output: only progress dots, no summary line."""
    got = _counts(["......................... [100%]"], 113, 0)
    assert (got["found"], got["ok"]) == (False, False)
    assert got["text"] == "no totals printed"


def test_vitest_totals_with_colour_codes() -> None:
    line = (f"{ESC}[2m      Tests {ESC}[22m {ESC}[1m{ESC}[32m41 passed{ESC}[39m{ESC}[22m"
            f"{ESC}[90m (41){ESC}[39m")
    files = f"{ESC}[2m Test Files {ESC}[22m {ESC}[1m{ESC}[32m3 passed{ESC}[39m{ESC}[22m"
    got = _counts([files, line], 41, 0)
    assert (got["found"], got["passed"], got["ok"]) == (True, 41, True)
    failing = _counts(["      Tests  1 failed | 40 passed (41)"], 40, 0)
    assert (failing["failed"], failing["ok"]) == (1, False)


def test_verify_release_checks_exact_totals() -> None:
    """The release script loads the helper, checks every suite's totals and no longer
    passes a second -q to pytest."""
    text = (SCRIPTS / "verify_release.ps1").read_text(encoding="utf-8")
    assert ". (Join-Path $PSScriptRoot 'test_counts.ps1')" in text
    for suite in ("Ml", "Backend", "Frontend"):
        assert f"(Test-ExpectedCounts $n $Expect{suite}Passed $Expect{suite}Skipped)" in text
    assert "@('-m', 'pytest', '-q', '-p', 'no:cacheprovider')" not in text
    assert "@('-m', 'pytest', '-q', '-p', 'no:cacheprovider', '-rs')" not in text
