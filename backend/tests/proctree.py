"""The operating system's own view of the process tree, for the server-process tests.

A process launched as ``.venv\\Scripts\\python.exe`` on Windows is CPython's venv
redirector: it starts the base ``python.exe`` as its child and waits for it. The PID
that ``subprocess.Popen`` returns is then the redirector's, not the server's. These
helpers let a test find the server process from the OS, independently of anything the
server writes about itself, so the PID-file assertion stays exact.

Windows: a Toolhelp32 snapshot (``CreateToolhelp32Snapshot``). Linux: ``/proc``.
Other systems are not supported (the tests that need this skip there).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import NamedTuple

SUPPORTED = sys.platform == "win32" or Path("/proc/self/stat").exists()


class Proc(NamedTuple):
    pid: int
    parent_pid: int
    name: str


def _windows_snapshot() -> list[Proc]:
    if sys.platform != "win32":  # also tells mypy the rest is Windows-only
        raise RuntimeError("Toolhelp32 is Windows-only")
    import ctypes
    from ctypes import wintypes

    TH32CS_SNAPPROCESS = 0x00000002
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD),
                    ("th32DefaultHeapID", ctypes.c_size_t),
                    ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD),
                    ("pcPriClassBase", ctypes.c_long), ("dwFlags", wintypes.DWORD),
                    ("szExeFile", wintypes.WCHAR * 260)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap is None or snap == INVALID_HANDLE_VALUE:
        raise ctypes.WinError(ctypes.get_last_error())
    out: list[Proc] = []
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            out.append(Proc(int(entry.th32ProcessID), int(entry.th32ParentProcessID),
                            str(entry.szExeFile)))
            ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snap)
    return out


def _linux_snapshot() -> list[Proc]:
    out: list[Proc] = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat = (entry / "stat").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue  # exited meanwhile
        # "pid (comm) state ppid ...": comm may contain spaces and parentheses.
        name = stat[stat.index("(") + 1:stat.rindex(")")]
        fields = stat[stat.rindex(")") + 2:].split()
        out.append(Proc(int(entry.name), int(fields[1]), name))
    return out


def snapshot() -> list[Proc]:
    if not SUPPORTED:
        raise RuntimeError("process tree is not available on this system")
    return _windows_snapshot() if sys.platform == "win32" else _linux_snapshot()


def _is_python(name: str) -> bool:
    return os.path.basename(name).lower().startswith("python")


def python_children(pid: int, procs: list[Proc] | None = None) -> list[Proc]:
    """Live Python processes whose parent is ``pid`` (helpers such as conhost.exe that
    Windows may attach are not Python and are ignored)."""
    procs = snapshot() if procs is None else procs
    return [p for p in procs if p.parent_pid == pid and p.pid != pid and _is_python(p.name)]


def python_chain(root: int) -> list[int]:
    """``root`` followed by each single Python child below it, down to the last one:
    ``[launcher, ..., server]``. ``[root]`` when root started no Python child. Raises if
    a process in the chain has more than one Python child (the tree is not a launcher
    chain, so no server can be singled out)."""
    procs = snapshot()
    chain = [root]
    while True:
        kids = python_children(chain[-1], procs)
        if not kids:
            return chain
        if len(kids) > 1:
            raise AssertionError(f"process {chain[-1]} has several Python children: "
                                 f"{sorted(k.pid for k in kids)}")
        chain.append(kids[0].pid)


def parent_of(pid: int) -> int | None:
    for p in snapshot():
        if p.pid == pid:
            return p.parent_pid
    return None


def kill(pid: int) -> None:
    """Terminate one process (TerminateProcess on Windows, SIGKILL elsewhere)."""
    import signal

    if sys.platform == "win32":
        sig = signal.SIGTERM  # os.kill calls TerminateProcess on Windows
    else:
        sig = signal.SIGKILL
    try:
        os.kill(pid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        pass  # already gone
