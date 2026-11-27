"""One process per database: the server and database-changing CLI commands.

``<database folder>/threat_api.lock`` is held exclusively for as long as the process
needs it (the server: its whole life). Windows: opened with no sharing at all.
POSIX: ``flock(LOCK_EX | LOCK_NB)``. The operating system releases the lock when the
process ends, including when it is killed; the file itself stays and its contents
(process id, time, command) are for diagnosis only. Handles are not inherited by
child processes. Network drives are not supported.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from types import TracebackType

from ..storage import fileops


class LockHeld(Exception):
    """Another server process or database-changing command is running."""

    def __init__(self, path: Path) -> None:
        super().__init__(
            f"Another threat-api server or database-changing command is using this "
            f"database ({path.parent}). Stop it first."
        )


class ProcessLock:
    def __init__(self, path: Path, purpose: str) -> None:
        self.path = Path(path)
        self.purpose = purpose
        self._fd = -1
        self._handle: object | None = None

    def acquire(self) -> ProcessLock:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if sys.platform == "win32":  # pragma: no cover
            try:
                self._handle = fileops.windows_lock(self.path)
            except PermissionError:
                raise LockHeld(self.path) from None
            return self
        import fcntl

        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            raise LockHeld(self.path) from None
        os.ftruncate(fd, 0)
        os.write(fd, f"pid={os.getpid()} since={time.time():.0f} for={self.purpose}\n".encode())
        self._fd = fd
        return self

    def release(self) -> None:
        if fileops.IS_WINDOWS:  # pragma: no cover
            if self._handle is not None:
                fileops.windows_close(self._handle)
                self._handle = None
            return
        if self._fd >= 0:
            os.close(self._fd)  # closing the descriptor releases the flock
            self._fd = -1

    def __enter__(self) -> ProcessLock:
        return self.acquire()

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None,
                 tb: TracebackType | None) -> None:
        self.release()
