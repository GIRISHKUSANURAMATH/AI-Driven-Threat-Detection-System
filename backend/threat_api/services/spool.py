"""Bounded temporary storage for CSV uploads.

Every uploaded byte goes into one spool file in a folder the API owns
(``settings.upload_spool_dir``), never into an unbounded system temp file:

* before an upload is accepted, the free space on the spool drive must stay above
  ``min_free_disk_bytes`` after adding the largest allowed upload;
* while writing, every write is checked against both byte limits before it happens:
  each spool file may never exceed ``upload_max_bytes`` (HTTP 413) and all spool files
  together may never exceed ``upload_spool_max_bytes`` (HTTP 507); the free space is
  checked again after every ``FREE_SPACE_CHECK_BYTES`` written (HTTP 507);
* running out of space while writing fails safely (HTTP 507);
* in every case the spool file is deleted as soon as the upload has been parsed or
  refused; at start-up, files left behind by a crash are deleted.

Only files this module creates (``upload-<random>.part``) are ever deleted, so a
misconfigured folder cannot cause other files to be removed. There is no result
spool file: scored results are written to the database chunk by chunk, under the
limits in ``services/runs.py`` (``StorageLimits``).
"""

from __future__ import annotations

import errno
import hashlib
import logging
import os
import re
import shutil
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from ..core.errors import AppError

logger = logging.getLogger(__name__)

SPOOL_PREFIX = "upload-"
SPOOL_SUFFIX = ".part"
_SPOOL_NAME = re.compile(r"upload-[0-9a-f]{32}\.part")
# How often (bytes written) the free space is re-checked during an upload.
FREE_SPACE_CHECK_BYTES = 1024 * 1024


class InsufficientStorage(AppError):
    def __init__(self) -> None:
        super().__init__(
            507, "insufficient_storage", "Not enough disk space to process this upload now."
        )


class SpoolLimitReached(AppError):
    def __init__(self) -> None:
        super().__init__(
            507, "spool_limit_reached", "The temporary upload storage limit has been reached."
        )


class UploadTooLarge(AppError):
    def __init__(self, limit: int) -> None:
        super().__init__(413, "upload_too_large", f"The file is larger than {limit} bytes.")


class SpoolFile:
    """One spool file being written. Tracks size, SHA-256 and NUL bytes."""

    def __init__(self, spool: Spool, path: Path, max_bytes: int) -> None:
        self._spool = spool
        self.path = path
        self._max_bytes = max_bytes
        self._handle = open(path, "xb")  # noqa: SIM115 - closed in close()
        self.size = 0
        self.contains_nul = False
        self._sha256 = hashlib.sha256()
        self._unchecked = 0  # bytes written since the last free-space check

    @property
    def sha256(self) -> str:
        return self._sha256.hexdigest()

    def write(self, data: bytes) -> None:
        if not data:
            return
        if self.size + len(data) > self._max_bytes:
            raise UploadTooLarge(self._max_bytes)
        self._unchecked += len(data)
        if self._unchecked >= FREE_SPACE_CHECK_BYTES:
            self._unchecked = 0
            if self._spool.free_bytes() < self._spool.min_free_bytes:
                logger.error("Spool write refused: free disk space below the reserve")
                raise InsufficientStorage()
        self._spool.reserve(len(data))
        try:
            self._handle.write(data)
        except OSError as exc:
            self._spool.release(len(data))
            if exc.errno in (errno.ENOSPC, getattr(errno, "EDQUOT", -1)):
                logger.error("Spool write failed: disk full")
                raise InsufficientStorage() from None
            raise
        self.size += len(data)
        self._sha256.update(data)
        if b"\x00" in data:
            self.contains_nul = True

    def finish(self) -> None:
        """Flush to disk so the file can be read back."""
        self._handle.flush()

    def close(self) -> None:
        if not self._handle.closed:
            self._handle.close()


class Spool:
    """The spool folder and its limits. Thread-safe."""

    def __init__(
        self, directory: Path, *, max_total_bytes: int, max_file_bytes: int, min_free_bytes: int
    ) -> None:
        self.directory = directory
        self.max_total_bytes = max_total_bytes
        self.max_file_bytes = max_file_bytes
        self.min_free_bytes = min_free_bytes
        self._lock = threading.Lock()
        self._in_use = 0  # bytes written by open spool files of this process

    # --- folder ---------------------------------------------------------------

    def prepare(self) -> int:
        """Create the folder if needed and delete leftovers. Returns files removed."""
        self.directory.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            os.chmod(self.directory, 0o700)
        return self.cleanup_stale()

    def _own_files(self) -> list[Path]:
        try:
            return [
                p
                for p in self.directory.iterdir()
                if _SPOOL_NAME.fullmatch(p.name) and p.is_file() and not p.is_symlink()
            ]
        except OSError:
            return []

    def cleanup_stale(self) -> int:
        """Delete spool files left by a crash or an earlier run (own files only)."""
        removed = 0
        for path in self._own_files():
            try:
                path.unlink()
                removed += 1
            except OSError:
                logger.warning("Could not delete a stale spool file")
        if removed:
            logger.info("Removed %d stale upload spool file(s)", removed)
        return removed

    def usage(self) -> int:
        """Bytes currently held by spool files on disk."""
        total = 0
        for path in self._own_files():
            try:
                total += path.stat().st_size
            except OSError:
                continue
        return total

    # --- limits ---------------------------------------------------------------

    def free_bytes(self) -> int:
        return shutil.disk_usage(self.directory).free

    def check_can_accept(self) -> None:
        """Refuse before reading a body if a maximum-size upload might not fit."""
        with self._lock:
            if max(self.usage(), self._in_use) + self.max_file_bytes > self.max_total_bytes:
                raise SpoolLimitReached()
        if self.free_bytes() - self.max_file_bytes < self.min_free_bytes:
            raise InsufficientStorage()

    def reserve(self, size: int) -> None:
        with self._lock:
            if self._in_use + size > self.max_total_bytes:
                raise SpoolLimitReached()
            self._in_use += size

    def release(self, size: int) -> None:
        with self._lock:
            self._in_use = max(0, self._in_use - size)

    # --- files ----------------------------------------------------------------

    @contextmanager
    def open(self) -> Iterator[SpoolFile]:
        """A new spool file that is always deleted when the block ends."""
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self.directory / f"{SPOOL_PREFIX}{uuid.uuid4().hex}{SPOOL_SUFFIX}"
        spool_file = SpoolFile(self, path, self.max_file_bytes)
        try:
            yield spool_file
        finally:
            spool_file.close()
            self.release(spool_file.size)
            try:
                path.unlink(missing_ok=True)
            except OSError:
                logger.error("Could not delete a spool file; it is removed at next start-up")


def check_database_space(database_file: Path | None, expected_bytes: int, min_free: int) -> None:
    """Refuse a run whose stored results might not fit on the database drive."""
    if database_file is None:
        return  # not a local file (e.g. a database server)
    folder = database_file.parent if database_file.parent.exists() else Path.cwd()
    if shutil.disk_usage(folder).free - expected_bytes < min_free:
        raise InsufficientStorage()
