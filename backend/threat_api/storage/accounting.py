"""Disk reservation accounting and the upload's limited main-database transactions.

Reservation (physical; verified or detected, never claimed as strictly bounded):

* placeholder ``P0 = R(248 MiB) + M + W`` where ``R`` rounds up to whole clusters,
  ``M`` = 0.75 MiB of main-database allowance (+ one cluster if clusters > 4 KiB)
  and ``W`` = 7 MiB of WAL allowance (an estimate, not a cap);
* before each results batch the placeholder shrinks by ``R(E_max) - A_i``; after the
  batch the measured allocation ``A`` is checked and ``R(E_max) - A`` is restored;
* before each of T1-T3 the transaction's main-database and WAL shares are released
  and never restored.

Main-database transactions T1-T3 (enforced page-count growth): since stage B6 they
are admitted transactions (storage.admission): unpooled connection, ``BEGIN
IMMEDIATE``, storage state and reserve checks, ``max_page_count = page_count + 64``
(read back), writes, the net page check (D15), the pending bit, ``COMMIT``, then the
measured use is verified. WAL file size is still recorded before and after as an
observed estimate against the B5 placeholder shares.
"""

from __future__ import annotations

import logging
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy.orm import Session

from ..core.errors import AppError
from . import fileops
from .results_file import N_MAX, PAGE_SIZE
from .sqlite_caps import CapabilityError

logger = logging.getLogger(__name__)

KIB = 1024
MIB = 1024 * KIB
MAIN_PAGES_PER_TRANSACTION = 64
MAIN_SHARE = MAIN_PAGES_PER_TRANSACTION * PAGE_SIZE  # 0.25 MiB
WAL_SHARES = {"T1": 2_359_296, "T2": 2_359_296, "T3": 2_621_440}  # 2.25 / 2.25 / 2.5 MiB


class StorageReservationUnavailable(AppError):
    def __init__(self, detail: str = "") -> None:
        super().__init__(507, "storage_reservation_unavailable",
                         "Disk space for this upload could not be reserved and verified.")
        self.detail = detail


class StorageLimitReached(AppError):
    def __init__(self) -> None:
        super().__init__(507, "storage_limit_reached",
                         "The upload reached its storage limit. Nothing from it was kept.")


class InsufficientStorageDuringRun(AppError):
    def __init__(self) -> None:
        super().__init__(507, "insufficient_storage",
                         "The disk ran out of space. Nothing from the upload was kept.")


class StorageAllocationExceeded(AppError):
    def __init__(self) -> None:
        super().__init__(507, "storage_allocation_exceeded",
                         "The file system allocated more space than was reserved.")


class StorageAllocationUnverified(AppError):
    def __init__(self, detail: str = "") -> None:
        super().__init__(507, "storage_allocation_unverified",
                         "The file system's allocation could not be verified.")
        self.detail = detail


class ResultsStorageUnsupported(AppError):
    def __init__(self, detail: str = "") -> None:
        super().__init__(503, "results_storage_unsupported",
                         "Results storage is not available on this system.")
        self.detail = detail


def placeholder_size(cluster: int) -> int:
    extra = cluster if cluster > 4 * KIB else 0
    main = 3 * MAIN_SHARE + extra
    return fileops.round_up(fileops.round_up(N_MAX * PAGE_SIZE, cluster) + main
                            + sum(WAL_SHARES.values()), cluster)


@dataclass
class Reservation:
    """Holds an upload's disk space in a verified placeholder file."""

    path: Path
    cluster: int
    placeholder: fileops.Placeholder | None = None
    released: dict[str, bool] = field(default_factory=dict)
    exact: bool = True

    @classmethod
    def create(cls, path: Path) -> Reservation:
        cluster = fileops.cluster_size(path.parent)
        reservation = cls(path, cluster)
        try:
            reservation.placeholder = fileops.Placeholder(path, placeholder_size(cluster))
        except fileops.AllocationUnverified as exc:
            raise StorageReservationUnavailable(str(exc)) from exc
        except OSError as exc:
            raise StorageReservationUnavailable(str(exc)) from exc
        return reservation

    @property
    def size(self) -> int:
        return self.placeholder.size if self.placeholder else 0

    def _resize(self, size: int) -> None:
        assert self.placeholder is not None
        if size < 0:
            raise StorageAllocationUnverified("reservation accounting went negative")
        try:
            self.placeholder.resize(size)
        except fileops.AllocationUnverified as exc:
            raise InsufficientStorageDuringRun() from exc

    def release_transaction(self, name: str) -> None:
        """Release T1/T2/T3's main-database and WAL shares (never restored)."""
        if self.placeholder is None or self.released.get(name):
            return
        extra = self.cluster if (name == "T1" and self.cluster > 4 * KIB) else 0
        self._resize(self.size - (MAIN_SHARE + extra + WAL_SHARES[name]))
        self.released[name] = True

    def before_batch(self, allocated: int, max_pages: int) -> int:
        """Release this batch's allowance; returns the bytes released."""
        allowed = fileops.round_up(max_pages * PAGE_SIZE, self.cluster)
        delta = max(allowed - allocated, 0)
        self._resize(self.size - delta)
        return delta

    def after_batch(self, allocated: int, pages: int, max_pages: int) -> None:
        """Check the measured allocation and restore what the batch did not use."""
        expected = fileops.round_up(pages * PAGE_SIZE, self.cluster)
        allowed = fileops.round_up(max_pages * PAGE_SIZE, self.cluster)
        if allocated > allowed:
            raise StorageAllocationExceeded()
        if allocated < expected:
            raise StorageAllocationUnverified("allocation is smaller than the file's length")
        if allocated != expected:
            self.exact = False
        self._resize(self.size + (allowed - allocated))

    def delete(self) -> None:
        if self.placeholder is not None:
            self.placeholder.delete()
            self.placeholder = None


# --- limited main-database transactions --------------------------------------------------


@dataclass
class TransactionStats:
    name: str
    pages_before: int = 0
    pages_after: int = 0
    wal_before: int = 0
    wal_after: int = 0

    @property
    def page_growth(self) -> int:
        return self.pages_after - self.pages_before

    @property
    def wal_growth(self) -> int:  # an observed estimate, never a limit
        return self.wal_after - self.wal_before


def _wal_size(database: Path) -> int:
    try:
        return (database.parent / (database.name + "-wal")).stat().st_size
    except FileNotFoundError:
        return 0


CLASS_FOR = {"T1": "T1", "T2": "T2", "T3": "T3", "failed_run": "failed_run",
             "T3-interrupted": "T3_interrupted"}
CHAIN = {"T1": ("T2", "T3")}  # an upload is admitted only with room for its later writes
SHARE_OF = {"failed_run": "T3", "T3-interrupted": "T3"}  # the B5 placeholder share they use


@contextmanager
def limited_transaction(database_url: str, name: str, *, busy_timeout_ms: int,
                        full_sync: bool = False, run_id: str | None = None,
                        ) -> Iterator[tuple[Session, TransactionStats]]:
    """One admitted main-database write of an upload (stage B6: storage.admission).

    ``name`` is the write class (T1, T2, T3, failed_run, T3-interrupted); its
    synchronous mode comes from the class (``full_sync`` is kept for callers and must
    agree). Page growth is limited to 64 pages by SQLite (``max_page_count``) and the
    net page use is checked before COMMIT (D15). SQLITE_FULL becomes
    storage_limit_reached (at the limit) or insufficient_storage (disk full).
    ``run_id`` names the run row the write replaces (for its overflow pages); without
    it every pending or running row is counted.
    """
    from ..db.immediate import DatabaseSettingsInvalid
    from . import admission
    from . import reserve as rsv
    from .inventory import ops_for
    from .state import write_class

    class_name = CLASS_FOR[name]
    cls = write_class(class_name)
    if full_sync and not cls.full_sync:
        raise ValueError(f"{name} is not a FULL-sync class")
    where, params = (("id = ?", [run_id]) if run_id is not None
                     else ("status IN ('pending', 'running')", []))

    def overflow(raw: sqlite3.Connection) -> int:
        if cls.name == "T1":
            return 0
        return rsv.stored_row_overflow(raw, "detection_runs", where, params)

    stats = TransactionStats(name)
    try:
        with admission.admitted_transaction(
            database_url, class_name, ops=ops_for(class_name), busy_timeout_ms=busy_timeout_ms,
            overflow=overflow, chain=CHAIN.get(name, ()), chain_ops=ops_for,
        ) as (session, info):
            stats.pages_before = info.pages_before
            stats.wal_before = info.wal_before
            yield session, stats
        stats.pages_after = info.pages_after
        stats.wal_after = info.wal_after
    except admission.WriteLimitReached as exc:
        raise StorageLimitReached() from exc
    except admission.DiskFull as exc:
        raise InsufficientStorageDuringRun() from exc
    except DatabaseSettingsInvalid as exc:
        raise ResultsStorageUnsupported(exc.detail) from exc
    except CapabilityError as exc:
        raise ResultsStorageUnsupported(str(exc)) from exc
    logger.info("main-database %s: %d page(s) added (limit %d); WAL change %d bytes "
                "(observed estimate)", name, stats.page_growth, MAIN_PAGES_PER_TRANSACTION,
                stats.wal_growth)
    share = WAL_SHARES.get(SHARE_OF.get(name, name), 0)
    if stats.wal_growth > share:
        logger.warning("main-database %s: WAL grew %d bytes, above its %d-byte estimate",
                       name, stats.wal_growth, share)


def now_ms() -> float:
    return time.perf_counter()
