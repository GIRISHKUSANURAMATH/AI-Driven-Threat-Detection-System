"""Platform file operations used by results storage (Windows and POSIX).

Everything that the storage design depends on happens here, behind one interface:

* ``Guard``: an open handle on a file. On Windows it can deny other processes write,
  rename and delete access while it is open (``share_read_only=True``). On POSIX
  there is no such locking; the same calls work, but they only *detect* changes.
* identity, logical size and physical allocation of the open file;
* SHA-256 read through the open handle;
* flushing to disk (``FlushFileBuffers`` / ``fsync``, ``F_FULLFSYNC`` on macOS);
* renaming that never replaces an existing file (Windows: through the handle with
  ``ReplaceIfExists = FALSE``; POSIX: ``link`` + folder sync + ``unlink``);
* deleting through the handle (Windows) or by path (POSIX);
* a physically allocated placeholder file (``Placeholder``), verified after every
  change.

The Windows code uses only the standard library (``ctypes`` and ``kernel32``).
"""

from __future__ import annotations

import errno
import hashlib
import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

IS_WINDOWS = sys.platform == "win32"
READ_CHUNK = 1024 * 1024


class StorageUnsupported(Exception):
    """The platform or volume cannot give the guarantees results storage needs."""


class AllocationUnverified(Exception):
    """A placeholder's physical allocation could not be confirmed."""


@dataclass(frozen=True)
class Identity:
    device: int
    index: int


# --- Windows -------------------------------------------------------------------------

if IS_WINDOWS:  # pragma: no cover - exercised only by the Windows test run
    import ctypes
    from ctypes import wintypes

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined,unused-ignore]

    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    DELETE = 0x00010000
    FILE_READ_ATTRIBUTES = 0x0080
    FILE_SHARE_READ = 0x1
    FILE_SHARE_WRITE = 0x2
    FILE_SHARE_DELETE = 0x4
    OPEN_EXISTING = 3
    CREATE_NEW = 1
    OPEN_ALWAYS = 4
    FILE_ATTRIBUTE_NORMAL = 0x80
    FILE_ATTRIBUTE_REPARSE_POINT = 0x400
    FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
    FILE_ATTRIBUTE_SPARSE_FILE = 0x200
    FILE_ATTRIBUTE_COMPRESSED = 0x800
    INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
    FileStandardInfo = 1
    FileRenameInfo = 3
    FileDispositionInfo = 4
    FileAllocationInfo = 5
    FileEndOfFileInfo = 6
    ERROR_FILE_EXISTS = 80
    ERROR_ALREADY_EXISTS = 183
    ERROR_SHARING_VIOLATION = 32
    ERROR_LOCK_VIOLATION = 33

    class _BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", wintypes.DWORD),
            ("ftCreationTime", wintypes.FILETIME),
            ("ftLastAccessTime", wintypes.FILETIME),
            ("ftLastWriteTime", wintypes.FILETIME),
            ("dwVolumeSerialNumber", wintypes.DWORD),
            ("nFileSizeHigh", wintypes.DWORD),
            ("nFileSizeLow", wintypes.DWORD),
            ("nNumberOfLinks", wintypes.DWORD),
            ("nFileIndexHigh", wintypes.DWORD),
            ("nFileIndexLow", wintypes.DWORD),
        ]

    class _FILE_STANDARD_INFO(ctypes.Structure):
        _fields_ = [
            ("AllocationSize", ctypes.c_longlong),
            ("EndOfFile", ctypes.c_longlong),
            ("NumberOfLinks", wintypes.DWORD),
            ("DeletePending", wintypes.BOOLEAN),
            ("Directory", wintypes.BOOLEAN),
        ]

    class _FILE_RENAME_INFO(ctypes.Structure):
        _fields_ = [
            ("Flags", wintypes.DWORD),  # union with BOOLEAN ReplaceIfExists
            ("RootDirectory", wintypes.HANDLE),
            ("FileNameLength", wintypes.DWORD),
            ("FileName", wintypes.WCHAR * 1),
        ]

    class _LARGE(ctypes.Structure):
        _fields_ = [("QuadPart", ctypes.c_longlong)]

    class _DISPOSITION(ctypes.Structure):
        _fields_ = [("DeleteFile", wintypes.BOOLEAN)]

    _k32.CreateFileW.restype = wintypes.HANDLE
    _k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.ReadFile.argtypes = [
        wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID,
    ]
    _k32.SetFilePointerEx.argtypes = [
        wintypes.HANDLE, ctypes.c_longlong, ctypes.POINTER(ctypes.c_longlong), wintypes.DWORD,
    ]
    _k32.FlushFileBuffers.argtypes = [wintypes.HANDLE]
    _k32.GetFileInformationByHandle.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(_BY_HANDLE_FILE_INFORMATION),
    ]
    _k32.GetFileInformationByHandleEx.argtypes = [
        wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
    ]
    _k32.SetFileInformationByHandle.argtypes = [
        wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
    ]
    _k32.GetFinalPathNameByHandleW.argtypes = [
        wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD,
    ]
    _k32.GetCompressedFileSizeW.restype = wintypes.DWORD
    _k32.GetCompressedFileSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
    _k32.GetVolumeInformationByHandleW.argtypes = [
        wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR,
        wintypes.DWORD,
    ]
    _k32.GetDiskFreeSpaceW.argtypes = [
        wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
    ]

    def _fail(what: str) -> OSError:
        code = ctypes.get_last_error()  # type: ignore[attr-defined,unused-ignore]
        if code in (ERROR_FILE_EXISTS, ERROR_ALREADY_EXISTS):
            return FileExistsError(errno.EEXIST, f"{what}: the target already exists")
        if code in (ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION):
            return PermissionError(errno.EACCES, f"{what}: the file is in use (sharing)")
        return OSError(errno.EIO, f"{what} failed (Windows error {code})")

    def _open(path: Path, access: int, share: int, disposition: int,
              flags: int = FILE_ATTRIBUTE_NORMAL) -> int:
        handle = _k32.CreateFileW(str(path), access, share, None, disposition, flags, None)
        if handle in (None, INVALID_HANDLE_VALUE):
            raise _fail(f"open {path.name}")
        return int(handle)

    def _info(handle: int) -> Any:
        info = _BY_HANDLE_FILE_INFORMATION()
        if not _k32.GetFileInformationByHandle(handle, ctypes.byref(info)):
            raise _fail("read file information")
        return info

    def _standard(handle: int) -> Any:
        info = _FILE_STANDARD_INFO()
        if not _k32.GetFileInformationByHandleEx(
            handle, FileStandardInfo, ctypes.byref(info), ctypes.sizeof(info)
        ):
            raise _fail("read allocation")
        return info

    def _set_large(handle: int, klass: int, value: int, what: str) -> None:
        data = _LARGE(value)
        if not _k32.SetFileInformationByHandle(
            handle, klass, ctypes.byref(data), ctypes.sizeof(data)
        ):
            raise _fail(what)

    def _compressed_size(path: Path) -> int:
        high = wintypes.DWORD(0)
        low = _k32.GetCompressedFileSizeW(str(path), ctypes.byref(high))
        error = ctypes.get_last_error()  # type: ignore[attr-defined,unused-ignore]
        if low == 0xFFFFFFFF and error != 0:
            raise _fail("read on-disk size")
        return (high.value << 32) | low

    def _filesystem(handle: int) -> str:
        name = ctypes.create_unicode_buffer(64)
        if not _k32.GetVolumeInformationByHandleW(
            handle, None, 0, None, None, None, name, 64
        ):
            raise _fail("read volume information")
        return name.value

    def windows_cluster_size(folder: Path) -> int:
        anchor = os.path.splitdrive(str(folder.resolve()))[0] + "\\"
        sectors, size = wintypes.DWORD(0), wintypes.DWORD(0)
        free, total = wintypes.DWORD(0), wintypes.DWORD(0)
        if not _k32.GetDiskFreeSpaceW(anchor, ctypes.byref(sectors), ctypes.byref(size),
                                      ctypes.byref(free), ctypes.byref(total)):
            raise _fail("read cluster size")
        return int(sectors.value) * int(size.value)


# --- the shared interface ----------------------------------------------------------------


def cluster_size(folder: Path) -> int:
    """The allocation unit of the volume holding ``folder``."""
    if sys.platform == "win32":  # pragma: no cover
        return windows_cluster_size(folder)
    value = os.statvfs(folder).f_frsize
    return int(value) if value > 0 else 4096


def has_free_space(folder: Path, size: int) -> bool:
    """Whether ``folder``'s drive still has ``size`` bytes free.

    Used to tell SQLite's page limit from a full disk after SQLITE_FULL (both report
    "database or disk is full"); this is a heuristic, not a guarantee.
    """
    import shutil

    try:
        return shutil.disk_usage(folder).free >= size
    except OSError:
        return False


def round_up(size: int, cluster: int) -> int:
    return -(-size // cluster) * cluster


def fsync_folder(folder: Path) -> None:
    """Make renames and deletions in ``folder`` durable (POSIX only; see module notes)."""
    if IS_WINDOWS:  # pragma: no cover - Windows offers no unprivileged folder sync
        return
    fd = os.open(folder, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _posix_full_sync(fd: int) -> None:
    if sys.platform == "darwin":  # pragma: no cover
        import fcntl

        fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
    else:
        os.fsync(fd)


@dataclass(frozen=True)
class MoveOutcome:
    """Folder flushes of a completed move: ``succeeded``, ``failed``, ``not_attempted``
    (POSIX, source: the original name was kept) or ``not_performed`` (Windows)."""

    destination_flush: str
    source_flush: str
    original_kept: bool


class Guard:
    """An open handle on one file, used to check, flush, hash, rename and delete it.

    ``share_read_only=True`` (Windows) makes other processes' attempts to write, rename,
    replace or delete the file fail for as long as the guard is open.
    """

    def __init__(self, path: Path, *, write: bool = False, delete: bool = False,
                 share_read_only: bool = True) -> None:
        self.path = Path(path)
        self._closed = False
        if IS_WINDOWS:  # pragma: no cover
            access = GENERIC_READ | (GENERIC_WRITE if write else 0) | (DELETE if delete else 0)
            share = FILE_SHARE_READ if share_read_only else (
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
            )
            # Open a reparse point (symbolic link, junction) itself rather than its
            # target, then refuse it, as the POSIX branch does with O_NOFOLLOW.
            self._handle = _open(self.path, access, share, OPEN_EXISTING,
                                 FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT)
            self._fd = -1
            if _info(self._handle).dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT:
                _k32.CloseHandle(self._handle)
                raise OSError(errno.EINVAL, f"{self.path.name} is not a regular file")
        else:
            self._handle = 0
            st = os.lstat(self.path)
            if not stat.S_ISREG(st.st_mode):
                raise OSError(errno.EINVAL, f"{self.path.name} is not a regular file")
            self._fd = os.open(self.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))

    # identity and sizes
    def identity(self) -> Identity:
        if IS_WINDOWS:  # pragma: no cover
            info = _info(self._handle)
            return Identity(info.dwVolumeSerialNumber,
                            (info.nFileIndexHigh << 32) | info.nFileIndexLow)
        st = os.fstat(self._fd)
        return Identity(st.st_dev, st.st_ino)

    def size(self) -> int:
        if IS_WINDOWS:  # pragma: no cover
            return int(_standard(self._handle).EndOfFile)
        return os.fstat(self._fd).st_size

    def links(self) -> int:
        if IS_WINDOWS:  # pragma: no cover
            return int(_info(self._handle).nNumberOfLinks)
        return os.fstat(self._fd).st_nlink

    def allocated(self) -> int:
        if sys.platform == "win32":  # pragma: no cover
            return int(_standard(self._handle).AllocationSize)
        return os.fstat(self._fd).st_blocks * 512

    def sha256(self) -> str:
        digest = hashlib.sha256()
        if sys.platform == "win32":  # pragma: no cover
            if not _k32.SetFilePointerEx(self._handle, 0, None, 0):
                raise _fail("seek")
            buffer = ctypes.create_string_buffer(READ_CHUNK)
            read = wintypes.DWORD(0)
            while True:
                if not _k32.ReadFile(self._handle, buffer, READ_CHUNK, ctypes.byref(read), None):
                    raise _fail("read")
                if read.value == 0:
                    break
                digest.update(buffer.raw[: read.value])
        else:
            offset = 0
            while True:
                chunk = os.pread(self._fd, READ_CHUNK, offset)
                if not chunk:
                    break
                digest.update(chunk)
                offset += len(chunk)
        return digest.hexdigest()

    def flush(self) -> None:
        if IS_WINDOWS:  # pragma: no cover
            if not _k32.FlushFileBuffers(self._handle):
                raise _fail("flush")
        else:
            _posix_full_sync(self._fd)

    def final_path(self) -> str:
        if IS_WINDOWS:  # pragma: no cover
            buffer = ctypes.create_unicode_buffer(32768)
            if not _k32.GetFinalPathNameByHandleW(self._handle, buffer, 32768, 0):
                raise _fail("read final path")
            return buffer.value
        return str(self.path)

    def check_plain_file(self) -> None:
        """Refuse compressed, sparse or non-local storage (Windows)."""
        if IS_WINDOWS:  # pragma: no cover
            attributes = _info(self._handle).dwFileAttributes
            if attributes & (FILE_ATTRIBUTE_COMPRESSED | FILE_ATTRIBUTE_SPARSE_FILE):
                raise StorageUnsupported("compressed or sparse file")
            if _filesystem(self._handle) not in ("NTFS", "ReFS"):
                raise StorageUnsupported("not a local NTFS or ReFS volume")

    # moving and deleting
    def rename_noreplace(self, target: Path) -> None:
        """Rename this file to ``target``; never replaces an existing file.

        Raises FileExistsError (and changes nothing) when ``target`` exists.
        """
        target = Path(target)
        if IS_WINDOWS:  # pragma: no cover
            name = str(target.resolve())
            size = ctypes.sizeof(_FILE_RENAME_INFO) + len(name) * ctypes.sizeof(wintypes.WCHAR)
            raw = ctypes.create_string_buffer(size)
            info = _FILE_RENAME_INFO.from_buffer(raw)
            info.Flags = 0  # ReplaceIfExists = FALSE
            info.RootDirectory = None
            info.FileNameLength = len(name) * ctypes.sizeof(wintypes.WCHAR)
            source = ctypes.create_unicode_buffer(name)
            ctypes.memmove(ctypes.addressof(info) + _FILE_RENAME_INFO.FileName.offset,
                           source, info.FileNameLength)
            if not _k32.SetFileInformationByHandle(self._handle, FileRenameInfo, raw, size):
                raise _fail(f"rename to {target.name}")
            self.path = target
            return
        mine = self.identity()
        os.link(self.path, target)  # EEXIST if it exists: nothing is replaced
        fsync_folder(target.parent)
        st = os.lstat(target)
        if Identity(st.st_dev, st.st_ino) != mine:  # pragma: no cover - defensive
            raise OSError(errno.EIO, "the new name does not refer to this file")
        os.unlink(self.path)
        fsync_folder(self.path.parent)
        self.path = target

    def move_noreplace(self, target: Path) -> MoveOutcome:
        """Like ``rename_noreplace`` but reports each folder flush instead of raising.

        Used for quarantine, where a move that has happened must be recorded as such.
        Raises FileExistsError (and changes nothing) when ``target`` exists. On POSIX, if
        flushing the destination folder fails after the hard link, the original name is
        kept: removing it could leave no durable name. Windows has no unprivileged folder
        flush, so both are ``not_performed`` there.
        """
        target = Path(target)
        if IS_WINDOWS:  # pragma: no cover
            self.rename_noreplace(target)
            return MoveOutcome("not_performed", "not_performed", original_kept=False)
        mine = self.identity()
        os.link(self.path, target)  # EEXIST if it exists: nothing is replaced
        try:
            fsync_folder(target.parent)
        except OSError:
            return MoveOutcome("failed", "not_attempted", original_kept=True)
        st = os.lstat(target)
        if Identity(st.st_dev, st.st_ino) != mine:  # pragma: no cover - defensive
            raise OSError(errno.EIO, "the new name does not refer to this file")
        source = self.path.parent
        os.unlink(self.path)
        self.path = target
        try:
            fsync_folder(source)
        except OSError:
            return MoveOutcome("succeeded", "failed", original_kept=False)
        return MoveOutcome("succeeded", "succeeded", original_kept=False)

    def delete(self) -> None:
        """Delete the file (Windows: through this handle, so the file checked is the file
        deleted). The guard is closed afterwards."""
        if IS_WINDOWS:  # pragma: no cover
            data = _DISPOSITION(True)
            if not _k32.SetFileInformationByHandle(
                self._handle, FileDispositionInfo, ctypes.byref(data), ctypes.sizeof(data)
            ):
                raise _fail("delete")
            self.close()
            return
        os.unlink(self.path)
        fsync_folder(self.path.parent)
        self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if IS_WINDOWS:  # pragma: no cover
            _k32.CloseHandle(self._handle)
        else:
            os.close(self._fd)

    def __enter__(self) -> Guard:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def identity_of(path: Path) -> Identity | None:
    """Identity of the file at ``path`` (never follows a symbolic link), or None."""
    try:
        with Guard(path, share_read_only=False) as guard:
            return guard.identity()
    except (FileNotFoundError, OSError):
        return None


def allocated_size(path: Path) -> int:
    """Physical allocation of ``path`` after flushing it (counts delayed allocation)."""
    if sys.platform == "win32":  # pragma: no cover
        handle = _open(path, FILE_READ_ATTRIBUTES,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, OPEN_EXISTING)
        try:
            return int(_standard(handle).AllocationSize)
        finally:
            _k32.CloseHandle(handle)
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
        return os.fstat(fd).st_blocks * 512
    finally:
        os.close(fd)


def create_empty(path: Path) -> None:
    """Create an empty file; fails if anything exists at ``path``."""
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)


class Placeholder:
    """A physically allocated file that holds disk space for one run.

    Its size is changed with ``resize`` and verified after every change; any doubt about
    the allocation raises ``AllocationUnverified``.
    """

    def __init__(self, path: Path, size: int) -> None:
        self.path = Path(path)
        self.size = 0
        if IS_WINDOWS:  # pragma: no cover
            self._handle = _open(self.path, GENERIC_READ | GENERIC_WRITE | DELETE, 0, CREATE_NEW)
            self._fd = -1
        else:
            self._handle = 0
            self._fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        try:
            if IS_WINDOWS:  # pragma: no cover
                attributes = _info(self._handle).dwFileAttributes
                if attributes & (FILE_ATTRIBUTE_COMPRESSED | FILE_ATTRIBUTE_SPARSE_FILE):
                    raise AllocationUnverified("the placeholder would be compressed or sparse")
                if _filesystem(self._handle) not in ("NTFS", "ReFS"):
                    raise AllocationUnverified("not a local NTFS or ReFS volume")
            elif not hasattr(os, "posix_fallocate"):  # pragma: no cover - macOS
                raise AllocationUnverified("posix_fallocate is not available")
            self.resize(size)
        except BaseException:
            self.delete()
            raise

    def allocated(self) -> int:
        if sys.platform == "win32":  # pragma: no cover
            return int(_standard(self._handle).AllocationSize)
        return os.fstat(self._fd).st_blocks * 512

    def resize(self, size: int) -> None:
        if size < 0:
            raise AllocationUnverified("negative placeholder size")
        try:
            if sys.platform == "win32":  # pragma: no cover
                _set_large(self._handle, FileEndOfFileInfo, size, "resize placeholder")
                _set_large(self._handle, FileAllocationInfo, size, "allocate placeholder")
            else:
                os.ftruncate(self._fd, size)
                if size:
                    os.posix_fallocate(self._fd, 0, size)
        except OSError as exc:
            if exc.errno in (errno.ENOSPC, errno.EDQUOT):
                raise AllocationUnverified("not enough disk space for the placeholder") from exc
            if exc.errno in (errno.EOPNOTSUPP, errno.EINVAL, getattr(errno, "ENOTSUP", 95)):
                raise AllocationUnverified("the file system cannot allocate space") from exc
            raise AllocationUnverified(f"placeholder allocation failed: {exc}") from exc
        self.size = size
        self.verify()

    def verify(self) -> None:
        allocated = self.allocated()
        if allocated < self.size:
            raise AllocationUnverified(
                f"placeholder allocation {allocated} is below the requested {self.size}"
            )
        if IS_WINDOWS:  # pragma: no cover
            if _compressed_size(self.path) < self.size:
                raise AllocationUnverified("the placeholder's on-disk size is too small")

    def delete(self) -> None:
        try:
            if IS_WINDOWS:  # pragma: no cover
                if self._handle:
                    data = _DISPOSITION(True)
                    _k32.SetFileInformationByHandle(
                        self._handle, FileDispositionInfo, ctypes.byref(data),
                        ctypes.sizeof(data))
                    _k32.CloseHandle(self._handle)
                    self._handle = 0
            else:
                if self._fd >= 0:
                    os.close(self._fd)
                    self._fd = -1
                try:
                    os.unlink(self.path)
                except FileNotFoundError:
                    pass
        except OSError:  # pragma: no cover - recovery deletes leftovers
            pass


def windows_lock(path: Path) -> Any:  # pragma: no cover
    """Open ``path`` for writing, sharing reads only.

    Every lock holder opens with write access, so a second holder gets a sharing
    violation (PermissionError) while the lock is held. Readers may still read the
    (empty) file; nobody else can write, rename or delete it while it is held."""
    return _open(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, OPEN_ALWAYS)


def windows_close(handle: Any) -> None:  # pragma: no cover
    _k32.CloseHandle(handle)
