"""Bounded upload spool: limits, safe failure on full disks, cleanup."""

from __future__ import annotations

import errno
import os
from collections import namedtuple
from pathlib import Path

import pytest

from threat_api.services import spool as spool_module
from threat_api.services.spool import (
    InsufficientStorage,
    Spool,
    SpoolLimitReached,
    UploadTooLarge,
    check_database_space,
)

Usage = namedtuple("Usage", "total used free")
MB = 1024 * 1024


def make(tmp_path: Path, **limits: int) -> Spool:
    values = {"max_total_bytes": 10 * MB, "max_file_bytes": 2 * MB, "min_free_bytes": 1 * MB}
    values.update(limits)
    spool = Spool(tmp_path / "spool", **values)
    spool.prepare()
    return spool


def files(spool: Spool) -> list[str]:
    return sorted(p.name for p in spool.directory.iterdir())


def test_a_spool_file_is_always_deleted(tmp_path: Path) -> None:
    spool = make(tmp_path)
    with spool.open() as sink:
        sink.write(b"abc")
        sink.finish()
        assert sink.path.read_bytes() == b"abc" and len(files(spool)) == 1
        assert sink.size == 3
        assert sink.sha256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert files(spool) == []
    with pytest.raises(RuntimeError), spool.open() as sink:
        sink.write(b"x" * 100)
        raise RuntimeError("failure while processing")
    assert files(spool) == []  # deleted after a failure too


def test_per_file_limit(tmp_path: Path) -> None:
    spool = make(tmp_path, max_file_bytes=1000)
    with pytest.raises(UploadTooLarge), spool.open() as sink:
        sink.write(b"a" * 600)
        sink.write(b"a" * 401)
    assert files(spool) == []


def test_total_spool_limit(tmp_path: Path) -> None:
    spool = make(tmp_path, max_total_bytes=1500, max_file_bytes=1000)
    with spool.open() as first:
        first.write(b"a" * 1000)
        with pytest.raises(SpoolLimitReached), spool.open() as second:
            second.write(b"b" * 600)  # 1000 + 600 > 1500
        assert len(files(spool)) == 1
    assert files(spool) == []
    with spool.open() as again:  # space is released afterwards
        again.write(b"c" * 1000)


def test_disk_full_while_writing_fails_safely(tmp_path: Path) -> None:
    spool = make(tmp_path)

    class FullDisk:
        closed = False

        def write(self, data: bytes) -> None:
            raise OSError(errno.ENOSPC, "No space left on device")

        def flush(self) -> None: ...

        def close(self) -> None:
            self.closed = True

    with pytest.raises(InsufficientStorage) as caught, spool.open() as sink:
        sink._handle.close()
        sink._handle = FullDisk()  # type: ignore[assignment]
        sink.write(b"data")
    assert caught.value.status_code == 507 and "device" not in caught.value.message
    assert files(spool) == []
    with spool.open() as sink:  # the failed reservation was released
        sink.write(b"x" * (2 * MB))


def test_accepting_needs_room_for_a_maximum_upload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spool = make(tmp_path)
    monkeypatch.setattr(spool_module.shutil, "disk_usage", lambda _: Usage(0, 0, 3 * MB + 1))
    spool.check_can_accept()  # 3 MB free - 2 MB upload >= 1 MB reserve
    monkeypatch.setattr(spool_module.shutil, "disk_usage", lambda _: Usage(0, 0, 3 * MB - 1))
    with pytest.raises(InsufficientStorage):
        spool.check_can_accept()


def test_accepting_respects_the_total_spool_limit(tmp_path: Path) -> None:
    spool = make(tmp_path, max_total_bytes=3 * MB, max_file_bytes=2 * MB)
    (spool.directory / f"upload-{'a' * 32}.part").write_bytes(b"x" * (MB + 1))
    with pytest.raises(SpoolLimitReached):
        spool.check_can_accept()  # 1 MB+ in use + a 2 MB upload > 3 MB


def test_start_up_cleanup_deletes_only_spool_files(tmp_path: Path) -> None:
    folder = tmp_path / "spool"
    folder.mkdir()
    stale = [folder / f"upload-{c * 32}.part" for c in "ab"]
    for path in stale:
        path.write_bytes(b"left over")
    keep = [folder / "notes.txt", folder / "upload-short.part", folder / f"upload-{'c' * 32}.csv"]
    for path in keep:
        path.write_bytes(b"not ours")
    (folder / f"upload-{'d' * 32}.part").mkdir()  # a folder with a matching name
    spool = Spool(folder, max_total_bytes=MB, max_file_bytes=MB, min_free_bytes=0)
    assert spool.prepare() == 2
    assert not any(p.exists() for p in stale)
    assert all(p.exists() for p in keep)
    assert (folder / f"upload-{'d' * 32}.part").is_dir()


def test_cleanup_never_follows_links(tmp_path: Path) -> None:
    folder = tmp_path / "spool"
    folder.mkdir()
    precious = tmp_path / "precious.txt"
    precious.write_text("keep me")
    link = folder / f"upload-{'e' * 32}.part"
    try:
        link.symlink_to(precious)
    except OSError:
        pytest.skip("creating symbolic links is not permitted here")
    Spool(folder, max_total_bytes=MB, max_file_bytes=MB, min_free_bytes=0).prepare()
    assert precious.read_text() == "keep me"


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_spool_folder_is_private(tmp_path: Path) -> None:
    spool = make(tmp_path)
    assert (spool.directory.stat().st_mode & 0o777) == 0o700


def test_database_space_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    database = tmp_path / "threat.db"
    monkeypatch.setattr(spool_module.shutil, "disk_usage", lambda _: Usage(0, 0, 100 * MB))
    check_database_space(database, 50 * MB, 10 * MB)
    with pytest.raises(InsufficientStorage):
        check_database_space(database, 95 * MB, 10 * MB)
    check_database_space(None, 10**15, 10**15)  # not a local file: not checked
