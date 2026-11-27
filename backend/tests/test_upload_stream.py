"""The streaming multipart reader used by the upload endpoint."""

from __future__ import annotations

from pathlib import Path

import pytest

from threat_api.services.spool import Spool
from threat_api.services.upload_stream import (
    InvalidUpload,
    UploadStream,
    display_filename,
    multipart_boundary,
)

B = b"testboundary123"


def body(*parts: tuple[str, str | None, bytes]) -> bytes:
    out = b""
    for name, filename, content in parts:
        disposition = f'form-data; name="{name}"' + (f'; filename="{filename}"' if filename else "")
        out += b"--" + B + b"\r\nContent-Disposition: " + disposition.encode() + b"\r\n"
        out += b"Content-Type: text/csv\r\n\r\n" + content + b"\r\n"
    return out + b"--" + B + b"--\r\n"


def run(tmp_path: Path, data: bytes, chunk: int = 7) -> tuple[str, bool, bytes]:
    spool = Spool(tmp_path / "s", max_total_bytes=10**6, max_file_bytes=10**5, min_free_bytes=0)
    with spool.open() as sink:
        stream = UploadStream(B, sink)
        for start in range(0, len(data), chunk):  # tiny chunks: boundaries split across feeds
            stream.feed(data[start : start + chunk])
        filename, allow = stream.finish()
        return filename, allow, sink.path.read_bytes()


def test_one_file(tmp_path: Path) -> None:
    assert run(tmp_path, body(("file", "flows.csv", b"a,b\r\n1,2\r\n"))) == (
        "flows.csv", False, b"a,b\r\n1,2\r\n"
    )


@pytest.mark.parametrize(("value", "expected"), [(b"true", True), (b"1", True),
                                                 (b"false", False), (b" TRUE ", True)])
def test_allow_duplicate_field(tmp_path: Path, value: bytes, expected: bool) -> None:
    data = body(("allow_duplicate", None, value), ("file", "f.csv", b"x"))
    assert run(tmp_path, data)[1] is expected


@pytest.mark.parametrize(
    "data",
    [
        body(("file", "a.csv", b"x"), ("file", "b.csv", b"y")),
        body(("other", None, b"x"), ("file", "a.csv", b"x")),
        body(("allow_duplicate", None, b"yes"), ("file", "a.csv", b"x")),
        body(("allow_duplicate", None, b"x" * 20), ("file", "a.csv", b"x")),
        body(("file", None, b"no filename")),
        body(("allow_duplicate", None, b"true")),
        body(("file", "a.csv", b"x"), ("allow_duplicate", None, b"1"), ("x", None, b"1")),
        b"--" + B + b"\r\ngarbage without headers",
        b"not multipart at all",
    ],
    ids=["two-files", "unknown-field", "bad-flag", "long-flag", "no-filename", "no-file",
         "three-parts", "truncated", "garbage"],
)
def test_refused_forms(tmp_path: Path, data: bytes) -> None:
    with pytest.raises(InvalidUpload):
        run(tmp_path, data)


def test_spool_is_empty_after_a_refused_form(tmp_path: Path) -> None:
    with pytest.raises(InvalidUpload):
        run(tmp_path, body(("file", "a.csv", b"x" * 1000), ("file", "b.csv", b"y")))
    assert list((tmp_path / "s").iterdir()) == []


@pytest.mark.parametrize(
    ("raw", "shown"),
    [
        ("flows.csv", "flows.csv"),
        ("C:\\Users\\girish\\data\\flows.csv", "flows.csv"),
        ("../../etc/passwd.csv", "passwd.csv"),
        ("bad\x00name\x1b[31m.csv", "badname[31m.csv"),
        ("x" * 200 + ".csv", ("x" * 200 + ".csv")[-120:]),
    ],
)
def test_display_filename(raw: str, shown: str) -> None:
    assert display_filename(raw) == shown


@pytest.mark.parametrize(
    "content_type",
    [None, "", "text/csv", "application/json", "multipart/form-data", "multipart/mixed; boundary=x",
     "multipart/form-data; boundary=" + "x" * 201],
)
def test_content_type_must_be_multipart_with_a_boundary(content_type: str | None) -> None:
    with pytest.raises(InvalidUpload):
        multipart_boundary(content_type)


def test_boundary_is_read() -> None:
    assert multipart_boundary("multipart/form-data; boundary=abc123") == b"abc123"
