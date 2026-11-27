"""Streaming multipart/form-data reader for the CSV upload endpoint.

The request body is fed chunk by chunk into python-multipart's parser and the
file part is written straight into a bounded spool file (see ``spool.py``), so
the framework never buffers the upload in an unbounded temporary file.

Accepted form: exactly one ``file`` part (with a filename) and, optionally, one
small ``allow_duplicate`` field. Anything else is refused.
"""

from __future__ import annotations

import re

from python_multipart.exceptions import MultipartParseError
from python_multipart.multipart import MultipartParser, parse_options_header

from ..core.errors import AppError
from .spool import SpoolFile

MAX_PARTS = 2
MAX_FIELD_BYTES = 16
MAX_FILENAME_INPUT = 1024
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class InvalidUpload(AppError):
    def __init__(self, detail: str) -> None:
        super().__init__(422, "invalid_upload", detail)


def multipart_boundary(content_type: str | None) -> bytes:
    """The boundary of a multipart/form-data request, or InvalidUpload."""
    if not content_type:
        raise InvalidUpload("Send the file as multipart/form-data.")
    kind, options = parse_options_header(content_type)
    boundary = options.get(b"boundary")
    if kind != b"multipart/form-data" or not boundary or len(boundary) > 200:
        raise InvalidUpload("Send the file as multipart/form-data.")
    return boundary


def display_filename(raw: str) -> str:
    """A safe display label: last path part, no control characters, at most 120 chars.

    The label is only stored and shown. It is never used to open or create a file.
    """
    name = re.split(r"[\\/]", raw)[-1]
    name = _CONTROL.sub("", name).strip()
    return name[-120:] if len(name) > 120 else name


class UploadStream:
    def __init__(self, boundary: bytes, sink: SpoolFile) -> None:
        self._sink = sink
        self._parts = 0
        self._header_field = b""
        self._header_value = b""
        self._headers: dict[bytes, bytes] = {}
        self._target: str | None = None
        self.filename: str | None = None
        self.allow_duplicate_raw = b""
        self._have_field = False
        self._parser = MultipartParser(
            boundary,
            callbacks={
                "on_part_begin": self._part_begin,
                "on_header_field": self._header_field_data,
                "on_header_value": self._header_value_data,
                "on_header_end": self._header_end,
                "on_headers_finished": self._headers_finished,
                "on_part_data": self._part_data,
            },
            max_header_count=8,
            max_header_size=4224,
        )

    # --- python-multipart callbacks ------------------------------------------

    def _part_begin(self) -> None:
        self._parts += 1
        if self._parts > MAX_PARTS:
            raise InvalidUpload("Send only one 'file' field (and optionally 'allow_duplicate').")
        self._headers = {}
        self._target = None

    def _header_field_data(self, data: bytes, start: int, end: int) -> None:
        self._header_field += data[start:end]

    def _header_value_data(self, data: bytes, start: int, end: int) -> None:
        self._header_value += data[start:end]

    def _header_end(self) -> None:
        self._headers[self._header_field.strip().lower()] = self._header_value.strip()
        self._header_field = b""
        self._header_value = b""

    def _headers_finished(self) -> None:
        disposition, options = parse_options_header(
            self._headers.get(b"content-disposition", b"")
        )
        name = options.get(b"name")
        if disposition != b"form-data" or name is None:
            raise InvalidUpload("Malformed form field.")
        if name == b"file":
            if self.filename is not None:
                raise InvalidUpload("Send exactly one file.")
            raw = options.get(b"filename")
            if raw is None or len(raw) > MAX_FILENAME_INPUT:
                raise InvalidUpload("The 'file' field must be a file with a name.")
            self.filename = display_filename(raw.decode("utf-8", errors="replace"))
            self._target = "file"
        elif name == b"allow_duplicate" and not self._have_field:
            self._have_field = True
            self._target = "allow_duplicate"
        else:
            raise InvalidUpload("Unexpected form field; send only 'file' and 'allow_duplicate'.")

    def _part_data(self, data: bytes, start: int, end: int) -> None:
        chunk = data[start:end]
        if self._target == "file":
            self._sink.write(chunk)
        elif self._target == "allow_duplicate":
            self.allow_duplicate_raw += chunk
            if len(self.allow_duplicate_raw) > MAX_FIELD_BYTES:
                raise InvalidUpload("'allow_duplicate' must be 'true' or 'false'.")

    # --- feeding --------------------------------------------------------------

    def feed(self, chunk: bytes) -> None:
        try:
            self._parser.write(chunk)
        except MultipartParseError:
            raise InvalidUpload("Malformed multipart body.") from None

    def finish(self) -> tuple[str, bool]:
        """(display filename, allow_duplicate) once the whole body has been fed."""
        try:
            self._parser.finalize()
        except MultipartParseError:
            raise InvalidUpload("Malformed multipart body.") from None
        if self.filename is None:
            raise InvalidUpload("No 'file' field was sent.")
        self._sink.finish()
        raw = self.allow_duplicate_raw.strip().lower()
        if raw not in (b"", b"true", b"false", b"1", b"0"):
            raise InvalidUpload("'allow_duplicate' must be 'true' or 'false'.")
        return self.filename, raw in (b"true", b"1")
