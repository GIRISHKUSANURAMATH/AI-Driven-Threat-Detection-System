"""One error format for every response the API sends.

    {"error": {"code": "...", "message": "...", "request_id": "..."}}

Messages are fixed, safe strings. Stack traces, internal paths, SQL and the
values a client sent are never put in a response.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from .context import current_request_id

logger = logging.getLogger("threat_api.errors")

STATUS_CODES: dict[int, tuple[str, str]] = {
    400: ("bad_request", "The request is not valid."),
    401: ("not_authenticated", "Authentication is required."),
    403: ("forbidden", "You do not have permission to do this."),
    404: ("not_found", "Not found."),
    405: ("method_not_allowed", "Method not allowed."),
    409: ("conflict", "The request conflicts with the current state."),
    413: ("payload_too_large", "The request body is too large."),
    415: ("unsupported_media_type", "Unsupported media type."),
    422: ("validation_error", "The request failed validation."),
    429: ("too_many_requests", "Too many requests."),
    500: ("internal_error", "An internal error occurred."),
}


class AppError(Exception):
    """An expected error with a safe, client-facing code and message."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.headers = headers


def error_body(code: str, message: str, details: Any = None) -> dict[str, Any]:
    body: dict[str, Any] = {
        "code": code,
        "message": message,
        "request_id": current_request_id(),
    }
    if details is not None:
        body["details"] = details
    return {"error": body}


def error_response(
    status_code: int,
    code: str | None = None,
    message: str | None = None,
    *,
    details: Any = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    default_code, default_message = STATUS_CODES.get(
        status_code, ("error", "The request could not be completed.")
    )
    return JSONResponse(
        error_body(code or default_code, message or default_message, details),
        status_code=status_code,
        headers=headers,
    )


# At most this many validation problems are listed in one response (a large batch
# of bad rows could otherwise produce a huge error body).
MAX_VALIDATION_DETAILS = 100


def _validation_details(exc: RequestValidationError) -> list[dict[str, Any]]:
    """Location, message and type of each problem. The submitted value is dropped."""
    details = []
    for item in exc.errors()[:MAX_VALIDATION_DETAILS]:
        details.append(
            {
                "loc": [str(part) for part in item.get("loc", ())],
                "msg": str(item.get("msg", "")),
                "type": str(item.get("type", "")),
            }
        )
    return details


async def _app_error_handler(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, AppError)
    return error_response(exc.status_code, exc.code, exc.message, headers=exc.headers)


async def _http_error_handler(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, StarletteHTTPException)
    # The framework's own detail text is replaced by the fixed message for the status.
    return error_response(exc.status_code, headers=getattr(exc, "headers", None))


async def _validation_error_handler(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, RequestValidationError)
    body = error_body(*STATUS_CODES[422], _validation_details(exc))
    total = len(exc.errors())
    if total > MAX_VALIDATION_DETAILS:
        # Only when the list was cut: say so, and how many problems there were.
        body["error"]["details_truncated"] = True
        body["error"]["error_count"] = total
    return JSONResponse(body, status_code=422)


def install_error_handlers(app: FastAPI) -> None:
    app.add_exception_handler(AppError, _app_error_handler)
    app.add_exception_handler(StarletteHTTPException, _http_error_handler)
    app.add_exception_handler(RequestValidationError, _validation_error_handler)
