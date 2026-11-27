"""Request-context middleware (pure ASGI).

For every HTTP request it:

* assigns a request ID (a well-formed incoming ``X-Request-ID`` is reused);
* rejects Host headers that are not allowed (protects a localhost API from DNS rebinding);
* rejects bodies larger than the configured limit, by header and while streaming;
* adds security headers to every response;
* turns any unhandled exception into a generic 500 error with the request ID;
* writes one access-log line: method, path (never the query string), status, duration.
"""

from __future__ import annotations

import logging
import re
import time
import uuid
from collections.abc import Iterable, Mapping
from typing import Any

from starlette.exceptions import HTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .context import request_id_var
from .errors import error_response

access_logger = logging.getLogger("threat_api.access")
error_logger = logging.getLogger("threat_api.errors")

REQUEST_ID_HEADER = "x-request-id"
_VALID_REQUEST_ID = re.compile(r"^[A-Za-z0-9-]{8,64}$")

# Strict policy for JSON API responses: nothing may be loaded, framed or executed.
API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
# Interactive docs (development only) load Swagger UI / ReDoc from the jsDelivr CDN.
DOCS_CSP = (
    "default-src 'none'; script-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; "
    "style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; "
    "img-src 'self' data: https://fastapi.tiangolo.com https://cdn.redoc.ly; "
    "connect-src 'self'; worker-src blob:; frame-ancestors 'none'; base-uri 'none'"
)
DOCS_PATHS = ("/docs", "/redoc", "/docs/oauth2-redirect")
# The dashboard (stage B7) is served from this origin: its own scripts, styles, images
# and fonts only; API calls go to the same origin. No inline scripts, no eval, no
# third-party hosts, no framing.
APP_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "font-src 'self'; connect-src 'self'; manifest-src 'self'; frame-ancestors 'none'; "
    "base-uri 'none'; form-action 'self'; object-src 'none'"
)
API_PREFIX_PATH = "/api/"


class _BodyTooLarge(HTTPException):
    """Raised while reading a streamed body that passes the limit.

    It is an HTTPException so that FastAPI's body reader re-raises it (it turns other
    exceptions into a generic 400) and the error handler answers 413.
    """

    def __init__(self) -> None:
        super().__init__(status_code=413)


def _security_headers(path: str, docs_enabled: bool, app_enabled: bool = False
                      ) -> list[tuple[bytes, bytes]]:
    if docs_enabled and path in DOCS_PATHS:
        csp = DOCS_CSP
    elif app_enabled and not path.startswith(API_PREFIX_PATH):
        csp = APP_CSP
    else:
        csp = API_CSP
    return [
        (b"x-content-type-options", b"nosniff"),
        (b"x-frame-options", b"DENY"),
        (b"referrer-policy", b"no-referrer"),
        (b"content-security-policy", csp.encode()),
        (b"cross-origin-opener-policy", b"same-origin"),
        (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
        (b"cache-control", b"no-store"),
    ]


def _header(scope: Scope, name: bytes) -> str | None:
    for key, value in scope.get("headers", []):
        if key == name:
            return str(value.decode("latin-1"))
    return None


def _loggable(text: str, limit: int = 200) -> str:
    """Escape control characters so a client cannot forge extra log lines."""
    escaped = "".join(ch if ch.isprintable() else f"\\x{ord(ch):02x}" for ch in text)
    return escaped if len(escaped) <= limit else escaped[:limit] + "..."


def _host_without_port(host: str) -> str:
    host = host.strip().lower()
    if host.startswith("["):  # IPv6 literal, e.g. [::1]:8000
        return host.split("]")[0] + "]"
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


class RequestContextMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        *,
        allowed_hosts: Iterable[str],
        max_request_bytes: int,
        docs_enabled: bool,
        body_limits: Mapping[tuple[str, str], int] | None = None,
        app_enabled: bool = False,
    ) -> None:
        self.app = app
        self.allowed_hosts = {host.lower() for host in allowed_hosts}
        self.max_request_bytes = max_request_bytes
        self.docs_enabled = docs_enabled
        self.app_enabled = app_enabled
        # Larger body limits for specific (METHOD, exact path) pairs, e.g. the CSV
        # upload route. Every other request keeps max_request_bytes.
        self.body_limits = dict(body_limits or {})

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        incoming = _header(scope, REQUEST_ID_HEADER.encode())
        valid = incoming is not None and _VALID_REQUEST_ID.match(incoming) is not None
        request_id = incoming if valid and incoming else uuid.uuid4().hex
        token = request_id_var.set(request_id)
        path = str(scope.get("path", ""))
        method = _loggable(str(scope.get("method", "")), 16)
        started = time.perf_counter()
        status_holder = {"status": 0, "started": False}
        extra_headers = _security_headers(path, self.docs_enabled, self.app_enabled) + [
            (REQUEST_ID_HEADER.encode(), request_id.encode())
        ]

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                status_holder["status"] = message["status"]
                status_holder["started"] = True
                existing = [
                    (k, v)
                    for k, v in message.get("headers", [])
                    if k not in {name for name, _ in extra_headers} and k != b"server"
                ]
                message = {**message, "headers": existing + extra_headers}
            await send(message)

        async def respond(response: Any) -> None:
            await response(scope, receive, send_with_headers)

        try:
            host = _header(scope, b"host")
            if host is None or _host_without_port(host) not in self.allowed_hosts:
                await respond(error_response(400, "invalid_host", "Host header not allowed."))
                return

            limit = self.body_limits.get(
                (str(scope.get("method", "")), path), self.max_request_bytes
            )
            declared = _header(scope, b"content-length")
            if declared is not None:
                if not declared.isdigit():
                    await respond(error_response(400))
                    return
                if int(declared) > limit:
                    await respond(error_response(413))
                    return

            received = 0

            async def limited_receive() -> Message:
                nonlocal received
                message = await receive()
                if message["type"] == "http.request":
                    received += len(message.get("body", b""))
                    if received > limit:
                        raise _BodyTooLarge()
                return message

            try:
                await self.app(scope, limited_receive, send_with_headers)
            except _BodyTooLarge:
                if status_holder["started"]:
                    raise
                await respond(error_response(413))
            except Exception:
                error_logger.exception(
                    "Unhandled error while processing %s %s", method, _loggable(path)
                )
                if status_holder["started"]:
                    raise
                await respond(error_response(500))
        finally:
            duration_ms = (time.perf_counter() - started) * 1000
            access_logger.info(
                "%s %s status=%s duration_ms=%.1f",
                method,
                _loggable(path),
                status_holder["status"],
                duration_ms,
            )
            request_id_var.reset(token)
