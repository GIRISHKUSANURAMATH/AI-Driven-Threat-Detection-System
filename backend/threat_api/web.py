"""Serving the built dashboard (stage B7) from the API's own origin.

The dashboard is a static single-page app built into ``frontend/dist``. Serving it
here keeps one origin (no CORS, the refresh cookie stays SameSite=Strict) and one
process. Rules:

* only ``GET`` and ``HEAD``; ``/api/...`` is never answered here (unknown API paths
  keep their JSON 404);
* a request path is confined to the dist folder: no ``..``, no backslashes, no NUL,
  no drive letters, no hidden segments; the resolved file must lie inside the folder
  (symbolic links pointing outside are refused);
* only these file types are served, with a fixed content type: html, js, css, svg,
  png, ico, woff2, json, txt;
* a path without a file extension that is not a file gets ``index.html`` (client-side
  routes such as ``/alerts/12``); a missing file with an extension is a 404.

The middleware adds the dashboard's content security policy (``APP_CSP``).
"""

from __future__ import annotations

import logging
import re
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, Response

from .core.errors import error_response

logger = logging.getLogger(__name__)

CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".woff2": "font/woff2",
    ".json": "application/json",
    ".txt": "text/plain; charset=utf-8",
}
_SEGMENT = re.compile(r"^[A-Za-z0-9_.@-]{1,128}$")
MAX_PATH = 512


def resolve(dist: Path, request_path: str) -> Path | None:
    """The file to serve for ``request_path`` (no leading slash), or None."""
    if len(request_path) > MAX_PATH or "\\" in request_path or "\x00" in request_path:
        return None
    if request_path in ("", "index.html"):
        return dist / "index.html"
    parts = request_path.split("/")
    for part in parts:
        if not _SEGMENT.match(part) or part.startswith(".") or ":" in part:
            return None
    candidate = dist.joinpath(*parts)
    try:
        real = candidate.resolve(strict=True)
        root = dist.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if root not in real.parents or not real.is_file():
        return None
    if real.suffix.lower() not in CONTENT_TYPES:
        return None
    return real


def mount_frontend(app: FastAPI, dist: Path) -> bool:
    """Add the catch-all route if ``dist/index.html`` exists. Returns whether it did."""
    index = dist / "index.html"
    if not index.is_file():
        logger.info("Dashboard not built (%s missing): serving the API only", index.name)
        return False

    @app.api_route("/{full_path:path}", methods=["GET", "HEAD"], include_in_schema=False)
    def frontend(full_path: str, request: Request) -> Response:
        if full_path == "api" or full_path.startswith("api/"):
            return error_response(404, "not_found", "Not found.")
        target = resolve(dist, full_path)
        if target is None:
            last = full_path.rsplit("/", 1)[-1]
            if "." in last or not all(_SEGMENT.match(p) for p in full_path.split("/") if p):
                return error_response(404, "not_found", "Not found.")
            target = index  # a client-side route
        return FileResponse(target, media_type=CONTENT_TYPES[target.suffix.lower()])

    return True
