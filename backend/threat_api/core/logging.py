"""Logging setup. Every line carries the request ID; nothing sensitive is logged."""

from __future__ import annotations

import logging

from .context import current_request_id

LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s request_id=%(request_id)s %(message)s"


class RequestIdFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.request_id = current_request_id() or "-"
        return True


def configure_logging(level: str) -> None:
    """Configure the ``threat_api`` loggers. Called by the server entry point only."""
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter(LOG_FORMAT))
    handler.addFilter(RequestIdFilter())
    logger = logging.getLogger("threat_api")
    logger.handlers[:] = [handler]
    logger.setLevel(level)
    logger.propagate = False
