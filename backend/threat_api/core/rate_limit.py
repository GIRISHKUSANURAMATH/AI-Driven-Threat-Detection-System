"""In-memory sliding-window rate limiter.

It lives in the API process, so its counts reset when the server restarts and are
not shared between processes (the server runs one worker). Every request to the
API comes from this computer, so in practice all clients share one address and
the limit acts as a limit for the whole login endpoint.
"""

from __future__ import annotations

import math
import threading
import time
from collections import deque
from collections.abc import Callable

# Stop tracking new keys past this many, so the limiter cannot grow without bound.
MAX_TRACKED_KEYS = 10_000


class SlidingWindowLimiter:
    def __init__(
        self,
        limit: int,
        window_seconds: float,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if limit < 1 or window_seconds <= 0:
            raise ValueError("limit and window must be positive")
        self.limit = limit
        self.window = float(window_seconds)
        self._clock = clock
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def hit(self, key: str) -> float | None:
        """Record one attempt. Returns None if allowed, else seconds until a retry is allowed."""
        now = self._clock()
        with self._lock:
            hits = self._hits.get(key)
            if hits is None:
                if len(self._hits) >= MAX_TRACKED_KEYS:
                    self._prune(now)
                if len(self._hits) >= MAX_TRACKED_KEYS:
                    return self.window  # fail closed when flooded with new keys
                hits = self._hits[key] = deque()
            while hits and hits[0] <= now - self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                return max(hits[0] + self.window - now, 0.0)
            hits.append(now)
            return None

    def retry_after_header(self, seconds: float) -> str:
        return str(max(1, math.ceil(seconds)))

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()

    def _prune(self, now: float) -> None:
        cutoff = now - self.window
        stale = [key for key, hits in self._hits.items() if not hits or hits[-1] <= cutoff]
        for key in stale:
            del self._hits[key]
