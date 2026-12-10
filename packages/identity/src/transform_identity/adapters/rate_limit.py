"""In-process sliding-window rate limiter.

Deliberately best-effort: a shared Redis limiter is a separate adapter behind
the same port once registration volume justifies it.
"""

from __future__ import annotations

import time


class InMemoryRateLimiter:
    def __init__(self, *, limit: int, window_seconds: float) -> None:
        self._limit = limit
        self._window = window_seconds
        self._hits: dict[str, list[float]] = {}

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        hits = [hit for hit in self._hits.get(key, []) if now - hit < self._window]
        if len(hits) >= self._limit:
            self._hits[key] = hits
            return False
        hits.append(now)
        self._hits[key] = hits
        if len(self._hits) > 10_000:  # bound the in-process table
            cutoff = now - self._window
            for stale in [k for k, v in self._hits.items() if not v or v[-1] < cutoff]:
                self._hits.pop(stale, None)
        return True
