"""Rate-limit port used by public registration.

The first implementation is in-process; a shared Redis limiter can replace it
without changing the registration use case.
"""

from __future__ import annotations

from typing import Protocol


class RateLimiterPort(Protocol):
    def allow(self, key: str) -> bool: ...
