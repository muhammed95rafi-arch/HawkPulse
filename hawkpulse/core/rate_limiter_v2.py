"""
Alternate rate limiter (v2), kept separate from core/rate_limiter.py.
Simple single-bucket async token bucket, no per-host tracking.
"""

from __future__ import annotations

import asyncio
import time


class AsyncRateLimiter:
    """Simple async rate limiter enforcing max requests per second."""

    def __init__(self, rate_per_sec: float = 10.0, burst: int = 10) -> None:
        self.rate = max(0.1, rate_per_sec)
        self.capacity = max(1, burst)
        self._tokens = float(self.capacity)
        self._last_update = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_update
            self._last_update = now
            self._tokens = min(self.capacity, self._tokens + elapsed * self.rate)

            if self._tokens < 1.0:
                wait_time = (1.0 - self._tokens) / self.rate
                await asyncio.sleep(wait_time)
                self._tokens = 0.0
                self._last_update = time.monotonic()
            else:
                self._tokens -= 1.0
