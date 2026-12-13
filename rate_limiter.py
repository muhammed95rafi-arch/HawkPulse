"""
Per-host token-bucket rate limiter.

Every outbound request in every module should go through
`await limiter.acquire(hostname)` before the request fires, so no single
host is ever hit faster than the engagement's rules_of_engagement allow.
"""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict


class _TokenBucket:
    def __init__(self, rate_per_second: float, burst: int) -> None:
        self.rate = rate_per_second
        self.capacity = burst
        self.tokens = float(burst)
        self.last_refill = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            now = time.monotonic()
            elapsed = now - self.last_refill
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
            self.last_refill = now

            if self.tokens < 1:
                wait_time = (1 - self.tokens) / self.rate
                await asyncio.sleep(wait_time)
                self.tokens = 0
                self.last_refill = time.monotonic()
            else:
                self.tokens -= 1


class RateLimiter:
    """
    Maintains one token bucket per hostname so a slow host doesn't stall
    requests to other in-scope hosts, and a fast host never exceeds the
    configured ceiling.
    """

    def __init__(self, requests_per_second: float = 2.0, burst: int = 5, per_host: bool = True) -> None:
        self.requests_per_second = requests_per_second
        self.burst = burst
        self.per_host = per_host
        self._buckets: dict[str, _TokenBucket] = defaultdict(
            lambda: _TokenBucket(self.requests_per_second, self.burst)
        )
        self._global_bucket = _TokenBucket(requests_per_second, burst)

    async def acquire(self, hostname: str = "_global") -> None:
        if self.per_host:
            await self._buckets[hostname].acquire()
        else:
            await self._global_bucket.acquire()
