"""
Wardyn - Rate Limiter & Concurrent Scan Limiter

Prevents abuse of the API:
1. RateLimiter — per-IP request throttling
2. ScanLimiter — limits concurrent active scans
"""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict

from loguru import logger


class RateLimiter:
    """
    Token-bucket rate limiter per client IP.
    Defaults: 10 requests per minute per IP.
    """

    def __init__(
        self,
        max_requests: int = 10,
        window_seconds: int = 60,
    ) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._requests: dict[str, list[float]] = defaultdict(list)

    def is_allowed(self, client_ip: str) -> bool:
        """Check if a request from this IP should be allowed."""
        now = time.time()
        window_start = now - self.window_seconds

        # Prune old entries
        self._requests[client_ip] = [
            t for t in self._requests[client_ip] if t > window_start
        ]

        if len(self._requests[client_ip]) >= self.max_requests:
            logger.warning(
                f"[rate-limit] IP {client_ip} exceeded "
                f"{self.max_requests} requests/{self.window_seconds}s"
            )
            return False

        self._requests[client_ip].append(now)
        return True

    def remaining(self, client_ip: str) -> int:
        """How many requests remain in the current window."""
        now = time.time()
        window_start = now - self.window_seconds
        recent = [
            t for t in self._requests.get(client_ip, []) if t > window_start
        ]
        return max(0, self.max_requests - len(recent))


class ScanLimiter:
    """
    Limits the number of concurrent active scans.
    Prevents resource exhaustion.
    """

    def __init__(self, max_concurrent: int = 3) -> None:
        self.max_concurrent = max_concurrent
        self._semaphore = asyncio.Semaphore(max_concurrent)
        self._active_count = 0

    @property
    def active_scans(self) -> int:
        return self._active_count

    @property
    def available_slots(self) -> int:
        return self.max_concurrent - self._active_count

    async def acquire(self) -> bool:
        """Try to acquire a scan slot. Returns False if at capacity."""
        if self._active_count >= self.max_concurrent:
            logger.warning(
                f"[scan-limit] Rejected: {self._active_count}/"
                f"{self.max_concurrent} slots in use"
            )
            return False

        await self._semaphore.acquire()
        self._active_count += 1
        logger.info(
            f"[scan-limit] Acquired slot: {self._active_count}/"
            f"{self.max_concurrent} active"
        )
        return True

    def release(self) -> None:
        """Release a scan slot."""
        self._semaphore.release()
        self._active_count = max(0, self._active_count - 1)
        logger.info(
            f"[scan-limit] Released slot: {self._active_count}/"
            f"{self.max_concurrent} active"
        )
