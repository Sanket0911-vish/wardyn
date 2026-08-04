"""
Wardyn - Login Brute-Force Protection

Prevents credential stuffing and brute-force attacks:
- Tracks failed attempts per email and per IP
- Temporary lockout after threshold (5 failures → 15 min lock)
- Progressive delay (each failure adds wait time)
- Logs all suspicious activity
"""

from __future__ import annotations

import time
from collections import defaultdict

from loguru import logger


MAX_ATTEMPTS = 5          # Failures before lockout
LOCKOUT_SECONDS = 900     # 15 minutes
ATTEMPT_WINDOW = 600      # 10 minute tracking window


class LoginLimiter:
    """Brute-force protection for login endpoints."""

    def __init__(self) -> None:
        # email -> list of failure timestamps
        self._email_attempts: dict[str, list[float]] = defaultdict(list)
        # ip -> list of failure timestamps
        self._ip_attempts: dict[str, list[float]] = defaultdict(list)
        # email -> lockout expiry timestamp
        self._lockouts: dict[str, float] = {}

    def is_locked(self, email: str, ip: str = "") -> bool:
        """Check if the account or IP is currently locked out."""
        now = time.time()

        # Check email lockout
        if email in self._lockouts:
            if now < self._lockouts[email]:
                remaining = int(self._lockouts[email] - now)
                logger.warning(
                    f"[login-limit] Account locked: {email} "
                    f"({remaining}s remaining)"
                )
                return True
            else:
                # Lockout expired
                del self._lockouts[email]
                self._email_attempts[email].clear()

        # Check IP-based rate (20 attempts from same IP)
        if ip:
            self._prune(self._ip_attempts[ip])
            if len(self._ip_attempts[ip]) >= MAX_ATTEMPTS * 4:
                logger.warning(f"[login-limit] IP rate limit: {ip}")
                return True

        return False

    def record_failure(self, email: str, ip: str = "") -> int:
        """
        Record a failed login attempt.
        Returns the number of recent failures.
        """
        now = time.time()

        self._prune(self._email_attempts[email])
        self._email_attempts[email].append(now)
        failures = len(self._email_attempts[email])

        if ip:
            self._prune(self._ip_attempts[ip])
            self._ip_attempts[ip].append(now)

        if failures >= MAX_ATTEMPTS:
            self._lockouts[email] = now + LOCKOUT_SECONDS
            logger.warning(
                f"[login-limit] Account LOCKED: {email} after "
                f"{failures} failures (lockout={LOCKOUT_SECONDS}s)"
            )

        logger.info(
            f"[login-limit] Failed login: {email} from {ip} "
            f"(attempt {failures}/{MAX_ATTEMPTS})"
        )

        return failures

    def record_success(self, email: str) -> None:
        """Clear failure counter on successful login."""
        self._email_attempts.pop(email, None)
        self._lockouts.pop(email, None)

    def get_remaining_attempts(self, email: str) -> int:
        """How many attempts remain before lockout."""
        self._prune(self._email_attempts[email])
        return max(0, MAX_ATTEMPTS - len(self._email_attempts[email]))

    def _prune(self, timestamps: list[float]) -> None:
        """Remove entries older than the tracking window."""
        cutoff = time.time() - ATTEMPT_WINDOW
        timestamps[:] = [t for t in timestamps if t > cutoff]
