"""
Wardyn - Session Management Scanner

Tests session and authentication token handling for three classes of issue:

1. Debug/reset token in HTTP response
   POST to common forgot-password endpoints and inspect the JSON body.
   Some applications return the reset token or link directly in the response
   (intended as a dev shortcut) — this is a critical account-takeover vector.

2. Timing-based user enumeration (forgot-password)
   Compares response times for registered vs non-existent email addresses.
   A measurable difference (>150 ms) leaks account existence without
   triggering any login failure counter.

3. Logout token revocation
   Attempts to log in with test credentials, calls logout, then re-uses
   the original token on protected endpoints. If the server accepts it,
   the revocation mechanism is missing or broken.
"""

from __future__ import annotations

import asyncio
import time
from urllib.parse import urljoin

import httpx
from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner


# Common forgot-password / password-reset paths
FORGOT_PASSWORD_PATHS = [
    "/forgot-password",
    "/forgot_password",
    "/forgotpassword",
    "/auth/forgot-password",
    "/api/forgot-password",
    "/api/auth/forgot-password",
    "/account/forgot-password",
    "/user/forgot-password",
    "/users/password/new",
    "/password/forgot",
    "/password/reset",
    "/password-reset",
    "/reset-password",
    "/reset_password",
    "/accounts/password/reset",
]

# JSON keys that must never appear in an HTTP response body
_DEBUG_KEYS = {
    "token",
    "reset_token",
    "dev_token",
    "debug_token",
    "reset_url",
    "dev_reset_url",
    "reset_link",
    "confirm_url",
    "verification_code",
    "otp",
    "code",
    "secret",
    "hash",
}

# Login endpoints to probe for the revocation test
_LOGIN_PATHS = [
    "/login",
    "/auth/login",
    "/api/login",
    "/api/auth/login",
    "/signin",
    "/sign-in",
    "/session",
    "/sessions",
]

# Protected endpoints to probe after logout
_PROTECTED_PATHS = [
    "/api/me",
    "/api/user",
    "/api/profile",
    "/auth/me",
    "/me",
    "/profile",
    "/scans",
    "/api/scans",
    "/dashboard",
    "/api/dashboard",
]

# Throwaway credentials used only for the revocation probe
_TEST_CREDENTIALS = [
    {"email": "test@example.com", "password": "password"},
    {"email": "testuser@example.com", "password": "Test@123"},
    {"email": "demo@example.com", "password": "demo"},
    {"email": "admin@example.com", "password": "admin"},
]

# Timing difference threshold (seconds) to flag enumeration
_TIMING_THRESHOLD = 0.15  # 150 ms
_TIMING_SAMPLES = 3  # requests per email to average


class SessionScanner(BaseScanner):
    name = "session"
    description = "Session Management & Token Handling Scanner"

    def _base_url(self) -> str:
        return self.crawl_result.target_url.rstrip("/")

    @staticmethod
    def _looks_like_token(value: object) -> bool:
        """
        Return True only when the JSON field value resembles a real secret token
        (not a status code, short string, or placeholder).
        Requires: string type, ≥16 chars, not a known-benign phrase, has alphanumeric variety.
        """
        if not isinstance(value, str):
            return False
        val = value.strip()
        if len(val) < 16:
            return False
        benign = {"null", "none", "undefined", "n/a", "success", "ok", "true", "false"}
        if val.lower() in benign:
            return False
        # Must contain enough alphanumeric chars to look like a secret
        return sum(1 for c in val if c.isalnum()) >= 12

    async def _probe_post(
        self,
        client: httpx.AsyncClient,
        url: str,
        body: dict,
    ) -> httpx.Response | None:
        """POST JSON; return response or None on 404/405/410."""
        resp = await self._request(client, "POST", url, json=body)
        if resp and resp.status_code in (404, 405, 410):
            return None
        return resp

    # ── Test 1: Debug/reset token in HTTP response ────────────────

    async def _test_debug_tokens_in_response(self, client: httpx.AsyncClient) -> None:
        """Check whether forgot-password endpoints return tokens in the response."""
        probe_email = "wardyn_probe_ghost@wardyn.invalid"

        for path in FORGOT_PASSWORD_PATHS:
            url = urljoin(self._base_url() + "/", path.lstrip("/"))
            resp = await self._probe_post(client, url, {"email": probe_email})
            if resp is None:
                continue

            try:
                body = resp.json()
            except Exception:
                continue

            if not isinstance(body, dict):
                continue

            leaked_keys = [
                k
                for k in body
                if k.lower() in _DEBUG_KEYS and self._looks_like_token(body[k])
            ]
            if not leaked_keys:
                continue

            self._add_finding(
                Vulnerability(
                    name="Password Reset Token Exposed in HTTP Response",
                    category="Sensitive Data Exposure",
                    severity=Severity.CRITICAL,
                    url=url,
                    method="POST",
                    evidence=(
                        f"Response JSON contains sensitive key(s): "
                        f"{leaked_keys}  —  value(s): "
                        + ", ".join(f"{k}={str(body[k])[:40]}" for k in leaked_keys)
                    ),
                    description=(
                        f"The endpoint {url} returns a password-reset token or "
                        f"link directly in the HTTP response body "
                        f"({', '.join(leaked_keys)}). This is intended for "
                        f"development convenience but makes account takeover "
                        f"trivial: an attacker simply requests a reset for any "
                        f"email and receives the token without email access."
                    ),
                    impact=(
                        "Full account takeover of any user account without "
                        "needing access to the victim's email inbox. "
                        "Fully exploitable with a single unauthenticated request."
                    ),
                    recommendation=(
                        "Remove all token/link fields from HTTP responses entirely. "
                        "Write the reset URL to server logs only, and deliver it "
                        "exclusively by email to the account owner. "
                        "Gate any debug shortcut behind an internal-only flag that "
                        "is NEVER enabled on internet-facing deployments."
                    ),
                    confidence="high",
                )
            )
            return  # One finding of this class is enough

    # ── Test 2: Timing-based user enumeration ─────────────────────

    async def _test_timing_enumeration(self, client: httpx.AsyncClient) -> None:
        """
        Detect whether response time differs between registered and
        non-registered email addresses on forgot-password endpoints.
        """
        for path in FORGOT_PASSWORD_PATHS:
            url = urljoin(self._base_url() + "/", path.lstrip("/"))

            # Warm-up: confirm the endpoint exists
            warm = await self._probe_post(
                client, url, {"email": "warmup@wardyn.invalid"}
            )
            if warm is None:
                continue

            # Sample non-existent addresses
            times_ghost: list[float] = []
            for i in range(_TIMING_SAMPLES):
                ghost = f"wardyn_ghost_{i}_{time.monotonic_ns()}@wardyn.invalid"
                t0 = time.monotonic()
                resp = await self._probe_post(client, url, {"email": ghost})
                if resp is not None:
                    times_ghost.append(time.monotonic() - t0)
                await asyncio.sleep(0.05)

            # Sample plausible addresses (common admin/root accounts)
            times_real: list[float] = []
            for email in (
                "admin@example.com",
                "support@example.com",
                "info@example.com",
            ):
                t0 = time.monotonic()
                resp = await self._probe_post(client, url, {"email": email})
                if resp is not None:
                    times_real.append(time.monotonic() - t0)
                await asyncio.sleep(0.05)

            if not times_ghost or not times_real:
                continue

            avg_ghost = sum(times_ghost) / len(times_ghost)
            avg_real = sum(times_real) / len(times_real)
            diff = abs(avg_real - avg_ghost)

            if diff < _TIMING_THRESHOLD:
                continue

            slower = (
                "requests for registered emails were slower"
                if avg_real > avg_ghost
                else "requests for non-existent emails were slower"
            )
            self._add_finding(
                Vulnerability(
                    name="User Enumeration via Response Timing (Forgot Password)",
                    category="Broken Authentication",
                    severity=Severity.MEDIUM,
                    url=url,
                    method="POST",
                    evidence=(
                        f"Non-existent email avg: {avg_ghost*1000:.0f} ms | "
                        f"Likely-real email avg: {avg_real*1000:.0f} ms | "
                        f"Delta: {diff*1000:.0f} ms — {slower}"
                    ),
                    description=(
                        f"The forgot-password endpoint at {url} has a measurable "
                        f"timing difference of {diff*1000:.0f} ms between "
                        f"registered and non-registered email addresses. "
                        f"An attacker can silently enumerate valid accounts "
                        f"without triggering any authentication failure counter."
                    ),
                    impact=(
                        "Attackers can confirm which email addresses are registered "
                        "without any login attempt, enabling targeted phishing, "
                        "credential stuffing, and brute-force attacks against "
                        "confirmed accounts."
                    ),
                    recommendation=(
                        "Enforce a constant minimum response time (e.g., 300 ms) "
                        "for all exit paths of the endpoint regardless of whether "
                        "the email is registered. Use a timing pad: measure elapsed "
                        "time and sleep for max(0, min_delay - elapsed) before "
                        "returning. Ensure the same DB operations run on every path."
                    ),
                    confidence="high",
                )
            )
            return  # One finding per endpoint class

    # ── Test 3: Logout token revocation ──────────────────────────

    async def _test_logout_revocation(self, client: httpx.AsyncClient) -> None:
        """
        Verify tokens are invalidated server-side on logout.
        Requires being able to log in; skipped gracefully if no
        login endpoint or test credentials are accepted.
        """
        base = self._base_url()

        # Locate a login endpoint
        login_url: str | None = None
        for path in _LOGIN_PATHS:
            url = urljoin(base + "/", path.lstrip("/"))
            resp = await self._request(client, "GET", url)
            if resp and resp.status_code not in (404, 410):
                login_url = url
                break
        if not login_url:
            logger.debug(
                f"[{self.name}] No login endpoint found — skipping revocation test"
            )
            return

        # Attempt login with throwaway test credentials
        token: str | None = None
        for creds in _TEST_CREDENTIALS:
            resp = await self._request(client, "POST", login_url, json=creds)
            if resp is None or resp.status_code != 200:
                continue
            try:
                body = resp.json()
                token = (
                    body.get("access_token")
                    or body.get("token")
                    or resp.cookies.get("access_token")
                )
                if token:
                    break
            except Exception:
                continue

        if not token:
            logger.debug(f"[{self.name}] No token obtained — skipping revocation test")
            return

        # Call logout with the token
        logout_url = urljoin(base + "/", "auth/logout")
        await self._request(
            client,
            "POST",
            logout_url,
            headers={"Authorization": f"Bearer {token}"},
        )
        await asyncio.sleep(0.3)

        # Try the revoked token on protected endpoints
        for path in _PROTECTED_PATHS:
            probe_url = urljoin(base + "/", path.lstrip("/"))
            resp = await self._request(
                client,
                "GET",
                probe_url,
                headers={"Authorization": f"Bearer {token}"},
            )
            if resp and resp.status_code == 200:
                self._add_finding(
                    Vulnerability(
                        name="JWT Token Accepted After Logout (No Server-Side Revocation)",
                        category="Broken Authentication",
                        severity=Severity.HIGH,
                        url=logout_url,
                        method="POST",
                        evidence=(
                            f"Token still returns HTTP 200 on {probe_url} "
                            f"after calling {logout_url}"
                        ),
                        description=(
                            "After calling the logout endpoint, the JWT access "
                            "token remains valid and accepted by the server. "
                            "The application relies only on client-side cookie "
                            "deletion — it does not maintain a server-side "
                            "revocation list (JTI blacklist)."
                        ),
                        impact=(
                            "A stolen token (via XSS, network interception, or "
                            "log theft) remains exploitable until it expires "
                            "naturally. The victim's logout does not protect them."
                        ),
                        recommendation=(
                            "1. Maintain a JTI (JWT ID) blacklist in Redis or DB.\n"
                            "2. Add the token's JTI to the blacklist on every logout.\n"
                            "3. Validate the JTI against the blacklist on every "
                            "authenticated request.\n"
                            "4. Use short-lived access tokens (15–30 min) to limit "
                            "the exploitation window if revocation is not feasible."
                        ),
                        confidence="high",
                    )
                )
                return

    # ── Main scan ─────────────────────────────────────────────────

    async def scan(self) -> list[Vulnerability]:
        logger.info(f"[{self.name}] Starting session management scan...")

        async with self._build_client() as client:
            # Debug-token check: passive read of auth responses — always runs
            await self._test_debug_tokens_in_response(client)

            # Timing enumeration: sends real requests but no payload injection
            if self._mode_allows("user_enumeration"):
                await self._test_timing_enumeration(client)

            # Logout revocation: requires login attempt — attack mode only
            if self._mode_allows("inject_payloads"):
                await self._test_logout_revocation(client)

        logger.info(f"[{self.name}] Complete — {len(self.findings)} findings")
        self._log_scan_summary()
        return self.findings
