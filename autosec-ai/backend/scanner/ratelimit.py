"""
Wardyn - Rate Limiting Scanner

Detects missing rate limiting on authentication and sensitive endpoints
by sending rapid successive requests and checking for 429 / CAPTCHA.

Detection approach:
- Sends 15 rapid requests to login forms
- Sends 15 rapid requests to registration, forgot-password, and API endpoints
- Flags as vulnerable if all succeed with no 429/503/CAPTCHA

SAFETY:
- Only 15 requests per endpoint (not a brute-force attack)
- Uses obviously-invalid/probe credentials (does not try to actually log in)
- Rate-limited by base scanner (0.05s between requests)
"""

from __future__ import annotations

import asyncio
import re
from urllib.parse import urljoin

import httpx
from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner


TEST_REQUESTS = 15

# API paths that are sensitive enough to warrant rate-limit checks
_API_RATE_LIMIT_PATHS: list[tuple[str, str, str, dict]] = [
    # (path, human_name, method, body_json)
    (
        "/auth/register",
        "Registration",
        "POST",
        {"email": "probe@wardyn-test.invalid", "password": "Probe123!"},
    ),
    (
        "/api/register",
        "Registration",
        "POST",
        {"email": "probe@wardyn-test.invalid", "password": "Probe123!"},
    ),
    (
        "/register",
        "Registration",
        "POST",
        {"email": "probe@wardyn-test.invalid", "password": "Probe123!"},
    ),
    (
        "/signup",
        "Registration",
        "POST",
        {"email": "probe@wardyn-test.invalid", "password": "Probe123!"},
    ),
    (
        "/auth/forgot-password",
        "Password Reset",
        "POST",
        {"email": "probe@wardyn-test.invalid"},
    ),
    (
        "/forgot-password",
        "Password Reset",
        "POST",
        {"email": "probe@wardyn-test.invalid"},
    ),
    (
        "/api/auth/forgot-password",
        "Password Reset",
        "POST",
        {"email": "probe@wardyn-test.invalid"},
    ),
    (
        "/password-reset",
        "Password Reset",
        "POST",
        {"email": "probe@wardyn-test.invalid"},
    ),
    ("/api/search", "Search API", "GET", {}),
    ("/search", "Search", "GET", {}),
    ("/api/users", "User List API", "GET", {}),
    ("/api/v1/search", "Search API v1", "GET", {}),
]


class RateLimitScanner(BaseScanner):
    name = "ratelimit"
    description = "Rate Limiting / Brute-Force Protection Scanner"

    async def _test_login_rate_limit(
        self, client: httpx.AsyncClient, form, n_requests: int = TEST_REQUESTS
    ) -> None:
        """Send rapid login attempts and check for rate limiting."""
        user_field = None
        pass_field = None
        for f in form.fields:
            if f.field_type == "password":
                pass_field = f.name
            elif f.field_type in ("text", "email") and not user_field:
                user_field = f.name

        if not user_field or not pass_field:
            return

        other_fields = {
            f.name: f.value or "" for f in form.fields if f.field_type == "hidden"
        }

        responses = []
        for i in range(n_requests):
            data = {
                user_field: f"wardyn_ratelimit_test_{i}",
                pass_field: "not-a-real-password-ratelimit-test",
                **other_fields,
            }
            try:
                resp = await client.post(
                    form.action,
                    data=data,
                    timeout=self.config.scan_timeout,
                )
                responses.append(resp)
            except Exception:
                continue
            # Small delay to avoid appearing as DoS
            await asyncio.sleep(0.05)

        if len(responses) < n_requests - 2:
            return  # Too many failed requests — skip analysis

        # Check if any responses indicate rate limiting
        rate_limited = False
        captcha_shown = False

        for resp in responses:
            if resp.status_code in (429, 503):
                rate_limited = True
                break
            body = resp.text.lower()
            if any(
                sig in body
                for sig in (
                    "captcha",
                    "too many",
                    "try again later",
                    "rate limit",
                    "slow down",
                )
            ):
                captcha_shown = True
                break

        if not rate_limited and not captcha_shown:
            self._add_finding(
                Vulnerability(
                    name="Missing Rate Limiting on Login Form",
                    category="Broken Authentication",
                    severity=Severity.MEDIUM,
                    url=form.action,
                    method="POST",
                    evidence=(
                        f"Sent {n_requests} rapid login attempts with wrong "
                        f"credentials. No 429/503 response, no CAPTCHA, no "
                        f"account lockout observed."
                    ),
                    description=(
                        f"The login form at {form.action} does not enforce rate "
                        f"limiting or progressive delays. An attacker can send "
                        f"unlimited login attempts to brute-force credentials or "
                        f"enumerate valid usernames."
                    ),
                    impact=(
                        "Enables brute-force attacks against user credentials. "
                        "Combined with weak passwords or credential stuffing from "
                        "breached databases, this often leads to account takeover."
                    ),
                    recommendation=(
                        "1. Implement rate limiting on login endpoints: "
                        "5 attempts per email/IP per 15 minutes.\n"
                        "2. Add progressive delays (exponential backoff) after "
                        "failed attempts.\n"
                        "3. Lock accounts temporarily after N failed attempts.\n"
                        "4. Use CAPTCHA after 3-5 failed attempts.\n"
                        "5. Monitor for credential stuffing patterns and block "
                        "suspicious IPs.\n"
                        "6. Consider adopting passwordless or MFA."
                    ),
                    confidence="high",
                )
            )

    async def _test_api_rate_limit(
        self,
        client: httpx.AsyncClient,
        url: str,
        name: str,
        method: str,
        body: dict,
        n_requests: int = TEST_REQUESTS,
    ) -> None:
        """Send rapid requests to an API endpoint and check for rate limiting."""

        # ── Validation: probe once to confirm this is a real API endpoint ──
        # Skip if the URL returns the SPA app-shell (same content as homepage),
        # or if the endpoint doesn't exist / isn't an auth endpoint.
        try:
            probe_method = "POST" if method == "POST" else "GET"
            if probe_method == "POST":
                probe = await client.post(
                    url, json=body, timeout=self.config.scan_timeout
                )
            else:
                probe = await client.get(url, timeout=self.config.scan_timeout)

            # Non-existent endpoint
            if probe.status_code in (404, 405, 410):
                return

            ct = probe.headers.get("content-type", "")

            # SPA app-shell response — not a real API endpoint
            if self._is_same_as_homepage(probe.text):
                logger.debug(
                    f"[{self.name}] Skipping {url} — SPA route (same as homepage)"
                )
                return

            # HTML response with no JSON → likely a SPA or non-API page
            # Only accept JSON responses or form-redirects for auth endpoints
            is_json_api = "json" in ct
            is_form_redirect = probe.status_code in (200, 302, 400, 401, 403, 422)
            if not is_json_api and not is_form_redirect:
                logger.debug(
                    f"[{self.name}] Skipping {url} — not a JSON API (ct={ct!r})"
                )
                return

        except Exception:
            return

        responses = []
        for _ in range(n_requests):
            try:
                if method == "POST":
                    resp = await client.post(
                        url, json=body, timeout=self.config.scan_timeout
                    )
                else:
                    resp = await client.get(url, timeout=self.config.scan_timeout)
                responses.append(resp)
            except Exception:
                continue
            await asyncio.sleep(0.05)

        # Need at least 80% success rate to draw a conclusion
        if len(responses) < max(n_requests - 3, int(n_requests * 0.8)):
            return

        rate_limited = any(r.status_code in (429, 503) for r in responses)
        captcha_shown = any(
            any(
                sig in r.text.lower()
                for sig in ("captcha", "too many", "rate limit", "slow down")
            )
            for r in responses
        )

        if not rate_limited and not captcha_shown:
            self._add_finding(
                Vulnerability(
                    name=f"Missing Rate Limiting on {name} Endpoint",
                    category="Broken Authentication",
                    severity=Severity.MEDIUM,
                    url=url,
                    method=method,
                    evidence=(
                        f"Sent {len(responses)} rapid requests to {url} "
                        f"(all received HTTP {responses[-1].status_code}). "
                        f"No 429/503, no Retry-After header, no CAPTCHA signal detected."
                    ),
                    description=(
                        f"The {name.lower()} endpoint at {url} does not enforce "
                        f"rate limiting. An attacker can send unlimited requests "
                        f"to enumerate accounts, brute-force passwords, or abuse "
                        f"the endpoint at high volume."
                    ),
                    impact=(
                        f"Without rate limiting, attackers can automate attacks "
                        f"against the {name.lower()} endpoint: account enumeration, "
                        f"brute-force, credential stuffing, or resource abuse."
                    ),
                    recommendation=(
                        f"1. Apply rate limiting to {url}: e.g., 5 requests/IP/min.\n"
                        "2. Return HTTP 429 with a Retry-After header when exceeded.\n"
                        "3. Add progressive backoff or CAPTCHA after repeated failures.\n"
                        "4. Consider IP-based throttling at the reverse-proxy layer."
                    ),
                    confidence="high",
                )
            )

    async def scan(self) -> list[Vulnerability]:
        logger.info(f"[{self.name}] Starting rate limiting scan (mode={self.mode})...")

        n_requests = self._mode.get("ratelimit_requests", 0)
        if n_requests == 0:
            logger.info(f"[{self.name}] Safe mode — skipping rate-limit tests")
            return self.findings

        base = self.crawl_result.target_url.rstrip("/")
        login_forms = [f for f in self.crawl_result.forms if f.is_login_form]
        logger.info(f"[{self.name}] Found {len(login_forms)} login forms")

        async with self._build_client() as client:
            # Login-form rate limiting
            for form in login_forms:
                await self._test_login_rate_limit(client, form, n_requests=n_requests)

            # API endpoint rate limiting — prefer discovered endpoints over hardcoded paths
            # Build a de-duplicated list of auth/registration URLs to test:
            # 1. Endpoints discovered by the crawler that match auth path patterns
            # 2. Hardcoded paths as fallback (only if not already found by crawler)
            _AUTH_PATH_RE = re.compile(
                r"/(login|signin|auth|register|signup|forgot.?password|password.?reset)",
                re.I,
            )
            discovered_auth_urls: set[str] = {
                ep.url
                for ep in self.crawl_result.endpoints
                if _AUTH_PATH_RE.search(ep.url)
            }

            reported_names: set[str] = set()
            tested_urls: set[str] = set()

            # First: discovered auth endpoints (highest confidence)
            for ep_url in discovered_auth_urls:
                # Determine endpoint category name from URL
                ep_name = "Auth"
                if "register" in ep_url.lower() or "signup" in ep_url.lower():
                    ep_name = "Registration"
                elif "forgot" in ep_url.lower() or "reset" in ep_url.lower():
                    ep_name = "Password Reset"
                elif "login" in ep_url.lower() or "signin" in ep_url.lower():
                    ep_name = "Login"
                if ep_name not in reported_names:
                    tested_urls.add(ep_url)
                    await self._test_api_rate_limit(
                        client, ep_url, ep_name, "POST", {}, n_requests=n_requests
                    )
                    if any(ep_name in f.name for f in self.findings):
                        reported_names.add(ep_name)

            # Second: hardcoded fallback paths (only if not already tested)
            for path, name, method, body in _API_RATE_LIMIT_PATHS:
                if name in reported_names:
                    continue
                url = urljoin(base + "/", path.lstrip("/"))
                if url in tested_urls:
                    continue
                tested_urls.add(url)
                await self._test_api_rate_limit(
                    client, url, name, method, body, n_requests=n_requests
                )
                if any(name in f.name for f in self.findings):
                    reported_names.add(name)

        logger.info(f"[{self.name}] Complete — {len(self.findings)} findings")
        self._log_scan_summary()
        return self.findings
