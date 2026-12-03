"""
Wardyn - Authentication Tester

Checks for common authentication weaknesses.

Detection approach:
- Tests login forms with default/common credentials
- Checks for user enumeration via error message differences
- Verifies account lockout mechanisms
- Checks password policy indicators
- Tests for authentication bypass patterns
"""

from __future__ import annotations

import uuid
from urllib.parse import urljoin, urlparse as _urlparse

import httpx
from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner

# Common default credential pairs (username, password)
DEFAULT_CREDS = [
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "123456"),
    ("admin", "admin123"),
    ("root", "root"),
    ("root", "toor"),
    ("test", "test"),
    ("guest", "guest"),
    ("user", "user"),
    ("administrator", "administrator"),
    ("admin", ""),
    ("admin", "1234"),
]

# User enumeration test pairs
ENUM_USERS = [
    "admin",
    "administrator",
    "root",
    "test",
    "wardyn_nonexistent_user_xyzzy",
]


class AuthScanner(BaseScanner):
    name = "auth"
    description = "Broken Authentication and Weak Login Tester"

    def _find_login_forms(self):
        """Find forms that look like login forms."""
        return [f for f in self.crawl_result.forms if f.is_login_form]

    def _get_username_field(self, form) -> str | None:
        for field in form.fields:
            if field.field_type in ("text", "email") or field.name.lower() in (
                "username",
                "user",
                "email",
                "login",
                "name",
                "uname",
            ):
                return field.name
        # Fallback: first non-password, non-hidden field
        for field in form.fields:
            if field.field_type not in ("password", "hidden", "submit", "button"):
                return field.name
        return None

    def _get_password_field(self, form) -> str | None:
        for field in form.fields:
            if field.field_type == "password":
                return field.name
        return None

    async def _test_default_creds(
        self,
        client: httpx.AsyncClient,
        form,
    ) -> None:
        """
        Test login form with default credentials.

        Detection strategy (behavioral, not keyword-based):
        1. Send a definitively-wrong credential pair first to get a baseline
           response (length, status, redirect URL).
        2. Send each default credential pair and compare against the baseline.
        3. A credential is flagged as successful only when the response
           differs *behaviorally* from the wrong-credential baseline:
           - Different status code (e.g. 302 redirect after baseline 200)
           - Significantly different body length (>200 bytes)
           - Different redirect URL (login → dashboard vs login → login)
           - Response contains a token/cookie not present in baseline

        This avoids false positives from pages that contain words like
        "dashboard" or "welcome" in navigation menus or marketing copy.
        """
        username_field = self._get_username_field(form)
        password_field = self._get_password_field(form)

        if not username_field or not password_field:
            return

        # ── Step 1: Get baseline (confirmed-wrong credentials) ──────
        wrong_data = {
            username_field: "wardyn_wrong_user_xyzzy_99999",
            password_field: "wardyn_wrong_pass_xyzzy_99999",
        }
        for field in form.fields:
            if field.field_type == "hidden" and field.name not in wrong_data:
                wrong_data[field.name] = field.value

        baseline = await self._request(
            client,
            "POST",
            form.action,
            data=wrong_data,
            allow_redirects=False,
        )
        if baseline is None:
            return

        baseline_status = baseline.status_code
        baseline_len = len(baseline.text)
        baseline_location = baseline.headers.get("location", "")
        baseline_cookies = set(baseline.cookies.keys())

        # ── Step 2: Test default credential pairs ───────────────────
        for username, password in DEFAULT_CREDS:
            data = {username_field: username, password_field: password}
            for field in form.fields:
                if field.field_type == "hidden" and field.name not in data:
                    data[field.name] = field.value

            resp = await self._request(
                client,
                "POST",
                form.action,
                data=data,
                allow_redirects=False,
            )
            if resp is None:
                continue

            resp_status = resp.status_code
            resp_len = len(resp.text)
            resp_location = resp.headers.get("location", "")
            resp_cookies = set(resp.cookies.keys())

            # Behavioral difference indicators:
            status_changed = resp_status != baseline_status
            body_differs = abs(resp_len - baseline_len) > 200
            redirect_differs = (
                resp_location != baseline_location
                and resp_location != ""
                and "login" not in resp_location.lower()
                and "signin" not in resp_location.lower()
                and "error" not in resp_location.lower()
            )
            new_cookies = resp_cookies - baseline_cookies
            got_token = bool(new_cookies)

            # Require at least 2 behavioral signals to reduce false positives,
            # OR a clear redirect away from the login page with a new session cookie.
            strong_signal = got_token and redirect_differs
            weak_signals = sum(
                [status_changed, body_differs, redirect_differs, got_token]
            )

            if strong_signal or weak_signals >= 2:
                confidence = "high" if (got_token or redirect_differs) else "medium"
                self._add_finding(
                    Vulnerability(
                        name=f"Default Credentials Accepted: {username}/{password}",
                        category="Broken Authentication",
                        severity=Severity.CRITICAL,
                        url=form.action,
                        method="POST",
                        parameter=f"{username_field}, {password_field}",
                        payload=f"{username}:{password}",
                        evidence=(
                            f"Login with {username}:{password} produced a response "
                            f"behaviorally different from wrong credentials. "
                            f"Status: {baseline_status}→{resp_status}, "
                            f"body length diff: {abs(resp_len - baseline_len)} bytes"
                            + (
                                f", redirect: {resp_location!r}"
                                if redirect_differs
                                else ""
                            )
                            + (f", new cookies: {new_cookies}" if got_token else "")
                        ),
                        description=(
                            f"The login form at {form.action} accepted default "
                            f"credentials ({username}/{password}). The response "
                            f"was behaviorally distinct from a failed login attempt."
                        ),
                        impact=(
                            "An attacker can gain immediate access to the "
                            "application with default credentials, potentially "
                            "with administrative privileges."
                        ),
                        recommendation=(
                            "1. Change all default credentials immediately.\n"
                            "2. Enforce strong password policies.\n"
                            "3. Implement account lockout after failed attempts.\n"
                            "4. Use multi-factor authentication."
                        ),
                        confidence=confidence,
                        raw_response_snippet=self._snippet(resp.text),
                    )
                )
                return  # One finding per form is sufficient

    async def _test_user_enumeration(
        self,
        client: httpx.AsyncClient,
        form,
    ) -> None:
        """Check if login error messages reveal valid usernames."""
        username_field = self._get_username_field(form)
        password_field = self._get_password_field(form)

        if not username_field or not password_field:
            return

        responses: dict[str, tuple[int, str]] = {}
        for username in ENUM_USERS:
            data = {
                username_field: username,
                password_field: "wrong_password_xyzzy_12345",
            }
            for field in form.fields:
                if field.field_type == "hidden" and field.name not in data:
                    data[field.name] = field.value

            resp = await self._request(
                client,
                "POST",
                form.action,
                data=data,
            )
            if resp is None:
                continue

            responses[username] = (resp.status_code, resp.text)

        if len(responses) < 2:
            return

        # Compare the nonexistent user response to other responses
        nonexistent_key = "wardyn_nonexistent_user_xyzzy"
        if nonexistent_key not in responses:
            return

        nx_status, nx_body = responses[nonexistent_key]
        nx_len = len(nx_body)

        for username, (status, body) in responses.items():
            if username == nonexistent_key:
                continue
            # If the response for a real-looking username is different
            if status != nx_status or abs(len(body) - nx_len) > 50:
                # Secondary: check if the difference is in error messages
                # (e.g., "user not found" vs "wrong password")
                error_indicators = [
                    "invalid user",
                    "invalid login",
                    "user not found",
                    "no account",
                    "does not exist",
                    "unknown user",
                    "incorrect password",
                    "wrong password",
                    "invalid password",
                    "invalid credentials",
                    "bad credentials",
                ]
                nx_has_error = any(e in nx_body.lower() for e in error_indicators)
                resp_has_error = any(e in body.lower() for e in error_indicators)
                different_errors = nx_has_error != resp_has_error or (
                    nx_has_error and resp_has_error and nx_body.lower() != body.lower()
                )

                # Timing difference (response time varies between valid/invalid)
                # This is a strong signal if combined with content difference
                evidence = (
                    f"User '{username}': status={status}, "
                    f"body_len={len(body)}. "
                    f"Nonexistent user: status={nx_status}, "
                    f"body_len={nx_len}. "
                    f"Difference: {abs(len(body) - nx_len)} bytes"
                    + (
                        ". Different error messages detected"
                        if different_errors
                        else ""
                    )
                )

                self._add_finding(
                    Vulnerability(
                        name="User Enumeration via Login Form",
                        category="Broken Authentication",
                        severity=Severity.HIGH,
                        url=form.action,
                        method="POST",
                        parameter=username_field,
                        evidence=evidence,
                        description=(
                            "The login form returns different responses for "
                            "valid vs invalid usernames, confirming an attacker "
                            "can enumerate valid accounts."
                            + (
                                " Different error messages for valid vs invalid "
                                "users confirm the vulnerability."
                                if different_errors
                                else ""
                            )
                        ),
                        impact=(
                            "An attacker can discover valid usernames, which "
                            "can then be used for targeted brute-force or "
                            "credential stuffing attacks."
                        ),
                        recommendation=(
                            "Use generic error messages like 'Invalid username "
                            "or password' for all login failures. Ensure "
                            "response timing is consistent."
                        ),
                        confidence="high",
                    )
                )
                return

    # ── Registration without email verification ───────────────────

    async def _test_registration_no_verification(
        self, client: httpx.AsyncClient
    ) -> None:
        """
        Register a throwaway account, then immediately try to log in.
        If login succeeds without any verification step, the app does not
        enforce email confirmation — a security gap on multi-tenant systems.
        """
        base = self.crawl_result.target_url.rstrip("/")
        tag = uuid.uuid4().hex[:8]
        test_email = f"wardyn_probe_{tag}@wardyn-test.invalid"
        test_pass = f"Wardyn_Probe_{tag}!9"

        # Common registration API paths
        reg_paths = [
            "/auth/register",
            "/api/register",
            "/api/auth/register",
            "/register",
            "/signup",
            "/api/signup",
            "/users",
            "/api/users",
            "/api/v1/users",
            "/api/v1/register",
        ]

        reg_url: str | None = None
        for path in reg_paths:
            url = urljoin(base + "/", path.lstrip("/"))
            resp = await self._request(
                client,
                "POST",
                url,
                json={
                    "email": test_email,
                    "password": test_pass,
                    "name": "Wardyn Probe",
                },
            )
            if resp and resp.status_code in (200, 201):
                reg_url = url
                break

        if not reg_url:
            return  # No registration endpoint found or none accepted

        # Immediately try to log in with the freshly created account
        login_paths = [
            "/auth/login",
            "/api/login",
            "/api/auth/login",
            "/login",
            "/signin",
            "/api/signin",
        ]
        for path in login_paths:
            login_url = urljoin(base + "/", path.lstrip("/"))
            resp = await self._request(
                client,
                "POST",
                login_url,
                json={"email": test_email, "password": test_pass},
            )
            if resp and resp.status_code == 200:
                try:
                    body = resp.json()
                except Exception:
                    body = {}
                # Confirm it's a real auth response, not just HTTP 200
                has_token = bool(
                    body.get("access_token")
                    or body.get("token")
                    or resp.cookies.get("access_token")
                    or resp.cookies.get("session")
                )
                if has_token:
                    self._add_finding(
                        Vulnerability(
                            name="Open Registration Without Email Verification",
                            category="Broken Authentication",
                            severity=Severity.MEDIUM,
                            url=reg_url,
                            method="POST",
                            evidence=(
                                f"Registered {test_email} via {reg_url}, then "
                                f"immediately logged in at {login_url} — "
                                f"received an auth token without any email confirmation."
                            ),
                            description=(
                                "The application allows new accounts to log in "
                                "immediately after registration without verifying "
                                "the email address. Anyone can create accounts "
                                "using arbitrary (including fake) email addresses "
                                "and gain full access to the platform."
                            ),
                            impact=(
                                "Spam account creation, identity spoofing, "
                                "abuse of free-tier features, bypassing invite-only "
                                "controls, and difficulty auditing user identity. "
                                "On regulated platforms this may be a compliance failure."
                            ),
                            recommendation=(
                                "1. Send a verification email on registration and "
                                "block login until the link is clicked.\n"
                                "2. Use short-lived signed tokens (e.g., JWT) in "
                                "the verification link — not guessable IDs.\n"
                                "3. Expire unverified accounts after 24–48 hours.\n"
                                "4. Consider adding CAPTCHA to the registration form "
                                "to reduce automated account creation."
                            ),
                            confidence="high",
                        )
                    )
                    return

    # ── User enumeration via registration API ──────────────────────

    async def _test_api_user_enumeration(self, client: httpx.AsyncClient) -> None:
        """
        Compare registration error messages for existing vs new emails.
        A message like 'Email already registered' leaks account existence.
        """
        base = self.crawl_result.target_url.rstrip("/")

        # Emails likely to be registered in most apps
        likely_existing = [
            "admin@example.com",
            "admin@localhost",
            f"admin@{urlparse_host(base)}",
        ]
        ghost_email = f"wardyn_ghost_{uuid.uuid4().hex[:8]}@wardyn-test.invalid"

        reg_paths = [
            "/auth/register",
            "/api/register",
            "/api/auth/register",
            "/register",
            "/signup",
            "/api/signup",
        ]

        for path in reg_paths:
            url = urljoin(base + "/", path.lstrip("/"))

            # Response for a clearly non-existent email (baseline)
            ghost_resp = await self._request(
                client,
                "POST",
                url,
                json={
                    "email": ghost_email,
                    "password": "Wardyn_Ghost!9",
                    "name": "Ghost",
                },
            )
            if ghost_resp is None or ghost_resp.status_code in (404, 405, 410):
                continue

            ghost_body = ghost_resp.text.lower()

            # Compare with likely-existing emails
            for existing_email in likely_existing:
                resp = await self._request(
                    client,
                    "POST",
                    url,
                    json={
                        "email": existing_email,
                        "password": "WrongP@ss1",
                        "name": "Test",
                    },
                )
                if resp is None:
                    continue

                existing_body = resp.text.lower()

                # Enumeration: response explicitly mentions the email exists
                enum_phrases = [
                    "already registered",
                    "already exists",
                    "already in use",
                    "already taken",
                    "email taken",
                    "account exists",
                    "email is registered",
                    "user already",
                ]
                ghost_mentions = any(p in ghost_body for p in enum_phrases)
                existing_mentions = any(p in existing_body for p in enum_phrases)

                if existing_mentions and not ghost_mentions:
                    self._add_finding(
                        Vulnerability(
                            name="User Enumeration via Registration API",
                            category="Broken Authentication",
                            severity=Severity.MEDIUM,
                            url=url,
                            method="POST",
                            parameter="email",
                            evidence=(
                                f"Registration with '{existing_email}' returned "
                                f"a response indicating the account exists, while "
                                f"a clearly fake email did not. "
                                f"Phrase found: {next(p for p in enum_phrases if p in existing_body)!r}"
                            ),
                            description=(
                                f"The registration endpoint at {url} returns "
                                f"a distinct error message ('already registered', "
                                f"'email taken', etc.) when an existing email is used. "
                                f"An attacker can silently enumerate valid accounts "
                                f"without triggering login failure counters."
                            ),
                            impact=(
                                "Attackers can compile a list of registered email "
                                "addresses for targeted phishing, credential stuffing, "
                                "or social engineering campaigns."
                            ),
                            recommendation=(
                                "Return the same generic message regardless of whether "
                                "the email is registered: 'If this email is not yet "
                                "registered, you will receive a confirmation email.'\n"
                                "This prevents enumeration while maintaining usability."
                            ),
                            confidence="high",
                        )
                    )
                    return  # One finding per endpoint class

    async def _check_password_in_url(self) -> None:
        """Check if any discovered URLs contain password-like parameters."""
        # (helper used by _test_api_user_enumeration — defined at module level below)
        for endpoint in self.crawl_result.endpoints:
            for param in endpoint.params:
                if param.lower() in ("password", "passwd", "pwd", "pass", "secret"):
                    self._add_finding(
                        Vulnerability(
                            name="Password Transmitted in URL",
                            category="Sensitive Data Exposure",
                            severity=Severity.HIGH,
                            url=endpoint.url,
                            parameter=param,
                            description=(
                                f"The URL contains a parameter named '{param}' "
                                f"which likely transmits credentials via GET. "
                                f"GET parameters are logged in server logs, "
                                f"browser history, and proxy logs."
                            ),
                            impact=(
                                "Credentials will be stored in plaintext in "
                                "server access logs, browser history, proxy logs, "
                                "and Referer headers."
                            ),
                            recommendation=(
                                "Always transmit credentials via POST in the "
                                "request body, never in URL parameters."
                            ),
                            confidence="high",
                        )
                    )

    async def scan(self) -> list[Vulnerability]:
        logger.info(f"[{self.name}] Starting authentication scan (mode={self.mode})...")

        # Password-in-URL is passive — always run
        await self._check_password_in_url()

        async with self._build_client() as client:
            # API-level enumeration: probes registration endpoint (moderate+)
            if self._mode_allows("user_enumeration"):
                await self._test_api_user_enumeration(client)

            # Registration without email verification (attack mode — creates an account)
            if self._mode_allows("inject_payloads"):
                await self._test_registration_no_verification(client)

            # Login-form tests
            login_forms = self._find_login_forms()
            logger.info(f"[{self.name}] Found {len(login_forms)} login forms")
            for form in login_forms:
                if self._mode_allows("user_enumeration"):
                    await self._test_user_enumeration(client, form)
                if self._mode_allows("default_credentials"):
                    await self._test_default_creds(client, form)

        logger.info(f"[{self.name}] Complete — {len(self.findings)} findings")
        self._log_scan_summary()
        return self.findings


def urlparse_host(url: str) -> str:
    """Return just the hostname from a URL (used for admin email guessing)."""
    try:
        return _urlparse(url).hostname or "example.com"
    except Exception:
        return "example.com"
