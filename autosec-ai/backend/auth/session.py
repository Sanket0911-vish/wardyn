"""
Wardyn - Session Manager

Handles authenticated scanning by:
- Performing login via form submission
- Maintaining cookies across requests
- Supporting Bearer token auth
- Providing authenticated httpx clients to scanners
"""

from __future__ import annotations

import httpx
from loguru import logger

from backend.config import ScanConfig


class SessionManager:
    """Manages authentication state for scan sessions."""

    def __init__(self, config: ScanConfig) -> None:
        self.config = config
        self.cookies: dict[str, str] = {}
        self.auth_headers: dict[str, str] = {}
        self.is_authenticated: bool = False

    async def authenticate(self) -> bool:
        """
        Attempt to authenticate using the configured credentials.
        Returns True if authentication succeeded.
        """
        # Token-based auth (no login needed)
        if self.config.auth_token:
            self.auth_headers["Authorization"] = f"Bearer {self.config.auth_token}"
            self.is_authenticated = True
            logger.info("Using Bearer token authentication")
            return True

        # Form-based login
        if not (
            self.config.auth_url
            and self.config.auth_username
            and self.config.auth_password
        ):
            logger.info("No authentication credentials configured")
            return False

        logger.info(f"Attempting login at {self.config.auth_url}")

        try:
            async with httpx.AsyncClient(
                verify=self.config.verify_ssl,
                follow_redirects=False,
            ) as client:
                # First, GET the login page to pick up CSRF tokens
                login_page = await client.get(
                    self.config.auth_url,
                    timeout=self.config.scan_timeout,
                )

                # Try to extract CSRF token from the page
                csrf_token = self._extract_csrf_token(login_page.text)

                # Build login data — try common field name patterns
                login_data = {}
                for uname_field in ("username", "email", "user", "login"):
                    login_data[uname_field] = self.config.auth_username
                for pwd_field in ("password", "passwd", "pass"):
                    login_data[pwd_field] = self.config.auth_password

                if csrf_token:
                    login_data["csrf_token"] = csrf_token
                    login_data["csrfmiddlewaretoken"] = csrf_token
                    login_data["_token"] = csrf_token

                # Submit login
                resp = await client.post(
                    self.config.auth_url,
                    data=login_data,
                    timeout=self.config.scan_timeout,
                )
                for _ in range(5):
                    if resp.status_code in (301,302,303,307,308) and resp.headers.get("location"):
                        from urllib.parse import urljoin
                        from backend.utils.security import validate_target_url
                        try:
                            next_url = validate_target_url(urljoin(str(resp.url), resp.headers["location"]))
                        except Exception:
                            break
                        resp = await client.get(next_url, timeout=self.config.scan_timeout)
                    else:
                        break

                # Check if login succeeded by looking for indicators
                body_lower = resp.text.lower()
                success = any(
                    ind in body_lower
                    for ind in [
                        "dashboard",
                        "welcome",
                        "logout",
                        "sign out",
                        "my account",
                        "profile",
                    ]
                )
                failure = any(
                    ind in body_lower
                    for ind in [
                        "invalid",
                        "incorrect",
                        "wrong",
                        "failed",
                        "error",
                        "bad credentials",
                    ]
                )

                if success and not failure:
                    # Extract cookies
                    self.cookies = dict(client.cookies)
                    self.is_authenticated = True
                    logger.info(
                        f"Authentication successful — "
                        f"{len(self.cookies)} cookies captured"
                    )
                    return True
                else:
                    logger.warning(
                        "Authentication failed — bad credentials or unexpected response"
                    )
                    return False

        except (httpx.TimeoutException, httpx.RequestError) as exc:
            logger.error(f"Authentication request failed: {exc}")
            return False

    def _extract_csrf_token(self, html: str) -> str | None:
        """Try to extract a CSRF token from HTML."""
        from bs4 import BeautifulSoup

        soup = BeautifulSoup(html, "lxml")
        for inp in soup.find_all("input", {"type": "hidden"}):
            name = (inp.get("name") or "").lower()
            if any(tok in name for tok in ("csrf", "token", "xsrf", "_token")):
                return inp.get("value", "")

        # Check meta tags (common in SPAs)
        for meta in soup.find_all("meta"):
            name = (meta.get("name") or "").lower()
            if "csrf" in name or "xsrf" in name:
                return meta.get("content", "")

        return None

    def build_client(self) -> httpx.AsyncClient:
        """
        Build an httpx.AsyncClient with authentication state.
        Scanners should use this to make authenticated requests.
        """
        headers = {"User-Agent": self.config.user_agent}
        headers.update(self.auth_headers)

        client = httpx.AsyncClient(
            headers=headers,
            cookies=self.cookies,
            verify=self.config.verify_ssl,
        )
        return client
