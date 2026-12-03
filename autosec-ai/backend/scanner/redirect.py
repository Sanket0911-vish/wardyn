"""
Wardyn - Open Redirect Scanner

Detects open redirect vulnerabilities by injecting external URLs
into redirect-related parameters.

Detection approach:
- Identifies parameters likely used for redirection (url, next, redirect, etc.)
- Injects external URLs and checks if the server redirects to them
- Tests various bypass techniques (protocol-relative, URL-encoded, etc.)
"""

from __future__ import annotations

import httpx
from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner

REDIRECT_PARAM_NAMES = {
    "url",
    "redirect",
    "redirect_url",
    "redirect_uri",
    "next",
    "return",
    "return_url",
    "returnto",
    "rurl",
    "destination",
    "dest",
    "go",
    "goto",
    "target",
    "link",
    "to",
    "out",
    "continue",
    "forward",
    "ref",
    "callback",
    "redir",
    "return_to",
    "checkout_url",
    "login_to",
}

REDIRECT_PAYLOADS = [
    # Basic external URLs
    "https://evil-attacker.com",
    "http://evil-attacker.com",
    # Protocol-relative
    "//evil-attacker.com",
    "////evil-attacker.com",
    "///evil-attacker.com",
    # Backslash tricks (parsed differently by some frameworks)
    "/\\evil-attacker.com",
    "\\.evil-attacker.com",
    "/\\/evil-attacker.com",
    # URL encoding bypass
    "https://evil-attacker.com/%2f..",
    "https:%2f%2fevil-attacker.com",
    "https://evil-attacker%2ecom",
    # Authority confusion (credentials in URL)
    "https://evil-attacker.com?@legitimate.com",
    "https://legitimate.com@evil-attacker.com",
    "http://evil-attacker.com#@legitimate.com",
    # Missing scheme colon
    "https:evil-attacker.com",
    # Unicode / homograph
    "https://evil-attacker.com%E3%80%82com",
    # Data URL (XSS via redirect)
    "data:text/html,<script>alert(1)</script>",
]


class RedirectScanner(BaseScanner):
    name = "redirect"
    description = "Open Redirect Scanner"

    def _is_redirect_param(self, name: str) -> bool:
        name_lower = name.lower().replace("-", "_")
        return name_lower in REDIRECT_PARAM_NAMES

    async def _test_param(
        self,
        client: httpx.AsyncClient,
        url: str,
        param: str,
        method: str = "GET",
    ) -> None:
        for payload in REDIRECT_PAYLOADS:
            if method == "GET":
                resp = await self._request(
                    client,
                    "GET",
                    url,
                    params={param: payload},
                    allow_redirects=False,
                )
            else:
                resp = await self._request(
                    client,
                    "POST",
                    url,
                    data={param: payload},
                    allow_redirects=False,
                )

            if resp is None:
                continue

            # Check for redirect response
            if resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("location", "")
                if "evil-attacker.com" in location:
                    self._add_finding(
                        Vulnerability(
                            name=(
                                f"Open Redirect via {method} " f"parameter '{param}'"
                            ),
                            category="Open Redirect",
                            severity=Severity.MEDIUM,
                            url=url,
                            method=method,
                            parameter=param,
                            payload=payload,
                            evidence=f"Location: {location}",
                            description=(
                                f"The parameter '{param}' causes the server to "
                                f"redirect to an attacker-controlled URL. "
                                f"Payload: {payload} → Location: {location}"
                            ),
                            impact=(
                                "An attacker can craft links that appear to be "
                                "on the legitimate site but redirect users to "
                                "phishing pages. This abuses trust in the domain."
                            ),
                            recommendation=(
                                "1. Validate redirect URLs against an allowlist "
                                "of permitted destinations.\n"
                                "2. Use relative paths instead of full URLs.\n"
                                "3. If full URLs are needed, validate the host "
                                "against a list of trusted domains.\n"
                                "4. Display a warning page before redirecting "
                                "to external URLs."
                            ),
                            confidence="high",
                        )
                    )
                    return

            # Also check for meta refresh or JS redirect in body
            if resp.status_code == 200 and "evil-attacker.com" in resp.text:
                if any(
                    tag in resp.text.lower()
                    for tag in [
                        'http-equiv="refresh"',
                        "window.location",
                        "document.location",
                        "location.href",
                    ]
                ):
                    # Secondary verification: follow the redirect
                    # to confirm the client-side redirect actually fires
                    if method == "GET":
                        resp2 = await self._request(
                            client,
                            "GET",
                            url,
                            params={param: payload},
                            allow_redirects=True,
                        )
                    else:
                        resp2 = await self._request(
                            client,
                            "POST",
                            url,
                            data={param: payload},
                            allow_redirects=True,
                        )

                    final_url = resp2.url if resp2 else ""
                    redirect_confirmed = "evil-attacker.com" in str(final_url)

                    self._add_finding(
                        Vulnerability(
                            name=(
                                f"Open Redirect (client-side) via {method} "
                                f"parameter '{param}'"
                            ),
                            category="Open Redirect",
                            severity=Severity.MEDIUM,
                            url=url,
                            method=method,
                            parameter=param,
                            payload=payload,
                            evidence=self._snippet(resp.text, 300)
                            + (
                                f" [followed to: {final_url}]"
                                if redirect_confirmed
                                else ""
                            ),
                            description=(
                                f"The parameter '{param}' injects a URL into a "
                                f"client-side redirect mechanism (meta refresh "
                                f"or JavaScript redirect)."
                                + (
                                    " Follow-up request confirmed redirect to "
                                    "attacker domain."
                                    if redirect_confirmed
                                    else ""
                                )
                            ),
                            impact="Users can be redirected to phishing sites.",
                            recommendation=("Validate all redirect URLs server-side."),
                            confidence="high",
                        )
                    )
                    return

    async def scan(self) -> list[Vulnerability]:
        logger.info(f"[{self.name}] Starting open redirect scan (mode={self.mode})...")
        if not self._mode_allows("inject_payloads"):
            logger.info(f"[{self.name}] Safe mode — skipping redirect injection tests")
            return self.findings

        async with self._build_client() as client:
            for endpoint in self.crawl_result.endpoints:
                for param in endpoint.params:
                    if self._is_redirect_param(param):
                        await self._test_param(client, endpoint.url, param, "GET")

            for form in self.crawl_result.forms:
                for field in form.fields:
                    if self._is_redirect_param(field.name):
                        await self._test_param(
                            client, form.action, field.name, form.method
                        )

        logger.info(f"[{self.name}] Complete — {len(self.findings)} findings")
        self._log_scan_summary()
        return self.findings
