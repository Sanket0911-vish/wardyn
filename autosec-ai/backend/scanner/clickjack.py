"""
Wardyn - Clickjacking Scanner

Checks if pages can be framed by external sites.

Detection approach:
- Checks for X-Frame-Options header
- Checks for Content-Security-Policy frame-ancestors directive
- Verifies the headers are correctly configured
"""

from __future__ import annotations

from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner


class ClickjackScanner(BaseScanner):
    name = "clickjack"
    description = "Clickjacking Protection Scanner"

    async def scan(self) -> list[Vulnerability]:
        logger.info(f"[{self.name}] Starting clickjacking scan...")

        async with self._build_client() as client:
            checked = set()
            for endpoint in self.crawl_result.endpoints:
                if endpoint.url in checked:
                    continue
                checked.add(endpoint.url)

                # Only check HTML pages
                ct = endpoint.content_type
                if ct and "text/html" not in ct and "application/xhtml" not in ct:
                    continue

                resp = await self._request(client, "GET", endpoint.url)
                if resp is None:
                    continue

                xfo = resp.headers.get("x-frame-options", "").upper()
                csp = resp.headers.get("content-security-policy", "")

                has_xfo = xfo in ("DENY", "SAMEORIGIN")
                has_csp_frame = "frame-ancestors" in csp

                if not has_xfo and not has_csp_frame:
                    self._add_finding(
                        Vulnerability(
                            name="Clickjacking - Missing Frame Protection",
                            category="Clickjacking",
                            severity=Severity.MEDIUM,
                            url=endpoint.url,
                            evidence=(
                                f"X-Frame-Options: '{xfo or 'not set'}', "
                                f"CSP frame-ancestors: "
                                f"{'present' if has_csp_frame else 'not set'}"
                            ),
                            description=(
                                f"The page {endpoint.url} does not set "
                                f"X-Frame-Options or CSP frame-ancestors. "
                                f"It can be embedded in an iframe on an "
                                f"attacker's website."
                            ),
                            impact=(
                                "An attacker can overlay this page in a "
                                "transparent iframe and trick users into "
                                "clicking hidden buttons or links (e.g., "
                                "transferring funds, changing settings)."
                            ),
                            recommendation=(
                                "1. Set X-Frame-Options: DENY (or SAMEORIGIN).\n"
                                "2. Set CSP header with: frame-ancestors 'self'.\n"
                                "3. CSP frame-ancestors is preferred as it's "
                                "more flexible and supersedes X-Frame-Options."
                            ),
                            confidence="high",
                        )
                    )
                    break  # Report once per site

        logger.info(f"[{self.name}] Complete — {len(self.findings)} findings")
        self._log_scan_summary()
        return self.findings
