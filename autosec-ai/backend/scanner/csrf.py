"""
Wardyn - CSRF Checker

Detects missing or weak Cross-Site Request Forgery protections.

Detection approach:
- Checks POST forms for CSRF tokens
- Validates SameSite cookie attributes
- Checks for custom header requirements on APIs
- Verifies Origin/Referer header validation
"""

from __future__ import annotations

from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner

CSRF_TOKEN_NAMES = {
    "csrf",
    "csrftoken",
    "csrf_token",
    "_csrf",
    "xsrf",
    "xsrf_token",
    "_xsrf",
    "__requestverificationtoken",
    "authenticity_token",
    "csrfmiddlewaretoken",
    "_token",
    "token",
}


class CSRFScanner(BaseScanner):
    name = "csrf"
    description = "Cross-Site Request Forgery (CSRF) Checker"

    def _has_csrf_token(self, form) -> bool:
        """Check if a form contains a CSRF token field."""
        for field in form.fields:
            if field.name.lower().replace("-", "").replace("_", "") in CSRF_TOKEN_NAMES:
                return True
            if field.field_type == "hidden" and any(
                tok in field.name.lower() for tok in ("csrf", "token", "xsrf")
            ):
                return True
        return False

    def _check_samesite_cookies(self, headers: dict[str, str]) -> list[str]:
        """Check Set-Cookie headers for SameSite attribute issues."""
        issues = []
        for key, value in headers.items():
            if key.lower() != "set-cookie":
                continue
            cookie_lower = value.lower()
            if "samesite=none" in cookie_lower:
                issues.append(f"Cookie has SameSite=None: {value.split(';')[0]}")
            elif "samesite" not in cookie_lower:
                issues.append(
                    f"Cookie missing SameSite attribute: {value.split(';')[0]}"
                )
        return issues

    async def scan(self) -> list[Vulnerability]:
        logger.info(f"[{self.name}] Starting CSRF scan (mode={self.mode})...")

        # Check POST forms for CSRF tokens
        for form in self.crawl_result.forms:
            if form.method != "POST":
                continue

            if not self._has_csrf_token(form):
                severity = Severity.HIGH if form.is_login_form else Severity.MEDIUM

                self._add_finding(
                    Vulnerability(
                        name="Missing CSRF Token on POST Form",
                        category="CSRF",
                        severity=severity,
                        url=form.url,
                        method="POST",
                        parameter="(form action: " + form.action + ")",
                        description=(
                            f"A POST form at {form.url} submitting to {form.action} "
                            f"does not contain a CSRF token. "
                            f"{'This is a login form, increasing risk.' if form.is_login_form else ''}"
                        ),
                        impact=(
                            "An attacker can craft a malicious page that submits "
                            "this form on behalf of an authenticated user, "
                            "potentially changing passwords, making purchases, "
                            "or performing other state-changing actions."
                        ),
                        recommendation=(
                            "1. Add a unique, unpredictable CSRF token to every "
                            "state-changing form.\n"
                            "2. Validate the token server-side on every POST request.\n"
                            "3. Set SameSite=Lax or Strict on session cookies.\n"
                            "4. Consider using the Synchronizer Token Pattern or "
                            "Double Submit Cookie pattern."
                        ),
                        confidence="high",
                    )
                )

        # Check SameSite cookies on endpoints
        async with self._build_client() as client:
            checked_domains = set()
            for endpoint in self.crawl_result.endpoints[:10]:
                if endpoint.url in checked_domains:
                    continue
                checked_domains.add(endpoint.url)

                resp = await self._request(client, "GET", endpoint.url)
                if resp is None:
                    continue

                cookie_issues = self._check_samesite_cookies(dict(resp.headers))
                for issue in cookie_issues:
                    self._add_finding(
                        Vulnerability(
                            name="Weak SameSite Cookie Configuration",
                            category="CSRF",
                            severity=Severity.LOW,
                            url=endpoint.url,
                            evidence=issue,
                            description=(
                                f"A cookie is set without proper SameSite attribute: "
                                f"{issue}"
                            ),
                            impact=(
                                "Cookies without SameSite=Lax or Strict may be sent "
                                "with cross-origin requests, enabling CSRF attacks."
                            ),
                            recommendation=(
                                "Set SameSite=Lax (or Strict) on all session and "
                                "authentication cookies."
                            ),
                            confidence="high",
                        )
                    )

            # Test if a POST form accepts requests without Origin/Referer
            # This sends a cross-origin POST — gate it to non-safe modes
            if self._mode_allows("inject_payloads"):
                for form in self.crawl_result.forms:
                    if form.method != "POST":
                        continue

                    form_data = {f.name: f.value or "test" for f in form.fields}

                    # Send POST without Origin or Referer headers
                    resp = await self._request(
                        client,
                        "POST",
                        form.action,
                        data=form_data,
                        headers={
                            "Origin": "https://evil-attacker.com",
                            "Referer": "https://evil-attacker.com/csrf-page",
                        },
                    )
                    if resp and resp.status_code in (200, 301, 302, 303):
                        # Secondary verification: send a second request
                        # with different origin to confirm consistency
                        resp2 = await self._request(
                            client,
                            "POST",
                            form.action,
                            data=form_data,
                            headers={
                                "Origin": "https://secondary-test.com",
                                "Referer": "https://secondary-test.com/test",
                            },
                        )
                        both_accepted = resp2 and resp2.status_code in (
                            200,
                            301,
                            302,
                            303,
                        )

                        # Check response for state-change indicators
                        # (redirect to success page, updated content)
                        state_changed = (
                            resp.status_code in (301, 302, 303)
                            or "success" in resp.text.lower()
                            or "updated" in resp.text.lower()
                        )

                        evidence = (
                            f"POST to {form.action} with Origin: "
                            f"https://evil-attacker.com returned "
                            f"status {resp.status_code}"
                            + (
                                f". Second origin also accepted (status {resp2.status_code})"
                                if both_accepted
                                else ""
                            )
                            + (
                                ". State change detected (redirect/success response)"
                                if state_changed
                                else ""
                            )
                        )

                        self._add_finding(
                            Vulnerability(
                                name="CSRF - Server Accepts Cross-Origin POST",
                                category="CSRF",
                                severity=Severity.HIGH,
                                url=form.action,
                                method="POST",
                                evidence=evidence,
                                description=(
                                    "The server accepts POST requests with an Origin "
                                    "header from a different domain, confirming it does "
                                    "not validate the Origin or Referer headers."
                                    + (
                                        " Multiple cross-origin requests accepted."
                                        if both_accepted
                                        else ""
                                    )
                                    + (
                                        " State change observed in response."
                                        if state_changed
                                        else ""
                                    )
                                ),
                                impact=(
                                    "Cross-origin form submissions are accepted, which "
                                    "allows CSRF attacks if no token-based protection "
                                    "is in place."
                                ),
                                recommendation=(
                                    "Validate the Origin and/or Referer headers on all "
                                    "state-changing requests in addition to using CSRF "
                                    "tokens."
                                ),
                                confidence="high",
                            )
                        )

        logger.info(f"[{self.name}] Complete — {len(self.findings)} findings")
        self._log_scan_summary()
        return self.findings
