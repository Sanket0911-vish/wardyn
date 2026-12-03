"""
Wardyn - NoSQL Injection Scanner

Detects NoSQL injection in JSON bodies and login forms.

Detection approach:
- Injects MongoDB operator payloads ($gt, $ne, $regex, $where)
- Compares responses to baseline: login always-true payload should
  return different content than known-false credentials
- Tests auth endpoints specifically (auth bypass is most common NoSQL vector)

SAFETY:
- Only tests a small set of known operator injections
- No data extraction, no blind exfiltration
"""

from __future__ import annotations

import json

import httpx
from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner


# NoSQL injection payloads — MongoDB style
NOSQL_PAYLOADS = [
    # Operator injection in string context
    ('{"$ne": null}', "ne_null", "operator injection — $ne"),
    ('{"$gt": ""}', "gt_empty", "operator injection — $gt"),
    ('{"$regex": ".*"}', "regex_any", "regex bypass"),
    # JavaScript injection (via $where)
    ('{"$where": "true"}', "where_true", "JavaScript injection via $where"),
    ('{"$where": "sleep(3000)"}', "where_sleep", "time-based via $where"),
]


class NoSQLiScanner(BaseScanner):
    name = "nosql"
    description = "NoSQL Injection Scanner"

    async def _get_baseline(
        self,
        client: httpx.AsyncClient,
        action: str,
        user_field: str,
        pass_field: str,
    ) -> httpx.Response | None:
        """Baseline request with obviously invalid credentials for comparison."""
        try:
            return await client.post(
                action,
                json={
                    user_field: "wardyn_nonexistent_xyz_99999",
                    pass_field: "wardyn_wrongpass_xyz_99999",
                },
                timeout=self.config.scan_timeout,
            )
        except Exception:
            return None

    def _injection_differs_from_baseline(
        self,
        baseline: httpx.Response,
        injection: httpx.Response,
    ) -> bool:
        """
        Return True only when the injection response meaningfully differs from
        baseline (wrong-creds) — indicating a potential auth bypass.
        """
        # Status code flip: baseline failed (401/403/200-with-error), injection succeeded
        if injection.status_code in (200, 302) and baseline.status_code not in (
            200,
            302,
        ):
            return True

        # Body length changed by more than 20 %
        base_len = len(baseline.text)
        inj_len = len(injection.text)
        if base_len > 0 and abs(inj_len - base_len) / base_len > 0.20:
            success_signs = {
                "dashboard",
                "welcome",
                "logout",
                "profile",
                "token",
                "access",
            }
            base_lower = baseline.text.lower()
            inj_lower = injection.text.lower()
            base_has = any(s in base_lower for s in success_signs)
            inj_has = any(s in inj_lower for s in success_signs)
            # Only flag if success words appear in injection but NOT in baseline
            if inj_has and not base_has:
                return True

        return False

    async def _test_login_form(self, client: httpx.AsyncClient, form) -> None:
        """Test a login form with NoSQL injection payloads."""
        # Find username + password fields
        user_field = None
        pass_field = None
        for f in form.fields:
            if f.field_type == "password":
                pass_field = f.name
            elif f.field_type in ("text", "email") and not user_field:
                user_field = f.name

        if not user_field or not pass_field:
            return

        # Establish baseline with obviously invalid credentials
        baseline = await self._get_baseline(client, form.action, user_field, pass_field)
        if baseline is None:
            return  # Can't compare without baseline — skip to avoid false positives

        for payload_str, marker, description in NOSQL_PAYLOADS:
            try:
                payload_obj = json.loads(payload_str)
            except Exception:
                continue

            # Test as JSON body (most MongoDB APIs)
            try:
                resp = await client.post(
                    form.action,
                    json={user_field: payload_obj, pass_field: payload_obj},
                    timeout=self.config.scan_timeout,
                )
            except Exception:
                continue

            if resp is None:
                continue

            # Only flag when the injection response meaningfully differs from baseline
            if not self._injection_differs_from_baseline(baseline, resp):
                continue

            if resp.status_code in (200, 302):
                self._add_finding(
                    Vulnerability(
                        name=f"NoSQL Injection — Authentication Bypass ({description})",
                        category="NoSQL Injection",
                        severity=Severity.CRITICAL,
                        url=form.action,
                        method="POST",
                        parameter=f"{user_field}, {pass_field}",
                        payload=f"{user_field}: {payload_str}",
                        evidence=(
                            f"Injecting MongoDB operator '{payload_str}' into login "
                            f"fields produced a successful response. "
                            f"Status: {resp.status_code}"
                        ),
                        description=(
                            f"The login endpoint appears vulnerable to NoSQL injection. "
                            f"The application passes user input directly to a MongoDB "
                            f"query without type checking, allowing operator injection "
                            f"via JSON objects like {payload_str}."
                        ),
                        impact=(
                            "Authentication bypass without credentials. Attacker "
                            "gains access to any user account. Depending on the "
                            "operator used, this can also enable data extraction."
                        ),
                        recommendation=(
                            "1. Always validate input types on the server side. "
                            "Login fields should be strings, not objects.\n"
                            "2. Use strict Mongoose/Django ORM schemas that enforce "
                            "field types.\n"
                            "3. Sanitize user input with libraries like "
                            "express-mongo-sanitize (Node.js) or use parameterized "
                            "queries.\n"
                            "4. Reject login requests where username/password are "
                            "not strings."
                        ),
                        confidence="high",
                        raw_response_snippet=self._snippet(resp.text),
                    )
                )
                return  # One confirmed bypass per form is enough

    async def scan(self) -> list[Vulnerability]:
        logger.info(
            f"[{self.name}] Starting NoSQL injection scan (mode={self.mode})..."
        )
        if not self._mode_allows("inject_payloads"):
            logger.info(f"[{self.name}] Safe mode — skipping injection tests")
            return self.findings

        login_forms = [f for f in self.crawl_result.forms if f.is_login_form]
        logger.info(f"[{self.name}] Found {len(login_forms)} login forms")

        async with self._build_client() as client:
            for form in login_forms:
                await self._test_login_form(client, form)

        logger.info(f"[{self.name}] Complete — {len(self.findings)} findings")
        self._log_scan_summary()
        return self.findings
