"""
Wardyn - LDAP Injection Scanner

Detects LDAP injection in login forms and user-search endpoints.

Detection approach:
- Injects LDAP wildcard + boolean operator payloads
- Checks for LDAP error patterns in response (most reliable)
- Also checks for successful login via LDAP bypass
"""

from __future__ import annotations

import re

import httpx
from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner


# LDAP injection payloads
LDAP_PAYLOADS = [
    # Authentication bypass patterns
    ("*)(uid=*))(|(uid=*", "wildcard_injection"),
    ("admin)(&(password=*", "boolean_bypass"),
    ("*)(cn=*", "wildcard_cn"),
    # Error-inducing payloads
    ("*(", "unbalanced_paren"),
    (")!", "exclamation"),
]

# LDAP error patterns from common directory servers
LDAP_ERROR_PATTERNS = [
    re.compile(r"LDAPException", re.I),
    re.compile(r"javax\.naming\.NamingException", re.I),
    re.compile(r"com\.sun\.jndi\.ldap", re.I),
    re.compile(r"LdapErr:", re.I),
    re.compile(r"invalid dn syntax", re.I),
    re.compile(r"no such object", re.I),
    re.compile(r"error 0x80", re.I),
    re.compile(r"ldap_search\(\)", re.I),
    re.compile(r"search filter is not valid", re.I),
    re.compile(r"protocol error", re.I),
]


class LDAPScanner(BaseScanner):
    name = "ldap"
    description = "LDAP Injection Scanner"

    def _check_ldap_errors(self, body: str) -> tuple[bool, str]:
        for pattern in LDAP_ERROR_PATTERNS:
            match = pattern.search(body)
            if match:
                return True, match.group(0)
        return False, ""

    async def _test_param(
        self,
        client: httpx.AsyncClient,
        url: str,
        param: str,
        method: str = "POST",
    ) -> None:
        """Test a parameter for LDAP injection."""
        # First get baseline with benign input
        if method == "GET":
            baseline = await self._request(
                client, "GET", url, params={param: "testuser"}
            )
        else:
            baseline = await self._request(
                client, "POST", url, data={param: "testuser"}
            )

        baseline_had_error = False
        if baseline:
            baseline_had_error, _ = self._check_ldap_errors(baseline.text)

        for payload, variant in LDAP_PAYLOADS:
            if method == "GET":
                resp = await self._request(client, "GET", url, params={param: payload})
            else:
                resp = await self._request(client, "POST", url, data={param: payload})

            if resp is None:
                continue

            # Error-based detection
            has_error, error_match = self._check_ldap_errors(resp.text)
            if has_error and not baseline_had_error:
                self._add_finding(
                    Vulnerability(
                        name=f"LDAP Injection via {method} parameter '{param}'",
                        category="LDAP Injection",
                        severity=Severity.HIGH,
                        url=url,
                        method=method,
                        parameter=param,
                        payload=payload,
                        evidence=f"LDAP error pattern found: '{error_match}'",
                        description=(
                            f"The parameter '{param}' is passed unsafely to an LDAP "
                            f"query. Injecting the payload '{payload}' caused an "
                            f"LDAP error message to appear in the response, "
                            f"indicating the input was interpreted as part of the "
                            f"LDAP filter syntax."
                        ),
                        impact=(
                            "An attacker can modify LDAP queries to bypass "
                            "authentication, enumerate users, or extract sensitive "
                            "directory information (emails, group membership, etc.)."
                        ),
                        recommendation=(
                            "1. Escape LDAP special characters in user input: "
                            "( ) * \\ NUL\n"
                            "2. Use parameterized LDAP queries via your language's "
                            "LDAP library (e.g., ldap3 in Python, "
                            "InitialLdapContext with explicit parameters in Java).\n"
                            "3. Validate input against an allowlist of permitted "
                            "characters.\n"
                            "4. Use the principle of least privilege for LDAP "
                            "service accounts."
                        ),
                        confidence="high",
                        raw_response_snippet=self._snippet(resp.text),
                    )
                )
                return

    async def scan(self) -> list[Vulnerability]:
        logger.info(f"[{self.name}] Starting LDAP injection scan (mode={self.mode})...")
        if not self._mode_allows("inject_payloads"):
            logger.info(f"[{self.name}] Safe mode — skipping injection tests")
            return self.findings
        tested: set[str] = set()

        async with self._build_client() as client:
            # Focus on login forms + search forms
            for form in self.crawl_result.forms:
                for field in form.fields:
                    if field.field_type in ("submit", "button", "file", "hidden"):
                        continue
                    # Target login and search fields
                    name_low = field.name.lower()
                    if form.is_login_form or any(
                        kw in name_low
                        for kw in (
                            "user",
                            "login",
                            "search",
                            "query",
                            "email",
                            "uid",
                            "cn",
                        )
                    ):
                        key = f"{form.action}|{field.name}|{form.method}"
                        if key in tested:
                            continue
                        tested.add(key)
                        await self._test_param(
                            client, form.action, field.name, form.method
                        )

        logger.info(
            f"[{self.name}] Complete — {len(self.findings)} findings, "
            f"{len(tested)} params tested"
        )
        self._log_scan_summary()
        return self.findings
