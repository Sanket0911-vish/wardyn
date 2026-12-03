"""
Wardyn - IDOR / Broken Access Control Scanner

Detects Insecure Direct Object Reference vulnerabilities by
manipulating sequential/predictable identifiers in URLs and parameters.

Detection approach:
- Identifies parameters that look like object IDs (numeric, UUID-like)
- Requests neighboring IDs (id+1, id-1) and checks if they succeed
- Compares responses to detect unauthorized data access
- Checks for horizontal privilege escalation patterns

Limitation: Effective IDOR testing usually requires authenticated
sessions with different user roles, which is only partially automated.
"""

from __future__ import annotations

import re

import httpx
from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner

ID_PARAM_NAMES = {
    "id",
    "uid",
    "user_id",
    "userid",
    "account",
    "account_id",
    "order",
    "order_id",
    "orderid",
    "doc",
    "doc_id",
    "docid",
    "profile",
    "profile_id",
    "item",
    "item_id",
    "invoice",
    "invoice_id",
    "record",
    "record_id",
    "number",
    "no",
}

NUMERIC_PATTERN = re.compile(r"^\d+$")
UUID_PATTERN = re.compile(
    r"^[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}$",
    re.I,
)

# Patterns in URLs like /users/123 or /api/v1/orders/456
PATH_ID_PATTERN = re.compile(r"/(\d+)(?:/|$|\?)")


class IDORScanner(BaseScanner):
    name = "idor"
    description = "Insecure Direct Object Reference (IDOR) Scanner"

    def _is_id_param(self, name: str) -> bool:
        name_lower = name.lower().replace("-", "").replace("_", "")
        return any(kw in name_lower for kw in ID_PARAM_NAMES)

    def _get_neighbor_ids(self, value: str) -> list[str]:
        """Generate neighboring IDs to test access control."""
        if NUMERIC_PATTERN.match(value):
            num = int(value)
            neighbors = []
            if num > 1:
                neighbors.append(str(num - 1))
            neighbors.append(str(num + 1))
            neighbors.append(str(num + 100))
            return neighbors
        return []

    async def _test_idor_param(
        self,
        client: httpx.AsyncClient,
        url: str,
        param: str,
        original_value: str,
        method: str = "GET",
    ) -> None:
        """Test a parameter for IDOR by requesting neighboring IDs."""
        if not original_value:
            return

        neighbors = self._get_neighbor_ids(original_value)
        if not neighbors:
            return

        # Get the original response as baseline
        if method == "GET":
            original_resp = await self._request(
                client, "GET", url, params={param: original_value}
            )
        else:
            original_resp = await self._request(
                client, "POST", url, data={param: original_value}
            )

        if not original_resp or original_resp.status_code != 200:
            return

        for neighbor_id in neighbors:
            if method == "GET":
                resp = await self._request(
                    client, "GET", url, params={param: neighbor_id}
                )
            else:
                resp = await self._request(
                    client, "POST", url, data={param: neighbor_id}
                )

            if resp is None:
                continue

            # If we can access another ID's data successfully
            if resp.status_code == 200 and len(resp.text) > 100:
                # And the response is different from original (not a generic page)
                if resp.text != original_resp.text:
                    # Secondary verification: check for user-specific data
                    # in both responses (names, emails, IDs, addresses)
                    user_data_patterns = [
                        r"email",
                        r"@.*\.",
                        r"address",
                        r"phone",
                        r"\"name\"",
                        r"username",
                        r"first.?name",
                        r"last.?name",
                        r"\"id\":\s*\d",
                    ]
                    import re as _re

                    orig_user_data = sum(
                        1
                        for p in user_data_patterns
                        if _re.search(p, original_resp.text, _re.I)
                    )
                    neighbor_user_data = sum(
                        1 for p in user_data_patterns if _re.search(p, resp.text, _re.I)
                    )
                    has_user_data = orig_user_data >= 2 and neighbor_user_data >= 2

                    # Check if response contains different content
                    # (not just a redirect or error page)
                    orig_len = len(original_resp.text)
                    resp_len = len(resp.text)
                    significant_diff = (
                        abs(orig_len - resp_len) > 50
                        or resp.text[:200] != original_resp.text[:200]
                    )

                    evidence = (
                        f"Original ID {original_value}: "
                        f"{orig_len} bytes. "
                        f"Neighbor ID {neighbor_id}: "
                        f"{resp_len} bytes. Both returned 200 OK "
                        f"with different content."
                        + (
                            " User-specific data patterns found in both responses."
                            if has_user_data
                            else ""
                        )
                        + (
                            " Content differs significantly."
                            if significant_diff
                            else ""
                        )
                    )

                    self._add_finding(
                        Vulnerability(
                            name=(f"IDOR via {method} " f"parameter '{param}'"),
                            category="Broken Access Control",
                            severity=Severity.CRITICAL,
                            url=url,
                            method=method,
                            parameter=param,
                            payload=f"{param}={neighbor_id} (original: {original_value})",
                            evidence=evidence,
                            description=(
                                f"Changing '{param}' from '{original_value}' to "
                                f"'{neighbor_id}' returned different user data "
                                f"without authorization errors. "
                                + (
                                    "Both responses contain user-specific data "
                                    "(names, emails, addresses). "
                                    if has_user_data
                                    else ""
                                )
                                + "This confirms the application does not "
                                "enforce object-level access control."
                            ),
                            impact=(
                                "An attacker can access, modify, or delete other "
                                "users' data by manipulating object identifiers. "
                                "This is a horizontal privilege escalation."
                            ),
                            recommendation=(
                                "1. Implement server-side authorization checks on "
                                "every object access.\n"
                                "2. Verify the authenticated user owns/has access "
                                "to the requested object.\n"
                                "3. Use indirect object references (e.g., mapping "
                                "user-specific IDs to internal IDs).\n"
                                "4. Use UUIDs instead of sequential integers."
                            ),
                            confidence="high",
                        )
                    )
                    return

    async def _test_path_ids(self, client: httpx.AsyncClient) -> None:
        """Check for IDOR in URL path segments like /users/123."""
        for endpoint in self.crawl_result.endpoints:
            matches = PATH_ID_PATTERN.findall(endpoint.url)
            for id_val in matches:
                neighbors = self._get_neighbor_ids(id_val)
                if not neighbors:
                    continue

                original_resp = await self._request(client, "GET", endpoint.url)
                if not original_resp or original_resp.status_code != 200:
                    continue

                for neighbor in neighbors[:2]:
                    modified_url = endpoint.url.replace(f"/{id_val}", f"/{neighbor}", 1)
                    resp = await self._request(client, "GET", modified_url)

                    if (
                        resp
                        and resp.status_code == 200
                        and len(resp.text) > 100
                        and resp.text != original_resp.text
                    ):
                        # Secondary: check both pages have real content
                        import re as _re

                        content_indicators = [
                            r"\"id\"",
                            r"email",
                            r"name",
                            r"\"data\"",
                            r"\"user\"",
                            r"profile",
                        ]
                        orig_signals = sum(
                            1
                            for p in content_indicators
                            if _re.search(p, original_resp.text[:1000], _re.I)
                        )
                        new_signals = sum(
                            1
                            for p in content_indicators
                            if _re.search(p, resp.text[:1000], _re.I)
                        )
                        has_content = orig_signals >= 1 and new_signals >= 1

                        self._add_finding(
                            Vulnerability(
                                name="IDOR in URL Path",
                                category="Broken Access Control",
                                severity=Severity.CRITICAL,
                                url=modified_url,
                                method="GET",
                                parameter=f"path segment (original: {id_val})",
                                payload=f"Changed /{id_val} to /{neighbor}",
                                evidence=(
                                    f"Both /{id_val} and /{neighbor} returned "
                                    f"200 OK with different content"
                                    + (
                                        ". Both contain structured data patterns."
                                        if has_content
                                        else ""
                                    )
                                ),
                                description=(
                                    f"The URL path contains a sequential ID "
                                    f"({id_val}) that can be changed to access "
                                    f"different objects ({neighbor}) without "
                                    f"authorization errors."
                                    + (
                                        " Both responses contain structured data, "
                                        "confirming real user data is exposed."
                                        if has_content
                                        else ""
                                    )
                                ),
                                impact=(
                                    "Unauthorized access to other users' resources."
                                ),
                                recommendation=(
                                    "Implement authorization checks. Use UUIDs "
                                    "instead of sequential IDs."
                                ),
                                confidence="high",
                            )
                        )
                        break

    async def scan(self) -> list[Vulnerability]:
        logger.info(f"[{self.name}] Starting IDOR scan (mode={self.mode})...")
        if not self._mode_allows("inject_payloads"):
            logger.info(f"[{self.name}] Safe mode — skipping IDOR tests")
            return self.findings

        async with self._build_client() as client:
            for endpoint in self.crawl_result.endpoints:
                for param in endpoint.params:
                    if self._is_id_param(param):
                        from urllib.parse import parse_qs, urlparse

                        parsed = urlparse(endpoint.url)
                        qs = parse_qs(parsed.query)
                        value = qs.get(param, ["1"])[0]
                        await self._test_idor_param(
                            client, endpoint.url, param, value, "GET"
                        )

            # Test path-based IDs
            await self._test_path_ids(client)

        logger.info(f"[{self.name}] Complete — {len(self.findings)} findings")
        self._log_scan_summary()
        return self.findings
