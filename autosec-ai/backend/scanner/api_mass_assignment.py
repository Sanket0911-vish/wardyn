"""
Wardyn - API Mass Assignment Scanner (OWASP API3:2023)

Detects Broken Object Property Level Authorization by injecting
extra properties into JSON API requests and checking if they persist.

Detection approach:
- Discovers JSON API endpoints from crawl results
- Sends PUT/PATCH requests with extra properties (role, is_admin, price, etc.)
- Checks if the extra properties appear in the response or persist
- Tests user registration with privilege escalation fields
- Tests profile update with role/admin fields

OWASP API3:2023 - Broken Object Property Level Authorization
CWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes
"""

from __future__ import annotations

import json

import httpx
from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner

# Privilege escalation properties to inject
PRIVILEGE_PAYLOADS = [
    # Role escalation
    {"role": "admin", "is_admin": True, "isAdmin": True, "admin": True},
    {"role": "superadmin", "privilege": "admin", "permissions": ["*"]},
    {"user_type": "admin", "account_type": "premium", "is_staff": True},
    # Price/payment manipulation
    {"price": 0, "amount": 0, "total": 0, "discount": 100},
    {"original_price": 1, "sale_price": 0, "credit": 999999},
    # Account verification bypass
    {"verified": True, "email_verified": True, "is_verified": True},
    {"active": True, "enabled": True, "status": "active"},
    # Internal fields
    {"internal_id": 1, "source": "admin", "created_by": "system"},
    {"commission_rate": 0, "payout": 0, "balance": 999999},
]

# Parameters that suggest user/role management
USER_PARAMS = {
    "user_id",
    "account_id",
    "profile_id",
    "id",
    "uid",
    "order_id",
    "invoice_id",
    "item_id",
    "product_id",
}

# JSON API endpoints to test
API_ENDPOINT_PATTERNS = [
    "/api/",
    "/v1/",
    "/v2/",
    "/graphql",
    "/rest/",
    "/users",
    "/accounts",
    "/profile",
    "/orders",
    "/products",
    "/admin",
    "/settings",
    "/billing",
]


class MassAssignmentScanner(BaseScanner):
    name = "api_mass_assignment"
    description = "API Mass Assignment Scanner (OWASP API3:2023)"

    def _is_json_endpoint(self, url: str, content_type: str = "") -> bool:
        """Check if endpoint likely accepts/returns JSON."""
        if "json" in content_type.lower():
            return True
        for pattern in API_ENDPOINT_PATTERNS:
            if pattern in url.lower():
                return True
        return False

    def _is_api_endpoint(self, url: str) -> bool:
        """Check if URL is a real API endpoint."""
        if self.crawl_result.is_spa:
            return self._is_real_api_endpoint(url)
        return True

    async def _test_mass_assignment(
        self,
        client: httpx.AsyncClient,
        url: str,
        method: str,
    ) -> None:
        """Test a JSON API endpoint for mass assignment."""
        for payload_set in PRIVILEGE_PAYLOADS:
            # Try PUT/PATCH with extra properties
            for http_method in ["PUT", "PATCH"]:
                try:
                    resp = await self._request(
                        client,
                        http_method,
                        url,
                        json=payload_set,
                    )
                except Exception:
                    continue

                if resp is None:
                    continue

                # Check if server accepted the extra properties
                if resp.status_code in (200, 201):
                    try:
                        resp_data = resp.json()
                    except (json.JSONDecodeError, ValueError):
                        continue

                    # Check if any injected properties persisted
                    persisted = []
                    for key, value in payload_set.items():
                        if key in resp_data:
                            resp_val = resp_data[key]
                            if resp_val == value or (
                                isinstance(resp_val, bool)
                                and value is True
                                and resp_val is True
                            ):
                                persisted.append(key)

                    if persisted:
                        severity = Severity.CRITICAL
                        self._add_finding(
                            Vulnerability(
                                name=f"Mass Assignment via {http_method} on {url}",
                                category="Broken Object Property Level Authorization",
                                severity=severity,
                                url=url,
                                method=http_method,
                                parameter=", ".join(persisted),
                                payload=json.dumps(payload_set),
                                evidence=(
                                    f"Injected properties persisted in response: "
                                    f"{persisted}. "
                                    f"Response contained: {json.dumps(resp_data)[:300]}"
                                ),
                                description=(
                                    f"The API endpoint {url} accepts and persists "
                                    f"extra properties via {http_method}. "
                                    f"Injected fields {persisted} were saved, "
                                    f"allowing privilege escalation or data manipulation."
                                ),
                                impact=(
                                    "An attacker can modify object properties they "
                                    "should not have access to, including role "
                                    "escalation, price manipulation, and account "
                                    "takeover."
                                ),
                                recommendation=(
                                    "1. Use allowlists for accepted properties on "
                                    "every API endpoint.\n"
                                    "2. Use DTOs (Data Transfer Objects) that only "
                                    "include permitted fields.\n"
                                    "3. Validate and sanitize all input on the server "
                                    "side.\n"
                                    "4. Never bind request body directly to domain "
                                    "objects."
                                ),
                                confidence="high",
                            )
                        )
                        return  # One finding per endpoint

            # Also try JSON body with Content-Type: application/json on POST
            if method == "POST":
                for payload_set in PRIVILEGE_PAYLOADS[:3]:  # Top 3 most critical
                    try:
                        resp = await self._request(
                            client,
                            "POST",
                            url,
                            json=payload_set,
                        )
                    except Exception:
                        continue

                    if resp is None:
                        continue

                    if resp.status_code in (200, 201):
                        try:
                            resp_data = resp.json()
                        except (json.JSONDecodeError, ValueError):
                            continue

                        persisted = [
                            k
                            for k, v in payload_set.items()
                            if k in resp_data and resp_data[k] == v
                        ]
                        if persisted:
                            self._add_finding(
                                Vulnerability(
                                    name=f"Mass Assignment via POST on {url}",
                                    category="Broken Object Property Level Authorization",
                                    severity=Severity.CRITICAL,
                                    url=url,
                                    method="POST",
                                    parameter=", ".join(persisted),
                                    payload=json.dumps(payload_set),
                                    evidence=(
                                        f"Injected properties persisted: {persisted}"
                                    ),
                                    description=(
                                        f"POST to {url} accepts extra properties. "
                                        f"Fields {persisted} were saved."
                                    ),
                                    impact=(
                                        "Privilege escalation via mass assignment."
                                    ),
                                    recommendation=(
                                        "Use allowlists for accepted properties."
                                    ),
                                    confidence="high",
                                )
                            )
                            return

    async def scan(self) -> list[Vulnerability]:
        logger.info(f"[{self.name}] Starting API mass assignment scan...")
        if not self._mode_allows("inject_payloads"):
            logger.info(f"[{self.name}] Safe mode — skipping mass assignment tests")
            return self.findings

        async with self._build_client() as client:
            # Test discovered API endpoints
            for endpoint in self.crawl_result.endpoints:
                url = endpoint.url
                if not self._is_api_endpoint(url):
                    continue

                # Focus on endpoints with ID parameters (object manipulation)
                has_id = any(
                    p.lower().replace("-", "").replace("_", "")
                    in {
                        "id",
                        "uid",
                        "user_id",
                        "account_id",
                        "profile_id",
                        "order_id",
                        "product_id",
                        "item_id",
                        "doc_id",
                    }
                    for p in endpoint.params
                )

                if has_id or any(
                    pat in url.lower()
                    for pat in [
                        "/users",
                        "/accounts",
                        "/profile",
                        "/orders",
                        "/products",
                        "/admin",
                        "/settings",
                        "/billing",
                    ]
                ):
                    logger.debug(f"[{self.name}] Testing mass assignment on {url}")
                    await self._test_mass_assignment(client, url, "GET")

        logger.info(f"[{self.name}] Complete — {len(self.findings)} findings")
        self._log_scan_summary()
        return self.findings
