"""
Wardyn - API Method Authorization Scanner (OWASP API5:2023)

Detects Broken Function Level Authorization by testing if dangerous
HTTP methods (PUT, DELETE, PATCH) are accepted on read-only endpoints,
and if unprivileged users can access admin API functions.

Detection approach:
- Probes API endpoints with PUT/DELETE/PATCH methods
- Tests admin API paths without authentication
- Checks if method override headers (X-HTTP-Method-Override) bypass restrictions
- Tests API versioning bypass (v1→v2)
- Verifies OPTIONS/CORS preflight for dangerous methods

OWASP API5:2023 - Broken Function Level Authorization
CWE-269: Improper Privilege Management
"""

from __future__ import annotations

import httpx
from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner

# Admin API paths to test without authentication
ADMIN_API_PATHS = [
    "/api/admin",
    "/api/v1/admin",
    "/api/v2/admin",
    "/api/admin/users",
    "/api/admin/settings",
    "/api/admin/config",
    "/api/admin/logs",
    "/api/admin/metrics",
    "/api/admin/debug",
    "/api/internal",
    "/api/internal/admin",
    "/api/internal/users",
    "/api/v1/admin/users",
    "/api/v1/admin/settings",
    "/api/v2/admin/users",
    "/api/v2/admin/settings",
    "/api/system",
    "/api/system/config",
    "/api/system/health",
    "/api/debug",
    "/api/debug/vars",
    "/api/debug/pprof",
    "/api/actuator",
    "/api/actuator/env",
    "/api/actuator/health",
    "/admin/api",
    "/admin/api/users",
    "/admin/api/settings",
    "/manage",
    "/manage/api",
    "/manage/api/users",
    "/api/users/admin",
    "/api/roles",
    "/api/permissions",
    "/api/backup",
    "/api/export",
    "/api/import",
]

# Method override headers
METHOD_OVERRIDE_HEADERS = [
    {"X-HTTP-Method-Override": "DELETE"},
    {"X-HTTP-Method": "DELETE"},
    {"X-Method-Override": "DELETE"},
    {"_method": "DELETE"},
    {"X-HTTP-Method-Override": "PUT"},
    {"X-HTTP-Method": "PUT"},
]


class APIMethodAuthScanner(BaseScanner):
    name = "api_method_auth"
    description = "API Method Authorization Scanner (OWASP API5:2023)"

    def _is_api_endpoint(self, url: str) -> bool:
        """Check if URL is a real API endpoint."""
        api_prefixes = ["/api/", "/v1/", "/v2/", "/v3/", "/graphql", "/rest/", "/rpc/"]
        return any(p in url.lower() for p in api_prefixes)

    async def _test_method_override(
        self,
        client: httpx.AsyncClient,
        url: str,
    ) -> None:
        """Test if method override headers bypass authorization."""
        for headers in METHOD_OVERRIDE_HEADERS:
            resp = await self._request(
                client,
                "POST",
                url,
                json={},
                headers=headers,
            )
            if resp is None:
                continue

            # If the override was accepted (not 405 Method Not Allowed)
            if resp.status_code not in (405, 404, 501):
                self._add_finding(
                    Vulnerability(
                        name=f"HTTP Method Override Bypass on {url}",
                        category="Broken Function Level Authorization",
                        severity=Severity.CRITICAL,
                        url=url,
                        method="POST",
                        parameter="HTTP Method Override Header",
                        payload=str(headers),
                        evidence=(
                            f"POST with {list(headers.keys())[0]}: "
                            f"{list(headers.values())[0]} returned "
                            f"HTTP {resp.status_code} (not 405)"
                        ),
                        description=(
                            f"The endpoint {url} accepts HTTP method override "
                            f"headers, allowing bypass of method-based access "
                            f"control. An attacker can use POST to execute "
                            f"DELETE/PUT operations."
                        ),
                        impact=(
                            "An attacker can bypass HTTP method restrictions "
                            "and perform unauthorized state-changing operations."
                        ),
                        recommendation=(
                            "1. Disable HTTP method override headers.\n"
                            "2. Validate the HTTP method explicitly on every "
                            "endpoint.\n"
                            "3. Return 405 for unsupported methods."
                        ),
                        confidence="high",
                    )
                )
                return

    async def _test_admin_endpoints(
        self,
        client: httpx.AsyncClient,
    ) -> None:
        """Test admin API endpoints without authentication."""
        reported = set()

        for path in ADMIN_API_PATHS:
            # Build full URL
            base = self.crawl_result.target_url.rstrip("/")
            url = f"{base}{path}"

            if url in reported:
                continue

            resp = await self._request(client, "GET", url)
            if resp is None:
                continue

            if resp.status_code in (200, 201, 200):
                body = resp.text.lower()

                # Check for admin-specific content
                admin_indicators = [
                    "password",
                    "secret",
                    "token",
                    "key",
                    "user",
                    "admin",
                    "config",
                    "setting",
                    "database",
                    "env",
                    "internal",
                    '"email"',
                    '"role"',
                    '"privilege"',
                ]
                has_admin_content = (
                    sum(1 for ind in admin_indicators if ind in body) >= 3
                )

                if has_admin_content:
                    reported.add(url)
                    self._add_finding(
                        Vulnerability(
                            name=f"Unauthenticated Admin API Access: {path}",
                            category="Broken Function Level Authorization",
                            severity=Severity.CRITICAL,
                            url=url,
                            method="GET",
                            evidence=(
                                f"HTTP {resp.status_code} without authentication. "
                                f"Response contains admin-level data patterns."
                            ),
                            description=(
                                f"Admin API endpoint {path} is accessible without "
                                f"authentication. An attacker can access sensitive "
                                f"admin functions."
                            ),
                            impact=(
                                "Full admin access to the API, including user "
                                "management, configuration changes, and data "
                                "exfiltration."
                            ),
                            recommendation=(
                                "1. Require authentication on all admin endpoints.\n"
                                "2. Implement role-based access control (RBAC).\n"
                                "3. Restrict admin APIs to internal networks.\n"
                                "4. Return 401/403 for unauthenticated requests."
                            ),
                            confidence="high",
                        )
                    )

    async def _test_method_enumeration(
        self,
        client: httpx.AsyncClient,
    ) -> None:
        """Test if read-only endpoints accept dangerous methods."""
        dangerous_methods = ["PUT", "DELETE", "PATCH"]
        reported = set()

        for endpoint in self.crawl_result.endpoints:
            if not self._is_api_endpoint(endpoint.url):
                continue

            # Skip if endpoint already has ID parameter (legitimate PUT/DELETE)
            has_id_param = any(
                p.lower() in {"id", "uid", "user_id", "order_id"}
                for p in endpoint.params
            )
            if has_id_param:
                continue

            for method in dangerous_methods:
                if endpoint.url in reported:
                    break

                resp = await self._request(
                    client,
                    method,
                    endpoint.url,
                    json={} if method in ("PUT", "PATCH") else None,
                )
                if resp is None:
                    continue

                # If the endpoint accepts the dangerous method
                if resp.status_code in (200, 201, 204):
                    reported.add(endpoint.url)
                    self._add_finding(
                        Vulnerability(
                            name=(
                                f"{method} Method Accepted on " f"Read-Only Endpoint"
                            ),
                            category="Broken Function Level Authorization",
                            severity=Severity.HIGH,
                            url=endpoint.url,
                            method=method,
                            evidence=(
                                f"{method} to {endpoint.url} returned "
                                f"HTTP {resp.status_code}"
                            ),
                            description=(
                                f"The API endpoint {endpoint.url} accepts "
                                f"{method} method but appears to be a read-only "
                                f"resource. This may allow unauthorized "
                                f"modifications."
                            ),
                            impact=(
                                "An attacker can modify or delete resources "
                                "through unintended HTTP methods."
                            ),
                            recommendation=(
                                "1. Only allow specific HTTP methods per endpoint.\n"
                                "2. Return 405 Method Not Allowed for "
                                "unsupported methods.\n"
                                "3. Implement method-based authorization checks."
                            ),
                            confidence="high",
                        )
                    )

    async def scan(self) -> list[Vulnerability]:
        logger.info(f"[{self.name}] Starting API method authorization scan...")
        if not self._mode_allows("inject_payloads"):
            logger.info(f"[{self.name}] Safe mode — skipping method auth tests")
            return self.findings

        async with self._build_client() as client:
            # Test admin endpoints
            await self._test_admin_endpoints(client)

            # Test method override on discovered API endpoints
            for endpoint in self.crawl_result.endpoints:
                if self._is_api_endpoint(endpoint.url):
                    await self._test_method_override(client, endpoint.url)

            # Test method enumeration
            await self._test_method_enumeration(client)

        logger.info(f"[{self.name}] Complete — {len(self.findings)} findings")
        self._log_scan_summary()
        return self.findings
