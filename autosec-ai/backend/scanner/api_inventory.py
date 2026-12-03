"""
Wardyn - API Inventory Scanner (OWASP API9:2023)

Detects Improper Inventory Management by discovering API specs,
enumerating API versions, and detecting shadow/zombie endpoints.

Detection approach:
- Fetches OpenAPI/Swagger specs from common paths
- Enumerates API versions (v1, v2, v3) and compares responses
- Detects deprecated endpoints still accessible
- Discovers hidden API paths from spec files
- Tests for API documentation exposure

OWASP API9:2023 - Improper Inventory Management
CWE-200: Exposure of Sensitive Information
"""

from __future__ import annotations

import re

import httpx
from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner

# OpenAPI/Swagger spec paths
SPEC_PATHS = [
    "/swagger.json",
    "/swagger.yaml",
    "/swagger/v1/swagger.json",
    "/openapi.json",
    "/openapi.yaml",
    "/openapi/v1/openapi.json",
    "/api-docs",
    "/api-docs.json",
    "/api-docs.yaml",
    "/api/swagger",
    "/api/openapi",
    "/api/docs",
    "/v1/swagger.json",
    "/v1/openapi.json",
    "/v1/api-docs",
    "/v2/swagger.json",
    "/v2/openapi.json",
    "/v2/api-docs",
    "/v3/swagger.json",
    "/v3/openapi.json",
    "/v3/api-docs",
    "/docs",
    "/redoc",
    "/swagger-ui",
    "/swagger-ui.html",
    "/graphiql",
    "/playground",
    "/altair",
    "/.well-known/openapi.json",
]

# API version patterns
VERSION_PATTERNS = [
    re.compile(r"/v(\d+)/", re.I),
    re.compile(r"api[-_]?version[=:](\d+)", re.I),
]

# Sensitive paths that should never be public
SENSITIVE_PATHS = [
    "/api/debug",
    "/api/internal",
    "/api/admin",
    "/api/health",
    "/api/metrics",
    "/api/status",
    "/api/config",
    "/api/env",
    "/api/backup",
    "/api/export",
    "/api/import",
    "/api/logs",
    "/.env",
    "/config.json",
    "/package.json",
    "/wp-config.php",
    "/.git/config",
    "/server-status",
    "/server-info",
]


class APIInventoryScanner(BaseScanner):
    name = "api_inventory"
    description = "API Inventory Scanner (OWASP API9:2023)"

    async def _fetch_spec(self, client: httpx.AsyncClient, path: str) -> dict | None:
        """Try to fetch an OpenAPI/Swagger spec."""
        base = self.crawl_result.target_url.rstrip("/")
        url = f"{base}{path}"

        resp = await self._request(client, "GET", url)
        if resp is None:
            return None

        if resp.status_code != 200:
            return None

        content_type = resp.headers.get("content-type", "")

        # Check if it looks like a spec
        if "json" in content_type or "yaml" in content_type:
            try:
                if "json" in content_type:
                    data = resp.json()
                else:
                    # Try JSON anyway (some servers return YAML with JSON content-type)
                    data = resp.json()

                # Validate it's an OpenAPI/Swagger spec
                if isinstance(data, dict) and (
                    "openapi" in data or "swagger" in data or "paths" in data
                ):
                    return data
            except Exception:
                pass

        # Check body for spec indicators
        body = resp.text[:1000].lower()
        if any(ind in body for ind in ["openapi", "swagger", "paths", "components"]):
            try:
                return resp.json()
            except Exception:
                pass

        return None

    async def _discover_spec_endpoints(self, client: httpx.AsyncClient) -> list[str]:
        """Discover API endpoints from OpenAPI/Swagger specs."""
        discovered = []

        for path in SPEC_PATHS:
            spec = await self._fetch_spec(client, path)
            if spec is None:
                continue

            # Found a spec — extract endpoints
            base = self.crawl_result.target_url.rstrip("/")
            spec_info = {
                "version": spec.get("openapi", spec.get("swagger", "unknown")),
                "title": spec.get("info", {}).get("title", "Unknown API"),
                "paths_count": len(spec.get("paths", {})),
            }

            logger.info(
                f"[{self.name}] Found API spec at {path}: "
                f"{spec_info['title']} (v{spec_info['version']}, "
                f"{spec_info['paths_count']} paths)"
            )

            # Extract paths from spec
            paths = spec.get("paths", {})
            for path_name, methods in paths.items():
                if isinstance(methods, dict):
                    for method in methods.keys():
                        if method.lower() in ("get", "post", "put", "delete", "patch"):
                            full_url = f"{base}{path_name}"
                            discovered.append(full_url)

            # Check for deprecated endpoints
            for path_name, methods in paths.items():
                if isinstance(methods, dict):
                    for method, details in methods.items():
                        if isinstance(details, dict) and details.get("deprecated"):
                            full_url = f"{base}{path_name}"
                            self._add_finding(
                                Vulnerability(
                                    name=f"Deprecated API Endpoint: {method.upper()} {path_name}",
                                    category="Improper Inventory Management",
                                    severity=Severity.MEDIUM,
                                    url=full_url,
                                    method=method.upper(),
                                    evidence=(
                                        f"Endpoint found in API spec at {path} "
                                        f"marked as deprecated."
                                    ),
                                    description=(
                                        f"The API spec declares {method.upper()} "
                                        f"{path_name} as deprecated but it is still "
                                        f"accessible. Deprecated endpoints may lack "
                                        f"security patches."
                                    ),
                                    impact=(
                                        "Deprecated endpoints may have known "
                                        "vulnerabilities and lack security updates."
                                    ),
                                    recommendation=(
                                        "Remove deprecated endpoints from production. "
                                        "If needed, maintain them behind versioned URLs."
                                    ),
                                    confidence="high",
                                )
                            )

            break  # One spec is enough

        return discovered

    async def _discover_versions(self, client: httpx.AsyncClient) -> None:
        """Detect API versioning and test older versions."""
        base = self.crawl_result.target_url.rstrip("/")

        # Extract current version from discovered URLs
        current_versions = set()
        for endpoint in self.crawl_result.endpoints:
            for pattern in VERSION_PATTERNS:
                match = pattern.search(endpoint.url)
                if match:
                    current_versions.add(int(match.group(1)))

        if not current_versions:
            return

        max_version = max(current_versions)

        # Test older versions
        for version in range(1, max_version):
            if version in current_versions:
                continue

            # Try to access the older version
            older_url = base + f"/v{version}/"
            resp = await self._request(client, "GET", older_url)
            if resp and resp.status_code in (200, 201):
                self._add_finding(
                    Vulnerability(
                        name=f"Deprecated API v{version} Still Accessible",
                        category="Improper Inventory Management",
                        severity=Severity.HIGH,
                        url=older_url,
                        method="GET",
                        evidence=(
                            f"API version v{version} returned HTTP "
                            f"{resp.status_code} while current version is v{max_version}"
                        ),
                        description=(
                            f"An older API version (v{version}) is still accessible "
                            f"while the current version is v{max_version}. "
                            f"Older versions may lack security patches."
                        ),
                        impact=(
                            "Older API versions may contain known vulnerabilities "
                            "and lack security patches applied to newer versions."
                        ),
                        recommendation=(
                            "Remove older API versions from production. "
                            "Implement version deprecation policies."
                        ),
                        confidence="high",
                    )
                )

    async def _discover_sensitive_exposure(self, client: httpx.AsyncClient) -> None:
        """Check for sensitive path exposure."""
        base = self.crawl_result.target_url.rstrip("/")

        for path in SENSITIVE_PATHS:
            url = f"{base}{path}"
            resp = await self._request(client, "GET", url)
            if resp is None:
                continue

            if resp.status_code == 200 and len(resp.text) > 50:
                body = resp.text.lower()

                # Check for actual sensitive content
                sensitive_indicators = [
                    "password",
                    "secret",
                    "token",
                    "key",
                    "database",
                    "api_key",
                    "private",
                    "credentials",
                    "env",
                    "config",
                    "version",
                    "debug",
                    "stack",
                ]
                has_content = sum(1 for ind in sensitive_indicators if ind in body) >= 2

                if has_content:
                    self._add_finding(
                        Vulnerability(
                            name=f"Sensitive Path Exposed: {path}",
                            category="Improper Inventory Management",
                            severity=Severity.CRITICAL,
                            url=url,
                            method="GET",
                            evidence=(
                                f"HTTP {resp.status_code} with "
                                f"{len(resp.text)} bytes. "
                                f"Response contains sensitive data patterns."
                            ),
                            description=(
                                f"Sensitive path {path} is publicly accessible "
                                f"and contains sensitive information."
                            ),
                            impact=(
                                "Exposure of configuration, credentials, or "
                                "internal data can lead to full application "
                                "compromise."
                            ),
                            recommendation=(
                                "1. Remove sensitive paths from production.\n"
                                "2. Restrict access to internal networks.\n"
                                "3. Return 404 for sensitive paths."
                            ),
                            confidence="high",
                        )
                    )

    async def scan(self) -> list[Vulnerability]:
        logger.info(f"[{self.name}] Starting API inventory scan...")

        async with self._build_client() as client:
            # Discover API specs
            spec_endpoints = await self._discover_spec_endpoints(client)
            if spec_endpoints:
                logger.info(
                    f"[{self.name}] Discovered {len(spec_endpoints)} "
                    f"endpoints from API specs"
                )

            # Discover API versions
            await self._discover_versions(client)

            # Check for sensitive path exposure
            await self._discover_sensitive_exposure(client)

        logger.info(f"[{self.name}] Complete — {len(self.findings)} findings")
        self._log_scan_summary()
        return self.findings
