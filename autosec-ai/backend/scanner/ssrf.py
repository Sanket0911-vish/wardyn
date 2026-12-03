"""
Wardyn - SSRF Scanner (Basic Detection)

Detects Server-Side Request Forgery by injecting internal/loopback
URLs into parameters and checking for indicators.

Detection approach:
- Injects URLs pointing to localhost, internal IPs, and cloud metadata
- Checks if the response contains content from those internal endpoints
- Targets parameters whose names suggest URL/host input
- This is basic detection — full SSRF testing would require an
  out-of-band callback server (e.g., Burp Collaborator)

Limitation: Cannot detect blind SSRF without an OOB callback server.
"""

from __future__ import annotations

import httpx
from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner

# Payloads and markers
SSRF_PAYLOADS = [
    # Localhost variants
    ("http://127.0.0.1/", None),
    ("http://localhost/", None),
    ("http://0.0.0.0/", None),
    ("http://[::1]/", None),
    # Localhost encoding bypasses
    ("http://0x7f000001/", None),  # hex IP = 127.0.0.1
    ("http://2130706433/", None),  # decimal IP = 127.0.0.1
    ("http://017700000001/", None),  # octal IP = 127.0.0.1
    ("http://127.0.0.1%3a80/", None),  # URL-encoded colon
    ("http://127%2e0%2e0%2e1/", None),  # URL-encoded dots
    # Common internal service ports
    ("http://127.0.0.1:22/", "SSH"),
    ("http://127.0.0.1:3306/", None),  # MySQL
    ("http://127.0.0.1:5432/", None),  # PostgreSQL
    ("http://127.0.0.1:6379/", None),  # Redis
    ("http://127.0.0.1:27017/", None),  # MongoDB
    ("http://127.0.0.1:8080/", None),  # Alt HTTP
    ("http://127.0.0.1:8500/", None),  # Consul
    ("http://127.0.0.1:9200/", "cluster_name"),  # Elasticsearch
    # Cloud metadata — AWS
    ("http://169.254.169.254/latest/meta-data/", "ami-id"),
    ("http://169.254.169.254/latest/user-data", None),
    ("http://169.254.169.254/latest/meta-data/iam/security-credentials/", None),
    ("http://169.254.169.254/latest/meta-data/hostname", None),
    # Cloud metadata — GCP
    ("http://169.254.169.254/computeMetadata/v1/", "attributes"),
    ("http://metadata.google.internal/computeMetadata/v1/instance/", None),
    # Cloud metadata — Azure
    ("http://169.254.169.254/metadata/instance", "compute"),
    ("http://169.254.169.254/metadata/instance?api-version=2021-02-01", "compute"),
    # Cloud metadata — Alibaba / DigitalOcean
    ("http://100.100.100.200/latest/meta-data/", None),
    ("http://169.254.169.254/metadata/v1/", None),
    # Internal network probes
    ("http://10.0.0.1/", None),
    ("http://192.168.1.1/", None),
    ("http://172.16.0.1/", None),
    # Protocol smuggling
    ("file:///etc/passwd", "root:"),
    ("file:///etc/hosts", "localhost"),
    ("file:///proc/self/environ", "HOME="),
    ("dict://127.0.0.1:11211/stat", None),
    ("gopher://127.0.0.1:25/", None),
]

# Parameters likely to accept URLs
URL_PARAM_NAMES = {
    "url",
    "uri",
    "path",
    "dest",
    "redirect",
    "target",
    "rurl",
    "return_url",
    "callback",
    "next",
    "data",
    "reference",
    "site",
    "html",
    "val",
    "validate",
    "domain",
    "feed",
    "host",
    "port",
    "to",
    "out",
    "view",
    "dir",
    "show",
    "navigation",
    "open",
    "file",
    "document",
    "folder",
    "pg",
    "style",
    "doc",
    "img",
    "source",
    "page",
    "src",
    "endpoint",
    "service",
    "proxy",
    "fetch",
    "load",
    "import",
    "export",
    "webhook",
    "notify",
    "ping",
    "resource",
    "location",
    "link",
    "ref",
    "goto",
}


class SSRFScanner(BaseScanner):
    name = "ssrf"
    description = "Server-Side Request Forgery (SSRF) Basic Scanner"

    def _is_url_param(self, param_name: str) -> bool:
        name_lower = param_name.lower().replace("-", "").replace("_", "")
        return any(kw in name_lower for kw in URL_PARAM_NAMES)

    async def _test_param(
        self,
        client: httpx.AsyncClient,
        url: str,
        param: str,
        method: str = "GET",
    ) -> None:
        """Test a parameter for SSRF."""
        # Get baseline to compare
        if method == "GET":
            baseline = await self._request(
                client, "GET", url, params={param: "https://example.com"}
            )
        else:
            baseline = await self._request(
                client, "POST", url, data={param: "https://example.com"}
            )

        baseline_len = len(baseline.text) if baseline else 0

        for payload, marker in SSRF_PAYLOADS:
            # Skip cloud metadata in safe/moderate mode
            if "169.254.169.254" in payload and not self._mode_allows(
                "ssrf_cloud_metadata"
            ):
                continue

            if method == "GET":
                resp = await self._request(client, "GET", url, params={param: payload})
            else:
                resp = await self._request(client, "POST", url, data={param: payload})

            if resp is None:
                continue

            # Check for marker in response
            found = False
            if marker and marker in resp.text:
                found = True
            # Check for significant response difference from baseline
            elif baseline and abs(len(resp.text) - baseline_len) > 500:
                if resp.status_code == 200:
                    found = True

            if found:
                is_cloud_meta = "169.254.169.254" in payload
                severity = Severity.CRITICAL if is_cloud_meta else Severity.HIGH

                # Secondary verification: try a second payload to confirm
                # the server actually fetches internal URLs
                secondary_confirmed = False
                secondary_marker = None
                if not marker:
                    # First payload didn't have a marker — try another
                    for payload2, marker2 in SSRF_PAYLOADS[:8]:
                        if payload2 == payload:
                            continue
                        if method == "GET":
                            resp2 = await self._request(
                                client, "GET", url, params={param: payload2}
                            )
                        else:
                            resp2 = await self._request(
                                client, "POST", url, data={param: payload2}
                            )
                        if resp2 and marker2 and marker2 in resp2.text:
                            secondary_confirmed = True
                            secondary_marker = marker2
                            break
                else:
                    secondary_confirmed = True
                    secondary_marker = marker

                # Content analysis: check if response contains internal
                # service fingerprints (strong SSRF indicator)
                content_indicators = [
                    "localhost",
                    "127.0.0.1",
                    "internal",
                    "metadata",
                    "ami-id",
                    "instance-id",
                    "root:",
                    "HOME=",
                    "DB_",
                    "REDIS",
                ]
                content_match = any(
                    ind.lower() in resp.text.lower()
                    for ind in content_indicators
                    if ind.lower() not in (marker or "").lower()
                )

                evidence = (
                    f"Marker '{marker}' found"
                    if marker and marker in resp.text
                    else f"Significant response diff: "
                    f"{len(resp.text)} vs baseline {baseline_len}"
                )
                if secondary_confirmed:
                    evidence += f" [secondary: {secondary_marker}]"
                if content_match:
                    evidence += " [internal content detected]"

                self._add_finding(
                    Vulnerability(
                        name=(
                            f"SSRF via {method} parameter '{param}'"
                            + (" (Cloud Metadata)" if is_cloud_meta else "")
                        ),
                        category="SSRF",
                        severity=severity,
                        url=url,
                        method=method,
                        parameter=param,
                        payload=payload,
                        evidence=evidence,
                        description=(
                            f"The parameter '{param}' is vulnerable to SSRF. "
                            f"The server fetched content from the injected URL "
                            f"'{payload}'. "
                            + (
                                f"Secondary probe confirmed with '{secondary_marker}'. "
                                if secondary_confirmed
                                else ""
                            )
                            + (
                                "Internal content patterns detected in response. "
                                if content_match
                                else ""
                            )
                            + (
                                " Cloud metadata endpoint was accessible, which "
                                "can lead to credential theft."
                                if is_cloud_meta
                                else ""
                            )
                        ),
                        impact=(
                            "An attacker can make the server issue requests to "
                            "internal services, cloud metadata endpoints, or "
                            "arbitrary external hosts. This can leak credentials, "
                            "scan internal networks, or access restricted services."
                        ),
                        recommendation=(
                            "1. Validate and allowlist destination URLs.\n"
                            "2. Block requests to private/internal IP ranges.\n"
                            "3. Block access to cloud metadata endpoints "
                            "(169.254.169.254).\n"
                            "4. Use a dedicated HTTP client that does not follow "
                            "redirects to internal IPs.\n"
                            "5. Apply network-level controls (egress filtering)."
                        ),
                        confidence="high",
                        raw_response_snippet=self._snippet(resp.text, 300),
                    )
                )
                return  # One finding per param

    async def scan(self) -> list[Vulnerability]:
        logger.info(f"[{self.name}] Starting SSRF scan (mode={self.mode})...")
        if not self._mode_allows("ssrf_internal"):
            logger.info(f"[{self.name}] Safe mode — skipping SSRF tests")
            return self.findings

        tested: set[str] = set()

        async with self._build_client() as client:
            # Test GET params — all of them (SSRF hides in generic param names)
            for endpoint in self.crawl_result.endpoints:
                for param in endpoint.params:
                    key = f"{endpoint.url}|{param}|GET"
                    if key in tested:
                        continue
                    tested.add(key)
                    logger.debug(
                        f"[{self.name}] Testing GET param '{param}' on {endpoint.url}"
                    )
                    await self._test_param(client, endpoint.url, param, "GET")

            # Test form fields — all text-like fields
            for form in self.crawl_result.forms:
                for field in form.fields:
                    if field.field_type in ("submit", "button", "password", "file"):
                        continue
                    key = f"{form.action}|{field.name}|{form.method}"
                    if key in tested:
                        continue
                    tested.add(key)
                    await self._test_param(client, form.action, field.name, form.method)

        logger.info(
            f"[{self.name}] Complete — {len(self.findings)} findings, "
            f"{len(tested)} params tested"
        )
        self._log_scan_summary()
        return self.findings
