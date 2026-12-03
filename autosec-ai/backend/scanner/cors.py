"""
Wardyn - CORS Misconfiguration Scanner

Detects unsafe CORS configurations that can lead to cross-origin data theft.

Findings (each gated by behavioral evidence, not keyword matching):

  1. Origin reflection — server echoes an arbitrary attacker Origin into
     `Access-Control-Allow-Origin` AND returns `Allow-Credentials: true`.
     Severity: HIGH. Confidence: HIGH.

  2. Wildcard `*` origin + credentials — browsers forbid this, but many
     servers/proxies still emit it; clients that skip the spec check
     (mobile SDKs, bots) may still send cookies. Severity: MEDIUM.

  3. Null-origin reflection — `Origin: null` (sandboxed iframe, file://)
     is reflected back and credentials are allowed. Severity: HIGH.

  4. Over-permissive subdomain pattern — any subdomain of the target
     is allowed, including attacker-controlled ones.
     Severity: MEDIUM.

Design notes:
- Only tests origins that are known-attacker-controlled (evil.com /
  attacker.tld / subdomain.evil.com). Never tests the real target's
  origin as that would always reflect (legitimate use case).
- Skips endpoints that don't emit any CORS headers at all — no risk,
  no finding, no noise.
- Requires `Allow-Credentials: true` for HIGH severity, since without
  credentials there's no session-hijack path.
"""

from __future__ import annotations

from urllib.parse import urlparse

import httpx
from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner


# Attacker-controlled origins we'll probe with. None of these could ever
# legitimately appear in a production CORS allowlist.
_EVIL_ORIGINS = [
    "https://evil.com",
    "https://attacker.example",
    "null",
]


class CORSScanner(BaseScanner):
    name = "cors"
    description = "CORS Misconfiguration Scanner"

    async def scan(self) -> list[Vulnerability]:
        logger.info(f"[{self.name}] Starting CORS scan...")

        target_host = urlparse(self.crawl_result.target_url).hostname or ""
        evil_subdomain = (
            f"https://evil.{target_host}" if target_host else "https://evil.example.com"
        )
        probe_origins = _EVIL_ORIGINS + [evil_subdomain]

        # Deduplicate endpoints by (path, method) so we don't probe the same
        # route 10 times just because it was linked 10 times.
        seen: set[tuple[str, str]] = set()
        to_probe: list[tuple[str, str]] = []
        for ep in self.crawl_result.endpoints:
            key = (ep.url.split("?")[0].rstrip("/"), ep.method.upper())
            if key in seen:
                continue
            seen.add(key)
            # Prefer real API endpoints; skip static HTML routes that wouldn't
            # carry sensitive data even if CORS were misconfigured.
            if self._is_real_api_endpoint(ep.url) or ep.method.upper() != "GET":
                to_probe.append(key)
            elif len(to_probe) < 30:  # Also probe up to 30 non-API for coverage
                to_probe.append(key)

        if not to_probe:
            logger.info(f"[{self.name}] No endpoints to probe")
            self._log_scan_summary()
            return self.findings

        logger.info(
            f"[{self.name}] Probing {len(to_probe)} endpoints across {len(probe_origins)} origins"
        )

        async with self._build_client() as client:
            for url, method in to_probe:
                if self._host_unreachable:
                    break
                await self._test_endpoint(client, url, method, probe_origins)

        self._log_scan_summary()
        return self.findings

    async def _test_endpoint(
        self,
        client: httpx.AsyncClient,
        url: str,
        method: str,
        probe_origins: list[str],
    ) -> None:
        # Step 1: baseline request with no Origin header — confirms the
        # server actually emits any CORS headers at all. Skip if not.
        baseline = await self._request(
            client, method, url, timeout=self.config.scan_timeout
        )
        if baseline is None:
            return
        if not any(h.lower().startswith("access-control-") for h in baseline.headers):
            return  # No CORS policy emitted, nothing to misconfigure

        for evil in probe_origins:
            resp = await self._request(
                client,
                method,
                url,
                headers={"Origin": evil, **self._cors_headers(method)},
                timeout=self.config.scan_timeout,
            )
            if resp is None:
                continue

            allow_origin = resp.headers.get("access-control-allow-origin", "").strip()
            allow_creds = (
                resp.headers.get("access-control-allow-credentials", "").strip().lower()
                == "true"
            )

            # CASE 1: Server reflects our evil origin verbatim.
            if allow_origin == evil or (
                evil == "null" and allow_origin.lower() == "null"
            ):
                if allow_creds:
                    self._add_finding(
                        Vulnerability(
                            name="CORS Origin Reflection with Credentials",
                            severity=Severity.HIGH,
                            confidence="high",
                            description=(
                                f"Server reflects the attacker-controlled Origin "
                                f"`{evil}` in `Access-Control-Allow-Origin` while also setting "
                                f"`Access-Control-Allow-Credentials: true`. This allows any "
                                f"attacker site to read authenticated responses cross-origin "
                                f"(session hijack via XHR)."
                            ),
                            category="Security Misconfiguration",
                            url=url,
                            evidence=(
                                f"Origin: {evil}\n"
                                f"→ Access-Control-Allow-Origin: {allow_origin}\n"
                                f"→ Access-Control-Allow-Credentials: true"
                            ),
                            remediation=(
                                "Maintain an explicit allowlist of trusted origins. Never "
                                "reflect the request Origin header. Only emit "
                                "`Access-Control-Allow-Credentials: true` for origins on "
                                "the allowlist."
                            ),
                            cwe="CWE-942",
                            owasp="A05:2021 - Security Misconfiguration",
                        )
                    )
                    return  # One finding per endpoint is enough
                else:
                    self._add_finding(
                        Vulnerability(
                            name="CORS Origin Reflection",
                            severity=Severity.MEDIUM,
                            confidence="medium",
                            description=(
                                f"Server reflects the attacker-controlled Origin "
                                f"`{evil}` without validation. Impact is limited without "
                                f"`Allow-Credentials: true`, but this still exposes non-auth "
                                f"data cross-origin and may be chained with other issues."
                            ),
                            category="Security Misconfiguration",
                            url=url,
                            evidence=f"Origin: {evil} → Access-Control-Allow-Origin: {allow_origin}",
                            remediation=(
                                "Use an explicit origin allowlist rather than echoing the "
                                "request Origin header."
                            ),
                            cwe="CWE-942",
                            owasp="A05:2021 - Security Misconfiguration",
                        )
                    )
                    return

            # CASE 2: Wildcard + credentials — spec-forbidden but seen in the wild.
            if allow_origin == "*" and allow_creds:
                self._add_finding(
                    Vulnerability(
                        name="CORS Wildcard with Credentials",
                        severity=Severity.MEDIUM,
                        confidence="high",
                        description=(
                            "Server emits `Access-Control-Allow-Origin: *` together with "
                            "`Access-Control-Allow-Credentials: true`. While compliant browsers "
                            "reject this pairing, non-browser clients and some proxy "
                            "configurations do not, creating a credential-leak risk."
                        ),
                        category="Security Misconfiguration",
                        url=url,
                        evidence=(
                            "Access-Control-Allow-Origin: *\n"
                            "Access-Control-Allow-Credentials: true"
                        ),
                        remediation=(
                            "Choose one: either drop `Allow-Credentials: true` (public API), "
                            "or replace the wildcard with an explicit origin allowlist "
                            "(authenticated API)."
                        ),
                        cwe="CWE-942",
                        owasp="A05:2021 - Security Misconfiguration",
                    )
                )
                return

    @staticmethod
    def _cors_headers(method: str) -> dict[str, str]:
        """
        For non-GET methods we also send the preflight-style header so that
        servers implementing CORS only on preflight still get exercised.
        """
        if method.upper() == "OPTIONS":
            return {
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type,authorization",
            }
        return {}
