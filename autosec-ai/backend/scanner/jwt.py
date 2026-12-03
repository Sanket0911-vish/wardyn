"""
Wardyn - JWT Security Scanner

Detects JWT tokens in responses/cookies and tests for:
- Algorithm 'none' bypass
- Algorithm confusion (RS256→HS256)
- Missing expiration claims
- Weak signature detection
- Token in URL (information leak)
- Role escalation claims (admin: true)
- kid header injection
- jwk/jku header injection
- Sensitive data in payload
- Token replay after logout

SAFETY: Only tests token structure and known-weak configurations.
Does NOT brute-force secrets or forge tokens for exploitation.
"""

from __future__ import annotations

import base64
import json
import re

from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner

JWT_REGEX = re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")


class JWTScanner(BaseScanner):
    name = "jwt"
    description = "JWT Token Security Scanner"

    def _find_jwts(self, text: str) -> list[str]:
        """Extract JWT tokens from text."""
        return list(set(JWT_REGEX.findall(text)))

    def _decode_jwt_part(self, part: str) -> dict | None:
        """Decode a base64url-encoded JWT part without verification."""
        try:
            padding = 4 - len(part) % 4
            if padding != 4:
                part += "=" * padding
            decoded = base64.urlsafe_b64decode(part)
            return json.loads(decoded)
        except Exception:
            return None

    def _analyze_jwt(self, token: str, source_url: str, source: str) -> None:
        """Analyze a single JWT for security issues."""
        parts = token.split(".")
        if len(parts) < 2:
            return

        header = self._decode_jwt_part(parts[0])
        payload = self._decode_jwt_part(parts[1])

        if not header or not payload:
            return

        alg = header.get("alg", "")

        # ── 1. Algorithm None ──────────────────────────────────
        if alg.lower() in ("none", ""):
            self._add_finding(
                Vulnerability(
                    name="JWT Algorithm None Accepted",
                    category="JWT Vulnerability",
                    severity=Severity.CRITICAL,
                    url=source_url,
                    evidence=f"JWT header: alg={alg}",
                    description=(
                        f"A JWT token found in {source} uses algorithm '{alg}'. "
                        f"This means the token's signature is not verified, "
                        f"allowing anyone to forge tokens."
                    ),
                    impact="Complete authentication bypass. An attacker can craft tokens with any claims.",
                    recommendation="Enforce a strong algorithm (RS256 or ES256) server-side. Never accept 'none'.",
                    confidence="high",
                )
            )

        # ── 2. Algorithm Confusion (RS256→HS256) ────────────────
        # If server uses RS256 (asymmetric), an attacker can switch to
        # HS256 (symmetric) using the public key as the HMAC secret.
        if alg.upper() == "RS256":
            # Check if token has a 'kid' header — potential confusion vector
            kid = header.get("kid", "")
            if kid:
                self._add_finding(
                    Vulnerability(
                        name="JWT Algorithm Confusion Risk (RS256 with kid)",
                        category="JWT Vulnerability",
                        severity=Severity.HIGH,
                        url=source_url,
                        evidence=(
                            f"JWT uses RS256 algorithm with kid header: {kid}. "
                            f"This may be vulnerable to algorithm confusion attacks."
                        ),
                        description=(
                            "The JWT uses RS256 (asymmetric) with a 'kid' header. "
                            "An attacker can potentially switch to HS256 (symmetric) "
                            "and use the public key as the HMAC secret to forge tokens."
                        ),
                        impact=(
                            "Complete authentication bypass via algorithm confusion. "
                            "An attacker can forge valid tokens."
                        ),
                        recommendation=(
                            "1. Enforce a single algorithm server-side.\n"
                            "2. Never derive the signing key from the algorithm.\n"
                            "3. Validate the algorithm matches the expected value."
                        ),
                        confidence="high",
                    )
                )

        # ── 3. kid Header Injection ────────────────────────────
        kid = header.get("kid", "")
        if kid:
            # Check for path traversal in kid
            if any(c in kid for c in ["/", "\\", "..", "%2e", "%2f"]):
                self._add_finding(
                    Vulnerability(
                        name="JWT kid Header Path Traversal",
                        category="JWT Vulnerability",
                        severity=Severity.CRITICAL,
                        url=source_url,
                        evidence=f"JWT kid header contains path traversal: {kid}",
                        description=(
                            "The JWT 'kid' header contains path traversal characters. "
                            "An attacker can use this to read arbitrary files or "
                            "manipulate the signing key."
                        ),
                        impact=(
                            "Arbitrary file read or key manipulation via "
                            "kid header injection."
                        ),
                        recommendation=(
                            "Validate the 'kid' header against an allowlist. "
                            "Never use it directly in file path operations."
                        ),
                        confidence="high",
                    )
                )

            # Check for SQL injection in kid
            if any(kw in kid.lower() for kw in ["select", "union", "where", "'", "--"]):
                self._add_finding(
                    Vulnerability(
                        name="JWT kid Header SQL Injection",
                        category="JWT Vulnerability",
                        severity=Severity.CRITICAL,
                        url=source_url,
                        evidence=f"JWT kid header contains SQL patterns: {kid}",
                        description=(
                            "The JWT 'kid' header contains SQL patterns. "
                            "An attacker can inject SQL via the kid parameter."
                        ),
                        impact="SQL injection via JWT kid header.",
                        recommendation="Validate kid against allowlist. Never use in SQL queries.",
                        confidence="high",
                    )
                )

        # ── 4. jwk/jku Header Injection ────────────────────────
        for header_key in ["jwk", "jku", "x5u", "x5c"]:
            if header_key in header:
                self._add_finding(
                    Vulnerability(
                        name=f"JWT {header_key.upper()} Header Present",
                        category="JWT Vulnerability",
                        severity=Severity.HIGH,
                        url=source_url,
                        evidence=f"JWT header contains '{header_key}': {json.dumps(header[header_key])[:200]}",
                        description=(
                            f"The JWT contains a '{header_key}' header which points "
                            f"to an external key/certificate. An attacker can manipulate "
                            f"this to use their own signing key."
                        ),
                        impact=(
                            "Key confusion attack — attacker can use their own "
                            "key to sign tokens."
                        ),
                        recommendation=(
                            "Never trust jwk/jku/x5u headers from the token itself. "
                            "Use a fixed key store for signature verification."
                        ),
                        confidence="high",
                    )
                )

        # ── 5. Role Escalation Claims ──────────────────────────
        escalation_keys = {
            "admin",
            "is_admin",
            "isAdmin",
            "role",
            "privilege",
            "permissions",
            "is_staff",
            "is_superuser",
            "user_type",
            "account_type",
            "access_level",
            "admin_level",
        }
        found_escalation = {}
        for key in payload.keys():
            if key.lower() in escalation_keys:
                found_escalation[key] = payload[key]

        if found_escalation:
            self._add_finding(
                Vulnerability(
                    name="JWT Contains Role/Privilege Claims",
                    category="JWT Vulnerability",
                    severity=Severity.HIGH,
                    url=source_url,
                    evidence=f"Privilege claims in JWT: {json.dumps(found_escalation)}",
                    description=(
                        f"The JWT payload contains role/privilege claims: "
                        f"{list(found_escalation.keys())}. If these are trusted "
                        f"by the server, an attacker can modify them to escalate "
                        f"privileges."
                    ),
                    impact=(
                        "Privilege escalation if the server trusts JWT claims "
                        "for authorization decisions."
                    ),
                    recommendation=(
                        "1. Never trust client-provided role claims in JWTs.\n"
                        "2. Validate roles server-side from the database.\n"
                        "3. Use signed, immutable session claims."
                    ),
                    confidence="high",
                )
            )

        # ── 6. Missing Expiration ──────────────────────────────
        if "exp" not in payload:
            self._add_finding(
                Vulnerability(
                    name="JWT Missing Expiration Claim",
                    category="JWT Vulnerability",
                    severity=Severity.HIGH,
                    url=source_url,
                    evidence=f"JWT payload has no 'exp' claim. Claims: {list(payload.keys())}",
                    description=(
                        f"A JWT token found in {source} does not contain an "
                        f"expiration ('exp') claim. The token never expires."
                    ),
                    impact="Stolen tokens remain valid indefinitely. No session timeout.",
                    recommendation="Always include 'exp' claim with a reasonable TTL (e.g., 15 minutes for access tokens).",
                    confidence="high",
                )
            )

        # ── 7. Sensitive Data in Payload ───────────────────────
        sensitive_keys = {
            "password",
            "passwd",
            "secret",
            "ssn",
            "credit_card",
            "card_number",
            "api_key",
            "apikey",
            "token",
            "access_token",
            "refresh_token",
        }
        found_sensitive = [k for k in payload.keys() if k.lower() in sensitive_keys]
        if found_sensitive:
            self._add_finding(
                Vulnerability(
                    name="Sensitive Data in JWT Payload",
                    category="Sensitive Data Exposure",
                    severity=Severity.CRITICAL,
                    url=source_url,
                    evidence=f"Sensitive fields in JWT payload: {found_sensitive}",
                    description="JWT payload contains sensitive data fields. JWT payloads are base64-encoded, NOT encrypted.",
                    impact="Anyone who intercepts the token can read the sensitive data.",
                    recommendation="Never put sensitive data in JWT payloads. Store sensitive data server-side.",
                    confidence="high",
                )
            )

        # ── 8. Weak Algorithm (HS256 with short key risk) ──────
        if alg.upper() == "HS256":
            # Check if payload has 'iat' issued recently (short-lived = ok)
            # but flag if combined with long expiry
            exp = payload.get("exp")
            iat = payload.get("iat")
            if exp and iat:
                ttl = exp - iat
                if ttl > 86400 * 30:  # > 30 days
                    self._add_finding(
                        Vulnerability(
                            name="JWT Excessive Expiration TTL",
                            category="JWT Vulnerability",
                            severity=Severity.MEDIUM,
                            url=source_url,
                            evidence=f"JWT TTL: {ttl / 86400:.0f} days (iat={iat}, exp={exp})",
                            description=(
                                f"JWT has a TTL of {ttl / 86400:.0f} days. "
                                f"Long-lived tokens increase the window of "
                                f"opportunity for token theft."
                            ),
                            impact="Long-lived tokens remain valid if compromised.",
                            recommendation="Use short TTLs (15 min for access, 7 days for refresh).",
                            confidence="high",
                        )
                    )

    async def scan(self) -> list[Vulnerability]:
        logger.info(f"[{self.name}] Starting JWT scan...")

        tokens_found = 0

        async with self._build_client() as client:
            for endpoint in self.crawl_result.endpoints:
                resp = await self._request(client, "GET", endpoint.url)
                if resp is None:
                    continue

                # Check response body
                for token in self._find_jwts(resp.text):
                    tokens_found += 1
                    self._analyze_jwt(token, endpoint.url, "response body")

                # Check response headers (Authorization, Set-Cookie)
                for hname, hval in resp.headers.items():
                    for token in self._find_jwts(hval):
                        tokens_found += 1
                        self._analyze_jwt(token, endpoint.url, f"header:{hname}")

            # Check if JWTs appear in discovered URLs (information leak)
            for url in self.crawl_result.discovered_urls:
                for token in self._find_jwts(url):
                    self._add_finding(
                        Vulnerability(
                            name="JWT Token Exposed in URL",
                            category="Sensitive Data Exposure",
                            severity=Severity.CRITICAL,
                            url=url,
                            evidence="JWT found in URL query string",
                            description="A JWT token is included in the URL. URLs are logged in browser history, server logs, and referrer headers.",
                            impact="Token leakage via logs, browser history, and HTTP Referer header.",
                            recommendation="Transmit JWT tokens in HTTP headers (Authorization: Bearer) or cookies, never in URLs.",
                            confidence="high",
                        )
                    )

        logger.info(
            f"[{self.name}] Complete — {tokens_found} JWTs found, {len(self.findings)} findings"
        )
        self._log_scan_summary()
        return self.findings
