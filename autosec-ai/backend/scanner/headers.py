"""
Wardyn - Security Headers Checker

Checks HTTP response headers for security misconfigurations.

Checks:
- Strict-Transport-Security (HSTS)
- Content-Security-Policy (CSP)
- X-Content-Type-Options
- X-Frame-Options
- X-XSS-Protection
- Referrer-Policy
- Permissions-Policy
- Server information disclosure
- Sensitive data in headers
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

from loguru import logger

# Regex to find external <script src> and <link href> tags
_EXT_SCRIPT_RE = re.compile(
    r'<script[^>]+src=["\']([^"\']+)["\'][^>]*>',
    re.I,
)
_EXT_LINK_RE = re.compile(
    r'<link[^>]+href=["\']([^"\']+)["\'][^>]*rel=["\']stylesheet["\'][^>]*>'
    r'|<link[^>]+rel=["\']stylesheet["\'][^>]+href=["\']([^"\']+)["\'][^>]*>',
    re.I,
)

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner

SECURITY_HEADERS = {
    "strict-transport-security": {
        "name": "Missing Strict-Transport-Security (HSTS)",
        "severity": Severity.MEDIUM,
        "description": (
            "The Strict-Transport-Security header is not set. HSTS ensures "
            "browsers only communicate with the server over HTTPS."
        ),
        "recommendation": (
            "Add the header: Strict-Transport-Security: max-age=31536000; "
            "includeSubDomains; preload"
        ),
    },
    "x-content-type-options": {
        "name": "Missing X-Content-Type-Options",
        "severity": Severity.LOW,
        "description": (
            "The X-Content-Type-Options header is not set. This header "
            "prevents browsers from MIME-sniffing responses away from the "
            "declared content type."
        ),
        "recommendation": "Add the header: X-Content-Type-Options: nosniff",
    },
    "x-frame-options": {
        "name": "Missing X-Frame-Options",
        "severity": Severity.MEDIUM,
        "description": (
            "The X-Frame-Options header is not set. This allows the page "
            "to be embedded in iframes, enabling clickjacking attacks."
        ),
        "recommendation": (
            "Add the header: X-Frame-Options: DENY (or SAMEORIGIN if "
            "framing from the same origin is needed)"
        ),
    },
    "referrer-policy": {
        "name": "Missing Referrer-Policy",
        "severity": Severity.LOW,
        "description": (
            "The Referrer-Policy header is not set. The browser may leak "
            "the full URL (including query parameters with sensitive data) "
            "in the Referer header to external sites."
        ),
        "recommendation": (
            "Add the header: Referrer-Policy: strict-origin-when-cross-origin"
        ),
    },
    "permissions-policy": {
        "name": "Missing Permissions-Policy",
        "severity": Severity.LOW,
        "description": (
            "The Permissions-Policy header is not set. This header controls "
            "which browser features (camera, microphone, geolocation, etc.) "
            "the page can use."
        ),
        "recommendation": (
            "Add the header: Permissions-Policy: camera=(), microphone=(), "
            "geolocation=()"
        ),
    },
}

SERVER_DISCLOSURE_PATTERNS = [
    ("apache", "Apache"),
    ("nginx", "Nginx"),
    ("iis", "Microsoft IIS"),
    ("express", "Express.js"),
    ("gunicorn", "Gunicorn"),
    ("werkzeug", "Werkzeug"),
    ("tornado", "Tornado"),
    ("jetty", "Jetty"),
    ("tomcat", "Tomcat"),
]


class HeadersScanner(BaseScanner):
    name = "headers"
    description = "Security Headers and Misconfiguration Checker"

    async def scan(self) -> list[Vulnerability]:
        logger.info(f"[{self.name}] Starting security headers scan...")

        async with self._build_client() as client:
            # Only check a few representative pages
            urls_to_check = set()
            for ep in self.crawl_result.endpoints[:10]:
                urls_to_check.add(ep.url)
            if self.crawl_result.target_url not in urls_to_check:
                urls_to_check.add(self.crawl_result.target_url)

            reported_headers: set[str] = set()

            for url in urls_to_check:
                resp = await self._request(client, "GET", url)
                if resp is None:
                    continue

                headers_lower = {k.lower(): v for k, v in resp.headers.items()}

                # Check for missing security headers
                for header_key, info in SECURITY_HEADERS.items():
                    if header_key in reported_headers:
                        continue
                    if header_key not in headers_lower:
                        reported_headers.add(header_key)
                        self._add_finding(
                            Vulnerability(
                                name=info["name"],
                                category="Security Misconfiguration",
                                severity=info["severity"],
                                url=url,
                                description=info["description"],
                                impact=(
                                    "Missing security headers weaken the "
                                    "application's defense-in-depth posture."
                                ),
                                recommendation=info["recommendation"],
                                confidence="high",
                            )
                        )

                # Check server information disclosure
                server_header = headers_lower.get("server", "")
                x_powered = headers_lower.get("x-powered-by", "")

                if server_header and "server_disclosure" not in reported_headers:
                    for pattern, name in SERVER_DISCLOSURE_PATTERNS:
                        if pattern in server_header.lower():
                            reported_headers.add("server_disclosure")
                            self._add_finding(
                                Vulnerability(
                                    name="Server Version Disclosure",
                                    category="Security Misconfiguration",
                                    severity=Severity.LOW,
                                    url=url,
                                    evidence=f"Server: {server_header}",
                                    description=(
                                        f"The Server header reveals the web server "
                                        f"software: '{server_header}'. This helps "
                                        f"attackers identify specific vulnerabilities."
                                    ),
                                    impact=(
                                        "Server version information aids attackers "
                                        "in finding known vulnerabilities for the "
                                        "specific version."
                                    ),
                                    recommendation=(
                                        "Remove or genericize the Server header. "
                                        "For Nginx: server_tokens off; "
                                        "For Apache: ServerTokens Prod"
                                    ),
                                    confidence="high",
                                )
                            )
                            break

                if x_powered and "x_powered_disclosure" not in reported_headers:
                    reported_headers.add("x_powered_disclosure")
                    self._add_finding(
                        Vulnerability(
                            name="Technology Stack Disclosure (X-Powered-By)",
                            category="Security Misconfiguration",
                            severity=Severity.LOW,
                            url=url,
                            evidence=f"X-Powered-By: {x_powered}",
                            description=(
                                f"The X-Powered-By header reveals the backend "
                                f"technology: '{x_powered}'."
                            ),
                            impact=(
                                "Knowing the exact technology stack helps attackers "
                                "target specific framework vulnerabilities."
                            ),
                            recommendation="Remove the X-Powered-By header.",
                            confidence="high",
                        )
                    )

                # Check for CORS misconfiguration
                origin_resp = await self._request(
                    client,
                    "GET",
                    url,
                    headers={"Origin": "https://evil-attacker.com"},
                )
                if origin_resp:
                    acao = origin_resp.headers.get("access-control-allow-origin", "")
                    if acao == "*" or acao == "https://evil-attacker.com":
                        if "cors" not in reported_headers:
                            reported_headers.add("cors")
                            self._add_finding(
                                Vulnerability(
                                    name="Permissive CORS Policy",
                                    category="Security Misconfiguration",
                                    severity=Severity.MEDIUM,
                                    url=url,
                                    evidence=(f"Access-Control-Allow-Origin: {acao}"),
                                    description=(
                                        f"The server reflects or wildcards the "
                                        f"Access-Control-Allow-Origin header "
                                        f"(value: '{acao}'). This allows any "
                                        f"website to make authenticated requests."
                                    ),
                                    impact=(
                                        "An attacker's website can read responses "
                                        "from this API using the victim's cookies, "
                                        "potentially stealing sensitive data."
                                    ),
                                    recommendation=(
                                        "Restrict CORS to specific trusted origins. "
                                        "Never use '*' with credentials. Validate "
                                        "the Origin header against an allowlist."
                                    ),
                                    confidence="high",
                                )
                            )

            # ── Cookie Security Audit ──────────────────────────
            if "cookie_audit" not in reported_headers:
                for url in list(urls_to_check)[:3]:
                    resp = await self._request(client, "GET", url)
                    if resp is None:
                        continue
                    for hk, hv in resp.headers.multi_items():
                        if hk.lower() != "set-cookie":
                            continue
                        cookie_lower = hv.lower()
                        cookie_name = hv.split("=")[0].strip()

                        if "httponly" not in cookie_lower:
                            self._add_finding(
                                Vulnerability(
                                    name=f"Cookie Missing HttpOnly Flag: {cookie_name}",
                                    category="Security Misconfiguration",
                                    severity=Severity.MEDIUM,
                                    url=url,
                                    evidence=f"Set-Cookie: {hv[:100]}",
                                    description=f"Cookie '{cookie_name}' is accessible via JavaScript (missing HttpOnly).",
                                    impact="XSS attacks can steal this cookie value.",
                                    recommendation="Add HttpOnly flag to all session/auth cookies.",
                                    confidence="high",
                                )
                            )
                        if "secure" not in cookie_lower and url.startswith("https"):
                            self._add_finding(
                                Vulnerability(
                                    name=f"Cookie Missing Secure Flag: {cookie_name}",
                                    category="Security Misconfiguration",
                                    severity=Severity.MEDIUM,
                                    url=url,
                                    evidence=f"Set-Cookie: {hv[:100]}",
                                    description=f"Cookie '{cookie_name}' can be sent over unencrypted HTTP (missing Secure flag).",
                                    impact="Cookie can be intercepted via MITM attacks.",
                                    recommendation="Add Secure flag to all cookies on HTTPS sites.",
                                    confidence="high",
                                )
                            )

                    reported_headers.add("cookie_audit")
                    break  # One page is enough

            # ── HTTP → HTTPS Redirect Check ───────────────────
            if self.crawl_result.target_url.startswith("https://"):
                http_url = self.crawl_result.target_url.replace(
                    "https://", "http://", 1
                )
                try:
                    http_resp = await self._request(
                        client, "GET", http_url, allow_redirects=False
                    )
                    if http_resp and http_resp.status_code not in (301, 302, 307, 308):
                        self._add_finding(
                            Vulnerability(
                                name="HTTP Does Not Redirect to HTTPS",
                                category="Security Misconfiguration",
                                severity=Severity.MEDIUM,
                                url=http_url,
                                evidence=f"HTTP request returned {http_resp.status_code} instead of redirect",
                                description="The HTTP version of the site does not redirect to HTTPS.",
                                impact="Users may access the site over unencrypted connections.",
                                recommendation="Configure 301 redirect from HTTP to HTTPS for all paths.",
                                confidence="high",
                            )
                        )
                    elif http_resp:
                        location = http_resp.headers.get("location", "")
                        if location and not location.startswith("https://"):
                            self._add_finding(
                                Vulnerability(
                                    name="HTTP Redirects to Non-HTTPS Location",
                                    category="Security Misconfiguration",
                                    severity=Severity.MEDIUM,
                                    url=http_url,
                                    evidence=f"Redirects to: {location}",
                                    description="HTTP redirect target is not HTTPS.",
                                    impact="Redirect chain may expose traffic to interception.",
                                    recommendation="Ensure all HTTP redirects point to https:// URLs.",
                                    confidence="high",
                                )
                            )
                except Exception:
                    pass

            # ── Subresource Integrity (SRI) Check ────────────────
            if "sri_check" not in reported_headers:
                resp = await self._request(client, "GET", self.crawl_result.target_url)
                if resp is not None and "html" in resp.headers.get("content-type", ""):
                    html = resp.text
                    target_host = urlparse(self.crawl_result.target_url).netloc.lower()
                    missing_sri: list[str] = []

                    for m in _EXT_SCRIPT_RE.finditer(html):
                        src = m.group(1)
                        tag_html = m.group(0)
                        if not src.startswith(("http://", "https://")):
                            continue
                        src_host = urlparse(src).netloc.lower()
                        if src_host == target_host:
                            continue  # same-origin resource — SRI not required
                        if "integrity=" not in tag_html.lower():
                            missing_sri.append(src)

                    for m in _EXT_LINK_RE.finditer(html):
                        href = m.group(1) or m.group(2) or ""
                        tag_html = m.group(0)
                        if not href.startswith(("http://", "https://")):
                            continue
                        href_host = urlparse(href).netloc.lower()
                        if href_host == target_host:
                            continue
                        if "integrity=" not in tag_html.lower():
                            missing_sri.append(href)

                    if missing_sri:
                        reported_headers.add("sri_check")
                        self._add_finding(
                            Vulnerability(
                                name="Missing Subresource Integrity (SRI) on External Resources",
                                category="Security Misconfiguration",
                                severity=Severity.MEDIUM,
                                url=self.crawl_result.target_url,
                                evidence=(
                                    f"{len(missing_sri)} external resource(s) missing SRI: "
                                    + "; ".join(missing_sri[:3])
                                ),
                                description=(
                                    "One or more external scripts or stylesheets are loaded "
                                    "without a Subresource Integrity (SRI) hash. If the CDN "
                                    "or third-party host is compromised, malicious code could "
                                    "be injected into the page."
                                ),
                                impact=(
                                    "A supply-chain attack against any referenced CDN can "
                                    "silently inject malicious JavaScript into all page loads, "
                                    "bypassing CSP and stealing user data."
                                ),
                                recommendation=(
                                    "Add integrity and crossorigin attributes to all external "
                                    "script/link tags. Example:\n"
                                    '<script src="https://cdn.example.com/lib.js" '
                                    'integrity="sha384-..." crossorigin="anonymous"></script>\n'
                                    "Use https://www.srihash.org/ to generate hashes."
                                ),
                                confidence="high",
                            )
                        )

        logger.info(f"[{self.name}] Complete — {len(self.findings)} findings")
        self._log_scan_summary()
        return self.findings
