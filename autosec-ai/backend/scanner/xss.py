"""
Wardyn - XSS Scanner

Detects reflected Cross-Site Scripting by injecting payloads into
URL parameters and form fields, then checking if they appear unescaped
in the response body.

Detection approach:
- Injects a unique marker wrapped in common XSS vectors
- Checks for reflection in the response HTML
- Tests both GET parameters and POST form fields
- Checks for missing Content-Security-Policy headers
"""

from __future__ import annotations

import httpx
from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner

# Each payload is paired with the EXACT substring that must be present in the
# response for the finding to count — i.e. the dangerous markup in its raw,
# unescaped (executable) form.
#
# Why not just look for the marker: the marker (ASAIx0001) is alphanumeric, so
# it survives HTML-entity encoding, JSON/JS escaping (\u003c) and URL-encoding
# alike. A server that correctly encodes <script> into &lt;script&gt; still
# echoes "ASAIx0001" verbatim, so marker-only matching reported perfectly-safe
# reflection as high-severity XSS. Requiring the tag/breakout syntax to appear
# literally means an encoded response can never match.
#
# Placeholders are substituted with str.replace() rather than str.format(),
# because payloads like "${alert(...)}" contain literal braces that make
# .format() raise ValueError.
XSS_PAYLOADS: list[tuple[str, str]] = [
    # (payload_template, unescaped_reflection_to_confirm)
    # Script tag injection
    ('<script>alert("ASAI{marker}")</script>', '<script>alert("ASAI{marker}")'),
    ('"><script>alert("ASAI{marker}")</script>', '<script>alert("ASAI{marker}")'),
    # Attribute breakout + img onerror
    (
        '"><img src=x onerror=alert("ASAI{marker}")>',
        '<img src=x onerror=alert("ASAI{marker}")',
    ),
    (
        "'><img src=x onerror=alert('ASAI{marker}')>",
        "<img src=x onerror=alert('ASAI{marker}')",
    ),
    (
        "<img src=x onerror=\"alert('ASAI{marker}')\">",
        "<img src=x onerror=\"alert('ASAI{marker}')\">",
    ),
    # SVG
    ('<svg/onload=alert("ASAI{marker}")>', '<svg/onload=alert("ASAI{marker}")'),
    ('"><svg/onload=alert("ASAI{marker}")>', '<svg/onload=alert("ASAI{marker}")'),
    (
        "<svg><script>alert('ASAI{marker}')</script></svg>",
        "<script>alert('ASAI{marker}')",
    ),
    ('<svg/onload=`alert("ASAI{marker}")`>', '<svg/onload=`alert("ASAI{marker}")`'),
    # HTML5 event handlers
    ('<body onload=alert("ASAI{marker}")>', '<body onload=alert("ASAI{marker}")'),
    (
        '<details open ontoggle=alert("ASAI{marker}")>',
        '<details open ontoggle=alert("ASAI{marker}")',
    ),
    (
        '<input autofocus onfocus=alert("ASAI{marker}")>',
        '<input autofocus onfocus=alert("ASAI{marker}")',
    ),
    (
        '<video><source onerror=alert("ASAI{marker}")></video>',
        '<source onerror=alert("ASAI{marker}")',
    ),
    (
        '<marquee onstart=alert("ASAI{marker}")>',
        '<marquee onstart=alert("ASAI{marker}")',
    ),
    # href / javascript: protocol — require the tag so a bare
    # `javascript:...` echoed into a JSON/JS blob is not flagged.
    (
        "<a href=\"javascript:alert('ASAI{marker}')\">x</a>",
        "<a href=\"javascript:alert('ASAI{marker}')\">x</a>",
    ),
    # HTML entity encoding bypass — the tag and the (entity-encoded) alert
    # must both appear unescaped; entities in an attribute value are decoded
    # by the browser before the handler runs.
    (
        "<img src=x onerror=\"&#97;&#108;&#101;&#114;&#116;('ASAI{marker}')\">",
        "<img src=x onerror=\"&#97;&#108;&#101;&#114;&#116;('ASAI{marker}')\">",
    ),
]


def _sub(template: str, marker: str) -> str:
    """Substitute the {marker} placeholder without str.format() brace pitfalls."""
    return template.replace("{marker}", marker)


class XSSScanner(BaseScanner):
    name = "xss"
    description = "Reflected Cross-Site Scripting (XSS) Scanner"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._marker_counter = 0

    def _next_marker(self) -> str:
        self._marker_counter += 1
        return f"x{self._marker_counter:04d}"

    def _is_reflected(self, response_body: str, raw: str) -> tuple[bool, str]:
        """
        Return (True, evidence) only when the *unescaped* dangerous markup
        appears verbatim.

        - A reflection that was HTML/JS/URL-encoded will not contain `raw`
          (its <, > or quotes got rewritten), so it is ignored.
        - `raw` must contain raw HTML markup (`<` or `>`). Context-dependent
          payloads whose confirmation string has no tag (e.g. a bare
          `javascript:alert(...)`) are matched by servers that simply echo
          the parameter into a JSON/JS blob, where they are NOT executable —
          treating that as XSS is a false positive.
        """
        if raw and ("<" in raw or ">" in raw) and raw in response_body:
            return True, raw
        return False, ""

    async def _test_param(
        self,
        client: httpx.AsyncClient,
        url: str,
        param: str,
        method: str = "GET",
    ) -> None:
        """Test a single parameter for XSS."""
        for payload_template, raw_template in XSS_PAYLOADS:
            marker = self._next_marker()
            payload = _sub(payload_template, marker)
            raw = _sub(raw_template, marker)

            if method == "GET":
                resp = await self._request(client, "GET", url, params={param: payload})
            else:
                resp = await self._request(client, "POST", url, data={param: payload})

            if resp is None:
                continue

            reflected, evidence = self._is_reflected(resp.text, raw)
            if reflected:
                self._add_finding(
                    Vulnerability(
                        name=f"Reflected XSS via {method} parameter '{param}'",
                        category="XSS",
                        severity=Severity.HIGH,
                        url=url,
                        method=method,
                        parameter=param,
                        payload=payload,
                        evidence=evidence,
                        description=(
                            f"The parameter '{param}' reflects user input into the "
                            f"response without proper encoding. The payload was "
                            f"found unescaped in the response body."
                        ),
                        impact=(
                            "An attacker can execute arbitrary JavaScript in the "
                            "context of the victim's browser session, potentially "
                            "stealing cookies, session tokens, or performing actions "
                            "on behalf of the user."
                        ),
                        recommendation=(
                            "1. Encode all user input before rendering in HTML "
                            "(use context-aware output encoding).\n"
                            "2. Implement Content-Security-Policy headers.\n"
                            "3. Use HttpOnly and Secure flags on session cookies.\n"
                            "4. Consider using a templating engine with auto-escaping."
                        ),
                        confidence="high",
                        raw_response_snippet=self._snippet(resp.text),
                    )
                )
                # Found XSS on this param, skip remaining payloads
                return

    async def _check_csp(self, client: httpx.AsyncClient) -> None:
        """Check for missing or weak Content-Security-Policy."""
        for endpoint in self.crawl_result.endpoints[:5]:
            resp = await self._request(client, "GET", endpoint.url)
            if resp is None:
                continue

            csp = resp.headers.get("content-security-policy", "")
            if not csp:
                self._add_finding(
                    Vulnerability(
                        name="Missing Content-Security-Policy Header",
                        category="XSS",
                        severity=Severity.MEDIUM,
                        url=endpoint.url,
                        description=(
                            "The response does not include a Content-Security-Policy "
                            "header. CSP is a critical defense-in-depth mechanism "
                            "against XSS attacks."
                        ),
                        impact=(
                            "Without CSP, the browser has no restrictions on what "
                            "scripts can execute, making XSS exploitation easier."
                        ),
                        recommendation=(
                            "Implement a strict Content-Security-Policy header. "
                            "Start with: default-src 'self'; script-src 'self'; "
                            "style-src 'self' 'unsafe-inline'; img-src 'self' data:;"
                        ),
                        confidence="high",
                    )
                )
                return  # Only report once

    async def scan(self) -> list[Vulnerability]:
        logger.info(f"[{self.name}] Starting XSS scan (mode={self.mode})...")

        tested_params: set[str] = set()

        async with self._build_client() as client:
            # CSP check runs in all modes (passive header inspection)
            await self._check_csp(client)

            if self._safe_only:
                logger.info(f"[{self.name}] Safe mode — skipping injection tests")
                self._log_scan_summary()
                return self.findings

            # Test GET parameters from discovered endpoints
            for endpoint in self.crawl_result.endpoints:
                for param in endpoint.params:
                    key = f"{endpoint.url}|{param}|GET"
                    if key in tested_params:
                        continue
                    tested_params.add(key)
                    logger.debug(
                        f"[{self.name}] Testing GET param '{param}' on {endpoint.url}"
                    )
                    await self._test_param(client, endpoint.url, param, "GET")

            # Test form fields — include hidden fields (reflected hidden input is a real vector)
            for form in self.crawl_result.forms:
                for field in form.fields:
                    if field.field_type in ("submit", "button", "file"):
                        continue
                    key = f"{form.action}|{field.name}|{form.method}"
                    if key in tested_params:
                        continue
                    tested_params.add(key)
                    logger.debug(
                        f"[{self.name}] Testing {form.method} field '{field.name}' "
                        f"on {form.action}"
                    )
                    await self._test_param(client, form.action, field.name, form.method)

        logger.info(
            f"[{self.name}] Complete — {len(self.findings)} findings, "
            f"{len(tested_params)} params tested"
        )
        self._log_scan_summary()
        return self.findings
