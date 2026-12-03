"""
Wardyn - SSTI (Server-Side Template Injection) Scanner

Detects template injection by injecting math expressions and checking
if they're evaluated server-side.

Detection approach:
- Injects payloads like {{7*7}}, ${7*7}, #{7*7}, <%= 7*7 %>
- If '49' appears in the response where the payload was sent → SSTI confirmed
- Tests all URL params and form fields
- Uses unique multiplication to avoid coincidental matches

Template engines covered:
- Jinja2 / Twig (Python/PHP) — {{ }}
- Freemarker (Java) — ${ }
- Ruby ERB — <%= %>
- Smarty (PHP) — {expr}
- Velocity (Java) — #{ }
- Mako (Python) — ${ }
"""

from __future__ import annotations

import httpx
from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner


# Each payload uses a unique multiplication to avoid false positives
SSTI_PAYLOADS = [
    # (payload_template, result_to_find, engine_name)
    ("{{{{{a}*{b}}}}}", "jinja2_twig"),  # Jinja2 / Twig
    ("${{{a}*{b}}}", "freemarker_mako"),  # Freemarker / Mako
    ("#{{{a}*{b}}}", "ruby_velocity"),  # Velocity / Ruby
    ("<%= {a}*{b} %>", "erb"),  # Ruby ERB
    ("{{= {a}*{b} }}", "doT_js"),  # doT.js
    ("{{{a}*{b}}}", "handlebars"),  # Handlebars (raw output)
    # Thymeleaf (Java Spring)
    ("[[${{{a}*{b}}}]]", "thymeleaf"),
    # Velocity (Java) — explicit set + output
    ("#set($x={a}*{b})$x", "velocity"),
    # Liquid (Ruby / Shopify)
    ("{{{{ {a} | times: {b} }}}}", "liquid"),
    # Smarty (PHP)
    ("{math equation='{a}*{b}'}", "smarty"),
    # Pebble (Java)
    ("{{{{ {a} * {b} }}}}", "pebble_twig_nunjucks"),
]


class SSTIScanner(BaseScanner):
    name = "ssti"
    description = "Server-Side Template Injection Scanner"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._marker_idx = 0

    def _next_marker_pair(self) -> tuple[int, int, int]:
        """Generate a unique (a, b, result) tuple to avoid false positives."""
        self._marker_idx += 1
        # Use primes that multiply to unique values
        # 73*79 = 5767, 83*89 = 7387, 97*101 = 9797, etc.
        bases = [
            (73, 79),  # 5767
            (83, 89),  # 7387
            (97, 101),  # 9797
            (103, 107),  # 11021
            (109, 113),  # 12317
            (127, 131),  # 16637
        ]
        a, b = bases[self._marker_idx % len(bases)]
        return a, b, a * b

    async def _test_param(
        self,
        client: httpx.AsyncClient,
        url: str,
        param: str,
        method: str = "GET",
    ) -> None:
        """Test a parameter for SSTI."""
        for payload_template, engine in SSTI_PAYLOADS:
            a, b, result = self._next_marker_pair()
            # .replace() instead of .format(): payloads contain literal braces
            # ({{7*7}}) which make str.format() raise ValueError.
            payload = payload_template.replace("{a}", str(a)).replace("{b}", str(b))
            expected = str(result)

            try:
                if method == "GET":
                    resp = await self._request(
                        client, "GET", url, params={param: payload}
                    )
                else:
                    resp = await self._request(
                        client, "POST", url, data={param: payload}
                    )
            except Exception:
                continue

            if resp is None:
                continue

            # Check: result appears in response BUT original payload does NOT
            # (if payload is still there, it wasn't evaluated)
            if expected in resp.text and payload not in resp.text:
                self._add_finding(
                    Vulnerability(
                        name=(
                            f"Server-Side Template Injection via {method} "
                            f"parameter '{param}' ({engine})"
                        ),
                        category="SSTI",
                        severity=Severity.CRITICAL,
                        url=url,
                        method=method,
                        parameter=param,
                        payload=payload,
                        evidence=(
                            f"Injected '{payload}' was evaluated to '{expected}' "
                            f"by the template engine"
                        ),
                        description=(
                            f"The parameter '{param}' is passed into a server-side "
                            f"template ({engine}) without proper sanitization. The "
                            f"math expression was evaluated, confirming SSTI."
                        ),
                        impact=(
                            "SSTI often leads to remote code execution (RCE). An "
                            "attacker can access template engine internals to read "
                            "files, execute commands, and compromise the server."
                        ),
                        recommendation=(
                            "1. NEVER concatenate user input into templates.\n"
                            "2. Use parameterized templates: "
                            "template.render(user_input=data), not "
                            "template(f'{user_input}').\n"
                            "3. If dynamic templates are required, use a sandboxed "
                            "environment with restricted globals.\n"
                            "4. Apply input validation + output encoding."
                        ),
                        confidence="high",
                        raw_response_snippet=self._snippet(resp.text),
                    )
                )
                return  # One finding per param

    async def scan(self) -> list[Vulnerability]:
        logger.info(f"[{self.name}] Starting SSTI scan (mode={self.mode})...")
        if not self._mode_allows("inject_payloads"):
            logger.info(f"[{self.name}] Safe mode — skipping injection tests")
            return self.findings
        tested: set[str] = set()

        async with self._build_client() as client:
            # Test GET params
            for endpoint in self.crawl_result.endpoints:
                for param in endpoint.params:
                    key = f"{endpoint.url}|{param}|GET"
                    if key in tested:
                        continue
                    tested.add(key)
                    await self._test_param(client, endpoint.url, param, "GET")

            # Test form fields
            for form in self.crawl_result.forms:
                for field in form.fields:
                    if field.field_type in ("submit", "button", "file"):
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
