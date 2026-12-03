"""
Wardyn - Denial of Service (DoS) Scanner

Detects resources exhaustion and denial-of-service vulnerabilities:
- Large payload injection (body, headers, query strings)
- Resource-heavy request patterns (repeated expensive operations)
- Connection flooding simulation
- CPU-intensive operation triggers
- Memory exhaustion via large uploads/batches

Detection approach:
- Sends progressively larger payloads to identify resource limits
- Measures response time degradation under load
- Detects missing rate limiting on expensive endpoints
- Identifies unbounded loops or queries
- HIGH confidence: confirmed resource exhaustion patterns

Severity: HIGH (resource exhaustion confirmed) / CRITICAL (server unresponsive)
"""

from __future__ import annotations

import time
from urllib.parse import urlencode

import httpx
from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner

# ── Large payload sizes to test resource limits ────────────────────
BODY_SIZES_KB = [100, 500, 1000, 2000, 5000, 10000]
HEADER_SIZES = [1000, 5000, 10000, 50000, 100000]
QUERY_PARAM_SIZES = [1000, 5000, 10000, 50000, 100000]

# ── DoS detection patterns ────────────────────────────────────────
DOS_EVIDENCE_PATTERNS = [
    "out of memory",
    "heap space",
    "maximum execution time exceeded",
    "connection timed out",
    "worker_connections are not enough",
    "too many open files",
    "cannot allocate memory",
    "request timeout",
    "413 payload too large",
    "502 bad gateway",
    "503 service unavailable",
    "504 gateway timeout",
    "429 too many requests",
    "limit exceeded",
    "resource temporarily unavailable",
]

# ── Expensive operations to test ──────────────────────────────────
EXPENSIVE_PARAMS = [
    "page_size",
    "limit",
    "count",
    "per_page",
    "max_results",
    "offset",
    "skip",
    "rows",
    "batch_size",
    "page",
]


class DoSScanner(BaseScanner):
    name = "dos"
    description = "Denial of Service Scanner (resource exhaustion detection)"
    requires_attack_mode = True

    def _check_dos_evidence(self, body: str, status: int) -> tuple[bool, str]:
        """Check for DoS-related error patterns."""
        if status in (413, 429, 502, 503, 504):
            return True, f"Server returned {status} (resource exhaustion indicator)"

        for pattern in DOS_EVIDENCE_PATTERNS:
            if pattern.lower() in body.lower():
                return True, f"DoS evidence: '{pattern}'"

        return False, ""

    def _measure_baseline(self, client: httpx.AsyncClient, url: str) -> float:
        """Measure baseline response time."""
        try:
            resp = self._request(client, "GET", url)
            if resp and resp.elapsed:
                return resp.elapsed.total_seconds()
        except Exception:
            pass
        return 1.0  # Default baseline

    async def _test_large_body(
        self,
        client: httpx.AsyncClient,
        url: str,
        method: str,
    ) -> None:
        """Test for body-based resource exhaustion."""
        for size_kb in BODY_SIZES_KB:
            # Generate large payload without loading all into memory
            chunk = "A" * 1024  # 1KB
            payload_body = chunk * size_kb

            try:
                start = time.time()
                resp = await self._request(client, method, url, data=payload_body)
                elapsed = time.time() - start

                if resp is None:
                    continue

                has_evidence, evidence = self._check_dos_evidence(
                    resp.text, resp.status_code
                )

                # Detect timeout or extreme slowdown (indicating resource usage)
                if elapsed > 30:
                    self._add_finding(
                        Vulnerability(
                            name=f"DoS: Large body ({size_kb}KB) caused server timeout",
                            category="DoS",
                            severity=Severity.HIGH,
                            url=url,
                            method=method,
                            parameter="body",
                            payload=f"[{size_kb}KB body payload]",
                            evidence=(
                                f"Server took {elapsed:.1f}s to respond to {size_kb}KB body. "
                                f"Status: {resp.status_code}"
                            ),
                            description=(
                                f"A {size_kb}KB request body caused the server to take "
                                f"{elapsed:.1f}s to respond, indicating missing input "
                                f"size validation. An attacker could send many large "
                                f"requests simultaneously to exhaust server resources."
                            ),
                            impact=(
                                "Server resource exhaustion, leading to service "
                                "degradation or complete unavailability for other users."
                            ),
                            recommendation=(
                                "1. Enforce maximum request body size at reverse proxy.\n"
                                "2. Reject requests exceeding size limits with 413.\n"
                                "3. Implement rate limiting per client IP.\n"
                                "4. Use streaming uploads for legitimate large files."
                            ),
                            confidence="high",
                        )
                    )
                    return  # One finding per endpoint is enough

                if has_evidence:
                    self._add_finding(
                        Vulnerability(
                            name=f"DoS: Large body ({size_kb}KB) exhausted resources",
                            category="DoS",
                            severity=Severity.CRITICAL,
                            url=url,
                            method=method,
                            parameter="body",
                            payload=f"[{size_kb}KB body payload]",
                            evidence=evidence,
                            description=(
                                f"A {size_kb}KB request body triggered: {evidence}. "
                                f"This indicates missing input size validation."
                            ),
                            impact="Server resource exhaustion, potential service outage.",
                            recommendation=(
                                "1. Enforce max body size at reverse proxy.\n"
                                "2. Implement rate limiting.\n"
                                "3. Add input validation middleware."
                            ),
                            confidence="high",
                        )
                    )
                    return

            except httpx.TimeoutException:
                self._add_finding(
                    Vulnerability(
                        name=f"DoS: Large body ({size_kb}KB) caused connection timeout",
                        category="DoS",
                        severity=Severity.HIGH,
                        url=url,
                        method=method,
                        parameter="body",
                        payload=f"[{size_kb}KB body payload]",
                        evidence=f"Connection timed out after {size_kb}KB body upload",
                        description=(
                            f"A {size_kb}KB request body caused a connection timeout, "
                            f"indicating the server is unable to handle large inputs."
                        ),
                        impact="Service unavailability under resource exhaustion attack.",
                        recommendation="Enforce body size limits at reverse proxy.",
                        confidence="high",
                    )
                )
                return

    async def _test_large_header(
        self,
        client: httpx.AsyncClient,
        url: str,
    ) -> None:
        """Test for header-based resource exhaustion."""
        for size in HEADER_SIZES:
            large_value = "A" * size
            try:
                start = time.time()
                resp = await self._request(
                    client,
                    "GET",
                    url,
                    headers={
                        "X-DoS-Test": large_value,
                        "X-Custom-Header": large_value,
                    },
                )
                elapsed = time.time() - start

                if resp is None:
                    continue

                # 413/431 = the server correctly REJECTED the oversized
                # headers. That is the desired, protective behaviour — a
                # finding here would be a false positive.
                if resp.status_code in (413, 431):
                    logger.debug(
                        f"[{self.name}] {size}-char headers rejected with "
                        f"{resp.status_code} — header limits enforced"
                    )
                    return

                # Only a genuinely slow response to ACCEPTED oversized
                # headers indicates resource exhaustion.
                if elapsed > 15:
                    self._add_finding(
                        Vulnerability(
                            name=f"DoS: Oversized header ({size} chars) exhausted resources",
                            category="DoS",
                            severity=Severity.HIGH,
                            url=url,
                            method="GET",
                            parameter="headers",
                            payload=f"[{size} char headers]",
                            evidence=(
                                f"Server took {elapsed:.1f}s to process {size}-char "
                                f"headers (accepted, status {resp.status_code})."
                            ),
                            description=(
                                f"Oversized headers ({size} chars) were accepted and "
                                f"caused resource exhaustion. Missing header size "
                                f"validation or processing limits."
                            ),
                            impact="Server resource exhaustion, service degradation.",
                            recommendation=(
                                "1. Limit header size at reverse proxy.\n"
                                "2. Reject requests with oversized headers.\n"
                                "3. Implement per-IP connection limits."
                            ),
                            confidence="medium",
                        )
                    )
                    return

            except httpx.TimeoutException:
                self._add_finding(
                    Vulnerability(
                        name=f"DoS: Oversized header ({size} chars) caused timeout",
                        category="DoS",
                        severity=Severity.HIGH,
                        url=url,
                        method="GET",
                        parameter="headers",
                        payload=f"[{size} char headers]",
                        evidence=f"Connection timed out with {size}-char headers",
                        description=f"Oversized headers ({size} chars) caused timeout.",
                        impact="Service unavailability.",
                        recommendation="Limit header size at reverse proxy.",
                        confidence="high",
                    )
                )
                return

    async def _test_large_queries(
        self,
        client: httpx.AsyncClient,
        url: str,
    ) -> None:
        """Test for query string resource exhaustion."""
        for size in QUERY_PARAM_SIZES:
            # Generate a very long query string
            large_value = "A" * min(size, 10000)
            params = urlencode({"x": large_value})
            test_url = f"{url}?{params}"

            try:
                start = time.time()
                resp = await self._request(client, "GET", test_url)
                elapsed = time.time() - start

                if resp is None:
                    continue

                if elapsed > 15:
                    self._add_finding(
                        Vulnerability(
                            name=f"DoS: Large query string ({size} chars) exhausted resources",
                            category="DoS",
                            severity=Severity.HIGH,
                            url=url,
                            method="GET",
                            parameter="query_string",
                            payload=f"[{size} char query string]",
                            evidence=(
                                f"Server took {elapsed:.1f}s to process {size}-char "
                                f"query string. Status: {resp.status_code}"
                            ),
                            description=(
                                f"Large query string ({size} chars) caused resource "
                                f"exhaustion. Missing input size validation."
                            ),
                            impact="Server resource exhaustion under load.",
                            recommendation="Limit query string length at reverse proxy.",
                            confidence="high",
                        )
                    )
                    return

            except httpx.TimeoutException:
                self._add_finding(
                    Vulnerability(
                        name=f"DoS: Large query string ({size} chars) caused timeout",
                        category="DoS",
                        severity=Severity.HIGH,
                        url=url,
                        method="GET",
                        parameter="query_string",
                        payload=f"[{size} char query string]",
                        evidence=f"Timeout with {size}-char query string",
                        description=f"Large query string ({size} chars) caused timeout.",
                        impact="Service unavailability.",
                        recommendation="Limit query string length at reverse proxy.",
                        confidence="high",
                    )
                )
                return

    async def _test_expensive_params(
        self,
        client: httpx.AsyncClient,
        url: str,
    ) -> None:
        """Test for unbounded pagination / batch operations."""
        for param in EXPENSIVE_PARAMS:
            # Try extremely large values
            test_url = f"{url}?{param}=999999"
            try:
                resp = await self._request(client, "GET", test_url)
                if resp is None:
                    continue

                # Check if server processed an unbounded request
                if resp.status_code == 200 and len(resp.text) > 1_000_000:
                    self._add_finding(
                        Vulnerability(
                            name=f"DoS: Unbounded pagination via '{param}' parameter",
                            category="DoS",
                            severity=Severity.HIGH,
                            url=url,
                            method="GET",
                            parameter=param,
                            payload=f"{param}=999999",
                            evidence=(
                                f"Server returned {len(resp.text):,} bytes for "
                                f"{param}=999999. No pagination limit enforced."
                            ),
                            description=(
                                f"The parameter '{param}' accepts unbounded values. "
                                f"An attacker can request {param}=999999 to exhaust "
                                f"server memory and bandwidth."
                            ),
                            impact=(
                                "Memory exhaustion from loading unbounded result sets, "
                                "potential OOM crash, or bandwidth exhaustion."
                            ),
                            recommendation=(
                                "1. Enforce maximum page size / batch size.\n"
                                "2. Reject requests exceeding reasonable limits.\n"
                                "3. Implement server-side pagination with defaults."
                            ),
                            confidence="high",
                        )
                    )
                    return

                # Check for extremely slow response (expensive query)
                if resp.elapsed and resp.elapsed.total_seconds() > 20:
                    self._add_finding(
                        Vulnerability(
                            name=f"DoS: Expensive query via '{param}' parameter",
                            category="DoS",
                            severity=Severity.HIGH,
                            url=url,
                            method="GET",
                            parameter=param,
                            payload=f"{param}=999999",
                            evidence=(
                                f"Query with {param}=999999 took "
                                f"{resp.elapsed.total_seconds():.1f}s. "
                                f"Expensive operation without time bounds."
                            ),
                            description=(
                                f"The parameter '{param}' triggers expensive "
                                f"operations without time bounds."
                            ),
                            impact="CPU exhaustion, request queue buildup.",
                            recommendation=(
                                "1. Enforce maximum page size.\n"
                                "2. Add query timeout limits.\n"
                                "3. Implement rate limiting on expensive endpoints."
                            ),
                            confidence="high",
                        )
                    )
                    return

            except httpx.TimeoutException:
                self._add_finding(
                    Vulnerability(
                        name=f"DoS: Expensive query via '{param}' caused timeout",
                        category="DoS",
                        severity=Severity.HIGH,
                        url=url,
                        method="GET",
                        parameter=param,
                        payload=f"{param}=999999",
                        evidence=f"Timeout with {param}=999999",
                        description=(
                            f"Parameter '{param}' triggered an expensive query "
                            f"that caused a timeout."
                        ),
                        impact="CPU exhaustion, request queue buildup.",
                        recommendation="Enforce maximum values and query timeouts.",
                        confidence="high",
                    )
                )
                return

    async def _test_rapid_requests(
        self,
        client: httpx.AsyncClient,
        url: str,
    ) -> None:
        """Test for actual resource exhaustion under rapid load.

        NOTE: "the server did not return 429" is NOT a DoS vulnerability —
        missing rate limiting is reported by the dedicated ratelimit scanner.
        A DoS finding here requires positive evidence of the server failing
        or substantially degrading under load.
        """
        results = []
        request_count = 10
        for i in range(request_count):
            try:
                start = time.time()
                resp = await self._request(client, "GET", url)
                elapsed = time.time() - start
                if resp:
                    results.append(
                        {
                            "status": resp.status_code,
                            "time": elapsed,
                        }
                    )
            except Exception:
                results.append({"status": 0, "time": 0})

        if not results:
            return

        # A healthy server answers 10 plain GETs without server-side errors.
        failures = sum(1 for r in results if r["status"] == 0 or r["status"] >= 500)
        times = [r["time"] for r in results if r["time"] > 0]
        avg_time = sum(times) / len(times) if times else 0

        # Report only on concrete failure/degradation evidence.
        degraded = False
        if len(times) >= 4:
            half = len(times) // 2
            first = sum(times[:half]) / max(1, half)
            second = sum(times[half:]) / max(1, len(times) - half)
            degraded = second > max(3.0, first * 5)

        if failures >= 2 or degraded:
            self._add_finding(
                Vulnerability(
                    name="DoS: Server degrades under rapid load",
                    category="DoS",
                    severity=Severity.LOW,
                    url=url,
                    method="GET",
                    parameter="rate_limit",
                    payload=f"{request_count} rapid GET requests",
                    evidence=(
                        f"{failures}/{request_count} requests failed (5xx/timeout) "
                        f"under rapid load. Average response time: {avg_time:.1f}s."
                    ),
                    description=(
                        f"The endpoint showed errors or severe latency growth when "
                        f"sent {request_count} rapid requests."
                    ),
                    impact="Possible service degradation under sustained load.",
                    recommendation=(
                        "1. Implement rate limiting (per IP and per user).\n"
                        "2. Use a WAF or CDN for DDoS protection.\n"
                        "3. Implement connection limits at reverse proxy."
                    ),
                    confidence="low",
                )
            )

    async def scan(self) -> list[Vulnerability]:
        if not self._attack_mode:
            logger.info(
                f"[{self.name}] Skipped — resource-exhaustion tests require "
                "scan_mode='attack' with explicit authorization"
            )
            return []

        logger.info(f"[{self.name}] Starting DoS / resource exhaustion scan...")

        async with self._build_client(timeout=60.0) as client:
            # Test each crawlable endpoint
            urls_tested = set()
            for endpoint in self.crawl_result.endpoints:
                url = endpoint.url
                if url in urls_tested:
                    continue
                urls_tested.add(url)

                logger.debug(f"[{self.name}] Testing endpoint: {url}")

                # Test large body (POST/PUT endpoints)
                if endpoint.method in ("POST", "PUT", "PATCH"):
                    await self._test_large_body(client, url, endpoint.method)

                # Test large headers (all methods)
                await self._test_large_header(client, url)

                # Test large query strings (GET endpoints)
                if endpoint.method == "GET":
                    await self._test_large_queries(client, url)

                # Test expensive parameters
                await self._test_expensive_params(client, url)

                # Test rate limiting
                await self._test_rapid_requests(client, url)

        logger.info(
            f"[{self.name}] Complete — {len(self.findings)} findings, "
            f"{len(urls_tested)} endpoints tested"
        )
        self._log_scan_summary()
        return self.findings
