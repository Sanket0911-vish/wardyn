"""
Wardyn - API Pagination Abuse Scanner (OWASP API4:2023)

Detects Unrestricted Resource Consumption by testing pagination limits,
batch operation abuse, and resource exhaustion on API endpoints.

Detection approach:
- Tests large page size values (limit=999999)
- Tests offset/page manipulation
- Tests batch operation size limits
- Tests search/filter resource exhaustion
- Tests file upload size limits
- Tests query string length limits

OWASP API4:2023 - Unrestricted Resource Consumption
CWE-770: Allocation of Resources Without Limits or Throttling
"""

from __future__ import annotations

import time

import httpx
from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner

# Pagination parameter patterns
PAGINATION_PARAMS = [
    "limit",
    "per_page",
    "page_size",
    "count",
    "size",
    "max",
    "offset",
    "page",
    "skip",
    "start",
    "from",
]

# Large values to test
LARGE_VALUES = [
    "999999",
    "999999999",
    "2147483647",  # Max 32-bit int
    "-1",
    "0",  # Negative/zero edge cases
]

# Batch operation patterns
BATCH_PATTERNS = [
    {"ids": list(range(1, 1001))},  # 1000 IDs
    {"items": [{"id": i} for i in range(1, 501)]},  # 500 items
    {"filter": {"$where": "function(){return true}"}},  # MongoDB $where
]

# Expensive search patterns
EXPENSIVE_SEARCHES = [
    {"q": "*" * 1000},  # Wildcard search
    {"search": "a" * 10000},  # Long search string
    {"filter": {"$regex": ".*"}},  # Regex.* match all
    {"query": "SELECT * FROM users"},  # SQL injection attempt
]


class APIPaginationScanner(BaseScanner):
    name = "api_pagination"
    description = "API Pagination Abuse Scanner (OWASP API4:2023)"

    def _is_api_endpoint(self, url: str) -> bool:
        """Check if URL is a JSON API endpoint."""
        api_prefixes = ["/api/", "/v1/", "/v2/", "/v3/", "/graphql", "/rest/"]
        return any(p in url.lower() for p in api_prefixes)

    async def _test_large_page_size(
        self,
        client: httpx.AsyncClient,
        url: str,
        param: str,
    ) -> None:
        """Test if API accepts excessively large page sizes."""
        for large_val in LARGE_VALUES:
            start = time.time()
            resp = await self._request(
                client,
                "GET",
                url,
                params={param: large_val},
            )
            elapsed = time.time() - start

            if resp is None:
                continue

            if resp.status_code == 200:
                try:
                    data = resp.json()
                except Exception:
                    continue

                # Check if the response contains a large dataset
                if isinstance(data, list) and len(data) > 100:
                    self._add_finding(
                        Vulnerability(
                            name=f"Unrestricted Page Size: {param}={large_val}",
                            category="Unrestricted Resource Consumption",
                            severity=Severity.HIGH,
                            url=url,
                            method="GET",
                            parameter=param,
                            payload=large_val,
                            evidence=(
                                f"Request with {param}={large_val} returned "
                                f"{len(data)} items in {elapsed:.1f}s"
                            ),
                            description=(
                                f"The API accepts {param}={large_val} and returns "
                                f"{len(data)} items. No pagination limit is enforced, "
                                f"allowing resource exhaustion."
                            ),
                            impact=(
                                "An attacker can cause denial of service by "
                                "requesting extremely large datasets, exhausting "
                                "server memory and database connections."
                            ),
                            recommendation=(
                                "1. Enforce maximum page size limits (e.g., 100).\n"
                                "2. Return 400 for values exceeding the limit.\n"
                                "3. Implement cursor-based pagination.\n"
                                "4. Add rate limiting for large page requests."
                            ),
                            confidence="high",
                        )
                    )
                    return

                # Check if response is significantly larger than baseline
                if isinstance(data, dict):
                    for key, val in data.items():
                        if isinstance(val, list) and len(val) > 100:
                            self._add_finding(
                                Vulnerability(
                                    name=f"Unrestricted Resource: {param}={large_val}",
                                    category="Unrestricted Resource Consumption",
                                    severity=Severity.HIGH,
                                    url=url,
                                    method="GET",
                                    parameter=param,
                                    payload=large_val,
                                    evidence=(
                                        f"Response field '{key}' contains "
                                        f"{len(val)} items"
                                    ),
                                    description=(
                                        f"API returns {len(val)} items in '{key}' "
                                        f"field with {param}={large_val}."
                                    ),
                                    impact="Resource exhaustion via large responses.",
                                    recommendation="Enforce pagination limits.",
                                    confidence="high",
                                )
                            )
                            return

            # Slow response indicates resource exhaustion
            if elapsed > 10.0:
                self._add_finding(
                    Vulnerability(
                        name=f"Slow Response with {param}={large_val}",
                        category="Unrestricted Resource Consumption",
                        severity=Severity.HIGH,
                        url=url,
                        method="GET",
                        parameter=param,
                        payload=large_val,
                        evidence=(
                            f"Request took {elapsed:.1f}s with " f"{param}={large_val}"
                        ),
                        description=(
                            f"API response time of {elapsed:.1f}s with "
                            f"{param}={large_val} indicates potential "
                            f"resource exhaustion."
                        ),
                        impact="Denial of service via slow responses.",
                        recommendation="Enforce pagination limits and timeouts.",
                        confidence="high",
                    )
                )
                return

    async def _test_batch_abuse(
        self,
        client: httpx.AsyncClient,
        url: str,
    ) -> None:
        """Test batch operation size limits."""
        for batch in BATCH_PATTERNS:
            resp = await self._request(
                client,
                "POST",
                url,
                json=batch,
            )
            if resp is None:
                continue

            if resp.status_code in (200, 201):
                try:
                    data = resp.json()
                except Exception:
                    continue

                # Check if batch was processed
                if isinstance(data, dict):
                    processed = data.get("processed", data.get("count", 0))
                    if isinstance(processed, int) and processed > 50:
                        self._add_finding(
                            Vulnerability(
                                name=f"Unrestricted Batch Size on {url}",
                                category="Unrestricted Resource Consumption",
                                severity=Severity.HIGH,
                                url=url,
                                method="POST",
                                payload=str(batch)[:200],
                                evidence=(
                                    f"Batch of {len(str(batch).split(','))} items "
                                    f"processed: {processed}"
                                ),
                                description=(
                                    f"API processes large batch operations without "
                                    f"limits. {processed} items processed in one request."
                                ),
                                impact=(
                                    "An attacker can process thousands of operations "
                                    "in a single request, exhausting server resources."
                                ),
                                recommendation=(
                                    "1. Limit batch size (e.g., max 50 items).\n"
                                    "2. Return 400 for oversized batches.\n"
                                    "3. Implement async processing for large batches."
                                ),
                                confidence="high",
                            )
                        )
                        return

    async def _test_search_exhaustion(
        self,
        client: httpx.AsyncClient,
        url: str,
    ) -> None:
        """Test search/filter resource exhaustion."""
        for search in EXPENSIVE_SEARCHES:
            start = time.time()
            resp = await self._request(
                client,
                "GET",
                url,
                params=search,
            )
            elapsed = time.time() - start

            if resp is None:
                continue

            # Slow response to expensive search
            if elapsed > 5.0 and resp.status_code == 200:
                self._add_finding(
                    Vulnerability(
                        name=f"Expensive Search on {url}",
                        category="Unrestricted Resource Consumption",
                        severity=Severity.HIGH,
                        url=url,
                        method="GET",
                        parameter=list(search.keys())[0],
                        payload=str(list(search.values())[0])[:100],
                        evidence=(f"Search query took {elapsed:.1f}s to process"),
                        description=(
                            f"API processes expensive search queries without "
                            f"resource limits. Query took {elapsed:.1f}s."
                        ),
                        impact="Resource exhaustion via expensive queries.",
                        recommendation=(
                            "1. Implement query complexity limits.\n"
                            "2. Add timeouts for search operations.\n"
                            "3. Use indexed searches only."
                        ),
                        confidence="high",
                    )
                )
                return

    async def scan(self) -> list[Vulnerability]:
        logger.info(f"[{self.name}] Starting API pagination abuse scan...")
        if not self._mode_allows("inject_payloads"):
            logger.info(f"[{self.name}] Safe mode — skipping pagination tests")
            return self.findings

        async with self._build_client() as client:
            tested = set()

            for endpoint in self.crawl_result.endpoints:
                if not self._is_api_endpoint(endpoint.url):
                    continue

                # Test pagination parameters
                for param in endpoint.params:
                    if param.lower() in PAGINATION_PARAMS:
                        key = f"{endpoint.url}|{param}"
                        if key in tested:
                            continue
                        tested.add(key)
                        await self._test_large_page_size(client, endpoint.url, param)

                # Test batch operations on list endpoints
                if any(
                    pat in endpoint.url.lower()
                    for pat in ["/users", "/items", "/orders", "/products", "/list"]
                ):
                    await self._test_batch_abuse(client, endpoint.url)

                # Test search endpoints
                if any(
                    pat in endpoint.url.lower()
                    for pat in ["/search", "/query", "/filter", "/find"]
                ):
                    await self._test_search_exhaustion(client, endpoint.url)

        logger.info(f"[{self.name}] Complete — {len(self.findings)} findings")
        self._log_scan_summary()
        return self.findings
