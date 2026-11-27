"""
Wardyn - Base Scanner

Request strategy:
- ConnectError (host down/unreachable) → fail immediately, mark host unreachable,
  skip ALL subsequent requests for this scanner (no point hammering a dead host).
- TimeoutException (host slow / firewall dropping packets) → 1 retry with 1s delay.
- 5xx transient errors → 1 retry.
- All other RequestError → fail fast, no retry.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
from abc import ABC, abstractmethod
from urllib.parse import urlparse

import httpx
from loguru import logger

from backend.config import ScanConfig, SCAN_MODES
from backend.models import CrawlResult, Vulnerability
from backend.utils.security import validate_target_url

# Path prefixes that are always real API/backend routes (mirrors spa_detector.py)
_API_PATH_RE = re.compile(
    r"^(/api/|/_matrix/|/_synapse/|/v\d+/|/graphql|/rest/|/rpc/)",
    re.I,
)

SCANNER_HEADERS = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate",
}

# Only 1 retry for transient issues (timeouts/5xx).
# ConnectError never retries — host is unreachable.
MAX_RETRIES = 1
RETRY_DELAY = 1.0  # seconds to wait before the single retry
REQUEST_DELAY = 0.1  # seconds between scanner requests (rate limiting)


class BaseScanner(ABC):
    """Abstract base class for all security scanners."""

    name: str = "base"
    description: str = ""
    requires_attack_mode: bool = False

    def __init__(self, config: ScanConfig, crawl_result: CrawlResult) -> None:
        self.config = config
        self.crawl_result = crawl_result
        self.findings: list[Vulnerability] = []
        self._request_count = 0
        self._skipped_count = 0
        # Per-request timeout — scanners may override via _build_client(timeout=)
        # (e.g. dos needs longer than the default to observe exhaustion).
        self._client_timeout = getattr(config, "scan_timeout", 10.0)
        # Set to True on first ConnectError — all subsequent _request() calls
        # return None immediately without any network I/O.
        self._host_unreachable = False
        # Mode config — controls aggressiveness (safe / moderate / attack)
        self._mode = SCAN_MODES.get(
            getattr(config, "scan_mode", "moderate"),
            SCAN_MODES["moderate"],
        )

    # ── Mode helpers ──────────────────────────────────────────────────

    @property
    def mode(self) -> str:
        return getattr(self.config, "scan_mode", "moderate")

    def _mode_allows(self, feature: str) -> bool:
        """Return True if the current scan mode enables the given feature."""
        return bool(self._mode.get(feature, False))

    @property
    def _safe_only(self) -> bool:
        return self.mode == "safe"

    @property
    def _attack_mode(self) -> bool:
        return self.mode == "attack"

    @abstractmethod
    async def scan(self) -> list[Vulnerability]:
        """Run the scan and return findings."""
        ...

    def _add_finding(self, vuln: Vulnerability) -> None:
        """Record a vulnerability, tagging it with this scanner's name."""
        vuln.scanner = self.name
        self.findings.append(vuln)
        logger.info(
            f"[{self.name}] FOUND {vuln.severity.upper()}: "
            f"{vuln.name} at {vuln.url}"
        )

    async def _request(
        self,
        client: httpx.AsyncClient,
        method: str,
        url: str,
        *,
        params: dict | None = None,
        data: dict | None = None,
        json: dict | None = None,
        headers: dict | None = None,
        allow_redirects: bool = True,
        timeout: float | None = None,
    ) -> httpx.Response | None:
        """
        HTTP request with targeted retry and rate-limiting.
        Returns None on failure instead of raising.
        """
        # Skip immediately if host already confirmed unreachable
        if self._host_unreachable:
            self._skipped_count += 1
            return None

        current_url = url
        current_method = method
        current_params = params
        current_data = data
        current_json = json
        redirects = 0
        for attempt in range(MAX_RETRIES + 1):
            try:
                if self._request_count > 0:
                    await asyncio.sleep(REQUEST_DELAY)
                self._request_count += 1

                resp = await client.request(
                    current_method,
                    current_url,
                    params=current_params,
                    data=current_data,
                    json=current_json,
                    headers=headers,
                    timeout=timeout if timeout is not None else self._client_timeout,
                    follow_redirects=False,
                )

                if (
                    allow_redirects
                    and resp.status_code in (301, 302, 303, 307, 308)
                    and redirects < 5
                ):
                    location = resp.headers.get("location")
                    if location:
                        try:
                            next_url = validate_target_url(
                                str(resp.url.join(location))
                            )
                        except Exception:
                            logger.warning(
                                f"[{self.name}] Blocked unsafe redirect: {current_url} -> {location[:120]}"
                            )
                            return resp
                        redirects += 1
                        if resp.status_code in (301, 302, 303):
                            current_method = "GET"
                            current_params = None
                            current_data = None
                            current_json = None
                        current_url = next_url
                        continue

                # Retry on transient server errors
                if (
                    resp.status_code in (429, 500, 502, 503, 504)
                    and attempt < MAX_RETRIES
                ):
                    wait = float(resp.headers.get("retry-after", RETRY_DELAY))
                    logger.debug(
                        f"[{self.name}] {resp.status_code} on {method} {url}, retry"
                    )
                    await asyncio.sleep(wait)
                    continue

                return resp

            except httpx.ConnectError as exc:
                # Host is down or unreachable — do NOT retry, mark host dead
                logger.debug(
                    f"[{self.name}] Host unreachable (skipping remaining "
                    f"requests): {url} — {exc}"
                )
                self._skipped_count += 1
                self._host_unreachable = True
                return None

            except httpx.TimeoutException:
                if attempt < MAX_RETRIES:
                    logger.debug(f"[{self.name}] Timeout on {method} {url}, retry")
                    await asyncio.sleep(RETRY_DELAY)
                    continue
                logger.debug(f"[{self.name}] Timeout after retry: {method} {url}")
                self._skipped_count += 1
                return None

            except httpx.RequestError as exc:
                # All other network errors — fail fast, no retry
                logger.debug(f"[{self.name}] Request error: {method} {url} — {exc}")
                self._skipped_count += 1
                return None

        return None

    def _build_client(self, timeout: float | None = None) -> httpx.AsyncClient:
        """
        Create a configured async HTTP client with proper headers.

        `timeout` optionally overrides the default per-request timeout for
        this scanner (honored by _request()).
        """
        headers = {"User-Agent": self.config.user_agent}
        headers.update(SCANNER_HEADERS)
        if self.config.auth_token:
            headers["Authorization"] = f"Bearer {self.config.auth_token}"
        if timeout is not None:
            self._client_timeout = timeout
        return httpx.AsyncClient(
            headers=headers,
            verify=self.config.verify_ssl,
            timeout=self._client_timeout,
        )

    def _snippet(self, text: str, max_len: int = 500) -> str:
        """Truncate response text for evidence storage."""
        if len(text) <= max_len:
            return text
        return text[:max_len] + "...[truncated]"

    # ── SPA / endpoint classification helpers ─────────────────────

    def _is_real_api_endpoint(self, url: str) -> bool:
        """
        Return True if *url* is a confirmed real API/backend endpoint —
        not a SPA client-side route.

        Uses the classification list built by spa_detector when available;
        falls back to a path-prefix heuristic.
        """
        # Explicit API path prefix → always real
        path = urlparse(url).path
        if _API_PATH_RE.match(path):
            return True
        # spa_detector classified this endpoint as real
        if self.crawl_result.api_endpoints:
            return url in self.crawl_result.api_endpoints
        # No SPA detected → treat all endpoints as real
        return not self.crawl_result.is_spa

    def _is_spa_route(self, url: str) -> bool:
        """
        Return True if *url* is likely a SPA client-side route
        (returns the app shell, not real backend content).
        """
        if not self.crawl_result.is_spa:
            return False
        # If spa_detector ran, check its list
        if self.crawl_result.api_endpoints:
            return url not in self.crawl_result.api_endpoints
        return False

    def _is_same_as_homepage(self, response_body: str) -> bool:
        """
        Return True if *response_body* matches the SPA homepage hash.
        Used to skip SPA route responses that are identical to the app shell.
        """
        stored_hash = self.crawl_result.homepage_body_hash
        if not stored_hash:
            return False
        resp_hash = hashlib.md5(
            response_body[:5000].lower().encode(), usedforsecurity=False
        ).hexdigest()
        return resp_hash == stored_hash

    def _log_scan_summary(self) -> None:
        """Log scanner execution summary."""
        logger.info(
            f"[{self.name}] ═══ Scanner complete ═══\n"
            f"  Findings:    {len(self.findings)}\n"
            f"  Requests:    {self._request_count}\n"
            f"  Skipped:     {self._skipped_count}"
            + (" (host unreachable)" if self._host_unreachable else "")
        )
