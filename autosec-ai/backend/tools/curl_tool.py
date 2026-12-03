"""
Wardyn - Curl Probe Tool

Uses curl for targeted HTTP probing:
- Read-only method probing (TRACE, OPTIONS, HEAD)
- Header inspection
- SSL/TLS analysis
- Response timing analysis
- HTTP/2 support detection

SAFETY: Only sends read-only requests with no request bodies. No payloads are
sent, no data is modified, and redirects are not followed.
"""

from __future__ import annotations

from urllib.parse import urlparse

from loguru import logger

from backend.tools.tool_runner import ToolRunner, ToolResult


class CurlProbe:
    """HTTP probing via curl for recon and misconfiguration detection."""

    BINARY = "curl"

    @staticmethod
    def available() -> bool:
        return ToolRunner.is_available(CurlProbe.BINARY)

    @staticmethod
    async def check_methods(target_url: str) -> ToolResult:
        """Check which HTTP methods the server accepts via OPTIONS."""
        cmd = [
            "curl",
            "-s",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}|%{content_type}",
            "-X",
            "OPTIONS",
            "-I",
            "--max-time",
            "10",
            "-k",  # Allow insecure SSL
            target_url,
        ]
        return await ToolRunner.run(cmd, "curl/methods", timeout=15)

    @staticmethod
    async def check_headers(target_url: str) -> ToolResult:
        """Fetch response headers for analysis."""
        cmd = [
            "curl",
            "-s",
            "-D",
            "-",
            "-o",
            "/dev/null",
            "--max-time",
            "10",
            "-k",
            "-A",
            "Wardyn/1.0",
            target_url,
        ]
        return await ToolRunner.run(cmd, "curl/headers", timeout=15)

    @staticmethod
    async def check_ssl(target_url: str) -> ToolResult:
        """Check SSL/TLS certificate details."""
        parsed = urlparse(target_url)
        if parsed.scheme != "https":
            return ToolResult(
                tool="curl/ssl",
                command="(skipped — not HTTPS)",
                error="Target is not HTTPS",
            )

        cmd = [
            "curl",
            "-svI",
            "--max-time",
            "10",
            "-k",
            target_url,
        ]
        return await ToolRunner.run(cmd, "curl/ssl", timeout=15)

    # Unique sentinel used to split a captured body from curl's -w status.
    _STATUS_SENTINEL = "__WARDYN_STATUS__"

    SAFE_PROBE_METHODS = ("TRACE", "OPTIONS", "HEAD")

    @staticmethod
    async def _capture(target_url: str, method: str) -> tuple[int | None, str]:
        """
        Run one request and return (status_code, body).

        The body and status are separated with a sentinel written by curl's
        -w so we can compare whole responses, not just status codes.
        """
        cmd = [
            "curl",
            "-s",
            "-k",
            "--max-time",
            "8",
            "-X",
            method,
            "-A",
            "Wardyn/1.0",
            "-w",
            f"\n{CurlProbe._STATUS_SENTINEL}%{{http_code}}",
            target_url,
        ]
        result = await ToolRunner.run(cmd, f"curl/{method}", timeout=12)
        out = result.stdout or ""
        idx = out.rfind(CurlProbe._STATUS_SENTINEL)
        if idx == -1:
            return None, ""
        body = out[:idx]
        status_part = out[idx + len(CurlProbe._STATUS_SENTINEL) :]
        digits = ""
        for ch in status_part:
            if ch.isdigit():
                digits += ch
            else:
                break
        return (int(digits) if digits else None), body

    @staticmethod
    def _same_page(a: str, b: str) -> bool:
        """
        True when two bodies represent the same page (front controller
        echoing the app shell for every method) rather than a real response
        to that method.
        """
        if not a or not b:
            return True  # no baseline to compare against → treat as same
        if a == b:
            return True
        # Normalized comparison tolerates per-request noise (timestamps,
        # nonces) while still catching "identical page for all methods".
        na, nb = a[:5000].strip().lower(), b[:5000].strip().lower()
        if na == nb:
            return True
        # Near-identical length + same prefix → same shell
        if abs(len(a) - len(b)) / max(len(a), len(b)) < 0.03 and na[:300] == nb[:300]:
            return True
        return False

    @staticmethod
    def _trace_echoes(body: str) -> bool:
        """TRACE is only vulnerable when the server echoes the request back."""
        low = body.lower()
        return "trace" in low and "host:" in low

    @staticmethod
    async def test_dangerous_methods(target_url: str) -> list[dict]:
        """
        Probe read-only HTTP methods (TRACE, OPTIONS, HEAD) for unsafe behavior.
        No request bodies are sent and no data is modified.

        A method is reported only when it demonstrably behaves differently
        from a benign GET:
          * 5xx / 400 / 403 / 404 / 405 / 501 are never "enabled"
            (an error like TRACE→500 means it was rejected, not exploited);
          * OPTIONS/HEAD must return 2xx AND a body that differs from the
            baseline page. SPAs/Next.js return HTTP 200 with the same shell
            for any method, which is not a vulnerability;
          * TRACE must return 200 and actually echo the request (XST).
        Fail-closed: if the baseline cannot be fetched, nothing is reported.
        """
        results = []

        baseline_status, baseline_body = await CurlProbe._capture(target_url, "GET")
        if baseline_status is None or not baseline_body:
            logger.debug(
                f"[curl] No usable baseline for {target_url} — skipping "
                "dangerous-method checks (fail-closed)"
            )
            return results

        for method in CurlProbe.SAFE_PROBE_METHODS:
            status, body = await CurlProbe._capture(target_url, method)

            if status is None:
                continue
            # Server error or explicit refusal → method is not usable.
            if status >= 500 or status in (400, 401, 403, 404, 405, 501):
                logger.debug(
                    f"[curl] {method} → {status} (not enabled/usable), skipping"
                )
                continue

            if method == "TRACE":
                # XST risk exists only if the server reflects the request.
                if status != 200 or not CurlProbe._trace_echoes(body):
                    logger.debug(
                        f"[curl] TRACE → {status} but request not echoed — "
                        "no XST, skipping"
                    )
                    continue
            else:
                if status not in (200, 201, 202, 203, 204, 206):
                    continue
                # Same body as the benign GET → front controller is just
                # serving the page for every method. Not a vulnerability.
                if CurlProbe._same_page(baseline_body, body):
                    logger.debug(
                        f"[curl] {method} → {status} but response identical "
                        "to baseline page — front controller, skipping"
                    )
                    continue

            results.append(
                {
                    "method": method,
                    "status_code": str(status),
                    "url": target_url,
                    "risk": (
                        "TRACE echoes the request back — Cross-Site Tracing (XST) "
                        "is possible"
                        if method == "TRACE"
                        else f"{method} method returns a distinct {status} response "
                        f"for this URL — may expose unintended behavior or "
                        f"information"
                    ),
                }
            )

        return results

    @staticmethod
    def parse_headers(stdout: str) -> dict[str, str]:
        """Parse curl header output into a dict."""
        headers = {}
        for line in stdout.splitlines():
            if ": " in line:
                key, _, value = line.partition(": ")
                headers[key.strip().lower()] = value.strip()
        return headers
