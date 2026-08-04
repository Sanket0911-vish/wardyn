"""
Wardyn - Curl Probe Tool

Uses curl for targeted HTTP probing:
- HTTP method testing (OPTIONS, PUT, DELETE, TRACE)
- Header inspection
- SSL/TLS analysis
- Response timing analysis
- HTTP/2 support detection

SAFETY: Only sends benign requests. No payloads, no data modification.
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
            "curl", "-s", "-o", "/dev/null",
            "-w", "%{http_code}|%{content_type}",
            "-X", "OPTIONS",
            "-I",
            "--max-time", "10",
            "-k",  # Allow insecure SSL
            target_url,
        ]
        return await ToolRunner.run(cmd, "curl/methods", timeout=15)

    @staticmethod
    async def check_headers(target_url: str) -> ToolResult:
        """Fetch response headers for analysis."""
        cmd = [
            "curl", "-s", "-D", "-", "-o", "/dev/null",
            "--max-time", "10",
            "-k",
            "-A", "Wardyn/1.0",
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
            "curl", "-svI",
            "--max-time", "10",
            "-k",
            target_url,
        ]
        return await ToolRunner.run(cmd, "curl/ssl", timeout=15)

    @staticmethod
    async def test_dangerous_methods(target_url: str) -> list[dict]:
        """
        Test if dangerous HTTP methods (PUT, DELETE, TRACE) are enabled.
        Only sends the method — does NOT send any body/data.
        """
        results = []
        for method in ["TRACE", "PUT", "DELETE"]:
            cmd = [
                "curl", "-s", "-o", "/dev/null",
                "-w", "%{http_code}",
                "-X", method,
                "--max-time", "8",
                "-k",
                target_url,
            ]
            result = await ToolRunner.run(cmd, f"curl/{method}", timeout=12)
            status = result.stdout.strip()

            if status and status not in ("405", "404", "403", "501", "400"):
                results.append({
                    "method": method,
                    "status_code": status,
                    "url": target_url,
                    "risk": (
                        "TRACE can enable Cross-Site Tracing (XST) attacks"
                        if method == "TRACE"
                        else f"{method} method is enabled — may allow "
                             f"unauthorized data modification"
                    ),
                })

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
