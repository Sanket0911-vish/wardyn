"""
Wardyn - Nuclei Integration (Safe Mode)

Runs Project Discovery's Nuclei scanner for known CVE/vulnerability
detection using community templates.

SAFETY:
- Only runs info/low/medium/high severity templates
- Excludes exploit and DoS templates
- Rate-limited (-rl 20)
- Timeout enforced
- No fuzzing or brute-force templates
"""

from __future__ import annotations

import json


from backend.tools.tool_runner import ToolRunner, ToolResult


class NucleiTool:
    """Safe Nuclei wrapper for known vulnerability scanning."""

    BINARY = "nuclei"

    @staticmethod
    def available() -> bool:
        return ToolRunner.is_available(NucleiTool.BINARY)

    @staticmethod
    async def scan(target_url: str, timeout: int = 120) -> ToolResult:
        """
        Run Nuclei with safe templates against the target.
        Excludes exploit/DoS/fuzzing categories.
        """
        cmd = [
            "nuclei",
            "-u",
            target_url,
            "-severity",
            "info,low,medium,high",
            "-type",
            "http",
            # Exclude dangerous template categories
            "-exclude-tags",
            "dos,fuzz,intrusive,exploit",
            "-rl",
            "20",  # Rate limit: 20 requests/second
            "-c",
            "5",  # 5 concurrent templates
            "-timeout",
            "10",  # Per-request timeout
            "-retries",
            "1",
            "-no-interactsh",  # No OOB callback server
            "-silent",  # Minimal output
            "-jsonl",  # JSON lines output for parsing
            "-no-color",
        ]

        result = await ToolRunner.run(cmd, "nuclei", timeout=timeout)
        return result

    @staticmethod
    def parse_findings(stdout: str) -> list[dict]:
        """Parse Nuclei JSONL output into structured findings."""
        findings = []

        for line in stdout.strip().splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                findings.append(
                    {
                        "template_id": data.get("template-id", ""),
                        "name": data.get("info", {}).get("name", "Unknown"),
                        "severity": data.get("info", {}).get("severity", "info"),
                        "description": data.get("info", {}).get("description", ""),
                        "url": data.get("matched-at", data.get("host", "")),
                        "matcher_name": data.get("matcher-name", ""),
                        "extracted_results": data.get("extracted-results", []),
                        "curl_command": data.get("curl-command", ""),
                        "tags": data.get("info", {}).get("tags", []),
                        "reference": data.get("info", {}).get("reference", []),
                    }
                )
            except json.JSONDecodeError:
                # Non-JSON line (progress output) — skip
                continue

        return findings
