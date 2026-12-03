"""
Wardyn - Nmap Integration (Safe Mode)

Runs nmap for port/service discovery in non-aggressive mode.

SAFETY:
- Only runs service detection (-sV) and default scripts (-sC)
- No OS fingerprinting aggression
- No exploit scripts
- Rate-limited (--max-rate 100)
- Timeout enforced
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse


from backend.tools.tool_runner import ToolRunner, ToolResult
from backend.utils.security import is_option_like_hostname, is_private_ip


_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*$"
)


class NmapTool:
    """Safe nmap wrapper for port and service discovery."""

    BINARY = "nmap"

    @staticmethod
    def available() -> bool:
        return ToolRunner.is_available(NmapTool.BINARY)

    @staticmethod
    def _parse_hostname(target: str) -> str:
        """Extract a validated bare hostname/IP; never return tool options."""
        value = (target or "").strip()
        if not value or len(value) > 2048:
            return ""

        if "://" in value:
            try:
                parsed = urlparse(value)
            except ValueError:
                return ""
            if parsed.username or parsed.password:
                return ""
            value = parsed.hostname or ""
        else:
            if any(ch in value for ch in "/?#@\\ \t\r\n;'\"|`$&<>"):
                return ""

        value = value.strip().strip("[]")
        if is_option_like_hostname(value) or re.search(r"[^A-Za-z0-9._:-]", value):
            return ""

        try:
            addr = ipaddress.ip_address(value)
        except ValueError:
            if not _HOSTNAME_RE.match(value):
                return ""
        else:
            if addr.version == 6 and getattr(addr, "ipv4_mapped", None) is not None:
                value = str(addr.ipv4_mapped)

        if is_private_ip(value):
            return ""
        return value

    @staticmethod
    async def scan_ports(target_url: str, timeout: int = 90) -> ToolResult:
        """
        Run a safe nmap scan: service detection + default scripts.
        No aggressive scanning, no exploit scripts, no user-supplied options.
        """
        hostname = NmapTool._parse_hostname(target_url)
        if not hostname:
            return ToolResult(
                tool="nmap",
                command="(invalid target)",
                error="Invalid or unsafe nmap target; expected a public hostname or IP",
            )

        try:
            version = ipaddress.ip_address(hostname).version
        except ValueError:
            version = 4

        # SAFE mode: service detection + default safe scripts only
        cmd = [
            "nmap",
            "-sV",  # Service version detection
            "-sC",  # Default scripts (safe category only)
            "--top-ports",
            "100",  # Only top 100 ports
            "--max-rate",
            "100",  # Rate limit to avoid DoS
            "--max-retries",
            "1",
            "-T3",  # Normal timing (not aggressive)
            "--open",  # Only show open ports
            "-oN",
            "-",  # Output to stdout
        ]
        if version == 6:
            cmd.append("-6")
        cmd.append(hostname)

        result = await ToolRunner.run(cmd, "nmap", timeout=timeout)
        return result

    @staticmethod
    def parse_open_ports(stdout: str) -> list[dict]:
        """Parse nmap output to extract open ports and services."""
        ports = []
        # Match lines like: 80/tcp   open  http    Apache httpd 2.4.41
        port_regex = re.compile(r"(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)")

        for line in stdout.splitlines():
            match = port_regex.match(line.strip())
            if match:
                ports.append(
                    {
                        "port": int(match.group(1)),
                        "protocol": match.group(2),
                        "service": match.group(3),
                        "version": match.group(4).strip(),
                    }
                )

        return ports

    @staticmethod
    def parse_scripts(stdout: str) -> list[dict]:
        """Parse nmap script output for findings."""
        findings = []
        # Match lines like: |_http-title: Apache2 Default Page
        script_regex = re.compile(r"\|[_\s]+(\S+):\s*(.*)")

        for line in stdout.splitlines():
            match = script_regex.match(line.strip())
            if match:
                findings.append(
                    {
                        "script": match.group(1),
                        "output": match.group(2).strip(),
                    }
                )

        return findings
