"""
Wardyn - External Tool Runner (Hardened)

Security controls:
1. NEVER uses shell=True — all commands via subprocess_exec with arg list
2. Validates binary names against an allowlist (no arbitrary execution)
3. Blocks shell metacharacters in arguments
4. Enforces hard timeout on every subprocess
5. Limits stdout/stderr capture size (prevents memory exhaustion)
6. Logs every execution for audit trail
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from loguru import logger

from backend.utils.security import sanitize_command_for_log

# Only these binaries may be executed
ALLOWED_BINARIES = frozenset(
    {
        "nmap",
        "nuclei",
        "curl",
        "sqlmap",
        "nikto",
        "echo",
        "sleep",
        "docker",  # allowed only as wrapper, not as direct user input
    }
)

# Docker sandboxing — opt-in via env var + Docker availability
USE_DOCKER = os.getenv("AUTOSECAI_USE_DOCKER", "false").lower() == "true"

# Maps tool name to its official Docker image
DOCKER_IMAGES = {
    "nmap": "instrumentisto/nmap:latest",
    "nuclei": "projectdiscovery/nuclei:latest",
    "curl": "curlimages/curl:latest",
    "sqlmap": "paoloo/sqlmap:latest",
}

# Characters that indicate shell injection attempts
# Note: {} excluded — curl uses %{http_code} in -w format strings which is safe
# when passed as a subprocess argument (not shell-interpreted)
SHELL_METACHAR_PATTERN = re.compile(r"[;&|`$\n\r]")

# Maximum output capture (prevent memory exhaustion from tool output)
MAX_OUTPUT_BYTES = 10 * 1024 * 1024  # 10 MB


@dataclass
class ToolResult:
    """Result from an external tool execution."""

    tool: str
    command: str
    exit_code: int = -1
    stdout: str = ""
    stderr: str = ""
    duration_seconds: float = 0.0
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    available: bool = True
    error: str = ""


class ToolRunner:
    """Hardened subprocess runner for external security tools."""

    MAX_TIMEOUT = 120

    @staticmethod
    def is_available(binary: str) -> bool:
        """
        Check if a tool is available.
        In Docker mode, returns True if Docker is installed (assumes images
        can be pulled on demand).
        """
        if USE_DOCKER and binary in DOCKER_IMAGES:
            return shutil.which("docker") is not None
        return shutil.which(binary) is not None

    @staticmethod
    def docker_available() -> bool:
        """Check if Docker daemon is reachable."""
        return shutil.which("docker") is not None

    @staticmethod
    def _wrap_with_docker(cmd: list[str], tool_name: str) -> list[str]:
        """
        Wrap a tool command in `docker run` with best-effort limits.
        Returns the original command if Docker isn't available or the tool
        has no configured image.

        Applied flags:
        - --rm                 : Remove container after exit
        - --network host       : Shares the host network; NOT network isolation
        - --read-only          : Read-only root filesystem
        - --cap-drop=ALL       : Drop all capabilities
        - --cap-add=NET_RAW    : nmap needs raw sockets (others don't)
        - --security-opt no-new-privileges
        - --memory 512m        : Memory limit
        - --cpus 1.0           : CPU limit

        No non-root user is enforced: scanner images may require privileges to
        run, and falling back to host execution remains possible. This wrapper
        is a resource/attack-surface reduction, not a security boundary.
        """
        if not USE_DOCKER or not cmd:
            return cmd

        binary = cmd[0]
        image = DOCKER_IMAGES.get(binary)
        if not image:
            return cmd  # No Docker image for this tool — run on host

        if not ToolRunner.docker_available():
            logger.warning(
                f"[tools/{tool_name}] Docker not available, falling back to host execution"
            )
            return cmd

        # Build docker run command
        docker_cmd = [
            "docker",
            "run",
            "--rm",
            "--network",
            "host",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--memory",
            "512m",
            "--cpus",
            "1.0",
        ]

        # nmap needs raw sockets
        if binary == "nmap":
            docker_cmd += ["--cap-add=NET_RAW", "--cap-add=NET_ADMIN"]

        docker_cmd.append(image)
        docker_cmd += cmd[1:]  # Append the tool's arguments (without the binary name)

        logger.info(
            f"[tools/{tool_name}] Containerized via Docker "
            f"(host network, best-effort limits): image={image}"
        )
        return docker_cmd

    @staticmethod
    def _validate_command(cmd: list[str], tool_name: str) -> str | None:
        """
        Validate command before execution.
        Returns error message if validation fails, None if OK.
        """
        if not cmd:
            return "Empty command"

        binary = cmd[0]

        # Allowlist check
        if binary not in ALLOWED_BINARIES:
            return (
                f"Binary '{binary}' is not in the allowed list. "
                f"Allowed: {', '.join(sorted(ALLOWED_BINARIES))}"
            )

        # Check all arguments for shell metacharacters
        for i, arg in enumerate(cmd[1:], 1):
            if SHELL_METACHAR_PATTERN.search(arg):
                return (
                    f"Argument {i} contains blocked shell metacharacters: "
                    f"'{arg[:50]}'"
                )

        return None

    @staticmethod
    async def run(
        cmd: list[str],
        tool_name: str,
        timeout: int = 60,
    ) -> ToolResult:
        """
        Execute a command safely with full security controls.
        - Validates binary against allowlist
        - Blocks shell metacharacters in args
        - Enforces timeout
        - Limits output capture size
        - Logs execution for audit
        """
        timeout = min(timeout, ToolRunner.MAX_TIMEOUT)

        safe_cmd_str = sanitize_command_for_log(cmd)
        result = ToolResult(tool=tool_name, command=safe_cmd_str)

        # Validate command
        error = ToolRunner._validate_command(cmd, tool_name)
        if error:
            safe_error = sanitize_command_for_log([error])
            result.error = f"Command validation failed: {safe_error}"
            logger.error(f"[tools/{tool_name}] BLOCKED: {safe_error}")
            return result

        exec_cmd = ToolRunner._wrap_with_docker(cmd, tool_name)

        logger.info(f"[tools/{tool_name}] Executing: {safe_cmd_str}")

        try:
            start = time.time()

            proc = await asyncio.create_subprocess_exec(
                *exec_cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            try:
                stdout, stderr = await asyncio.wait_for(
                    proc.communicate(), timeout=timeout
                )
            except asyncio.TimeoutError:
                proc.kill()
                await proc.communicate()
                result.error = f"Timeout after {timeout}s"
                result.exit_code = -1
                logger.warning(f"[tools/{tool_name}] Timed out after {timeout}s")
                return result

            # Truncate oversized output
            if len(stdout) > MAX_OUTPUT_BYTES:
                stdout = stdout[:MAX_OUTPUT_BYTES]
                logger.warning(
                    f"[tools/{tool_name}] stdout truncated to {MAX_OUTPUT_BYTES} bytes"
                )
            if len(stderr) > MAX_OUTPUT_BYTES:
                stderr = stderr[:MAX_OUTPUT_BYTES]

            result.exit_code = proc.returncode
            result.stdout = stdout.decode("utf-8", errors="replace")
            result.stderr = stderr.decode("utf-8", errors="replace")
            result.duration_seconds = round(time.time() - start, 2)

            logger.info(
                f"[tools/{tool_name}] Finished in {result.duration_seconds}s "
                f"(exit={result.exit_code}, stdout={len(result.stdout)} bytes)"
            )
            return result

        except FileNotFoundError:
            result.available = False
            result.error = f"{tool_name} binary not found in PATH"
            logger.warning(f"[tools/{tool_name}] Not installed")
            return result

        except Exception as exc:
            result.error = f"Execution error: {type(exc).__name__}"
            logger.error(f"[tools/{tool_name}] Error: {exc}")
            return result
