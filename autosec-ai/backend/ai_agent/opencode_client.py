"""
Wardyn - opencode client.

Thin async wrapper around the headless `opencode` CLI used as Wardyn's AI
backend. It runs `opencode run --format json ...` and parses the NDJSON
event stream that opencode emits, returning the assistant's final text.

Event stream shape (newline-delimited JSON):
    {"type":"step_start", ...}
    {"type":"text", "part":{"type":"text","text":"...", ...}}
    {"type":"tool", ...}                # when the agent calls a tool
    {"type":"step_finish", ...}

We concatenate every `text` part (in order) to reconstruct the reply.

SAFETY: every invocation runs under a generated, locked-down opencode agent
(`wardyn`) whose permissions deny ALL tools (bash, read, edit, webfetch, ...).
The model can only *reason* and return text; it cannot touch the Wardyn host.
All actual probing of a target is performed by Wardyn itself (master_tester.py)
under an in-scope allowlist.

Authentication / "key through":
    opencode inherits the process environment, so any provider credentials
    already configured for opencode are used automatically. Extra env vars
    (e.g. an API key) may be passed via `extra_env` or the
    AUTOSECAI_OPENCODE_ENV JSON environment variable.
"""

from __future__ import annotations

import asyncio
import json
import os
import pathlib
import shutil
import tempfile
from typing import Any

from loguru import logger

# Name of the managed, tool-less agent used for all Wardyn reasoning.
WARDYN_AGENT = "wardyn"

# Tools that must be denied: everything that executes code, mutates the host,
# reaches the network, or spawns sub-work. The model may only reason and reply.
#
# NOTE: `read` (and the other pure read-only tools glob/grep/list) must stay
# ALLOWED. opencode uses the `read` permission internally to resolve its own
# free-tier entitlement; denying it makes opencode think it is not running
# "within opencode" and the model gateway returns HTTP 403 FreeTierError.
# Reads are confined to the sterile runtime dir (external_directory denied),
# and with no network/exec tools they cannot leak anything.
_DENY_TOOLS = [
    "edit",
    "bash",
    "task",
    "todowrite",
    "question",
    "webfetch",
    "websearch",
    "lsp",
    "skill",
    "external_directory",
]
_LOCKDOWN_PERMISSIONS: dict[str, str] = {k: "deny" for k in _DENY_TOOLS}

_AGENT_PROMPT = (
    "You are a security reasoning engine used inside the Wardyn scanner. "
    "You have NO network, shell, or file-writing tools. Do not attempt to "
    "call tools, run commands, or fetch URLs. Reason only from the information "
    "provided in the user message and reply with exactly the JSON object that "
    "is requested — no prose, no markdown fences."
)


class OpencodeError(RuntimeError):
    """Raised when the opencode CLI is unavailable or fails."""


class OpencodeClient:
    """Run prompts through the headless opencode agent (locked down)."""

    def __init__(
        self,
        binary: str = "opencode",
        model: str = "",
        agent: str = "",
        timeout: float = 180.0,
        extra_env: dict[str, str] | None = None,
        workdir: str | None = None,
    ) -> None:
        self.binary = binary or "opencode"
        self.model = model or ""
        # When empty, the managed locked-down agent is used.
        self.agent = agent or ""
        self.timeout = float(timeout)
        self.extra_env = dict(extra_env or {})
        self.workdir = workdir
        self._runtime_dir: str | None = None

    # ── availability ───────────────────────────────────────────────

    @staticmethod
    def is_available(binary: str = "opencode") -> bool:
        """True when the opencode executable can be found on PATH."""
        if os.path.sep in binary or "/" in binary:
            return os.path.isfile(binary) and os.access(binary, os.X_OK)
        return shutil.which(binary) is not None

    # ── managed runtime project ────────────────────────────────────

    def _ensure_runtime_dir(self) -> str:
        """
        Create (once) a temp project containing opencode.json that defines the
        locked-down `wardyn` agent, and return its path.
        """
        if self._runtime_dir and os.path.isdir(self._runtime_dir):
            return self._runtime_dir

        d = tempfile.mkdtemp(prefix="wardyn-opencode-")
        config = {
            "$schema": "https://opencode.ai/config.json",
            "permission": _LOCKDOWN_PERMISSIONS,
            "agent": {
                WARDYN_AGENT: {
                    "description": "Wardyn locked-down reasoning agent (no tools).",
                    "mode": "primary",
                    "permission": _LOCKDOWN_PERMISSIONS,
                    "prompt": _AGENT_PROMPT,
                }
            },
        }
        try:
            pathlib.Path(d, "opencode.json").write_text(
                json.dumps(config, indent=2), encoding="utf-8"
            )
        except OSError as exc:
            raise OpencodeError(f"Failed to create opencode runtime dir: {exc}")
        self._runtime_dir = d
        return d

    # ── env construction ───────────────────────────────────────────

    def _build_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env["OPENCODE_PURE"] = "1"

        # "key through": JSON map in the environment, then explicit overrides.
        raw = env.get("AUTOSECAI_OPENCODE_ENV", "")
        if raw:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    env.update({str(k): str(v) for k, v in parsed.items()})
            except (ValueError, TypeError) as exc:
                logger.warning(f"[opencode] Ignoring bad AUTOSECAI_OPENCODE_ENV: {exc}")

        env.update({str(k): str(v) for k, v in self.extra_env.items()})
        return env

    # ── invocation ─────────────────────────────────────────────────

    def _resolve_agent_and_dir(self) -> tuple[str, str]:
        if self.agent:
            return self.agent, (self.workdir or os.getcwd())
        return WARDYN_AGENT, (self.workdir or self._ensure_runtime_dir())

    def _build_argv(self, prompt: str, agent: str, workdir: str) -> list[str]:
        argv = [
            self.binary,
            "run",
            "--format",
            "json",
            "--pure",
            "--auto",
            "--agent",
            agent,
            "--dir",
            workdir,
        ]
        if self.model:
            argv += ["--model", self.model]
        argv.append(prompt)
        return argv

    async def run(
        self,
        prompt: str,
        *,
        timeout: float | None = None,
    ) -> str:
        """
        Run a single prompt and return the assistant's text.

        Raises OpencodeError on missing binary, timeout, or non-zero exit
        with no usable output.
        """
        if not self.is_available(self.binary):
            raise OpencodeError(f"opencode binary not found: {self.binary!r}")

        agent, workdir = self._resolve_agent_and_dir()
        argv = self._build_argv(prompt, agent, workdir)
        limit = float(timeout if timeout is not None else self.timeout)

        logger.debug(
            f"[opencode] run model={self.model or '<default>'} "
            f"agent={agent} dir={workdir} timeout={limit}s"
        )

        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                stdin=asyncio.subprocess.DEVNULL,
                cwd=workdir,
                env=self._build_env(),
            )
        except (OSError, ValueError) as exc:
            raise OpencodeError(f"Failed to launch opencode: {exc}") from exc

        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=limit)
        except asyncio.TimeoutError:
            proc.kill()
            try:
                await asyncio.wait_for(proc.communicate(), timeout=10)
            except Exception:
                pass
            raise OpencodeError(f"opencode timed out after {limit}s")

        text = self.parse_events(stdout.decode("utf-8", errors="replace"))

        if proc.returncode != 0 and not text:
            err = stderr.decode("utf-8", errors="replace").strip()[:500]
            raise OpencodeError(
                f"opencode exited {proc.returncode}: {err or '<no stderr>'}"
            )

        if not text:
            logger.warning("[opencode] run produced no text output")

        return text

    # ── parsing ────────────────────────────────────────────────────

    @staticmethod
    def parse_events(raw: str) -> str:
        """
        Extract the assistant text from opencode's NDJSON event stream.

        Falls back to returning the raw output when it isn't JSON at all
        (e.g. a plain-text error), so callers can still surface something.
        """
        if not raw:
            return ""

        parts: list[str] = []
        saw_json = False
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            if not line.startswith("{"):
                if not saw_json:
                    parts.append(line)
                continue
            try:
                event: dict[str, Any] = json.loads(line)
            except json.JSONDecodeError:
                if not saw_json:
                    parts.append(line)
                continue

            saw_json = True
            etype = event.get("type")
            part = event.get("part") or {}
            if etype == "text" and part.get("type") == "text":
                txt = part.get("text")
                if txt:
                    parts.append(txt)
            elif etype == "error":
                msg = event.get("error") or part.get("error") or "unknown error"
                logger.warning(f"[opencode] error event: {msg}")

        return "".join(parts).strip()
