"""
Wardyn - Structured Logging Configuration

- File-based logging with rotation (10MB, 5 files)
- Separate error log
- Sensitive data masking in log output
- No internal stack traces in API responses
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

from loguru import logger

LOG_DIR = Path(__file__).resolve().parent.parent.parent / "logs"


# Redact secret-like values from any log message before they hit the sink.
# Patterns target both `key=value` and `"key": "value"` JSON-style forms.
_REDACTED = "[REDACTED]"

_SECRET_KEY_NAMES = (
    r"password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|auth(?:orization)?|cookie|session|bearer|"
    r"client[_-]?secret|refresh[_-]?token|access[_-]?token|"
    r"ciphertext|wrapped[_-]?dek|plaintext"
)

_RE_JSON = re.compile(
    rf'("(?:{_SECRET_KEY_NAMES})"\s*:\s*)"[^"]*"',
    re.IGNORECASE,
)
_RE_KV = re.compile(
    rf"\b((?:{_SECRET_KEY_NAMES}))\s*=\s*[^\s,;&]+",
    re.IGNORECASE,
)
_RE_BEARER = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]+", re.IGNORECASE)


def _redact(text: str) -> str:
    if not text:
        return text
    text = _RE_JSON.sub(r'\1"[REDACTED]"', text)
    text = _RE_KV.sub(r"\1=[REDACTED]", text)
    text = _RE_BEARER.sub(r"\1[REDACTED]", text)
    return text


def _redact_filter(record) -> bool:
    """Loguru filter: rewrite message in place. Always returns True."""
    try:
        record["message"] = _redact(record["message"])
    except Exception:
        pass
    return True


def setup_logging(level: str = "INFO") -> None:
    """Configure production-grade logging."""
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    # Remove default handler
    logger.remove()

    # Console handler (structured, no sensitive data)
    logger.add(
        sys.stderr,
        level=level,
        format=(
            "<green>{time:YYYY-MM-DD HH:mm:ss}</green> | "
            "<level>{level:8s}</level> | "
            "<cyan>{name}</cyan>:<cyan>{function}</cyan>:<cyan>{line}</cyan> | "
            "<level>{message}</level>"
        ),
        colorize=True,
        filter=_redact_filter,
    )

    # Main log file (rotated)
    logger.add(
        str(LOG_DIR / "wardyn.log"),
        level=level,
        format="{time:YYYY-MM-DD HH:mm:ss} | {level:8s} | {name}:{function}:{line} | {message}",
        rotation="10 MB",
        retention=5,
        compression="gz",
        encoding="utf-8",
        filter=_redact_filter,
    )

    # Error-only log file
    logger.add(
        str(LOG_DIR / "errors.log"),
        level="ERROR",
        format="{time:YYYY-MM-DD HH:mm:ss} | {level:8s} | {name}:{function}:{line} | {message}",
        rotation="5 MB",
        retention=3,
        compression="gz",
        encoding="utf-8",
    )

    logger.info("[logging] Logging configured — output to console + files")
