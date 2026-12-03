"""
Wardyn - Data Sanitizer for AI Analysis

Strips PII, credentials, and identifying information before sending
scan data to external AI services (Anthropic Claude).

Privacy controls implemented here:
- Raw HTTP(S) URLs are replaced with non-reversible hashes
- Credentials, tokens, API keys and header secrets are redacted
- Email addresses and private IP literals are redacted
- Arbitrary nested scan structures can be sanitized with sanitize_structure()
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from loguru import logger


class DataSanitizer:
    """
    Sanitize scan data before it leaves the platform for AI analysis.

    Usage:
        sanitizer = DataSanitizer()
        safe_data = sanitizer.sanitize_for_ai(vulnerabilities, target_url)
        safe_surface = sanitizer.sanitize_structure(attack_surface)
    """

    # Patterns that look like secrets / tokens
    _SECRET_PATTERNS: list[re.Pattern] = [
        # Bearer tokens
        re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
        # Generic long tokens (JWTs, API keys, etc.)
        re.compile(r"\b[A-Za-z0-9]{32,}\b"),
        # Passwords in evidence
        re.compile(r"(?:password|passwd|pwd)\s*[:=]\s*\S+", re.IGNORECASE),
        # API keys
        re.compile(r"(?:api[_-]?key|apikey)\s*[:=]\s*\S+", re.IGNORECASE),
        # Secrets
        re.compile(r"(?:secret|token)\s*[:=]\s*\S+", re.IGNORECASE),
        # AWS-style keys
        re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"),
        # GitHub tokens
        re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{36,}\b"),
        # Generic high-entropy strings in base64
        re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b"),
    ]

    # Patterns for email addresses
    _EMAIL_PATTERN: re.Pattern = re.compile(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"
    )

    # Patterns for IP addresses (private ranges that shouldn't leak)
    _PRIVATE_IP_PATTERN: re.Pattern = re.compile(
        r"\b(?:10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.)\d{1,3}\.\d{1,3}\b"
    )

    _URL_PATTERN: re.Pattern = re.compile(r"https?://[^\s\"'<>)`]+", re.I)

    _HEADER_PATTERN: re.Pattern = re.compile(
        r"(?im)^(authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*[^\r\n]*"
    )

    _SENSITIVE_KEYS = frozenset(
        {
            "authorization",
            "cookie",
            "cookies",
            "set-cookie",
            "headers",
            "request_headers",
            "response_headers",
            "password",
            "passwd",
            "pwd",
            "secret",
            "token",
            "api_key",
            "apikey",
            "credential",
            "credentials",
        }
    )

    _MAX_STRUCTURE_TEXT = 2000

    def __init__(self) -> None:
        self._url_hash_cache: dict[str, str] = {}

    def sanitize_for_ai(
        self,
        vulnerabilities: list[dict[str, Any]],
        target_url: str,
        crawl_urls: list[str] | None = None,
        forms: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """
        Create a sanitized snapshot of scan data safe for AI analysis.

        Returns a dict containing only hashed URL references and redacted text.
        """
        url_hash = self._hash_url(target_url)

        sanitized_findings = [
            self._sanitize_finding(v, url_hash) for v in vulnerabilities
        ]

        safe_data = {
            "scan_id": url_hash,
            "target_domain_hash": url_hash,
            "finding_count": len(sanitized_findings),
            "findings": sanitized_findings,
            "url_count": len(crawl_urls) if crawl_urls else 0,
            "form_count": len(forms) if forms else 0,
            "finding_categories": sorted(
                {v.get("category", "") for v in sanitized_findings}
            ),
            "severity_distribution": self._severity_dist(sanitized_findings),
        }

        logger.debug(
            f"[sanitizer] Sanitized {len(vulnerabilities)} findings "
            f"for AI analysis (url_hash={url_hash})"
        )
        return safe_data

    def sanitize_crawl_for_ai(
        self,
        crawl_result: Any,
    ) -> dict[str, Any]:
        """
        Sanitize crawl results for AI analysis.
        Removes all discovered URLs, keeping only structural metadata.
        """
        return {
            "pages_crawled": len(crawl_result.discovered_urls) if crawl_result else 0,
            "forms_found": len(crawl_result.forms) if crawl_result else 0,
            "endpoints_found": len(crawl_result.endpoints) if crawl_result else 0,
            "login_forms": sum(
                1 for f in (crawl_result.forms or []) if f.is_login_form
            ),
            "upload_forms": sum(
                1 for f in (crawl_result.forms or []) if f.is_file_upload
            ),
            "forms_without_csrf": sum(
                1
                for f in (crawl_result.forms or [])
                if f.method == "POST" and not f.has_csrf_token
            ),
            "is_spa": getattr(crawl_result, "is_spa", False),
            "spa_framework": self._safe_text(
                str(getattr(crawl_result, "spa_framework", "") or "")
            ),
        }

    def sanitize_structure(self, value: Any) -> Any:
        """Recursively remove raw URLs, headers and secrets from any structure."""
        if isinstance(value, dict):
            sanitized = {}
            for key, item in value.items():
                key_str = str(key)
                if key_str.lower() in self._SENSITIVE_KEYS:
                    sanitized[key_str] = "[REDACTED]"
                else:
                    sanitized[key_str] = self.sanitize_structure(item)
            return sanitized
        if isinstance(value, (list, tuple, set)):
            return [self.sanitize_structure(item) for item in value]
        if isinstance(value, str):
            return self._safe_text(value)
        return value

    def _safe_text(self, text: str) -> str:
        """Redact secrets and replace raw URLs with non-reversible references."""
        safe = self._redact_secrets(text or "")
        safe = self._URL_PATTERN.sub(
            lambda match: f"url:{self._hash_url(match.group(0))}", safe
        )
        if len(safe) > self._MAX_STRUCTURE_TEXT:
            safe = safe[: self._MAX_STRUCTURE_TEXT] + "...[truncated]"
        return safe

    def _hash_url(self, url: str) -> str:
        """Create an irreversible hash of a URL for correlation."""
        if url in self._url_hash_cache:
            return self._url_hash_cache[url]

        # Normalize before hashing
        normalized = url.lower().rstrip("/").split("?")[0].split("#")[0]
        h = hashlib.sha256(normalized.encode()).hexdigest()[:16]
        self._url_hash_cache[url] = h
        return h

    def _sanitize_finding(
        self, finding: dict[str, Any], url_hash: str
    ) -> dict[str, Any]:
        """Sanitize a single vulnerability finding."""
        safe: dict[str, Any] = {}

        for field in ("name", "category", "severity", "confidence", "scanner"):
            safe[field] = self._safe_text(str(finding.get(field, "") or ""))

        original_url = str(finding.get("url", "") or "")
        safe["url_hash"] = self._hash_url(original_url) if original_url else ""
        safe["url_path"] = self._extract_path_only(original_url)

        safe["parameter"] = self._safe_text(str(finding.get("parameter", "") or ""))

        payload = str(finding.get("payload", "") or "")
        safe["payload"] = self._safe_text(payload[:200])

        evidence = str(finding.get("evidence", "") or "")
        safe["evidence"] = self._safe_text(evidence[:300])

        for field in ("description", "impact", "recommendation"):
            safe[field] = self._safe_text(str(finding.get(field, "") or ""))

        return safe

    def _redact_secrets(self, text: str) -> str:
        """Replace emails, private IPs, header secrets and tokens."""
        if not text:
            return text

        text = self._EMAIL_PATTERN.sub("[EMAIL_REDACTED]", text)
        text = self._PRIVATE_IP_PATTERN.sub("[IP_REDACTED]", text)
        text = self._HEADER_PATTERN.sub("[REDACTED HEADER]", text)

        for pattern in self._SECRET_PATTERNS:
            text = pattern.sub("[REDACTED]", text)

        return text

    def _extract_path_only(self, url: str) -> str:
        """Extract only the sanitized URL path (no host) for context."""
        try:
            from urllib.parse import urlparse

            parsed = urlparse(url)
            path = parsed.path or "/"
            if len(path) > 200:
                path = path[:200] + "..."
            return self._safe_text(path)
        except Exception:
            return "/"

    def _severity_dist(self, vulns: list[dict]) -> dict[str, int]:
        """Count vulnerabilities by severity."""
        dist = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for v in vulns:
            sev = v.get("severity", "info")
            if sev in dist:
                dist[sev] += 1
        return dist
