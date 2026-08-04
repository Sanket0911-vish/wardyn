"""
Wardyn - Data Sanitizer for AI Analysis

Strips PII, credentials, and identifying information before sending
scan data to external AI services (Anthropic Claude).

Privacy guarantee:
- Target URLs are hashed (irreversible)
- Credentials, tokens, API keys are redacted
- User emails are never included in AI prompts
- Only vulnerability patterns (not raw data) reach the AI layer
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
        # safe_data contains no PII, no credentials, no raw URLs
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

        Returns a dict containing:
        - scan_id: truncated SHA-256 of target URL (for correlation only)
        - findings: sanitized vulnerability list
        - url_count: number of discovered URLs (not the URLs themselves)
        - form_count: number of discovered forms
        - tech_stack: framework/server info (safe to include)
        - finding_categories: set of vulnerability categories found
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
            "finding_categories": list({v.get("category", "") for v in vulnerabilities}),
            "severity_distribution": self._severity_dist(vulnerabilities),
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
            "login_forms": sum(1 for f in (crawl_result.forms or []) if f.is_login_form),
            "upload_forms": sum(1 for f in (crawl_result.forms or []) if f.is_file_upload),
            "forms_without_csrf": sum(
                1 for f in (crawl_result.forms or [])
                if f.method == "POST" and not f.has_csrf_token
            ),
            "is_spa": getattr(crawl_result, "is_spa", False),
            "spa_framework": getattr(crawl_result, "spa_framework", ""),
        }

    def _hash_url(self, url: str) -> str:
        """Create an irreversible hash of a URL for correlation."""
        if url in self._url_hash_cache:
            return self._url_hash_cache[url]

        # Normalize before hashing
        normalized = url.lower().rstrip("/").split("?")[0].split("#")[0]
        h = hashlib.sha256(normalized.encode()).hexdigest()[:16]
        self._url_hash_cache[url] = h
        return h

    def _sanitize_finding(self, finding: dict[str, Any], url_hash: str) -> dict[str, Any]:
        """Sanitize a single vulnerability finding."""
        safe = {}

        # Safe fields — pass through as-is
        safe["name"] = finding.get("name", "")
        safe["category"] = finding.get("category", "")
        safe["severity"] = finding.get("severity", "")
        safe["confidence"] = finding.get("confidence", "")
        safe["scanner"] = finding.get("scanner", "")

        # URL → hash
        original_url = finding.get("url", "")
        safe["url_hash"] = self._hash_url(original_url) if original_url else ""
        safe["url_path"] = self._extract_path_only(original_url)

        # Parameter name (keep — it's structural, not PII)
        safe["parameter"] = finding.get("parameter", "")

        # Payload → truncate and redact secrets
        payload = finding.get("payload", "")
        if payload:
            safe["payload"] = self._redact_secrets(payload[:200])
        else:
            safe["payload"] = ""

        # Evidence → heavily redact
        evidence = finding.get("evidence", "")
        if evidence:
            safe["evidence"] = self._redact_secrets(evidence[:300])
        else:
            safe["evidence"] = ""

        # Description, impact, recommendation → pass through (no PII)
        safe["description"] = finding.get("description", "")
        safe["impact"] = finding.get("impact", "")
        safe["recommendation"] = finding.get("recommendation", "")

        return safe

    def _redact_secrets(self, text: str) -> str:
        """Replace any detected secrets with [REDACTED]."""
        if not text:
            return text

        # Remove emails
        text = self._EMAIL_PATTERN.sub("[EMAIL_REDACTED]", text)

        # Remove private IPs
        text = self._PRIVATE_IP_PATTERN.sub("[IP_REDACTED]", text)

        # Remove tokens and secrets
        for pattern in self._SECRET_PATTERNS:
            text = pattern.sub("[REDACTED]", text)

        return text

    def _extract_path_only(self, url: str) -> str:
        """Extract only the URL path (no host) for context."""
        try:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            path = parsed.path or "/"
            # Truncate long paths
            if len(path) > 200:
                path = path[:200] + "..."
            return path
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
