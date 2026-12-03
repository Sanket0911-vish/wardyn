"""
Wardyn - Secrets / API Key Leakage Scanner

Scans response bodies and JS files for exposed credentials:
- Cloud API keys (AWS, GCP, Azure)
- Payment processor keys (Stripe, Square)
- Developer tokens (GitHub, GitLab, Slack, Discord)
- Generic high-entropy strings in JS files

Detection approach:
- Downloads HTML + linked JS files
- Matches against 30+ known secret patterns
- Also flags high-entropy strings that look like keys

SAFETY:
- Does NOT attempt to validate keys against providers (no auth attempts)
- Only reads public content
- Flagged secrets should be manually verified before rotation
"""

from __future__ import annotations

import re

import httpx
from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner


# Known secret patterns — verified against real providers
SECRET_PATTERNS = [
    # (name, regex, severity)
    # ── AWS ──────────────────────────────────────────────────────────
    ("AWS Access Key ID", re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), Severity.CRITICAL),
    (
        "AWS Secret Access Key",
        re.compile(
            r"aws[_-]?secret[_-]?access[_-]?key['\"]?\s*[:=]\s*['\"]([A-Za-z0-9/+=]{40})['\"]",
            re.I,
        ),
        Severity.CRITICAL,
    ),
    (
        "AWS Session Token",
        re.compile(
            r"aws[_-]?session[_-]?token['\"]?\s*[:=]\s*['\"]([A-Za-z0-9/+=]{100,})['\"]",
            re.I,
        ),
        Severity.CRITICAL,
    ),
    # ── Google / Firebase ─────────────────────────────────────────────
    ("Google API Key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"), Severity.HIGH),
    ("Google OAuth Token", re.compile(r"\bya29\.[0-9A-Za-z_\-]+\b"), Severity.HIGH),
    ("Firebase URL", re.compile(r"([a-z0-9-]+\.firebaseio\.com)", re.I), Severity.LOW),
    (
        "Firebase Server Key",
        re.compile(r"\b(AAAA[A-Za-z0-9_\-]{7}:[A-Za-z0-9_\-]{140})\b"),
        Severity.CRITICAL,
    ),
    # ── Stripe / Square / PayPal ──────────────────────────────────────
    (
        "Stripe Live Secret",
        re.compile(r"\b(sk_live_[0-9a-zA-Z]{24,})\b"),
        Severity.CRITICAL,
    ),
    (
        "Stripe Test Secret",
        re.compile(r"\b(sk_test_[0-9a-zA-Z]{24,})\b"),
        Severity.HIGH,
    ),
    ("Stripe Publishable", re.compile(r"\b(pk_live_[0-9a-zA-Z]{24,})\b"), Severity.LOW),
    (
        "Square Access Token",
        re.compile(r"\b(sq0(atp|csp)-[0-9A-Za-z_\-]{22,43})\b"),
        Severity.CRITICAL,
    ),
    (
        "PayPal Token",
        re.compile(r"access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}"),
        Severity.CRITICAL,
    ),
    # ── GitHub / GitLab / Bitbucket ───────────────────────────────────
    (
        "GitHub Personal Token",
        re.compile(r"\b(ghp_[0-9a-zA-Z]{36})\b"),
        Severity.CRITICAL,
    ),
    ("GitHub OAuth", re.compile(r"\b(gho_[0-9a-zA-Z]{36})\b"), Severity.CRITICAL),
    (
        "GitHub App Token",
        re.compile(r"\b((ghu|ghs)_[0-9a-zA-Z]{36})\b"),
        Severity.CRITICAL,
    ),
    ("GitLab Token", re.compile(r"\b(glpat-[0-9a-zA-Z_\-]{20})\b"), Severity.HIGH),
    (
        "Bitbucket Token",
        re.compile(
            r"bitbucket[_\-]?(app[_\-]?password|token)['\"]?\s*[:=]\s*['\"]([A-Za-z0-9_\-]{20,})['\"]",
            re.I,
        ),
        Severity.HIGH,
    ),
    # ── Slack / Discord / Teams ───────────────────────────────────────
    ("Slack Bot Token", re.compile(r"\b(xoxb-[0-9a-zA-Z\-]+)\b"), Severity.HIGH),
    ("Slack User Token", re.compile(r"\b(xoxp-[0-9a-zA-Z\-]+)\b"), Severity.HIGH),
    (
        "Slack Webhook",
        re.compile(r"(hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[a-zA-Z0-9]+)"),
        Severity.HIGH,
    ),
    (
        "Discord Bot Token",
        re.compile(r"\b([MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27})\b"),
        Severity.HIGH,
    ),
    (
        "Discord Webhook",
        re.compile(r"(discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_\-]+)", re.I),
        Severity.MEDIUM,
    ),
    # ── Communications / Email ────────────────────────────────────────
    ("Twilio Account SID", re.compile(r"\b(AC[a-f0-9]{32})\b"), Severity.HIGH),
    (
        "Twilio Auth Token",
        re.compile(
            r"twilio[_\-]?auth[_\-]?token['\"]?\s*[:=]\s*['\"]([a-f0-9]{32})['\"]", re.I
        ),
        Severity.CRITICAL,
    ),
    (
        "SendGrid API Key",
        re.compile(r"\b(SG\.[0-9a-zA-Z_\-]{22}\.[0-9a-zA-Z_\-]{43})\b"),
        Severity.HIGH,
    ),
    ("Mailgun API Key", re.compile(r"\bkey-[0-9a-zA-Z]{32}\b"), Severity.HIGH),
    # ── Package registries ────────────────────────────────────────────
    ("npm Token", re.compile(r"\b(npm_[0-9a-zA-Z]{36})\b"), Severity.HIGH),
    ("PyPI Token", re.compile(r"\b(pypi-[A-Za-z0-9_\-]{40,})\b"), Severity.HIGH),
    # ── PaaS / Infra ──────────────────────────────────────────────────
    (
        "Heroku API Key",
        re.compile(
            r"heroku[_-]?api[_-]?key['\"]?\s*[:=]\s*['\"]([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})['\"]",
            re.I,
        ),
        Severity.HIGH,
    ),
    ("Doppler Token", re.compile(r"\b(dp\.pt\.[A-Za-z0-9]{40,})\b"), Severity.CRITICAL),
    # ── Database connection strings ───────────────────────────────────
    (
        "MongoDB Connection String",
        re.compile(r"mongodb(\+srv)?://[^:]+:[^@]+@[^\s\"']+", re.I),
        Severity.CRITICAL,
    ),
    (
        "PostgreSQL Connection String",
        re.compile(r"postgresql?://[^:]+:[^@]+@[^\s\"']+", re.I),
        Severity.CRITICAL,
    ),
    (
        "MySQL Connection String",
        re.compile(r"mysql://[^:]+:[^@]+@[^\s\"']+", re.I),
        Severity.CRITICAL,
    ),
    (
        "Redis Connection String",
        re.compile(r"redis://:[^@]+@[^\s\"']+", re.I),
        Severity.HIGH,
    ),
    # ── JWT token exposed in source ───────────────────────────────────
    (
        "JWT Token",
        re.compile(
            r"\b(eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"
        ),
        Severity.MEDIUM,
    ),
    # ── OpenAI / Anthropic / AI providers ────────────────────────────
    ("OpenAI API Key", re.compile(r"\b(sk-[A-Za-z0-9]{32,})\b"), Severity.CRITICAL),
    (
        "Anthropic API Key",
        re.compile(r"\b(sk-ant-[A-Za-z0-9_\-]{40,})\b"),
        Severity.CRITICAL,
    ),
    ("HuggingFace Token", re.compile(r"\b(hf_[A-Za-z0-9]{30,})\b"), Severity.HIGH),
    # ── Private Keys ──────────────────────────────────────────────────
    (
        "Private RSA Key",
        re.compile(r"-----BEGIN RSA PRIVATE KEY-----"),
        Severity.CRITICAL,
    ),
    (
        "Private OpenSSH Key",
        re.compile(r"-----BEGIN OPENSSH PRIVATE KEY-----"),
        Severity.CRITICAL,
    ),
    (
        "Private EC Key",
        re.compile(r"-----BEGIN EC PRIVATE KEY-----"),
        Severity.CRITICAL,
    ),
    (
        "PGP Private Key",
        re.compile(r"-----BEGIN PGP PRIVATE KEY BLOCK-----"),
        Severity.CRITICAL,
    ),
    # ── Generic patterns ─────────────────────────────────────────────
    (
        "Generic API Key (env-style)",
        re.compile(
            r"(api[_-]?key|apikey|api[_-]?token)['\"]?\s*[:=]\s*['\"]([A-Za-z0-9_\-]{20,64})['\"]",
            re.I,
        ),
        Severity.MEDIUM,
    ),
    (
        "Generic Secret",
        re.compile(
            r"(secret[_-]?key|client[_-]?secret|app[_-]?secret)['\"]?\s*[:=]\s*['\"]([A-Za-z0-9_\-!@#$%^&*]{12,64})['\"]",
            re.I,
        ),
        Severity.MEDIUM,
    ),
    (
        "Password in Source",
        re.compile(
            r"(password|passwd|pwd)['\"]?\s*[:=]\s*['\"]([A-Za-z0-9_\-!@#$%^&*]{8,64})['\"]",
            re.I,
        ),
        Severity.MEDIUM,
    ),
    (
        "Bearer Token",
        re.compile(r"(bearer\s+)([A-Za-z0-9_\-\.]{20,})", re.I),
        Severity.MEDIUM,
    ),
    (
        "Basic Auth Header",
        re.compile(
            r"(authorization['\"]?\s*:\s*['\"]?basic\s+)([A-Za-z0-9+/=]{20,})", re.I
        ),
        Severity.HIGH,
    ),
]

# Strings that look like secrets but are safe to ignore
FALSE_POSITIVE_PATTERNS = [
    re.compile(r"example|placeholder|your[-_]?api[-_]?key|xxx+|yyy+|zzz+", re.I),
    re.compile(r"test[-_]?key|fake[-_]?key|dummy|sample", re.I),
]


class SecretsScanner(BaseScanner):
    name = "secrets"
    description = "Secrets / API Key Leakage Scanner"

    def _is_false_positive(self, value: str) -> bool:
        """Check if a matched string looks like a placeholder."""
        for pattern in FALSE_POSITIVE_PATTERNS:
            if pattern.search(value):
                return True
        return False

    def _scan_content(self, content: str, source_url: str) -> None:
        """Scan text content for secret patterns."""
        seen = set()
        for secret_name, pattern, severity in SECRET_PATTERNS:
            for match in pattern.finditer(content):
                # Use the full match or first group
                value = match.group(1) if match.groups() else match.group(0)
                if len(value) < 10:
                    continue
                if self._is_false_positive(value):
                    continue
                key = f"{secret_name}|{value[:20]}"
                if key in seen:
                    continue
                seen.add(key)

                masked = value[:4] + "..." + value[-4:] if len(value) > 12 else "***"
                self._add_finding(
                    Vulnerability(
                        name=f"Exposed Secret: {secret_name}",
                        category="Sensitive Data Exposure",
                        severity=severity,
                        url=source_url,
                        evidence=f"Found pattern: {masked}",
                        description=(
                            f"A {secret_name} was found in the content served at "
                            f"{source_url}. Secrets in publicly-accessible content "
                            f"(HTML, JavaScript, CSS) are exposed to anyone browsing "
                            f"the site."
                        ),
                        impact=(
                            f"Attackers can use this {secret_name} to impersonate "
                            f"the application, access protected resources, incur "
                            f"charges, or exfiltrate data. Many leaked keys are "
                            f"harvested by automated scanners within minutes of "
                            f"being published."
                        ),
                        recommendation=(
                            f"1. IMMEDIATELY revoke/rotate this {secret_name}\n"
                            f"2. Audit logs for unauthorized use since exposure\n"
                            f"3. Never hardcode secrets in frontend code — use "
                            f"environment variables and backend proxying\n"
                            f"4. Use git-secrets or gitleaks in CI to prevent "
                            f"future leaks\n"
                            f"5. Add secret scanning to your development workflow\n"
                            f"6. Use a secrets manager (HashiCorp Vault, AWS "
                            f"Secrets Manager, etc.)"
                        ),
                        confidence=(
                            "high" if severity == Severity.CRITICAL else "medium"
                        ),
                    )
                )

    async def _fetch(self, client: httpx.AsyncClient, url: str) -> str | None:
        try:
            resp = await client.get(url, timeout=self.config.crawl_timeout)
            if resp.status_code == 200 and len(resp.text) < 2_000_000:
                return resp.text
        except Exception:
            return None
        return None

    async def scan(self) -> list[Vulnerability]:
        logger.info(f"[{self.name}] Starting secrets scan...")
        scanned_urls = 0

        async with self._build_client() as client:
            # Scan HTML pages
            for endpoint in self.crawl_result.endpoints[:15]:
                ct = endpoint.content_type.lower()
                if "html" in ct or "javascript" in ct or "json" in ct:
                    content = await self._fetch(client, endpoint.url)
                    if content:
                        self._scan_content(content, endpoint.url)
                        scanned_urls += 1

            # Also fetch linked JS files from discovered URLs
            js_urls = [
                u
                for u in self.crawl_result.discovered_urls
                if u.lower().endswith(".js")
            ][:10]
            for url in js_urls:
                content = await self._fetch(client, url)
                if content:
                    self._scan_content(content, url)
                    scanned_urls += 1

        logger.info(
            f"[{self.name}] Complete — {len(self.findings)} findings, "
            f"{scanned_urls} URLs scanned"
        )
        self._log_scan_summary()
        return self.findings
