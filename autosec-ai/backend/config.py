"""
Wardyn - Configuration, OWASP mapping, and CVSS scoring.
"""

import os
from pydantic import BaseModel, Field


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None or not value.strip():
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, "").strip() or default)
    except ValueError:
        return default


class DataSafetyConfig(BaseModel):
    """Enterprise data safety configuration."""

    sanitize_ai_data: bool = Field(
        default_factory=lambda: _env_bool("AUTOSECAI_SANITIZE_AI_DATA", True)
    )
    credential_ttl_minutes: int = Field(
        default_factory=lambda: _env_int("AUTOSECAI_CREDENTIAL_TTL_MINUTES", 30),
        ge=5,
        le=120,
    )
    sandbox_enabled: bool = Field(
        default_factory=lambda: _env_bool("AUTOSECAI_SANDBOX_ENABLED", True)
    )
    sandbox_docker: bool = Field(
        default_factory=lambda: _env_bool("AUTOSECAI_SANDBOX_DOCKER", False)
    )
    sandbox_max_memory_mb: int = Field(
        default_factory=lambda: _env_int("AUTOSECAI_SANDBOX_MAX_MEMORY_MB", 512),
        ge=64,
        le=2048,
    )
    sandbox_max_cpu_seconds: int = Field(
        default_factory=lambda: _env_int("AUTOSECAI_SANDBOX_MAX_CPU_SECONDS", 300),
        ge=30,
        le=900,
    )
    data_retention_days: int = Field(
        default_factory=lambda: _env_int("AUTOSECAI_DATA_RETENTION_DAYS", 90),
        ge=7,
        le=365,
    )
    auto_cleanup_enabled: bool = Field(
        default_factory=lambda: _env_bool("AUTOSECAI_AUTO_CLEANUP", True)
    )
    cleanup_interval_seconds: int = Field(
        default_factory=lambda: _env_int("AUTOSECAI_CLEANUP_INTERVAL_SECONDS", 300),
        ge=60,
        le=3600,
    )
    audit_data_access: bool = Field(
        default_factory=lambda: _env_bool("AUTOSECAI_AUDIT_DATA_ACCESS", True)
    )
    audit_log_retention_days: int = Field(
        default_factory=lambda: _env_int("AUTOSECAI_AUDIT_LOG_RETENTION_DAYS", 365),
        ge=30,
        le=2555,
    )


class ScanConfig(BaseModel):
    """Configuration for a single scan run."""

    target_url: str
    max_crawl_depth: int = Field(default=3, ge=1, le=10)
    max_pages: int = Field(default=50, ge=1, le=500)
    crawl_timeout: float = Field(default=10.0, ge=1.0, le=60.0)
    scan_timeout: float = Field(default=15.0, ge=1.0, le=120.0)
    user_agent: str = (
        "Wardyn/2.0 (Authorized Security Scanner; " "+https://github.com/wardyn-ai)"
    )
    follow_redirects: bool = _env_bool("AUTOSECAI_FOLLOW_REDIRECTS", False)
    verify_ssl: bool = _env_bool("AUTOSECAI_VERIFY_SSL", True)

    # Scan policy (scope/depth) and mode (aggressiveness)
    scan_policy: str = "standard"  # quick / standard / deep
    scan_mode: str = "moderate"  # safe / moderate / attack
    exclude_paths: list[str] = []

    # Authentication
    auth_url: str | None = None
    auth_username: str | None = None
    auth_password: str | None = None
    auth_token: str | None = None
    auth_cookies: dict[str, str] = {}
    custom_headers: dict[str, str] = {}

    # ZAP
    zap_enabled: bool = False
    zap_api_key: str = os.getenv("ZAP_API_KEY", "")
    zap_proxy_url: str = os.getenv("ZAP_PROXY_URL", "http://127.0.0.1:8080")

    # AI Agent
    ai_enabled: bool = True
    anthropic_api_key: str = os.getenv("ANTHROPIC_API_KEY", "")

    # AI provider chain: "opencode" | "anthropic" | "auto".
    #   auto -> try opencode, then anthropic, then rule-based fallback.
    ai_provider: str = os.getenv("AUTOSECAI_AI_PROVIDER", "auto")

    # opencode integration (headless `opencode run`).
    #   opencode_bin     : path/name of the opencode executable
    #   opencode_model   : provider/model, e.g. "opencode/big-pickle"
    #                      (empty = let opencode use its configured default)
    #   opencode_agent   : optional custom agent name (opencode --agent)
    #   opencode_timeout : seconds allowed per opencode invocation
    #   opencode_env     : JSON object of extra env vars to pass through
    #                      (e.g. provider API keys) — "key through"
    opencode_bin: str = os.getenv("AUTOSECAI_OPENCODE_BIN", "opencode")
    opencode_model: str = os.getenv("AUTOSECAI_OPENCODE_MODEL", "opencode/big-pickle")
    opencode_agent: str = os.getenv("AUTOSECAI_OPENCODE_AGENT", "")
    opencode_timeout: float = Field(default=180.0, ge=10.0, le=1800.0)
    opencode_env: dict[str, str] = Field(default_factory=dict)

    # Active AI testing ("master opencode"): an agentic loop that probes the
    # in-scope target to generate and verify findings. Opt-in only.
    ai_active_testing: bool = False
    ai_active_max_rounds: int = Field(default=3, ge=1, le=10)
    ai_active_max_requests: int = Field(default=60, ge=1, le=500)

    # Scope
    respect_robots_txt: bool = True
    stay_in_scope: bool = True

    # Enterprise data safety
    data_safety: DataSafetyConfig = Field(default_factory=DataSafetyConfig)


class Severity:
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# ── OWASP Top 10 (2021) Mapping ───────────────────────────────────

OWASP_MAP: dict[str, str] = {
    "XSS": "A03:2021 - Injection",
    "SQLi": "A03:2021 - Injection",
    "Command Injection": "A03:2021 - Injection",
    "SSTI": "A03:2021 - Injection",
    "NoSQL Injection": "A03:2021 - Injection",
    "LDAP Injection": "A03:2021 - Injection",
    "XXE": "A05:2021 - Security Misconfiguration",
    "CSRF": "A01:2021 - Broken Access Control",
    "Broken Access Control": "A01:2021 - Broken Access Control",
    "IDOR": "A01:2021 - Broken Access Control",
    "Directory Traversal": "A01:2021 - Broken Access Control",
    "Open Redirect": "A01:2021 - Broken Access Control",
    "Security Misconfiguration": "A05:2021 - Security Misconfiguration",
    "Clickjacking": "A05:2021 - Security Misconfiguration",
    "Sensitive Data Exposure": "A02:2021 - Cryptographic Failures",
    "Information Disclosure": "A01:2021 - Broken Access Control",
    "Broken Authentication": "A07:2021 - Identification and Authentication Failures",
    "SSRF": "A10:2021 - Server-Side Request Forgery",
    "File Upload Vulnerability": "A04:2021 - Insecure Design",
    "JWT Vulnerability": "A07:2021 - Identification and Authentication Failures",
    "Denial of Service": "A05:2021 - Security Misconfiguration",
}

# ── OWASP API Security Top 10 (2023) Mapping ─────────────────────

OWASP_API_MAP: dict[str, str] = {
    "Broken Object Level Authorization": "API1:2023 - Broken Object Level Authorization",
    "Broken Authentication": "API2:2023 - Broken Authentication",
    "Broken Object Property Level Authorization": "API3:2023 - Broken Object Property Level Authorization",
    "Mass Assignment": "API3:2023 - Broken Object Property Level Authorization",
    "Unrestricted Resource Consumption": "API4:2023 - Unrestricted Resource Consumption",
    "Broken Function Level Authorization": "API5:2023 - Broken Function Level Authorization",
    "Unrestricted Access to Sensitive Business Flows": "API6:2023 - Unrestricted Access to Sensitive Business Flows",
    "SSRF": "API7:2023 - Server-Side Request Forgery",
    "Security Misconfiguration": "API8:2023 - Security Misconfiguration",
    "Improper Inventory Management": "API9:2023 - Improper Inventory Management",
    "Unsafe Consumption of APIs": "API10:2023 - Unsafe Consumption of APIs",
}

# ── CWE Mapping ───────────────────────────────────────────────────

CWE_MAP: dict[str, str] = {
    "XSS": "CWE-79",
    "SQLi": "CWE-89",
    "Command Injection": "CWE-78",
    "SSTI": "CWE-1336",
    "NoSQL Injection": "CWE-943",
    "LDAP Injection": "CWE-90",
    "XXE": "CWE-611",
    "CSRF": "CWE-352",
    "Broken Access Control": "CWE-284",
    "Directory Traversal": "CWE-22",
    "Open Redirect": "CWE-601",
    "Security Misconfiguration": "CWE-16",
    "Clickjacking": "CWE-1021",
    "Sensitive Data Exposure": "CWE-200",
    "Information Disclosure": "CWE-200",
    "Broken Authentication": "CWE-287",
    "SSRF": "CWE-918",
    "File Upload Vulnerability": "CWE-434",
    "JWT Vulnerability": "CWE-345",
    "Denial of Service": "CWE-770",
}

# ── CVSS v3.1 Base Scores by Severity ─────────────────────────────

CVSS_MAP: dict[str, dict] = {
    "critical": {
        "score": 9.8,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
    "high": {
        "score": 7.5,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
    },
    "medium": {
        "score": 5.3,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    },
    "low": {
        "score": 3.1,
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
    },
    "info": {
        "score": 0.0,
        "vector": "N/A",
    },
}

# ── Scan Policy Presets (scope / depth) ──────────────────────────
# Policy controls HOW MUCH of the site is crawled and scanned.

SCAN_POLICIES: dict[str, dict] = {
    "quick": {
        "description": "Fast scan — headers, misconfigs, exposed files only",
        "scanners": ["headers", "clickjack", "traversal", "redirect"],
        "max_crawl_depth": 1,
        "max_pages": 10,
    },
    "standard": {
        "description": "Full scan — all scanners, default settings",
        "scanners": [],  # empty = all
        "max_crawl_depth": 3,
        "max_pages": 50,
    },
    "deep": {
        "description": "Deep scan — all scanners, extended crawling",
        "scanners": [],
        "max_crawl_depth": 5,
        "max_pages": 200,
    },
}

# ── Scan Mode Presets (aggressiveness) ────────────────────────────
# Mode controls HOW AGGRESSIVELY each scanner probes the target.
#
#  safe     — passive / read-only checks only.
#             No injection payloads sent. Safe for production.
#
#  moderate — error-based / reflection checks.
#             No blind techniques, no time delays, no credential testing,
#             no file uploads. Recommended for staging environments.
#
#  attack   — full penetration-test mode.
#             Includes blind/time-based detection, credential testing,
#             file uploads, and cloud-metadata SSRF probes.
#             Use only on targets you own or have explicit written
#             authorization to test.

SCAN_MODES: dict[str, dict] = {
    "safe": {
        "label": "Safe",
        "description": (
            "Passive checks only. Reads headers, cookies, and page "
            "content — no injection payloads. Safe for live production."
        ),
        "inject_payloads": False,  # XSS, SQLi, CMDI, SSTI, XXE, NoSQLi, LDAP
        "sqli_blind": False,
        "time_based_detection": False,
        "ssrf_cloud_metadata": False,
        "ssrf_internal": False,
        "default_credentials": False,
        "user_enumeration": False,
        "file_uploads": False,
        "ratelimit_requests": 0,  # skip rate-limit testing
    },
    "moderate": {
        "label": "Moderate",
        "description": (
            "Error-based and reflection checks. Sends injection probes "
            "but avoids blind/time-based techniques, credential brute-force, "
            "and file uploads. Good for staging / QA environments."
        ),
        "inject_payloads": True,
        "sqli_blind": False,
        "time_based_detection": False,
        "ssrf_cloud_metadata": False,  # no cloud metadata probes
        "ssrf_internal": True,
        "default_credentials": False,  # no credential guessing
        "user_enumeration": True,
        "file_uploads": False,  # no file uploads
        "ratelimit_requests": 7,
    },
    "attack": {
        "label": "Attack",
        "description": (
            "Full penetration-test mode. Enables blind/time-based detection, "
            "default credential testing, cloud metadata SSRF probes, and file "
            "upload testing. Only use with explicit written authorization."
        ),
        "inject_payloads": True,
        "sqli_blind": True,
        "time_based_detection": True,
        "ssrf_cloud_metadata": True,
        "ssrf_internal": True,
        "default_credentials": True,
        "user_enumeration": True,
        "file_uploads": True,
        "ratelimit_requests": 15,
    },
}
