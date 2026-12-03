"""
Wardyn - Shared data models used across all modules.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field, field_validator, model_validator


# ── Scan request / response ────────────────────────────────────────


class ScanRequest(BaseModel):
    """Incoming scan request from the API."""

    target_url: str
    max_crawl_depth: int = Field(default=3, ge=1, le=10)
    max_pages: int = Field(default=50, ge=1, le=500)
    crawl_timeout: float = Field(default=10.0, ge=1.0, le=60.0)
    scan_timeout: float = Field(default=15.0, ge=1.0, le=120.0)
    verify_ssl: bool = True
    follow_redirects: bool = False
    scan_policy: str = "standard"  # quick / standard / deep
    scan_mode: str = "moderate"  # safe / moderate / attack
    auth_url: str | None = None
    auth_username: str | None = None
    auth_password: str | None = None
    auth_token: str | None = None
    auth_cookies: dict[str, str] = Field(default_factory=dict)
    custom_headers: dict[str, str] = Field(default_factory=dict)
    exclude_paths: list[str] = Field(default_factory=list)
    zap_enabled: bool = False
    ai_enabled: bool = True
    # Active AI testing ("master opencode") — opt-in agentic probing of the
    # in-scope target. Only runs in moderate/attack mode.
    ai_active_testing: bool = False
    # Override the AI provider chain for this scan:
    # "opencode" | "anthropic" | "auto" (None = server default)
    ai_provider: str | None = None
    # Legal authorization — REQUIRED for scan to proceed
    authorization_confirmed: bool = False
    # Attack mode requires its own explicit consent (separate from general auth)
    attack_mode_authorized: bool = False

    @model_validator(mode="after")
    def _validate_attack_consent(self) -> "ScanRequest":
        if self.scan_mode == "attack" and not self.attack_mode_authorized:
            raise ValueError(
                "attack_mode_authorized must be true when scan_mode is 'attack'. "
                "The user must explicitly consent to full penetration-test mode."
            )
        return self

    @field_validator("target_url")
    @classmethod
    def _validate_url(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("target_url is required")
        if len(v) > 2048:
            raise ValueError("target_url exceeds 2048 characters")
        return v

    @field_validator("scan_policy")
    @classmethod
    def _validate_policy(cls, v: str) -> str:
        allowed = {"quick", "standard", "deep"}
        if v not in allowed:
            raise ValueError(
                f"scan_policy must be one of: {', '.join(sorted(allowed))}"
            )
        return v

    @field_validator("scan_mode")
    @classmethod
    def _validate_mode(cls, v: str) -> str:
        allowed = {"safe", "moderate", "attack"}
        if v not in allowed:
            raise ValueError(f"scan_mode must be one of: {', '.join(sorted(allowed))}")
        return v

    @field_validator("ai_provider")
    @classmethod
    def _validate_ai_provider(cls, v: str | None) -> str | None:
        if v is None:
            return None
        allowed = {"opencode", "anthropic", "auto"}
        if v not in allowed:
            raise ValueError(f"ai_provider must be one of: {', '.join(sorted(allowed))}")
        return v

    @field_validator("auth_url")
    @classmethod
    def _validate_auth_url(cls, v: str | None) -> str | None:
        if v is not None:
            v = v.strip()
            if v and not v.startswith(("http://", "https://")):
                raise ValueError("auth_url must start with http:// or https://")
        return v

    @field_validator("custom_headers")
    @classmethod
    def _validate_headers(cls, v: dict) -> dict:
        if len(v) > 20:
            raise ValueError("custom_headers: maximum 20 headers allowed")
        for key, val in v.items():
            if len(key) > 100:
                raise ValueError(
                    f"custom_headers: key '{key[:30]}...' exceeds 100 chars"
                )
            if len(str(val)) > 1000:
                raise ValueError(
                    f"custom_headers: value for '{key}' exceeds 1000 chars"
                )
        return v

    @field_validator("auth_cookies")
    @classmethod
    def _validate_cookies(cls, v: dict) -> dict:
        if len(v) > 20:
            raise ValueError("auth_cookies: maximum 20 cookies allowed")
        return v

    @field_validator("exclude_paths")
    @classmethod
    def _validate_exclude_paths(cls, v: list) -> list:
        if len(v) > 50:
            raise ValueError("exclude_paths: maximum 50 paths allowed")
        for p in v:
            if len(p) > 500:
                raise ValueError("exclude_paths: entry exceeds 500 chars")
        return v


class ScanStatus(str, Enum):
    QUEUED = "queued"
    CRAWLING = "crawling"
    SCANNING = "scanning"
    ANALYZING = "analyzing"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ScanResponse(BaseModel):
    """API response after initiating a scan."""

    scan_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    status: ScanStatus = ScanStatus.QUEUED
    target_url: str = ""
    message: str = ""


# ── Crawl results ──────────────────────────────────────────────────


class FormField(BaseModel):
    name: str
    field_type: str  # text, password, hidden, email, etc.
    value: str = ""


class FormData(BaseModel):
    """A single HTML form extracted during crawling."""

    url: str
    action: str
    method: str  # GET or POST
    fields: list[FormField] = []
    is_login_form: bool = False
    is_file_upload: bool = False
    has_csrf_token: bool = False


class EndpointInfo(BaseModel):
    """A discovered endpoint with its metadata."""

    url: str
    method: str = "GET"
    status_code: int | None = None
    content_type: str = ""
    params: list[str] = []
    headers: dict[str, str] = {}


class CrawlResult(BaseModel):
    """Complete output of the crawler."""

    target_url: str
    discovered_urls: list[str] = []
    endpoints: list[EndpointInfo] = []
    forms: list[FormData] = []
    emails: list[str] = []
    external_urls: list[str] = []
    errors: list[str] = []
    crawl_duration_seconds: float = 0.0

    # ── SPA / API architecture metadata (set by spa_detector) ──────
    # True when the target serves the same HTML app-shell for unknown paths
    is_spa: bool = False
    # Detected framework: "react" | "vue" | "angular" | "next" | "nuxt" | ""
    spa_framework: str = ""
    # Endpoints confirmed to return unique, non-SPA content (real API routes)
    api_endpoints: list[str] = []
    # MD5 hash of the first 5 KB of the homepage body — used to recognise
    # SPA route responses that are identical to the app shell
    homepage_body_hash: str = ""


# ── Vulnerability finding ─────────────────────────────────────────


class Vulnerability(BaseModel):
    """A single vulnerability finding from any scanner."""

    vuln_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:8])
    name: str
    category: str  # e.g. "XSS", "SQLi", "CSRF"
    severity: str  # info / low / medium / high / critical
    url: str
    method: str = "GET"
    parameter: str = ""
    payload: str = ""
    evidence: str = ""
    description: str = ""
    impact: str = ""
    recommendation: str = ""
    scanner: str = ""  # which module found this
    confidence: str = "medium"  # low / medium / high
    raw_response_snippet: str = ""
    # OWASP + CVSS mapping
    owasp_category: str = ""
    cvss_score: float = 0.0
    cvss_vector: str = ""
    cwe_id: str = ""
    # Additive reporting context. Empty values mean "not recorded" — the
    # report must state this instead of inferring a value.
    validation_status: str = ""  # validated / unvalidated / needs-validation
    first_detected: str = ""
    remediation_status: str = (
        "open"  # open / in-progress / fixed / pending-retest / closed / risk-accepted
    )
    assigned_owner: str = ""
    target_date: str = ""
    ticket_reference: str = ""
    evidence_refs: list[str] = []
    evidence_hashes: list[str] = []


class RetestRecord(BaseModel):
    """Optional documented retest result for a finding."""

    vuln_id: str
    original_evidence_ref: str = ""
    remediation_date: str = ""
    retest_date: str = ""
    result: str = "not-retested"  # pass / fail / partial / not-retested / risk-accepted
    evidence_ref: str = ""
    remaining_risk: str = ""
    closure_status: str = "open"


# ── Chat assistant ────────────────────────────────────────────────


class ChatMessage(BaseModel):
    role: str  # "user" | "assistant"
    content: str


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=4000)
    history: list[ChatMessage] = Field(default_factory=list, max_length=20)
    scan_context: dict | None = None  # serialized scan report for context


class ChatResponse(BaseModel):
    reply: str
    used_ai: bool = False  # True when Claude answered, False when fallback


# ── Final report ──────────────────────────────────────────────────


class SeveritySummary(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


class AIAnalysis(BaseModel):
    """AI pentester analysis of scan results."""

    summary: str = ""
    risk_rating: str = ""
    attacker_narrative: str = ""
    attack_chains: list[str] = []
    missed_attack_surfaces: list[str] = []
    suggested_next_tests: list[str] = []
    payload_ideas: list[str] = []
    prioritized_vulns: list[str] = []
    quick_wins: list[str] = []


class ScanReport(BaseModel):
    """The final consolidated scan report."""

    scan_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    user_id: str = ""  # owner — set at creation time
    target_url: str
    scan_start: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    scan_end: str = ""
    status: ScanStatus = ScanStatus.COMPLETED
    crawl_result: CrawlResult | None = None
    severity_summary: SeveritySummary = Field(default_factory=SeveritySummary)
    vulnerabilities: list[Vulnerability] = []
    ai_analysis: AIAnalysis | None = None
    errors: list[str] = []
    # Additive assessment context used by the reporting engine. These are
    # never populated with invented values by the scanners.
    client_name: str = ""
    application_name: str = ""
    assessment_type: str = "Automated Web Application VAPT"
    assessment_period: str = ""
    prepared_by: str = "Wardyn"
    reviewed_by: str = ""
    approved_by: str = ""
    roles_tested: list[str] = []
    excluded_components: list[str] = []
    testing_environment: str = ""
    retests: list[RetestRecord] = []
