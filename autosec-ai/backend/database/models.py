"""
Wardyn - Database Models (SQLAlchemy ORM)

Tables:
1. users       — SSO + local users
2. scans       — scan metadata + progress
3. scan_results — individual vulnerability findings

Security:
- UUIDs as primary keys (not sequential integers)
- No password storage for SSO users
- Sensitive fields never returned in queries by default
- Indexed columns for fast lookups
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    String,
    Integer,
    Float,
    Boolean,
    DateTime,
    Text,
    ForeignKey,
    Index,
    LargeBinary,
)
from sqlalchemy.orm import DeclarativeBase, relationship


def _uuid() -> str:
    return uuid.uuid4().hex[:16]


# All primary-key and user_id columns used to be VARCHAR(16), but Firebase
# UIDs are up to 28 characters.  VARCHAR(255) gives headroom for any
# external identity provider while staying index-efficient.
_ID_LEN = 255


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class DBUser(Base):
    """User account — SSO or local."""

    __tablename__ = "users"

    id = Column(String(_ID_LEN), primary_key=True, default=_uuid)
    email = Column(String(255), unique=True, nullable=False, index=True)
    name = Column(String(255), default="")
    role = Column(String(20), default="user")  # admin / user
    password_hash = Column(String(255), default="")  # empty for SSO users
    provider = Column(String(20), default="local")  # local / google / microsoft
    provider_id = Column(String(255), default="")
    is_active = Column(Boolean, default=True)
    # Plan tier
    plan = Column(String(20), default="free")  # free / pro / enterprise
    scans_this_month = Column(Integer, default=0)
    month_reset_at = Column(DateTime(timezone=True), default=_utcnow)
    # Legal / consent
    tos_accepted = Column(Boolean, default=False)
    tos_accepted_at = Column(DateTime(timezone=True), nullable=True)
    tos_version = Column(String(20), default="")
    created_at = Column(DateTime(timezone=True), default=_utcnow)
    last_login = Column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)
    # Password reset — persisted so tokens survive server restarts
    reset_token_hash = Column(String(64), nullable=True, index=True)
    reset_token_expires = Column(DateTime(timezone=True), nullable=True)

    # Relationships
    scans = relationship("DBScan", back_populates="user", cascade="all, delete-orphan")

    __table_args__ = (Index("idx_users_provider", "provider", "provider_id"),)


class DBScan(Base):
    """Scan job — metadata, status, progress."""

    __tablename__ = "scans"

    id = Column(String(_ID_LEN), primary_key=True, default=_uuid)
    user_id = Column(
        String(_ID_LEN),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    target_url = Column(String(2048), nullable=False)
    status = Column(
        String(20), default="queued"
    )  # queued/crawling/scanning/analyzing/completed/failed
    progress = Column(Integer, default=0)  # 0-100
    scan_policy = Column(String(20), default="standard")
    # Authorization consent
    authorization_confirmed = Column(Boolean, default=False)
    authorized_by_ip = Column(String(45), default="")
    authorized_at = Column(DateTime(timezone=True), nullable=True)
    vulnerability_count = Column(Integer, default=0)
    severity_critical = Column(Integer, default=0)
    severity_high = Column(Integer, default=0)
    severity_medium = Column(Integer, default=0)
    severity_low = Column(Integer, default=0)
    severity_info = Column(Integer, default=0)
    ai_risk_rating = Column(String(20), default="")
    ai_summary = Column(Text, default="")
    errors = Column(Text, default="")  # JSON string
    created_at = Column(DateTime(timezone=True), default=_utcnow)
    updated_at = Column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    # Relationships
    user = relationship("DBUser", back_populates="scans")
    results = relationship(
        "DBScanResult", back_populates="scan", cascade="all, delete-orphan"
    )

    __table_args__ = (Index("idx_scans_user_status", "user_id", "status"),)


class DBScanResult(Base):
    """Individual vulnerability finding."""

    __tablename__ = "scan_results"

    id = Column(String(_ID_LEN), primary_key=True, default=_uuid)
    scan_id = Column(
        String(_ID_LEN),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name = Column(String(500), nullable=False)
    category = Column(String(100), default="")
    severity = Column(String(20), default="info")  # critical/high/medium/low/info
    confidence = Column(String(20), default="medium")
    cvss_score = Column(Float, default=0.0)
    cvss_vector = Column(String(100), default="")
    owasp_category = Column(String(200), default="")
    cwe_id = Column(String(20), default="")
    url = Column(String(2048), default="")
    method = Column(String(10), default="GET")
    parameter = Column(String(255), default="")
    payload = Column(Text, default="")
    evidence = Column(Text, default="")
    description = Column(Text, default="")
    impact = Column(Text, default="")
    recommendation = Column(Text, default="")
    scanner = Column(String(50), default="")
    vuln_id = Column(String(_ID_LEN), default=_uuid, index=True)
    raw_response_snippet = Column(Text, default="")
    validation_status = Column(String(40), default="")
    first_detected = Column(String(40), default="")
    remediation_status = Column(String(40), default="open")
    assigned_owner = Column(String(255), default="")
    target_date = Column(String(40), default="")
    ticket_reference = Column(String(255), default="")
    evidence_refs = Column(Text, default="[]")
    evidence_hashes = Column(Text, default="[]")
    created_at = Column(DateTime(timezone=True), default=_utcnow)

    # Relationships
    scan = relationship("DBScan", back_populates="results")

    __table_args__ = (Index("idx_results_severity", "scan_id", "severity"),)


class DBAuditLog(Base):
    """Audit trail — every security-relevant action."""

    __tablename__ = "audit_log"

    id = Column(String(_ID_LEN), primary_key=True, default=_uuid)
    user_id = Column(String(_ID_LEN), nullable=True, index=True)
    user_email = Column(String(255), default="")
    event_type = Column(String(50), nullable=False, index=True)
    # Events: login_success, login_failure, logout, scan_start, scan_complete,
    # scan_fail, tos_accept, plan_limit_hit, auth_bypass_attempt, admin_action
    event_detail = Column(Text, default="")
    ip_address = Column(String(45), default="")
    user_agent = Column(String(500), default="")
    severity = Column(String(20), default="info")  # info / warning / critical
    created_at = Column(DateTime(timezone=True), default=_utcnow, index=True)

    __table_args__ = (
        Index("idx_audit_user_event", "user_id", "event_type"),
        Index("idx_audit_created", "created_at"),
    )


class DBVaultCredential(Base):
    """
    Envelope-encrypted credential for authenticated scans.

    Holds session cookies / bearer tokens / custom auth headers — NEVER raw
    username+password in this phase. Stored ciphertext is useless without an
    active call to the KEK backend (local file in dev, KMS in prod).
    """

    __tablename__ = "vault_credentials"

    id = Column(String(_ID_LEN), primary_key=True, default=_uuid)
    user_id = Column(
        String(_ID_LEN),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    label = Column(
        String(120), default=""
    )  # human-readable, e.g. "qa-tester @ staging"
    # cookie | bearer | header
    credential_type = Column(String(20), nullable=False)
    # If type=header, the header name (e.g. "X-Api-Key"). Empty for cookie/bearer.
    header_name = Column(String(120), default="")
    # Scope: which target host this credential applies to (eTLD+1 or exact host)
    target_host = Column(String(255), nullable=False, index=True)
    # Envelope ciphertext (AES-256-GCM)
    ciphertext = Column(LargeBinary, nullable=False)
    nonce = Column(LargeBinary, nullable=False)
    wrapped_dek = Column(LargeBinary, nullable=False)
    kek_id = Column(String(255), nullable=False)  # which KEK encrypted the DEK
    algo = Column(String(40), default="AES-256-GCM")
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)
    last_used_at = Column(DateTime(timezone=True), nullable=True)
    use_count = Column(Integer, default=0, nullable=False)
    revoked_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("idx_vault_user_host", "user_id", "target_host"),
        Index("idx_vault_expires", "expires_at"),
    )
