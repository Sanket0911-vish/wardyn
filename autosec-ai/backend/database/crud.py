"""
Wardyn - Database CRUD Operations

All database operations with:
- Row-level access control (users see only their scans)
- Parameterized queries via ORM (no SQL injection)
- Sensitive data masking in logs
- Error handling with safe messages

Usage:
    async with async_session() as db:
        user = await UserCRUD.get_by_email(db, "test@x.com")
        scans = await ScanCRUD.list_for_user(db, user.id)
"""

from __future__ import annotations

import hashlib
import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from loguru import logger
from sqlalchemy import select, update, func
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.models import (
    DBUser,
    DBScan,
    DBScanResult,
    DBAuditLog,
    DBVaultCredential,
)


# ── User CRUD ──────────────────────────────────────────────────────


class UserCRUD:

    @staticmethod
    async def get_by_email(db: AsyncSession, email: str) -> DBUser | None:
        result = await db.execute(select(DBUser).where(DBUser.email == email.lower()))
        return result.scalar_one_or_none()

    @staticmethod
    async def get_by_id(db: AsyncSession, user_id: str) -> DBUser | None:
        result = await db.execute(select(DBUser).where(DBUser.id == user_id))
        return result.scalar_one_or_none()

    @staticmethod
    async def get_by_provider(
        db: AsyncSession, provider: str, provider_id: str
    ) -> DBUser | None:
        result = await db.execute(
            select(DBUser).where(
                DBUser.provider == provider, DBUser.provider_id == provider_id
            )
        )
        return result.scalar_one_or_none()

    @staticmethod
    async def create(
        db: AsyncSession,
        email: str,
        name: str = "",
        password_hash: str = "",
        provider: str = "local",
        provider_id: str = "",
        role: str = "user",
    ) -> DBUser:
        user = DBUser(
            email=email.lower().strip(),
            name=name or email.split("@")[0],
            password_hash=password_hash,
            provider=provider,
            provider_id=provider_id,
            role=role,
        )
        db.add(user)
        await db.commit()
        await db.refresh(user)
        logger.info(f"[db] User created: {email} via {provider}")
        return user

    @staticmethod
    async def upsert_oauth(
        db: AsyncSession,
        email: str,
        name: str,
        provider: str,
        provider_id: str,
    ) -> tuple["DBUser", bool]:
        """
        Create or update an OAuth/Firebase user.

        Returns (user, is_new_user) — callers use is_new_user to send
        welcome emails only on first login.
        """
        # Check by provider ID first (fastest path — exact match)
        user = await UserCRUD.get_by_provider(db, provider, provider_id)
        if user:
            user.last_login = datetime.now(timezone.utc)
            await db.commit()
            return user, False

        # Check by email — link a new provider to an existing account
        user = await UserCRUD.get_by_email(db, email)
        if user:
            user.provider = provider
            user.provider_id = provider_id
            user.last_login = datetime.now(timezone.utc)
            await db.commit()
            return user, False

        # Brand new user
        new_user = await UserCRUD.create(
            db, email, name, provider=provider, provider_id=provider_id
        )
        return new_user, True

    @staticmethod
    async def update_login(db: AsyncSession, user_id: str) -> None:
        await db.execute(
            update(DBUser)
            .where(DBUser.id == user_id)
            .values(last_login=datetime.now(timezone.utc))
        )
        await db.commit()

    # ── Password Reset (DB-persisted, survives restarts) ──────────

    @staticmethod
    async def create_reset_token(
        db: AsyncSession, email: str, ttl_minutes: int = 30
    ) -> str | None:
        """
        Generate a secure reset token, store its hash in DB, return raw token.
        Returns None if no user with that email exists.
        """
        user = await UserCRUD.get_by_email(db, email)
        if not user:
            return None

        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        expires_at = datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes)

        await db.execute(
            update(DBUser)
            .where(DBUser.id == user.id)
            .values(
                reset_token_hash=token_hash,
                reset_token_expires=expires_at,
            )
        )
        await db.commit()
        return token

    @staticmethod
    async def verify_reset_token(db: AsyncSession, token: str) -> DBUser | None:
        """
        Verify a reset token. Returns the user if valid, None otherwise.
        Does NOT consume the token — call consume_reset_token after password update.
        """
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        result = await db.execute(
            select(DBUser).where(DBUser.reset_token_hash == token_hash)
        )
        user = result.scalar_one_or_none()
        if not user:
            return None
        if not user.reset_token_expires:
            return None
        if user.reset_token_expires < datetime.now(timezone.utc):
            return None
        return user

    @staticmethod
    async def consume_reset_token(
        db: AsyncSession, token: str, new_password_hash: str
    ) -> bool:
        """
        Verify token, update password, and invalidate the token in one step.
        Returns True on success, False if token is invalid/expired.
        """
        user = await UserCRUD.verify_reset_token(db, token)
        if not user:
            return False

        await db.execute(
            update(DBUser)
            .where(DBUser.id == user.id)
            .values(
                password_hash=new_password_hash,
                reset_token_hash=None,
                reset_token_expires=None,
                last_login=datetime.now(timezone.utc),
            )
        )
        await db.commit()
        return True

    @staticmethod
    async def list_all(db: AsyncSession) -> list[DBUser]:
        result = await db.execute(select(DBUser).order_by(DBUser.created_at.desc()))
        return list(result.scalars().all())


# ── Scan CRUD ──────────────────────────────────────────────────────


class ScanCRUD:

    @staticmethod
    async def create(
        db: AsyncSession,
        user_id: str,
        target_url: str,
        scan_policy: str = "standard",
        scan_id: str | None = None,
    ) -> DBScan:
        scan = DBScan(
            id=scan_id,
            user_id=user_id,
            target_url=target_url,
            scan_policy=scan_policy,
            status="queued",
            progress=0,
        )
        db.add(scan)
        await db.commit()
        await db.refresh(scan)
        logger.info(f"[db] Scan created: {scan.id} for {target_url}")
        return scan

    @staticmethod
    async def get(db: AsyncSession, scan_id: str) -> DBScan | None:
        result = await db.execute(select(DBScan).where(DBScan.id == scan_id))
        return result.scalar_one_or_none()

    @staticmethod
    async def get_for_user(
        db: AsyncSession, scan_id: str, user_id: str
    ) -> DBScan | None:
        """Row-level access: only return scan if it belongs to this user."""
        result = await db.execute(
            select(DBScan).where(DBScan.id == scan_id, DBScan.user_id == user_id)
        )
        return result.scalar_one_or_none()

    @staticmethod
    async def update_status(
        db: AsyncSession,
        scan_id: str,
        status: str,
        progress: int = 0,
    ) -> None:
        values = {
            "status": status,
            "progress": progress,
            "updated_at": datetime.now(timezone.utc),
        }
        if status == "completed":
            values["completed_at"] = datetime.now(timezone.utc)
            values["progress"] = 100
        await db.execute(update(DBScan).where(DBScan.id == scan_id).values(**values))
        await db.commit()

    @staticmethod
    async def update_results(
        db: AsyncSession,
        scan_id: str,
        vulnerability_count: int,
        severity_critical: int,
        severity_high: int,
        severity_medium: int,
        severity_low: int,
        severity_info: int,
        ai_risk_rating: str = "",
        ai_summary: str = "",
        errors: list[str] | None = None,
    ) -> None:
        values = {
            "vulnerability_count": vulnerability_count,
            "severity_critical": severity_critical,
            "severity_high": severity_high,
            "severity_medium": severity_medium,
            "severity_low": severity_low,
            "severity_info": severity_info,
            "ai_risk_rating": ai_risk_rating,
            "ai_summary": ai_summary[:2000] if ai_summary else "",
            "errors": json.dumps(errors or []),
            "updated_at": datetime.now(timezone.utc),
        }
        await db.execute(update(DBScan).where(DBScan.id == scan_id).values(**values))
        await db.commit()

    @staticmethod
    async def list_for_user(
        db: AsyncSession,
        user_id: str,
        limit: int = 50,
    ) -> list[DBScan]:
        """Row-level access: return only this user's scans."""
        result = await db.execute(
            select(DBScan)
            .where(DBScan.user_id == user_id)
            .order_by(DBScan.created_at.desc())
            .limit(limit)
        )
        return list(result.scalars().all())

    @staticmethod
    async def get_active_for_user(db: AsyncSession, user_id: str) -> DBScan | None:
        """Return the most recent running scan for this user."""
        result = await db.execute(
            select(DBScan)
            .where(
                DBScan.user_id == user_id,
                DBScan.status.in_(["queued", "crawling", "scanning", "analyzing"]),
            )
            .order_by(DBScan.created_at.desc())
            .limit(1)
        )
        return result.scalar_one_or_none()


# ── ScanResult CRUD ────────────────────────────────────────────────


class ResultCRUD:

    @staticmethod
    async def bulk_create(
        db: AsyncSession,
        scan_id: str,
        vulnerabilities: list[dict],
    ) -> int:
        """Insert all vulnerability findings for a scan."""
        results = []
        for v in vulnerabilities:
            results.append(
                DBScanResult(
                    scan_id=scan_id,
                    name=v.get("name", ""),
                    category=v.get("category", ""),
                    severity=v.get("severity", "info"),
                    confidence=v.get("confidence", "medium"),
                    cvss_score=v.get("cvss_score", 0.0),
                    cvss_vector=v.get("cvss_vector", ""),
                    owasp_category=v.get("owasp_category", ""),
                    cwe_id=v.get("cwe_id", ""),
                    url=v.get("url", ""),
                    method=v.get("method", "GET"),
                    parameter=v.get("parameter", ""),
                    payload=v.get("payload", "")[:5000],
                    evidence=v.get("evidence", "")[:5000],
                    description=v.get("description", "")[:5000],
                    impact=v.get("impact", "")[:2000],
                    recommendation=v.get("recommendation", "")[:2000],
                    scanner=v.get("scanner", ""),
                    vuln_id=v.get("vuln_id") or uuid.uuid4().hex[:8],
                    raw_response_snippet=v.get("raw_response_snippet", "")[:5000],
                    validation_status=v.get("validation_status", "")[:40],
                    first_detected=v.get("first_detected", "")[:40],
                    remediation_status=v.get("remediation_status", "open")[:40],
                    assigned_owner=v.get("assigned_owner", "")[:255],
                    target_date=v.get("target_date", "")[:40],
                    ticket_reference=v.get("ticket_reference", "")[:255],
                    evidence_refs=json.dumps(v.get("evidence_refs", [])),
                    evidence_hashes=json.dumps(v.get("evidence_hashes", [])),
                )
            )
        db.add_all(results)
        await db.commit()
        logger.info(f"[db] {len(results)} results saved for scan {scan_id}")
        return len(results)

    @staticmethod
    async def get_for_scan(db: AsyncSession, scan_id: str) -> list[DBScanResult]:
        result = await db.execute(
            select(DBScanResult)
            .where(DBScanResult.scan_id == scan_id)
            .order_by(
                # Critical first
                func.case(
                    (DBScanResult.severity == "critical", 0),
                    (DBScanResult.severity == "high", 1),
                    (DBScanResult.severity == "medium", 2),
                    (DBScanResult.severity == "low", 3),
                    else_=4,
                )
            )
        )
        return list(result.scalars().all())

    @staticmethod
    async def count_by_severity(db: AsyncSession, scan_id: str) -> dict:
        result = await db.execute(
            select(DBScanResult.severity, func.count())
            .where(DBScanResult.scan_id == scan_id)
            .group_by(DBScanResult.severity)
        )
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for severity, count in result.all():
            counts[severity] = count
        return counts


# ── Audit Log CRUD ─────────────────────────────────────────────────


class AuditCRUD:
    """Audit log — tracks security-relevant events."""

    @staticmethod
    async def log(
        db: AsyncSession,
        event_type: str,
        user_id: str | None = None,
        user_email: str = "",
        event_detail: str = "",
        ip_address: str = "",
        user_agent: str = "",
        severity: str = "info",
    ) -> DBAuditLog:
        """Create an audit log entry."""
        entry = DBAuditLog(
            user_id=user_id,
            user_email=user_email,
            event_type=event_type,
            event_detail=event_detail[:2000],
            ip_address=ip_address,
            user_agent=user_agent[:500],
            severity=severity,
        )
        db.add(entry)
        try:
            await db.commit()
        except Exception as exc:
            # BaseHTTPMiddleware may attach the session to a different event
            # loop — roll back gracefully so the request is never blocked.
            if "different loop" in str(exc):
                logger.debug(f"[audit] Event-loop mismatch (non-fatal): {event_type}")
            else:
                logger.error(f"[audit] Failed to write log: {exc}")
            try:
                await db.rollback()
            except Exception:
                pass
        return entry

    @staticmethod
    async def list_recent(
        db: AsyncSession,
        limit: int = 100,
        user_id: str | None = None,
        event_type: str | None = None,
    ) -> list[DBAuditLog]:
        """List recent audit entries (admin view)."""
        query = select(DBAuditLog)
        if user_id:
            query = query.where(DBAuditLog.user_id == user_id)
        if event_type:
            query = query.where(DBAuditLog.event_type == event_type)
        query = query.order_by(DBAuditLog.created_at.desc()).limit(limit)
        result = await db.execute(query)
        return list(result.scalars().all())


# ── Plan + Consent extensions to UserCRUD ──────────────────────────


async def update_user_plan(db: AsyncSession, user_id: str, plan: str) -> None:
    """Change a user's subscription plan (admin or billing webhook)."""
    await db.execute(update(DBUser).where(DBUser.id == user_id).values(plan=plan))
    await db.commit()


async def accept_tos(db: AsyncSession, user_id: str, tos_version: str) -> None:
    """Record ToS acceptance for a user."""
    from datetime import datetime, timezone

    await db.execute(
        update(DBUser)
        .where(DBUser.id == user_id)
        .values(
            tos_accepted=True,
            tos_accepted_at=datetime.now(timezone.utc),
            tos_version=tos_version,
        )
    )
    await db.commit()


async def increment_scan_counter(db: AsyncSession, user_id: str) -> None:
    """Increment monthly scan counter. Resets if new month."""
    from backend.utils.plans import should_reset_monthly_counter

    user = await UserCRUD.get_by_id(db, user_id)
    if not user:
        return
    if should_reset_monthly_counter(user.month_reset_at):
        await db.execute(
            update(DBUser)
            .where(DBUser.id == user_id)
            .values(
                scans_this_month=1,
                month_reset_at=datetime.now(timezone.utc),
            )
        )
    else:
        await db.execute(
            update(DBUser)
            .where(DBUser.id == user_id)
            .values(
                scans_this_month=DBUser.scans_this_month + 1,
            )
        )
    await db.commit()


# Attach extension functions to UserCRUD namespace
UserCRUD.update_plan = staticmethod(update_user_plan)
UserCRUD.accept_tos = staticmethod(accept_tos)
UserCRUD.increment_scan_counter = staticmethod(increment_scan_counter)


# ── Vault Credential CRUD ──────────────────────────────────────────


class VaultCredentialCRUD:
    """Persistence for envelope-encrypted scan credentials."""

    @staticmethod
    async def create(
        db: AsyncSession,
        *,
        user_id: str,
        label: str,
        credential_type: str,
        target_host: str,
        ciphertext: bytes,
        nonce: bytes,
        wrapped_dek: bytes,
        kek_id: str,
        ttl_hours: int,
        header_name: str = "",
        algo: str = "AES-256-GCM",
    ) -> DBVaultCredential:
        if credential_type not in ("cookie", "bearer", "header"):
            raise ValueError(f"unsupported credential_type: {credential_type}")
        if ttl_hours < 1 or ttl_hours > 24 * 30:
            raise ValueError("ttl_hours must be between 1 and 720")
        cred = DBVaultCredential(
            user_id=user_id,
            label=label[:120],
            credential_type=credential_type,
            header_name=header_name[:120],
            target_host=target_host.lower()[:255],
            ciphertext=ciphertext,
            nonce=nonce,
            wrapped_dek=wrapped_dek,
            kek_id=kek_id,
            algo=algo,
            expires_at=datetime.now(timezone.utc) + timedelta(hours=ttl_hours),
        )
        db.add(cred)
        await db.commit()
        await db.refresh(cred)
        return cred

    @staticmethod
    async def get_for_user(
        db: AsyncSession, user_id: str, credential_id: str
    ) -> DBVaultCredential | None:
        """Fetch a credential row only if it belongs to the requesting user."""
        result = await db.execute(
            select(DBVaultCredential).where(
                DBVaultCredential.id == credential_id,
                DBVaultCredential.user_id == user_id,
                DBVaultCredential.revoked_at.is_(None),
            )
        )
        return result.scalar_one_or_none()

    @staticmethod
    async def list_for_user(db: AsyncSession, user_id: str) -> list[DBVaultCredential]:
        result = await db.execute(
            select(DBVaultCredential)
            .where(
                DBVaultCredential.user_id == user_id,
                DBVaultCredential.revoked_at.is_(None),
            )
            .order_by(DBVaultCredential.created_at.desc())
        )
        return list(result.scalars().all())

    @staticmethod
    async def revoke(db: AsyncSession, user_id: str, credential_id: str) -> bool:
        """Soft-delete: mark revoked. Hard-delete via a periodic sweeper."""
        result = await db.execute(
            update(DBVaultCredential)
            .where(
                DBVaultCredential.id == credential_id,
                DBVaultCredential.user_id == user_id,
                DBVaultCredential.revoked_at.is_(None),
            )
            .values(revoked_at=datetime.now(timezone.utc))
        )
        await db.commit()
        return result.rowcount > 0

    @staticmethod
    async def record_use(db: AsyncSession, credential_id: str) -> None:
        """Bump the use counter and last_used_at — call from scan worker."""
        await db.execute(
            update(DBVaultCredential)
            .where(DBVaultCredential.id == credential_id)
            .values(
                last_used_at=datetime.now(timezone.utc),
                use_count=DBVaultCredential.use_count + 1,
            )
        )
        await db.commit()
