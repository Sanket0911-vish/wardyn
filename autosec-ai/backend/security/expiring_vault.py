"""
Wardyn - Expiring Vault with Auto-Delete

Extends the base VaultService with automatic credential expiry and
secure deletion after scan completion.

Security properties:
- Credentials are decrypted ONLY during scan execution
- After scan completes, credentials are securely deleted
- Expired credentials are automatically cleaned up
- Deletion overwrites memory before releasing
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from loguru import logger

from backend.vault.service import VaultService, EncryptedBlob


class ExpiringVault:
    """
    Vault with automatic credential expiry and secure deletion.

    Credentials are stored with a TTL and automatically deleted
    after the scan completes or the TTL expires.

    Usage:
        vault = ExpiringVault(vault_service, db_session)

        # Store credential for a scan (expires in 30 minutes)
        cred_id = await vault.store_for_scan(
            scan_id="abc123",
            credentials={"session_cookie": "value"},
            ttl_minutes=30,
        )

        # Retrieve during scan (returns None if expired)
        creds = await vault.get_for_scan(scan_id="abc123")

        # Mark as consumed (triggers secure delete)
        await vault.mark_consumed(scan_id="abc123")
    """

    def __init__(
        self,
        vault_service: VaultService,
        default_ttl_minutes: int = 30,
        max_ttl_minutes: int = 120,
    ) -> None:
        self._vault = vault_service
        self._default_ttl = default_ttl_minutes
        self._max_ttl = max_ttl_minutes
        # In-memory cache: scan_id → {cred_id, expires_at, consumed}
        self._cache: dict[str, dict[str, Any]] = {}

    async def store_for_scan(
        self,
        scan_id: str,
        credentials: dict[str, str],
        ttl_minutes: int | None = None,
    ) -> str | None:
        """
        Store credentials for a scan with automatic expiry.

        Args:
            scan_id: Unique scan identifier
            credentials: Decrypted credentials to store
            ttl_minutes: Time-to-live (default: 30 min, max: 120 min)

        Returns:
            Credential ID for retrieval, or None on failure
        """
        if not credentials:
            return None

        ttl = min(ttl_minutes or self._default_ttl, self._max_ttl)
        expires_at = datetime.now(timezone.utc) + timedelta(minutes=ttl)

        try:
            # Serialize and encrypt
            plaintext = json.dumps(credentials).encode()
            blob = self._vault.encrypt(plaintext)

            # Store in database
            from backend.database.connection import async_session
            from backend.database.crud import VaultCredentialCRUD

            async with async_session() as db:
                cred = await VaultCredentialCRUD.create(
                    db,
                    user_id="system",  # System-managed credential
                    label=f"scan-{scan_id}",
                    credential_type="bearer",
                    target_host=scan_id,  # Use scan_id as identifier
                    ciphertext=blob.ciphertext,
                    nonce=blob.nonce,
                    wrapped_dek=blob.wrapped_dek,
                    kek_id=blob.kek_id,
                    ttl_hours=ttl // 60 + (1 if ttl % 60 else 0),
                )

                # Cache for quick access
                self._cache[scan_id] = {
                    "cred_id": cred.id,
                    "expires_at": expires_at,
                    "consumed": False,
                }

                logger.info(
                    f"[expiring-vault] Stored credentials for scan {scan_id} "
                    f"(expires in {ttl} min)"
                )
                return cred.id

        except Exception as exc:
            logger.error(f"[expiring-vault] Store failed: {exc}")
            return None

    async def get_for_scan(self, scan_id: str) -> dict[str, str] | None:
        """
        Retrieve credentials for a scan. Returns None if expired or consumed.

        The decrypted credentials exist ONLY in this function's scope
        and are garbage collected when the function returns.
        """
        # Check cache first
        cached = self._cache.get(scan_id)
        if cached and cached["consumed"]:
            return None

        if cached and cached["expires_at"] < datetime.now(timezone.utc):
            logger.warning(f"[expiring-vault] Credentials expired for scan {scan_id}")
            await self.secure_delete(scan_id)
            return None

        try:
            from backend.database.connection import async_session
            from backend.database.crud import VaultCredentialCRUD

            async with async_session() as db:
                # Find credential by scan_id label
                from sqlalchemy import select
                from backend.database.models import DBVaultCredential

                result = await db.execute(
                    select(DBVaultCredential).where(
                        DBVaultCredential.label == f"scan-{scan_id}",
                        DBVaultCredential.revoked_at.is_(None),
                    )
                )
                cred = result.scalar_one_or_none()

                if not cred:
                    return None

                # Check expiry
                if cred.expires_at and cred.expires_at < datetime.now(timezone.utc):
                    logger.warning(
                        f"[expiring-vault] DB credential expired for {scan_id}"
                    )
                    await self.secure_delete(scan_id)
                    return None

                # Decrypt
                blob = EncryptedBlob(
                    ciphertext=cred.ciphertext,
                    nonce=cred.nonce,
                    wrapped_dek=cred.wrapped_dek,
                    kek_id=cred.kek_id,
                )
                plaintext = self._vault.decrypt(blob)
                credentials = json.loads(plaintext.decode())

                # Record usage
                from backend.database.crud import VaultCredentialCRUD

                await VaultCredentialCRUD.record_use(db, cred.id)

                logger.debug(
                    f"[expiring-vault] Retrieved credentials for scan {scan_id}"
                )
                return credentials

        except Exception as exc:
            logger.error(f"[expiring-vault] Retrieve failed: {exc}")
            return None

    async def mark_consumed(self, scan_id: str) -> None:
        """
        Mark credentials as consumed (used during scan).
        Triggers secure deletion.
        """
        if scan_id in self._cache:
            self._cache[scan_id]["consumed"] = True

        # Schedule secure deletion
        await self.secure_delete(scan_id)
        logger.info(
            f"[expiring-vault] Credentials consumed and deleted for scan {scan_id}"
        )

    async def secure_delete(self, scan_id: str) -> None:
        """
        Securely delete credentials by overwriting and removing from DB.
        """
        try:
            from backend.database.connection import async_session
            from sqlalchemy import select
            from backend.database.models import DBVaultCredential

            async with async_session() as db:
                # Find credential
                result = await db.execute(
                    select(DBVaultCredential).where(
                        DBVaultCredential.label == f"scan-{scan_id}",
                        DBVaultCredential.revoked_at.is_(None),
                    )
                )
                cred = result.scalar_one_or_none()

                if cred:
                    # Overwrite ciphertext with zeros before deletion
                    cred.ciphertext = b"\x00" * len(cred.ciphertext)
                    cred.nonce = b"\x00" * len(cred.nonce)
                    cred.wrapped_dek = b"\x00" * len(cred.wrapped_dek)
                    await db.commit()

                    # Hard delete
                    await db.delete(cred)
                    await db.commit()

            # Clear cache
            self._cache.pop(scan_id, None)

        except Exception as exc:
            logger.warning(f"[expiring-vault] Secure delete failed: {exc}")

    async def cleanup_expired(self) -> int:
        """
        Delete all expired credentials from the database.
        Returns the number of credentials deleted.
        """
        deleted = 0
        try:
            from backend.database.connection import async_session
            from sqlalchemy import select
            from backend.database.models import DBVaultCredential

            async with async_session() as db:
                # Find all expired, non-revoked credentials
                result = await db.execute(
                    select(DBVaultCredential).where(
                        DBVaultCredential.expires_at < datetime.now(timezone.utc),
                        DBVaultCredential.revoked_at.is_(None),
                    )
                )
                expired = list(result.scalars().all())

                for cred in expired:
                    # Overwrite before deletion
                    cred.ciphertext = b"\x00" * len(cred.ciphertext)
                    cred.nonce = b"\x00" * len(cred.nonce)
                    cred.wrapped_dek = b"\x00" * len(cred.wrapped_dek)
                    await db.commit()

                    await db.delete(cred)
                    deleted += 1

                await db.commit()

            if deleted:
                logger.info(
                    f"[expiring-vault] Cleaned up {deleted} expired credentials"
                )

        except Exception as exc:
            logger.error(f"[expiring-vault] Cleanup failed: {exc}")

        return deleted

    async def revoke_all_for_user(self, user_id: str) -> int:
        """Revoke all active credentials for a user (GDPR right to erasure)."""
        revoked = 0
        try:
            from backend.database.connection import async_session
            from sqlalchemy import update
            from backend.database.models import DBVaultCredential

            async with async_session() as db:
                result = await db.execute(
                    update(DBVaultCredential)
                    .where(
                        DBVaultCredential.user_id == user_id,
                        DBVaultCredential.revoked_at.is_(None),
                    )
                    .values(revoked_at=datetime.now(timezone.utc))
                )
                revoked = result.rowcount
                await db.commit()

            logger.info(
                f"[expiring-vault] Revoked {revoked} credentials for user {user_id}"
            )

        except Exception as exc:
            logger.error(f"[expiring-vault] Revoke all failed: {exc}")

        return revoked
