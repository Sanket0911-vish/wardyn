"""
Wardyn - Background Cleanup Worker

Periodically cleans up:
- Expired vault credentials
- Old scan data beyond retention period
- Orphaned temp files

Runs as an async background task inside the FastAPI application.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

from loguru import logger


class CleanupWorker:
    """
    Background worker that cleans up expired data.

    Usage:
        worker = CleanupWorker()
        # Start in FastAPI startup
        asyncio.create_task(worker.start())
        # Stop in FastAPI shutdown
        await worker.stop()
    """

    def __init__(
        self,
        credential_cleanup_interval: int = 300,   # 5 minutes
        data_retention_days: int = 90,              # 90 days
        scan_cleanup_interval: int = 3600,          # 1 hour
    ) -> None:
        self._credential_interval = credential_cleanup_interval
        self._data_retention_days = data_retention_days
        self._scan_cleanup_interval = scan_cleanup_interval
        self._running = False
        self._tasks: list[asyncio.Task] = []

    async def start(self) -> None:
        """Start the cleanup worker background tasks."""
        if self._running:
            return

        self._running = True
        logger.info("[cleanup] Starting cleanup worker")

        # Credential cleanup task
        self._tasks.append(
            asyncio.create_task(self._credential_cleanup_loop())
        )

        # Old data cleanup task
        self._tasks.append(
            asyncio.create_task(self._data_cleanup_loop())
        )

    async def stop(self) -> None:
        """Stop all cleanup tasks gracefully."""
        self._running = False
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        logger.info("[cleanup] Cleanup worker stopped")

    async def _credential_cleanup_loop(self) -> None:
        """Periodically clean up expired credentials."""
        while self._running:
            try:
                await asyncio.sleep(self._credential_interval)
                await self._cleanup_expired_credentials()
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.error(f"[cleanup] Credential cleanup error: {exc}")
                await asyncio.sleep(60)  # Wait a bit before retrying

    async def _data_cleanup_loop(self) -> None:
        """Periodically clean up old scan data."""
        while self._running:
            try:
                await asyncio.sleep(self._scan_cleanup_interval)
                await self._cleanup_old_scans()
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.error(f"[cleanup] Data cleanup error: {exc}")
                await asyncio.sleep(60)

    async def _cleanup_expired_credentials(self) -> None:
        """Delete all expired vault credentials."""
        try:
            from backend.security.expiring_vault import ExpiringVault
            from backend.vault import VaultService
            from backend.vault.backends import build_backend_from_env

            vault_service = VaultService(build_backend_from_env())
            expiring = ExpiringVault(vault_service)
            deleted = await expiring.cleanup_expired()

            if deleted:
                logger.info(f"[cleanup] Removed {deleted} expired credentials")

        except Exception as exc:
            logger.error(f"[cleanup] Credential cleanup failed: {exc}")

    async def _cleanup_old_scans(self) -> None:
        """
        Delete scan data older than retention period.
        This includes:
        - Scan results (vulnerabilities)
        - Scan metadata
        - Associated vault credentials
        """
        try:
            from backend.database.connection import async_session
            from sqlalchemy import select, delete
            from backend.database.models import DBScan, DBScanResult, DBVaultCredential

            cutoff = datetime.now(timezone.utc) - timedelta(days=self._data_retention_days)

            async with async_session() as db:
                # Find old scans
                result = await db.execute(
                    select(DBScan.id).where(DBScan.created_at < cutoff)
                )
                old_scan_ids = [row[0] for row in result.all()]

                if not old_scan_ids:
                    return

                # Delete scan results first (foreign key)
                await db.execute(
                    delete(DBScanResult).where(
                        DBScanResult.scan_id.in_(old_scan_ids)
                    )
                )

                # Delete vault credentials for old scans
                await db.execute(
                    delete(DBVaultCredential).where(
                        DBVaultCredential.label.like("scan-%"),
                        DBVaultCredential.created_at < cutoff,
                    )
                )

                # Delete scan metadata
                await db.execute(
                    delete(DBScan).where(DBScan.id.in_(old_scan_ids))
                )

                await db.commit()
                logger.info(
                    f"[cleanup] Removed {len(old_scan_ids)} scans "
                    f"older than {self._data_retention_days} days"
                )

        except Exception as exc:
            logger.error(f"[cleanup] Old scan cleanup failed: {exc}")

    async def run_once(self) -> dict[str, int]:
        """
        Run all cleanup tasks once (for manual/admin triggers).
        Returns counts of items cleaned up.
        """
        results = {
            "credentials_deleted": 0,
            "scans_deleted": 0,
        }

        try:
            from backend.security.expiring_vault import ExpiringVault
            from backend.vault import VaultService
            from backend.vault.backends import build_backend_from_env

            vault_service = VaultService(build_backend_from_env())
            expiring = ExpiringVault(vault_service)
            results["credentials_deleted"] = await expiring.cleanup_expired()
        except Exception as exc:
            logger.error(f"[cleanup] Manual credential cleanup failed: {exc}")

        try:
            from backend.database.connection import async_session
            from sqlalchemy import select, delete
            from backend.database.models import DBScan, DBScanResult, DBVaultCredential

            cutoff = datetime.now(timezone.utc) - timedelta(days=self._data_retention_days)

            async with async_session() as db:
                result = await db.execute(
                    select(DBScan.id).where(DBScan.created_at < cutoff)
                )
                old_ids = [row[0] for row in result.all()]

                if old_ids:
                    await db.execute(
                        delete(DBScanResult).where(DBScanResult.scan_id.in_(old_ids))
                    )
                    await db.execute(
                        delete(DBVaultCredential).where(
                            DBVaultCredential.label.like("scan-%"),
                            DBVaultCredential.created_at < cutoff,
                        )
                    )
                    await db.execute(
                        delete(DBScan).where(DBScan.id.in_(old_ids))
                    )
                    await db.commit()
                    results["scans_deleted"] = len(old_ids)

        except Exception as exc:
            logger.error(f"[cleanup] Manual scan cleanup failed: {exc}")

        logger.info(f"[cleanup] Manual cleanup complete: {results}")
        return results
