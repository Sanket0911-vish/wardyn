"""
Wardyn - OWASP ZAP Integration

Integrates with OWASP ZAP via its REST API for additional scanning.

Requirements:
- ZAP must be running in daemon mode: zap.sh -daemon -port 8080
- ZAP API key must be configured

If ZAP is not available, the module gracefully skips and logs a warning.
"""

from __future__ import annotations

import asyncio
import time

from loguru import logger

from backend.config import ScanConfig, Severity
from backend.models import Vulnerability

# Map ZAP risk levels to our severity
ZAP_RISK_MAP = {
    "0": Severity.INFO,  # Informational
    "1": Severity.LOW,  # Low
    "2": Severity.MEDIUM,  # Medium
    "3": Severity.HIGH,  # High
}

ZAP_CONFIDENCE_MAP = {
    "0": "low",  # False Positive
    "1": "low",  # Low
    "2": "medium",  # Medium
    "3": "high",  # High
    "4": "high",  # Confirmed
}


class ZAPScanner:
    """OWASP ZAP integration for automated security scanning."""

    def __init__(self, config: ScanConfig) -> None:
        self.config = config
        self.zap = None
        self.available = False

    def _connect(self) -> bool:
        """Try to connect to ZAP. Returns False if ZAP is not running."""
        if not self.config.zap_enabled:
            logger.info("[zap] ZAP scanning is disabled")
            return False

        try:
            from zapv2 import ZAPv2

            self.zap = ZAPv2(
                apikey=self.config.zap_api_key,
                proxies={
                    "http": self.config.zap_proxy_url,
                    "https": self.config.zap_proxy_url,
                },
            )
            # Test connection
            version = self.zap.core.version
            logger.info(f"[zap] Connected to ZAP v{version}")
            self.available = True
            return True
        except Exception as exc:
            logger.warning(
                f"[zap] Cannot connect to ZAP at "
                f"{self.config.zap_proxy_url}: {exc}. "
                f"ZAP scanning will be skipped."
            )
            self.available = False
            return False

    async def scan(self, target_url: str) -> list[Vulnerability]:
        """
        Run ZAP spider + active scan against the target.
        Returns vulnerabilities found by ZAP.
        """
        if not self._connect():
            return []

        findings: list[Vulnerability] = []

        try:
            logger.info(f"[zap] Starting spider on {target_url}")

            # Run spider (runs in ZAP's thread, we poll from here)
            spider_id = self.zap.spider.scan(target_url)
            await self._wait_for_spider(spider_id)

            logger.info("[zap] Spider complete. Starting active scan...")

            # Run active scan
            scan_id = self.zap.ascan.scan(target_url)
            await self._wait_for_active_scan(scan_id)

            logger.info("[zap] Active scan complete. Collecting alerts...")

            # Collect alerts
            alerts = self.zap.core.alerts(baseurl=target_url)
            for alert in alerts:
                severity = ZAP_RISK_MAP.get(str(alert.get("risk", "0")), Severity.INFO)
                confidence = ZAP_CONFIDENCE_MAP.get(
                    str(alert.get("confidence", "1")), "low"
                )

                findings.append(
                    Vulnerability(
                        name=alert.get("name", "Unknown"),
                        category=alert.get("cweid", "ZAP Finding"),
                        severity=severity,
                        url=alert.get("url", target_url),
                        method=alert.get("method", "GET"),
                        parameter=alert.get("param", ""),
                        payload=alert.get("attack", ""),
                        evidence=alert.get("evidence", ""),
                        description=alert.get("description", ""),
                        impact=alert.get("otherinfo", ""),
                        recommendation=alert.get("solution", ""),
                        scanner="owasp-zap",
                        confidence=confidence,
                    )
                )

            logger.info(f"[zap] Found {len(findings)} alerts")

        except Exception as exc:
            logger.error(f"[zap] Scan failed: {exc}")

        return findings

    async def _wait_for_spider(self, spider_id: str, timeout: int = 120) -> None:
        """Wait for ZAP spider to complete."""
        start = time.time()
        while True:
            progress = int(self.zap.spider.status(spider_id))
            if progress >= 100:
                break
            if time.time() - start > timeout:
                logger.warning("[zap] Spider timed out")
                self.zap.spider.stop(spider_id)
                break
            await asyncio.sleep(2)

    async def _wait_for_active_scan(self, scan_id: str, timeout: int = 300) -> None:
        """Wait for ZAP active scan to complete."""
        start = time.time()
        while True:
            progress = int(self.zap.ascan.status(scan_id))
            if progress >= 100:
                break
            if time.time() - start > timeout:
                logger.warning("[zap] Active scan timed out")
                self.zap.ascan.stop(scan_id)
                break
            logger.debug(f"[zap] Active scan progress: {progress}%")
            await asyncio.sleep(5)
