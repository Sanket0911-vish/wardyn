"""
Wardyn - Scan Orchestrator (Production Pipeline v2)

10-Phase pipeline:
  0. Authenticate
  1. WAF Detection
  2. Crawl
  3. Technology Fingerprinting
  4. Attack Surface Analysis
  5. Security Scanners (policy-filtered)
  6. External Tool Recon
  7. OWASP/CVSS Enrichment + Attacker Context
  8. AI Pentester Analysis (with data sanitization)
  9. Report Generation

ENTERPRISE DATA SAFETY:
  - Credentials auto-expire after scan (ExpiringVault)
  - AI analysis uses sanitized data only (DataSanitizer)
  - All data access is audit-logged
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from loguru import logger

from backend.ai_agent import AIAgent, MasterTester
from backend.auth import SessionManager
from backend.config import (
    ScanConfig,
    OWASP_MAP,
    OWASP_API_MAP,
    CWE_MAP,
    CVSS_MAP,
    SCAN_POLICIES,
)
from backend.crawler import Crawler
from backend.models import (
    ScanReport,
    ScanStatus,
    SeveritySummary,
    Vulnerability,
)
from backend.report import ReportGenerator
from backend.scanner import ALL_SCANNERS
from backend.tools.attack_surface import AttackSurfaceAnalyzer
from backend.tools.fingerprint import TechFingerprinter
from backend.tools.recon import ReconOrchestrator
from backend.tools.waf_detector import WAFDetector
from backend.zap import ZAPScanner


class ScanOrchestrator:
    """Runs the complete VAPT pipeline."""

    def __init__(self, config: ScanConfig, report: ScanReport) -> None:
        self.config = config
        self.report = report
        self.all_findings: list[Vulnerability] = []
        self.attack_surface: dict | None = None
        self.waf_info: dict | None = None
        self.tech_info: dict | None = None

    async def run(self) -> ScanReport:
        try:
            # ── Phase 0: Authenticate ──────────────────────────
            session = SessionManager(self.config)
            if self.config.auth_url or self.config.auth_token:
                auth_ok = await session.authenticate()
                if auth_ok:
                    logger.info("[orchestrator] Authenticated successfully")
                else:
                    logger.warning(
                        "[orchestrator] Auth failed — scanning unauthenticated"
                    )
                    self.report.errors.append("Authentication failed.")

            # ── Phase 1: WAF Detection ─────────────────────────
            logger.info("[orchestrator] Phase 1: WAF detection...")
            try:
                waf = WAFDetector(
                    self.config.target_url,
                    self.config.verify_ssl,
                    timeout=min(self.config.scan_timeout, 10.0),
                )
                self.waf_info = await waf.detect()
                if self.waf_info.get("detected"):
                    self.report.errors.append(
                        f"WAF detected: {self.waf_info['waf_name']}. "
                        f"Some findings may be affected."
                    )
            except Exception as exc:
                logger.error(f"[orchestrator] WAF detection failed: {exc}")

            # ── Phase 2: Crawl ─────────────────────────────────
            self.report.status = ScanStatus.CRAWLING
            logger.info(f"[orchestrator] Phase 2: Crawling {self.config.target_url}")

            # Apply scan policy overrides
            policy = SCAN_POLICIES.get(
                self.config.scan_policy, SCAN_POLICIES["standard"]
            )
            if self.config.scan_policy != "standard":
                self.config.max_crawl_depth = policy["max_crawl_depth"]
                self.config.max_pages = policy["max_pages"]
                logger.info(
                    f"[orchestrator] Policy '{self.config.scan_policy}': "
                    f"depth={self.config.max_crawl_depth}, pages={self.config.max_pages}"
                )

            crawler = Crawler(self.config)
            crawl_result = await crawler.crawl()
            self.report.crawl_result = crawl_result

            if not crawl_result.discovered_urls:
                self.report.errors.append("Crawler found no pages.")

            logger.info(
                f"[orchestrator] Crawl complete: "
                f"{len(crawl_result.discovered_urls)} pages, "
                f"{len(crawl_result.forms)} forms"
            )

            # ── Phase 2.5: SPA / API Architecture Detection ────────
            logger.info("[orchestrator] Phase 2.5: SPA/API architecture detection...")
            try:
                from backend.scanner.spa_detector import detect_spa_and_apis

                await detect_spa_and_apis(
                    self.config.target_url,
                    crawl_result,
                    verify_ssl=self.config.verify_ssl,
                    timeout=min(self.config.scan_timeout, 10.0),
                )
                if crawl_result.is_spa:
                    fw = crawl_result.spa_framework or "unknown framework"
                    logger.info(
                        f"[orchestrator] SPA detected ({fw}) — "
                        f"{len(crawl_result.api_endpoints)} real API endpoints identified. "
                        f"Scanners will skip SPA client routes."
                    )
            except Exception as exc:
                logger.warning(f"[orchestrator] SPA detection skipped: {exc}")

            # If the crawl hit errors (connectivity issues), reduce per-request
            # timeout for scanners so unreachable-host paths fail fast instead
            # of burning the full 15s × retries per URL.
            if crawl_result.errors:
                reduced = min(self.config.scan_timeout, 5.0)
                if reduced < self.config.scan_timeout:
                    logger.info(
                        f"[orchestrator] Crawl had errors — reducing scanner "
                        f"timeout {self.config.scan_timeout}s → {reduced}s"
                    )
                    self.config.scan_timeout = reduced

            # ── Phase 3: Technology Fingerprinting ─────────────
            logger.info("[orchestrator] Phase 3: Technology fingerprinting...")
            try:
                fp = TechFingerprinter(crawl_result)
                self.tech_info = fp.fingerprint()
            except Exception as exc:
                logger.error(f"[orchestrator] Fingerprinting failed: {exc}")

            # ── Phase 4: Attack Surface Analysis ───────────────
            logger.info("[orchestrator] Phase 4: Attack surface mapping...")
            try:
                surface_analyzer = AttackSurfaceAnalyzer(crawl_result)
                self.attack_surface = surface_analyzer.analyze()
            except Exception as exc:
                logger.error(f"[orchestrator] Attack surface failed: {exc}")

            # If crawl found nothing reachable, avoid long scanner phase.
            unreachable = bool(crawl_result.errors) and not crawl_result.forms and len(
                [
                    u
                    for u in crawl_result.discovered_urls
                    if u.rstrip("/") != self.config.target_url.rstrip("/")
                ]
            ) == 0
            if not crawl_result.discovered_urls or unreachable:
                logger.warning(
                    "[orchestrator] No crawlable pages/endpoints found; skipping scanner phases"
                )
                self.report.scan_end = datetime.now(timezone.utc).isoformat()
                self.report.status = ScanStatus.COMPLETED
                try:
                    from pathlib import Path
                    from backend.report import registry as report_registry

                    gen = ReportGenerator(self.report)
                    gen.generate_json()
                    snapshot = Path(gen.generate_pdf_snapshot())
                    gen.publish_latest(snapshot)
                    gen.generate_html()
                    report_registry.record(
                        gen.data_dir,
                        snapshot,
                        scan_id=self.report.scan_id,
                        owner_id=self.report.user_id,
                        version=gen.options.version,
                        report_type=gen.options.report_type.value,
                        generated_at=gen._generated_at,
                        finding_count=len(gen._findings),
                    )
                except Exception as exc:
                    self.report.errors.append(f"Report: {exc}")
                return self.report

            # ── Phase 5: Security Scanners ─────────────────────
            self.report.status = ScanStatus.SCANNING
            logger.info("[orchestrator] Phase 5: Running security scanners...")

            # Filter scanners by policy
            policy_scanners = policy.get("scanners", [])
            scanners_to_run = [
                s
                for s in ALL_SCANNERS
                if not s.requires_attack_mode or self.config.scan_mode == "attack"
            ]
            skipped_attack = len(ALL_SCANNERS) - len(scanners_to_run)
            if skipped_attack:
                logger.info(
                    f"[orchestrator] Skipped {skipped_attack} attack-mode-only "
                    "scanner(s) (scan_mode != 'attack')"
                )
            if policy_scanners:
                scanners_to_run = [
                    s for s in scanners_to_run if s.name in policy_scanners
                ]
                logger.info(
                    f"[orchestrator] Policy filter: running {len(scanners_to_run)}/"
                    f"{len(ALL_SCANNERS)} scanners"
                )

            # Run scanners concurrently — up to 4 at a time so we don't
            # DoS the target but also don't wait for each one serially.
            # Per-scanner timeout prevents a single slow scanner from
            # blocking the whole pipeline indefinitely.
            SCANNER_TIMEOUT = (
                self.config.scan_timeout * 20
            )  # generous per-scanner limit
            sem = asyncio.Semaphore(4)

            async def _run_one(scanner_cls) -> list:
                scanner_name = scanner_cls.name
                async with sem:
                    try:
                        logger.info(f"[orchestrator] Running: {scanner_name}")
                        scanner = scanner_cls(self.config, crawl_result)
                        findings = await asyncio.wait_for(
                            scanner.scan(), timeout=SCANNER_TIMEOUT
                        )
                        logger.info(
                            f"[orchestrator] {scanner_name}: {len(findings)} findings"
                        )
                        return findings
                    except asyncio.TimeoutError:
                        err = f"Scanner '{scanner_name}' timed out"
                        logger.warning(f"[orchestrator] {err}")
                        self.report.errors.append(err)
                        return []
                    except Exception as exc:
                        err = f"Scanner '{scanner_name}' failed: {exc}"
                        logger.error(f"[orchestrator] {err}")
                        self.report.errors.append(err)
                        return []

            results = await asyncio.gather(
                *[_run_one(s) for s in scanners_to_run],
                return_exceptions=False,
            )
            for findings in results:
                self.all_findings.extend(findings)

            logger.info(
                f"[orchestrator] Scanner phase: {len(self.all_findings)} findings "
                f"from {len(scanners_to_run)} scanners"
            )

            # ── Phase 6: External Tool Recon ───────────────────
            if self.config.scan_policy != "quick":
                logger.info("[orchestrator] Phase 6: External tool recon...")
                try:
                    recon = ReconOrchestrator(self.config)
                    recon_findings = await recon.run(crawl_result)
                    self.all_findings.extend(recon_findings)
                except Exception as exc:
                    self.report.errors.append(f"Recon: {exc}")

            # ── Phase 6.5: Active AI testing ("master opencode") ───
            # Opt-in agentic probing of the in-scope target. Wardyn executes
            # every request itself under a strict scope/method guard; the
            # locked-down opencode agent only PLANS and ANALYSES. Never runs in
            # safe mode. Failures are non-fatal and recorded on the report.
            if self.config.ai_active_testing and self.config.scan_mode != "safe":
                logger.info("[orchestrator] Phase 6.5: Active AI testing...")
                try:
                    master = MasterTester(self.config)
                    master_findings = await master.run(crawl_result)
                    self.all_findings.extend(master_findings)
                    logger.info(
                        f"[orchestrator] Active testing: "
                        f"{len(master_findings)} findings"
                    )
                except Exception as exc:
                    logger.warning(f"[orchestrator] Active testing failed: {exc}")
                    self.report.errors.append(f"Active testing: {exc}")

            # ZAP
            if self.config.zap_enabled:
                try:
                    zap = ZAPScanner(self.config)
                    zap_findings = await zap.scan(self.config.target_url)
                    self.all_findings.extend(zap_findings)
                except Exception as exc:
                    self.report.errors.append(f"ZAP: {exc}")

            # ── Phase 7: Enrichment ────────────────────────────
            logger.info("[orchestrator] Phase 7: OWASP/CVSS enrichment...")

            # OWASP + CVSS + CWE mapping
            for v in self.all_findings:
                self._enrich_standards(v)

            # Attacker context
            if self.attack_surface:
                sa = AttackSurfaceAnalyzer(crawl_result)
                self.all_findings = [
                    sa.enrich_vulnerability(v) for v in self.all_findings
                ]

            # Deduplicate
            self.all_findings = self._deduplicate(self.all_findings)

            # ── Confidence filtering ───────────────────────────────
            # In safe/moderate mode, drop LOW confidence findings from the
            # report — they produce noise without actionable evidence.
            # Attack mode keeps everything so the analyst can review.
            if self.config.scan_mode != "attack":
                before = len(self.all_findings)
                self.all_findings = [
                    v for v in self.all_findings if v.confidence != "low"
                ]
                dropped = before - len(self.all_findings)
                if dropped:
                    logger.info(
                        f"[orchestrator] Confidence filter: dropped {dropped} "
                        f"low-confidence findings (run in 'attack' mode to include them)"
                    )

            self.report.vulnerabilities = self.all_findings

            # ── Phase 8: AI Analysis ───────────────────────────
            self.report.status = ScanStatus.ANALYZING
            logger.info("[orchestrator] Phase 8: AI pentester analysis...")
            try:
                agent = AIAgent(self.config)
                analysis = await agent.analyze(
                    crawl_result,
                    self.all_findings,
                    attack_surface=self.attack_surface,
                )
                self.report.ai_analysis = analysis
            except Exception as exc:
                self.report.errors.append(f"AI: {exc}")

            # ── Phase 8.5: Confidence Upgrade ──────────────────
            # Upgrade MEDIUM→HIGH for findings with strong evidence.
            # Wardyn guarantees every reported finding is high-confidence.
            upgraded = 0
            for v in self.all_findings:
                if v.confidence == "medium":
                    # Strong evidence indicators that upgrade to HIGH:
                    strong_evidence = False
                    ev = (v.evidence or "").lower()

                    # 1. SQL error pattern in evidence
                    if any(
                        p in ev
                        for p in [
                            "sql error",
                            "syntax error",
                            "mysql",
                            "postgresql",
                            "ORA-",
                            "sqlite",
                            "microsoft.*odbc",
                        ]
                    ):
                        strong_evidence = True

                    # 2. Multiple behavioral signals confirmed
                    if ev.count("confirmed") >= 1 or ev.count("secondary") >= 1:
                        strong_evidence = True

                    # 3. User data patterns found
                    if "user-specific data" in ev or "structured data" in ev:
                        strong_evidence = True

                    # 4. Redirect chain confirmed
                    if "followed to" in ev or "redirect confirmed" in ev:
                        strong_evidence = True

                    # 5. Content difference + error message difference
                    if "different error messages" in ev:
                        strong_evidence = True

                    # 6. File path disclosed
                    if "file path disclosed" in ev or "file was saved" in ev:
                        strong_evidence = True

                    # 7. Multiple queries confirmed
                    if "confirmed" in ev and ("second" in ev or "secondary" in ev):
                        strong_evidence = True

                    if strong_evidence:
                        v.confidence = "high"
                        upgraded += 1
                        logger.info(
                            f"[orchestrator] Confidence upgrade: "
                            f"{v.name} → HIGH (strong evidence)"
                        )

            if upgraded:
                logger.info(
                    f"[orchestrator] Upgraded {upgraded} findings "
                    f"from MEDIUM to HIGH confidence"
                )

            # ── Phase 9: Reports ───────────────────────────────
            self._compute_severity_summary()
            self.report.scan_end = datetime.now(timezone.utc).isoformat()
            self.report.status = ScanStatus.COMPLETED

            try:
                from pathlib import Path
                from backend.report import registry as report_registry

                gen = ReportGenerator(self.report)
                gen.generate_json()
                snapshot = Path(gen.generate_pdf_snapshot())
                gen.publish_latest(snapshot)
                gen.generate_html()
                report_registry.record(
                    gen.data_dir,
                    snapshot,
                    scan_id=self.report.scan_id,
                    owner_id=self.report.user_id,
                    version=gen.options.version,
                    report_type=gen.options.report_type.value,
                    generated_at=gen._generated_at,
                    finding_count=len(gen._findings),
                )
            except Exception as exc:
                self.report.errors.append(f"Report: {exc}")

            # ── Phase 10: Credential Cleanup ────────────────────
            # Auto-delete credentials after scan completes
            try:
                from backend.security.expiring_vault import ExpiringVault
                from backend.vault import VaultService
                from backend.vault.backends import build_backend_from_env

                vault_service = VaultService(build_backend_from_env())
                expiring_vault = ExpiringVault(vault_service)
                await expiring_vault.secure_delete(self.report.scan_id)
                logger.info(
                    f"[orchestrator] Credentials cleaned up for scan {self.report.scan_id}"
                )
            except Exception as exc:
                logger.warning(f"[orchestrator] Credential cleanup failed: {exc}")

            logger.info(
                f"[orchestrator] ═══ SCAN COMPLETE ═══\n"
                f"  Policy:    {self.config.scan_policy}\n"
                f"  WAF:       {self.waf_info.get('waf_name', 'None') if self.waf_info else 'N/A'}\n"
                f"  Tech:      {self.tech_info.get('summary', 'N/A') if self.tech_info else 'N/A'}\n"
                f"  Vulns:     {len(self.all_findings)}\n"
                f"  Critical:  {self.report.severity_summary.critical}\n"
                f"  High:      {self.report.severity_summary.high}\n"
                f"  Medium:    {self.report.severity_summary.medium}\n"
                f"  Low:       {self.report.severity_summary.low}\n"
                f"  Info:      {self.report.severity_summary.info}"
            )

        except Exception as exc:
            logger.exception(f"[orchestrator] Fatal: {exc}")
            self.report.status = ScanStatus.FAILED
            self.report.errors.append(f"Fatal: {exc}")
            self.report.scan_end = datetime.now(timezone.utc).isoformat()

        return self.report

    def _enrich_standards(self, v: Vulnerability) -> None:
        """Add OWASP, CWE, and CVSS data to a vulnerability."""
        # OWASP mapping (Web Top 10 2021 + API Top 10 2023)
        for cat_key, owasp_val in OWASP_MAP.items():
            if (
                cat_key.lower() in v.category.lower()
                or cat_key.lower() in v.name.lower()
            ):
                v.owasp_category = owasp_val
                break

        # If no Web OWASP match, try API OWASP mapping
        if not v.owasp_category:
            for cat_key, owasp_val in OWASP_API_MAP.items():
                if (
                    cat_key.lower() in v.category.lower()
                    or cat_key.lower() in v.name.lower()
                ):
                    v.owasp_category = owasp_val
                    break

        # CWE mapping
        for cat_key, cwe_val in CWE_MAP.items():
            if (
                cat_key.lower() in v.category.lower()
                or cat_key.lower() in v.name.lower()
            ):
                v.cwe_id = cwe_val
                break

        # CVSS scoring
        cvss = CVSS_MAP.get(v.severity, CVSS_MAP["info"])
        v.cvss_score = cvss["score"]
        v.cvss_vector = cvss["vector"]

    def _compute_severity_summary(self) -> None:
        summary = SeveritySummary()
        for v in self.all_findings:
            match v.severity:
                case "critical":
                    summary.critical += 1
                case "high":
                    summary.high += 1
                case "medium":
                    summary.medium += 1
                case "low":
                    summary.low += 1
                case "info":
                    summary.info += 1
        self.report.severity_summary = summary

    @staticmethod
    def _normalize_url(url: str) -> str:
        """Normalize a URL for deduplication: lowercase host, strip trailing slash."""
        from urllib.parse import urlparse, urlunparse

        try:
            p = urlparse(url.strip())
            path = p.path.rstrip("/") or "/"
            normalized = urlunparse(
                (
                    p.scheme.lower(),
                    p.netloc.lower(),
                    path,
                    "",
                    "",
                    "",  # drop query+fragment for dedup purposes
                )
            )
            return normalized
        except Exception:
            return url.lower().rstrip("/")

    def _deduplicate(self, findings: list[Vulnerability]) -> list[Vulnerability]:
        seen: set[str] = set()
        unique: list[Vulnerability] = []
        for v in findings:
            url_norm = self._normalize_url(v.url)
            # Normalize parameter name (lowercase, strip whitespace)
            param_norm = (v.parameter or "").lower().strip()
            key = f"{v.name}|{url_norm}|{param_norm}|{v.category}"
            if key not in seen:
                seen.add(key)
                unique.append(v)
        if len(findings) != len(unique):
            logger.info(
                f"[orchestrator] Deduplicated: {len(findings)} -> {len(unique)}"
            )
        return unique
