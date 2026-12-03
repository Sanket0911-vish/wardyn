"""
Wardyn - AI Pentester Agent

A multi-provider AI security analyst. Provider chain (configurable via
`config.ai_provider` = "opencode" | "anthropic" | "auto"):

  1. opencode  — headless `opencode run` agent (default).
  2. Claude    — Anthropic API (legacy backend).
  3. Fallback  — rule-based analysis with an attacker-mindset knowledge base.

Whichever AI provider is used, scan data is sanitized by DataSanitizer first
(URLs hashed, credentials/PII redacted). The active *testing* path is the one
exception, and it is strictly opt-in + in-scope only (see master_tester.py).

Ethical boundary: explains HOW an attacker WOULD exploit, but never generates
weaponized payloads or destructive commands.
"""

from __future__ import annotations

import json

from loguru import logger

from backend.ai_agent.opencode_client import OpencodeClient, OpencodeError
from backend.config import ScanConfig
from backend.models import (
    AIAnalysis,
    CrawlResult,
    Vulnerability,
)
from backend.security.sanitizer import DataSanitizer
from backend.tools.attack_surface import sanitize_attack_surface

# Provider constants
PROVIDER_OPENCODE = "opencode"
PROVIDER_ANTHROPIC = "anthropic"
PROVIDER_RULE = "rule"


class AIAgent:
    """AI-powered pentester mindset analyst with a provider chain."""

    def __init__(self, config: ScanConfig) -> None:
        self.config = config
        self.client = None
        self.provider: str = PROVIDER_RULE

    # ── provider selection ─────────────────────────────────────────

    def _opencode_available(self) -> bool:
        return OpencodeClient.is_available(self.config.opencode_bin)

    def _anthropic_available(self) -> bool:
        return bool(self.config.anthropic_api_key)

    def _select_provider(self) -> str:
        """Decide which provider to use for this run (before fallbacks)."""
        if not self.config.ai_enabled:
            return PROVIDER_RULE

        pref = (self.config.ai_provider or "auto").strip().lower()

        if pref == PROVIDER_OPENCODE:
            if self._opencode_available():
                return PROVIDER_OPENCODE
            logger.warning(
                "[ai] provider=opencode requested but opencode binary "
                f"{self.config.opencode_bin!r} not found — falling back"
            )
            return PROVIDER_ANTHROPIC if self._anthropic_available() else PROVIDER_RULE

        if pref == PROVIDER_ANTHROPIC:
            return PROVIDER_ANTHROPIC if self._anthropic_available() else PROVIDER_RULE

        # auto
        if self._opencode_available():
            return PROVIDER_OPENCODE
        if self._anthropic_available():
            return PROVIDER_ANTHROPIC
        logger.warning(
            "[ai] Neither opencode nor ANTHROPIC_API_KEY available — "
            "using rule-based analysis"
        )
        return PROVIDER_RULE

    def _opencode_client(self) -> OpencodeClient:
        return OpencodeClient(
            binary=self.config.opencode_bin,
            model=self.config.opencode_model,
            agent=self.config.opencode_agent,
            timeout=self.config.opencode_timeout,
            extra_env=self.config.opencode_env,
        )

    # ── public entrypoint ──────────────────────────────────────────

    async def analyze(
        self,
        crawl_result: CrawlResult,
        vulnerabilities: list[Vulnerability],
        attack_surface: dict | None = None,
        tool_results: list | None = None,
    ) -> AIAnalysis:
        provider = self._select_provider()
        self.provider = provider
        logger.info(f"[ai] Analysis provider: {provider}")

        if provider == PROVIDER_OPENCODE:
            try:
                return await self._opencode_analysis(
                    crawl_result, vulnerabilities, attack_surface
                )
            except OpencodeError as exc:
                logger.warning(f"[ai] opencode analysis failed: {exc}")
            except Exception as exc:  # noqa: BLE001 - fall through to next provider
                logger.warning(f"[ai] opencode analysis error: {exc}")

            # fall back to Claude, then rule-based
            if self._anthropic_available():
                self.provider = PROVIDER_ANTHROPIC
                return await self._ai_analysis(
                    crawl_result, vulnerabilities, attack_surface, tool_results
                )
            self.provider = PROVIDER_RULE
            return self._rule_based_analysis(
                crawl_result, vulnerabilities, attack_surface
            )

        if provider == PROVIDER_ANTHROPIC and self._init_anthropic():
            return await self._ai_analysis(
                crawl_result, vulnerabilities, attack_surface, tool_results
            )

        self.provider = PROVIDER_RULE
        return self._rule_based_analysis(crawl_result, vulnerabilities, attack_surface)

    # ── sanitized context + shared prompt/parse ────────────────────

    def _build_safe_context(
        self,
        crawl_result: CrawlResult,
        vulnerabilities: list[Vulnerability],
    ) -> tuple[dict, dict]:
        sanitizer = DataSanitizer()
        vuln_dicts = [
            {
                "name": v.name,
                "category": v.category,
                "severity": v.severity,
                "url": v.url,
                "parameter": v.parameter,
                "payload": v.payload[:100] if v.payload else "",
                "evidence": v.evidence[:200] if v.evidence else "",
                "confidence": v.confidence,
                "description": v.description,
                "impact": v.impact,
                "recommendation": v.recommendation,
                "scanner": v.scanner,
            }
            for v in vulnerabilities
        ]
        safe_data = sanitizer.sanitize_for_ai(
            vuln_dicts,
            crawl_result.target_url,
            crawl_result.discovered_urls,
        )
        safe_crawl = sanitizer.sanitize_crawl_for_ai(crawl_result)
        return safe_data, safe_crawl

    def _build_analysis_prompt(
        self,
        safe_crawl: dict,
        safe_data: dict,
        attack_surface: dict | None,
    ) -> str:
        safe_surface = sanitize_attack_surface(attack_surface)
        return f"""You are a principal penetration tester with 20 years of experience.
You THINK like an attacker but ACT ethically — you identify risks and explain
how they WOULD be exploited, without providing weaponized payloads.

NOTE: Raw URLs, headers, emails and secrets are not included. URLs are
represented by non-reversible hashes; use "url_hash" and "url_path" for context.

## Target Summary
{json.dumps(safe_crawl, indent=2)}

## Attack Surface
{json.dumps(safe_surface, indent=2) if safe_surface else "Not available"}

## Vulnerabilities Found ({safe_data['finding_count']} total)
Severity distribution: {json.dumps(safe_data['severity_distribution'], indent=2)}

{json.dumps(safe_data['findings'], indent=2)}

Analyze these results AS A SENIOR PENTESTER. Provide your analysis as raw JSON:
{{
    "summary": "Executive summary (2-3 sentences) of the security posture",
    "risk_rating": "Critical/High/Medium/Low",
    "attacker_narrative": "A paragraph describing how a real attacker would approach this target step-by-step, from initial recon through exploitation to impact. Be specific to THIS target's findings.",
    "attack_chains": ["Describe 2-3 realistic multi-step attack chains combining the discovered vulnerabilities. E.g., 'XSS on search param -> steal admin session -> access admin panel -> upload webshell'"],
    "missed_attack_surfaces": ["Areas the automated scan likely missed"],
    "suggested_next_tests": ["Specific manual tests a pentester should do next"],
    "payload_ideas": ["Safe proof-of-concept payload ideas for confirmed vulns"],
    "prioritized_vulns": ["Ordered by real-world exploitability, not just severity"],
    "quick_wins": ["Easy fixes that dramatically reduce risk"]
}}

Respond with ONLY the JSON object (no prose, no markdown fences)."""

    @staticmethod
    def _parse_analysis_text(response_text: str) -> AIAnalysis | None:
        """Parse a model reply (possibly fenced) into an AIAnalysis."""
        text = (response_text or "").strip()
        if not text:
            return None
        if text.startswith("```"):
            lines = text.split("\n")
            # drop the opening fence and any trailing fence
            lines = lines[1:]
            if lines and lines[-1].strip().startswith("```"):
                lines = lines[:-1]
            text = "\n".join(lines).strip()
        # If there's leading/trailing prose, isolate the JSON object.
        if not text.startswith("{") and "{" in text:
            start = text.find("{")
            end = text.rfind("}")
            if end > start:
                text = text[start : end + 1]
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return None
        if not isinstance(data, dict):
            return None
        return AIAnalysis(
            summary=data.get("summary", ""),
            risk_rating=data.get("risk_rating", ""),
            attacker_narrative=data.get("attacker_narrative", ""),
            attack_chains=data.get("attack_chains", []),
            missed_attack_surfaces=data.get("missed_attack_surfaces", []),
            suggested_next_tests=data.get("suggested_next_tests", []),
            payload_ideas=data.get("payload_ideas", []),
            prioritized_vulns=data.get("prioritized_vulns", []),
            quick_wins=data.get("quick_wins", []),
        )

    # ── opencode-powered analysis ──────────────────────────────────

    async def _opencode_analysis(
        self,
        crawl_result: CrawlResult,
        vulnerabilities: list[Vulnerability],
        attack_surface: dict | None = None,
    ) -> AIAnalysis:
        logger.info("[ai] Running opencode pentester analysis...")
        safe_data, safe_crawl = self._build_safe_context(crawl_result, vulnerabilities)
        prompt = self._build_analysis_prompt(safe_crawl, safe_data, attack_surface)

        client = self._opencode_client()
        text = await client.run(prompt)
        analysis = self._parse_analysis_text(text)
        if analysis is None:
            raise OpencodeError("opencode returned unparseable analysis")
        logger.info(f"[ai] opencode analysis complete — risk: {analysis.risk_rating}")
        return analysis

    # ── Claude-powered analysis (legacy) ───────────────────────────

    def _init_anthropic(self) -> bool:
        if not self.config.ai_enabled or not self.config.anthropic_api_key:
            return False
        try:
            import anthropic

            self.client = anthropic.Anthropic(api_key=self.config.anthropic_api_key)
            return True
        except Exception as exc:
            logger.warning(f"[ai] Failed to init Anthropic client: {exc}")
            return False

    async def _ai_analysis(
        self,
        crawl_result: CrawlResult,
        vulnerabilities: list[Vulnerability],
        attack_surface: dict | None = None,
        tool_results: list | None = None,
    ) -> AIAnalysis:
        logger.info("[ai] Running AI pentester analysis...")
        safe_data, safe_crawl = self._build_safe_context(crawl_result, vulnerabilities)
        prompt = self._build_analysis_prompt(safe_crawl, safe_data, attack_surface)

        try:
            message = self.client.messages.create(
                model="claude-sonnet-4-6",
                max_tokens=3000,
                messages=[{"role": "user", "content": prompt}],
            )
            response_text = message.content[0].text.strip()
            analysis = self._parse_analysis_text(response_text)
            if analysis is None:
                logger.warning("[ai] Failed to parse AI response")
                return self._rule_based_analysis(
                    crawl_result, vulnerabilities, attack_surface
                )
            logger.info(f"[ai] Analysis complete — risk: {analysis.risk_rating}")
            return analysis

        except Exception as exc:
            logger.error(f"[ai] AI analysis failed: {exc}")
            return self._rule_based_analysis(
                crawl_result, vulnerabilities, attack_surface
            )

    # ── Rule-based pentester analysis (fallback) ───────────────────

    def _rule_based_analysis(
        self,
        crawl_result: CrawlResult,
        vulnerabilities: list[Vulnerability],
        attack_surface: dict | None = None,
    ) -> AIAnalysis:
        logger.info("[ai] Running rule-based pentester analysis...")

        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for v in vulnerabilities:
            counts[v.severity] = counts.get(v.severity, 0) + 1

        # Risk rating
        if counts["critical"] > 0:
            risk = "Critical"
        elif counts["high"] > 0:
            risk = "High"
        elif counts["medium"] > 0:
            risk = "Medium"
        elif counts["low"] > 0:
            risk = "Low"
        else:
            risk = "Informational"

        total = len(vulnerabilities)
        summary = (
            f"Security assessment of {crawl_result.target_url} identified "
            f"{total} vulnerabilities across {len(crawl_result.discovered_urls)} pages. "
            f"Breakdown: {counts['critical']} critical, {counts['high']} high, "
            f"{counts['medium']} medium, {counts['low']} low, {counts['info']} informational."
        )

        # Build attacker narrative from findings
        narrative = self._build_attacker_narrative(crawl_result, vulnerabilities)

        # Build attack chains
        chains = self._build_attack_chains(vulnerabilities)

        # Missed surfaces
        missed = []
        categories_found = {v.category for v in vulnerabilities}

        if not any(f.is_login_form for f in crawl_result.forms):
            missed.append(
                "No login forms discovered — authentication testing was limited. "
                "Check for API-based auth (JWT endpoints, OAuth flows)."
            )
        if "SQLi" not in categories_found and len(crawl_result.forms) > 0:
            missed.append(
                "No SQL injection detected but forms exist — consider "
                "time-based blind injection and second-order injection."
            )
        missed.append("WebSocket, GraphQL, and gRPC endpoints were not tested.")
        missed.append(
            "Business logic flaws (e.g., price manipulation, race conditions) "
            "require manual testing."
        )
        missed.append(
            "Client-side JavaScript analysis for DOM-based XSS and "
            "hardcoded secrets was not performed."
        )

        # Next tests
        suggested = []
        if counts["critical"] > 0 or counts["high"] > 0:
            suggested.append(
                "PRIORITY: Manually verify Critical/High findings — confirm "
                "exploitability and rule out false positives."
            )
        suggested.append(
            "Test business logic: can you buy items for $0? Skip checkout steps?"
        )
        suggested.append(
            "Test privilege escalation: access admin endpoints with regular user tokens."
        )
        suggested.append(
            "Test rate limiting: brute-force login, API abuse, account enumeration."
        )
        suggested.append(
            "Test for second-order injection: stored payloads that trigger elsewhere."
        )
        suggested.append(
            "Test JWT/session handling: token expiry, rotation, invalidation."
        )

        # Quick wins
        quick_wins = []
        if any("HSTS" in v.name for v in vulnerabilities):
            quick_wins.append("Add Strict-Transport-Security header (1 line of config)")
        if any(
            "CSP" in v.name or "Content-Security-Policy" in v.name
            for v in vulnerabilities
        ):
            quick_wins.append("Implement Content-Security-Policy header to block XSS")
        if any("CSRF" in v.category for v in vulnerabilities):
            quick_wins.append("Add CSRF tokens to all state-changing forms")
        if any("X-Frame" in v.name for v in vulnerabilities):
            quick_wins.append("Set X-Frame-Options: DENY to prevent clickjacking")
        if any("Server Version" in v.name for v in vulnerabilities):
            quick_wins.append("Remove Server and X-Powered-By headers")
        if any("CORS" in v.name for v in vulnerabilities):
            quick_wins.append(
                "Restrict Access-Control-Allow-Origin to trusted domains only"
            )

        # Prioritize by exploitability
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        prioritized = []
        for v in sorted(
            vulnerabilities, key=lambda x: severity_order.get(x.severity, 5)
        )[:10]:
            prioritized.append(f"[{v.severity.upper()}] {v.name} at {v.url}")

        return AIAnalysis(
            summary=summary,
            risk_rating=risk,
            attacker_narrative=narrative,
            attack_chains=chains,
            missed_attack_surfaces=missed,
            suggested_next_tests=suggested,
            payload_ideas=[
                "Template injection: {{7*7}}, ${7*7}, #{7*7}",
                'NoSQL injection: {"$gt": ""}, {"$ne": ""}',
                'XXE: <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>',
                "SSTI: {{config}}, {{self.__class__.__mro__}}",
                "HTTP smuggling: Transfer-Encoding: chunked + Content-Length mismatch",
            ],
            prioritized_vulns=prioritized,
            quick_wins=quick_wins,
        )

    def _build_attacker_narrative(
        self, crawl_result: CrawlResult, vulns: list[Vulnerability]
    ) -> str:
        """Build a realistic attacker narrative based on findings."""
        target = crawl_result.target_url
        categories = {v.category for v in vulns}
        has_xss = "XSS" in categories
        has_sqli = "SQLi" in categories
        has_csrf = "CSRF" in categories
        has_misconfig = "Security Misconfiguration" in categories
        has_idor = "Broken Access Control" in categories

        parts = [
            f"An attacker targeting {target} would begin with passive "
            f"reconnaissance — examining the {len(crawl_result.discovered_urls)} "
            f"discovered pages and {len(crawl_result.forms)} forms to map the "
            f"application's attack surface."
        ]

        if has_misconfig:
            parts.append(
                "The missing security headers and server version disclosure "
                "reveal the technology stack, allowing the attacker to search "
                "for known CVEs specific to that software version."
            )

        if has_xss:
            xss_params = [
                v.parameter for v in vulns if v.category == "XSS" and v.parameter
            ]
            if xss_params:
                parts.append(
                    f"The reflected XSS vulnerabilities in parameters "
                    f"({', '.join(xss_params[:3])}) are immediately exploitable. "
                    f"The attacker would craft a phishing link that steals "
                    f"the victim's session cookie, gaining full account access."
                )

        if has_csrf:
            parts.append(
                "The missing CSRF protection on POST forms means the attacker "
                "can create a malicious page that performs actions as any "
                "authenticated user who visits it."
            )

        if has_sqli:
            parts.append(
                "The SQL injection vulnerability is the highest-priority finding. "
                "The attacker would escalate from error-based detection to data "
                "extraction, potentially dumping the entire user database."
            )

        if has_idor:
            parts.append(
                "The IDOR vulnerability allows horizontal privilege escalation — "
                "the attacker can access any user's data by enumerating object IDs."
            )

        if not any([has_xss, has_sqli, has_csrf, has_idor]):
            parts.append(
                "While no critical injection vulnerabilities were found, the "
                "security misconfigurations lower the application's defense "
                "posture. An attacker would focus on manual testing for "
                "business logic flaws and authentication bypasses."
            )

        return " ".join(parts)

    def _build_attack_chains(self, vulns: list[Vulnerability]) -> list[str]:
        """Build realistic multi-step attack chains from findings."""
        chains = []
        categories = {v.category for v in vulns}
        has_xss = "XSS" in categories
        has_csrf = "CSRF" in categories
        has_misconfig = "Security Misconfiguration" in categories
        has_cors = any("CORS" in v.name for v in vulns)

        if has_xss and has_csrf:
            chains.append(
                "Chain 1: XSS -> Session Theft -> Account Takeover. "
                "Exploit reflected XSS to steal admin session cookie. "
                "Use stolen session to access admin panel. Combined with "
                "missing CSRF, perform privileged actions as admin."
            )

        if has_xss and has_cors:
            chains.append(
                "Chain 2: Permissive CORS + XSS -> Data Exfiltration. "
                "The wildcard CORS policy allows any origin to read responses. "
                "Combined with XSS, an attacker can exfiltrate sensitive data "
                "from authenticated API endpoints."
            )

        if has_misconfig:
            chains.append(
                "Chain 3: Information Disclosure -> Targeted Exploitation. "
                "Server version headers reveal exact software versions. "
                "Attacker searches CVE databases for known exploits against "
                "those versions, then launches targeted attacks."
            )

        if not chains:
            chains.append(
                "No multi-step attack chains identified from current findings. "
                "Manual testing may reveal business logic chains."
            )

        return chains
