"""
Wardyn - Attack Surface Analyzer

Thinks like a pentester: examines crawl results and identifies
high-value attack surfaces, entry points, and exploitation paths.

This module does NOT attack. It MAPS what an attacker would target
and HOW they would approach it, providing pentester-mindset insights
for each finding.
"""

from __future__ import annotations

from typing import Any

from loguru import logger

from backend.models import CrawlResult, Vulnerability
from backend.security.sanitizer import DataSanitizer


def sanitize_attack_surface(surface: Any) -> Any:
    """Remove raw URLs, headers, and identifiers before prompt construction."""
    return DataSanitizer().sanitize_structure(surface)


# Attacker-mindset knowledge base: maps vulnerability categories to
# exploitation narratives and safe PoC descriptions.
EXPLOITATION_PLAYBOOK: dict[str, dict] = {
    "XSS": {
        "attacker_approach": (
            "An attacker would craft a URL containing a malicious JavaScript "
            "payload in the vulnerable parameter and send it to a victim via "
            "phishing email or social engineering. When the victim clicks the "
            "link, the script executes in their browser session."
        ),
        "exploitation_steps": [
            "1. Identify the reflected parameter",
            "2. Craft a payload that breaks out of the HTML context",
            "3. Test if the payload executes (e.g., alert box, DOM change)",
            "4. Weaponize: replace alert() with document.cookie theft",
            "5. Deliver via shortened URL in phishing email",
        ],
        "real_world_impact": (
            "Session hijacking, account takeover, keylogging, "
            "cryptocurrency mining, drive-by malware download."
        ),
    },
    "SQLi": {
        "attacker_approach": (
            "An attacker would systematically probe the vulnerable parameter "
            "with increasingly complex SQL payloads. Starting with error-based "
            "detection, they would escalate to UNION-based data extraction, "
            "then attempt to read sensitive tables (users, credentials)."
        ),
        "exploitation_steps": [
            "1. Confirm injection point with single quote or comment",
            "2. Determine number of columns via ORDER BY / UNION SELECT NULL",
            "3. Identify database type from error messages",
            "4. Extract table names from information_schema",
            "5. Dump sensitive data (usernames, password hashes)",
            "6. Attempt OS command execution if DB permissions allow",
        ],
        "real_world_impact": (
            "Full database compromise, credential theft, data exfiltration, "
            "potential server takeover via OS command execution."
        ),
    },
    "CSRF": {
        "attacker_approach": (
            "An attacker would create a malicious HTML page that auto-submits "
            "a form to the target application. When an authenticated user "
            "visits the attacker's page, their browser sends the forged "
            "request with their session cookies attached."
        ),
        "exploitation_steps": [
            "1. Identify state-changing endpoint without CSRF protection",
            "2. Craft an auto-submitting HTML form targeting that endpoint",
            "3. Host the page on attacker-controlled domain",
            "4. Lure authenticated victim to visit the page",
            "5. The form auto-submits, performing the action as the victim",
        ],
        "real_world_impact": (
            "Unauthorized actions: password changes, money transfers, "
            "email changes, account deletion — all without victim's knowledge."
        ),
    },
    "Broken Access Control": {
        "attacker_approach": (
            "An attacker would enumerate sequential IDs in URL paths or "
            "parameters to access other users' data. They would compare "
            "responses between their own ID and neighboring IDs to confirm "
            "unauthorized access."
        ),
        "exploitation_steps": [
            "1. Identify numeric/predictable IDs in URLs or parameters",
            "2. Request own resource (e.g., /api/user/123)",
            "3. Change ID to another user's (e.g., /api/user/124)",
            "4. Compare responses — if different data returned, IDOR confirmed",
            "5. Automate enumeration to extract all users' data",
        ],
        "real_world_impact": (
            "Mass data breach, PII exposure, unauthorized access to other "
            "users' accounts, financial data, medical records."
        ),
    },
    "Security Misconfiguration": {
        "attacker_approach": (
            "An attacker would use the disclosed information (server version, "
            "technology stack) to search for known CVEs and exploits. Missing "
            "security headers lower the bar for client-side attacks."
        ),
        "exploitation_steps": [
            "1. Read Server and X-Powered-By headers for technology fingerprint",
            "2. Search CVE databases for known vulnerabilities in that version",
            "3. Use missing CSP to simplify XSS exploitation",
            "4. Use missing X-Frame-Options for clickjacking attacks",
            "5. Check for default credentials on admin panels",
        ],
        "real_world_impact": (
            "Information disclosure aids targeted attacks. Missing headers "
            "enable clickjacking, XSS, and MIME-sniffing attacks."
        ),
    },
    "Sensitive Data Exposure": {
        "attacker_approach": (
            "An attacker would access the exposed file to gather credentials, "
            "API keys, or internal architecture details. This information "
            "is then used to deepen the attack — accessing databases, "
            "cloud services, or internal systems."
        ),
        "exploitation_steps": [
            "1. Access the exposed sensitive file",
            "2. Extract credentials, API keys, database connection strings",
            "3. Use credentials to access backend systems",
            "4. Pivot to internal network using discovered architecture",
        ],
        "real_world_impact": (
            "Credential leaks, full system compromise, cloud account "
            "takeover, supply chain attacks via exposed API keys."
        ),
    },
    "Command Injection": {
        "attacker_approach": (
            "An attacker would inject OS commands via shell metacharacters "
            "in the vulnerable parameter. They would start with simple "
            "commands (id, whoami) and escalate to reverse shell payloads."
        ),
        "exploitation_steps": [
            "1. Inject command separator (;, |, &&) followed by 'id'",
            "2. Confirm execution by checking response for uid= output",
            "3. Read sensitive files: /etc/passwd, /etc/shadow",
            "4. Establish reverse shell for persistent access",
            "5. Pivot to internal network",
        ],
        "real_world_impact": (
            "Full server compromise, data exfiltration, ransomware "
            "deployment, lateral movement into internal network."
        ),
    },
    "SSRF": {
        "attacker_approach": (
            "An attacker would inject internal URLs (localhost, 169.254.169.254) "
            "into the vulnerable parameter to probe internal services and "
            "steal cloud metadata credentials."
        ),
        "exploitation_steps": [
            "1. Inject http://127.0.0.1/ to confirm server-side request",
            "2. Probe cloud metadata: http://169.254.169.254/latest/meta-data/",
            "3. Steal IAM credentials from metadata endpoint",
            "4. Use stolen credentials to access cloud resources (S3, RDS)",
            "5. Scan internal network ports via the SSRF",
        ],
        "real_world_impact": (
            "Cloud account compromise, access to internal services, "
            "credential theft, internal network scanning."
        ),
    },
    "Directory Traversal": {
        "attacker_approach": (
            "An attacker would inject ../ sequences to break out of the "
            "web root and read sensitive system files like /etc/passwd, "
            "application configuration, or source code."
        ),
        "exploitation_steps": [
            "1. Inject ../../../etc/passwd in the file parameter",
            "2. If successful, read application config files for credentials",
            "3. Read source code to find additional vulnerabilities",
            "4. Access database connection files",
        ],
        "real_world_impact": (
            "Source code disclosure, credential theft from config files, "
            "understanding of internal architecture for deeper attacks."
        ),
    },
}


class AttackSurfaceAnalyzer:
    """
    Maps the attack surface and adds pentester-mindset context
    to every vulnerability finding.
    """

    def __init__(self, crawl_result: CrawlResult) -> None:
        self.crawl_result = crawl_result

    def analyze(self) -> dict:
        """
        Analyze the crawl results and produce an attack surface map.
        Returns a dict with entry points, high-value targets, and risk areas.
        """
        logger.info("[attack-surface] Analyzing attack surface...")

        surface = {
            "entry_points": self._identify_entry_points(),
            "high_value_targets": self._identify_high_value_targets(),
            "technology_fingerprint": self._fingerprint_technology(),
            "authentication_surface": self._analyze_auth_surface(),
            "api_endpoints": self._identify_api_endpoints(),
            "file_upload_points": self._identify_upload_points(),
            "total_attack_vectors": 0,
        }

        surface["total_attack_vectors"] = (
            len(surface["entry_points"])
            + len(surface["high_value_targets"])
            + len(surface["api_endpoints"])
            + len(surface["file_upload_points"])
        )

        logger.info(
            f"[attack-surface] ═══ Attack surface mapped ═══\n"
            f"  Entry points:       {len(surface['entry_points'])}\n"
            f"  High-value targets: {len(surface['high_value_targets'])}\n"
            f"  API endpoints:      {len(surface['api_endpoints'])}\n"
            f"  Upload points:      {len(surface['file_upload_points'])}\n"
            f"  Total vectors:      {surface['total_attack_vectors']}"
        )

        return surface

    def analyze_for_ai(self) -> Any:
        """Return the attack surface map with raw URLs and headers removed."""
        return sanitize_attack_surface(self.analyze())

    def enrich_vulnerability(self, vuln: Vulnerability) -> Vulnerability:
        """
        Add pentester-mindset context to a vulnerability:
        - How an attacker would exploit it
        - Step-by-step exploitation path
        - Real-world impact
        """
        # Find the best matching playbook entry
        playbook = None
        for category, pb in EXPLOITATION_PLAYBOOK.items():
            if category.lower() in vuln.category.lower():
                playbook = pb
                break

        if not playbook:
            # Try matching by vulnerability name
            for category, pb in EXPLOITATION_PLAYBOOK.items():
                if category.lower() in vuln.name.lower():
                    playbook = pb
                    break

        if playbook:
            # Add attacker narrative to the description
            attacker_section = (
                f"\n\n--- ATTACKER PERSPECTIVE ---\n"
                f"How an attacker would exploit this:\n"
                f"{playbook['attacker_approach']}\n\n"
                f"Exploitation steps:\n"
                + "\n".join(playbook["exploitation_steps"])
                + f"\n\nReal-world impact: {playbook['real_world_impact']}"
            )

            vuln.description = vuln.description + attacker_section

            # Enhance the impact field
            if playbook["real_world_impact"] not in vuln.impact:
                vuln.impact = (
                    vuln.impact + f" Real-world: {playbook['real_world_impact']}"
                )

        return vuln

    def _identify_entry_points(self) -> list[dict]:
        """Identify all user-input entry points."""
        points = []

        # URL parameters
        for ep in self.crawl_result.endpoints:
            if ep.params:
                points.append(
                    {
                        "type": "url_parameter",
                        "url": ep.url,
                        "params": ep.params,
                        "risk": "GET parameters are visible in logs and history",
                    }
                )

        # Form fields
        for form in self.crawl_result.forms:
            field_names = [
                f.name for f in form.fields if f.field_type not in ("submit", "button")
            ]
            if field_names:
                points.append(
                    {
                        "type": "form",
                        "url": form.action,
                        "method": form.method,
                        "fields": field_names,
                        "is_login": form.is_login_form,
                        "has_csrf": form.has_csrf_token,
                        "risk": (
                            "Login form — credential brute-force target"
                            if form.is_login_form
                            else (
                                "State-changing form without CSRF"
                                if not form.has_csrf_token and form.method == "POST"
                                else "Form input — injection testing target"
                            )
                        ),
                    }
                )

        return points

    def _identify_high_value_targets(self) -> list[dict]:
        """Identify pages/endpoints that are high-value from attacker's view."""
        targets = []
        high_value_patterns = [
            ("admin", "Administrative panel — privilege escalation target"),
            ("login", "Authentication endpoint — brute-force / credential stuffing"),
            ("api", "API endpoint — often lacks browser-level protections"),
            ("upload", "File upload — potential for code execution"),
            ("config", "Configuration — may expose sensitive settings"),
            ("backup", "Backup files — may contain credentials"),
            ("debug", "Debug endpoint — information disclosure"),
            ("test", "Test endpoint — may have reduced security"),
            ("dashboard", "Dashboard — likely has elevated privileges"),
            ("account", "Account management — IDOR / privilege escalation"),
            ("payment", "Payment processing — financial data at risk"),
            ("user", "User management — data exposure / enumeration"),
        ]

        for url in self.crawl_result.discovered_urls:
            url_lower = url.lower()
            for pattern, reason in high_value_patterns:
                if pattern in url_lower:
                    targets.append(
                        {
                            "url": url,
                            "pattern": pattern,
                            "reason": reason,
                        }
                    )
                    break

        return targets

    def _fingerprint_technology(self) -> dict:
        """Extract technology fingerprint from response headers."""
        tech = {
            "server": "",
            "framework": "",
            "language": "",
            "detected_technologies": [],
        }

        for ep in self.crawl_result.endpoints[:5]:
            headers = {k.lower(): v for k, v in ep.headers.items()}
            if "server" in headers:
                tech["server"] = headers["server"]
            if "x-powered-by" in headers:
                tech["framework"] = headers["x-powered-by"]
                tech["detected_technologies"].append(headers["x-powered-by"])
            if "x-aspnet-version" in headers:
                tech["language"] = "ASP.NET"
                tech["detected_technologies"].append(
                    f"ASP.NET {headers['x-aspnet-version']}"
                )

        return tech

    def _analyze_auth_surface(self) -> dict:
        """Analyze authentication-related attack surface."""
        login_forms = [f for f in self.crawl_result.forms if f.is_login_form]
        return {
            "login_forms_found": len(login_forms),
            "login_urls": [f.action for f in login_forms],
            "forms_without_csrf": sum(1 for f in login_forms if not f.has_csrf_token),
            "risk_assessment": (
                "Login forms without CSRF protection are vulnerable to "
                "login CSRF attacks. An attacker can force a victim to "
                "log into the attacker's account."
                if any(not f.has_csrf_token for f in login_forms)
                else (
                    "Login forms have CSRF protection."
                    if login_forms
                    else "No login forms discovered by crawler."
                )
            ),
        }

    def _identify_api_endpoints(self) -> list[dict]:
        """Identify API endpoints from content-type analysis."""
        apis = []
        for ep in self.crawl_result.endpoints:
            ct = ep.content_type.lower()
            if "json" in ct or "xml" in ct or "/api/" in ep.url.lower():
                apis.append(
                    {
                        "url": ep.url,
                        "content_type": ep.content_type,
                        "params": ep.params,
                    }
                )
        return apis

    def _identify_upload_points(self) -> list[dict]:
        """Identify file upload capabilities."""
        uploads = []
        for form in self.crawl_result.forms:
            if form.is_file_upload:
                uploads.append(
                    {
                        "url": form.action,
                        "file_fields": [
                            f.name for f in form.fields if f.field_type == "file"
                        ],
                    }
                )
        return uploads
