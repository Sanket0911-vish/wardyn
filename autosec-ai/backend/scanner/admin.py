"""
Wardyn - Admin Endpoint & Configuration File Exposure Scanner

Detects two related access-control failures:

1. Unauthenticated Admin Panel Access
   Probes common admin, management, and monitoring paths without any
   authentication headers. Flags endpoints that serve admin content or
   return HTTP 200 without requiring a login — a critical access-control
   failure (OWASP A01:2021 Broken Access Control).

   Covered targets: generic /admin, WordPress /wp-admin, phpMyAdmin,
   Matrix/Synapse /_synapse/admin, Django admin, Spring Boot /actuator,
   Prometheus /metrics, Elasticsearch /_cluster, and more.

2. Public Configuration File Exposure
   Requests common configuration, settings, and manifest paths that are
   sometimes accidentally left publicly accessible. Config files often
   contain database credentials, API keys, internal service URLs, or
   enough structural information to plan further attacks.

   Covered targets: /config.json, /api/config, /env.json,
   /google-services.json, /runtime-config.json, React /env-config.js, etc.
"""

from __future__ import annotations

import re
from urllib.parse import urljoin

import httpx
from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner


# ── Admin paths ───────────────────────────────────────────────────────────────
# (path, human_name, [content_indicators_that_confirm_admin_access])

ADMIN_PATHS: list[tuple[str, str, list[str]]] = [
    # Generic panels
    ("/admin", "Admin Panel", ["dashboard", "users", "settings", "logout", "admin"]),
    ("/admin/", "Admin Panel", ["dashboard", "users", "settings", "logout", "admin"]),
    ("/admin/dashboard", "Admin Dashboard", ["dashboard", "statistics", "users"]),
    ("/admin/users", "Admin User List", ["users", "email", "role", "ban", "delete"]),
    ("/admin/login", "Admin Login Page", []),  # existence is notable
    ("/administrator", "Administrator Panel", ["Joomla", "administrator", "dashboard"]),
    (
        "/administrator/",
        "Administrator Panel",
        ["Joomla", "administrator", "dashboard"],
    ),
    # WordPress
    ("/wp-admin/", "WordPress Admin", ["Dashboard", "WordPress", "wp-admin"]),
    ("/wp-admin/admin.php", "WordPress Admin", ["WordPress"]),
    # Database admin tools
    ("/phpmyadmin/", "phpMyAdmin", ["phpMyAdmin", "MySQL", "Database"]),
    ("/phpmyadmin/index.php", "phpMyAdmin", ["phpMyAdmin"]),
    ("/adminer.php", "Adminer DB Tool", ["Adminer", "adminer", "SELECT"]),
    ("/pgadmin/", "pgAdmin", ["pgAdmin", "PostgreSQL"]),
    # Matrix / Synapse homeserver (specifically mentioned in spec)
    ("/_synapse/admin/", "Synapse Admin API", ["admin_uri", "errcode", "users"]),
    (
        "/_synapse/admin/v1/users",
        "Synapse Admin Users",
        ["users", "displayname", "admin"],
    ),
    (
        "/_synapse/admin/v2/users",
        "Synapse Admin Users",
        ["users", "displayname", "admin"],
    ),
    ("/_matrix/client/v3/admin", "Matrix Admin", ["errcode", "error"]),
    # Framework debug / profiler
    ("/__debug__/", "Django Debug Toolbar", ["Django Debug Toolbar", "SQL queries"]),
    ("/_profiler/", "Symfony Profiler", ["Symfony", "sfwdt", "profiler"]),
    (
        "/django-admin/",
        "Django Admin",
        ["Django administration", "site administration"],
    ),
    # API admin namespaces
    ("/api/admin", "API Admin", ["admin", "users", "management"]),
    ("/api/v1/admin", "API Admin v1", ["admin", "users"]),
    ("/api/v2/admin", "API Admin v2", ["admin", "users"]),
    ("/api/admin/users", "API Admin Users", ["users", "email", "role"]),
    ("/api/internal", "Internal API", ["internal", "admin", "debug"]),
    ("/internal/", "Internal Routes", ["internal", "admin"]),
    # Control panels
    ("/panel/", "Control Panel", ["panel", "dashboard", "users"]),
    ("/cpanel/", "cPanel", ["cPanel", "Hosting", "panel"]),
    ("/management/", "Management Interface", ["management", "admin", "users"]),
    # Monitoring & observability (often exposed by mistake)
    ("/metrics", "Prometheus Metrics", ["go_gc_", "http_requests_", "process_"]),
    ("/actuator/", "Spring Actuator", ["status", "health", "beans", "env"]),
    (
        "/actuator/env",
        "Spring Actuator Env",
        ["activeProfiles", "systemProperties", "propertySources"],
    ),
    (
        "/actuator/logfile",
        "Spring Actuator Log",
        ["ERROR", "WARN", "INFO", "Exception"],
    ),
    ("/actuator/heapdump", "Spring Heap Dump", []),  # binary — size > 1 KB = exposed
    (
        "/_cat/indices",
        "Elasticsearch Indices",
        ["index", "docs.count", "pri.store.size"],
    ),
    (
        "/_cluster/health",
        "Elasticsearch Health",
        ["cluster_name", "status", "number_of_nodes"],
    ),
    ("/_nodes", "Elasticsearch Nodes", ["nodes", "transport_address", "version"]),
    # Misc exposed debug
    ("/debug/", "Debug Interface", ["debug", "trace", "stack"]),
    ("/console/", "Debug Console", ["console", "eval", "execute"]),
    ("/superuser/", "Superuser Interface", ["superuser", "root", "admin"]),
]

# ── Config / settings file paths ─────────────────────────────────────────────
# (path, human_name, [sensitive_key_patterns_in_content])

CONFIG_PATHS: list[tuple[str, str, list[str]]] = [
    # Generic web app config
    (
        "/config.json",
        "App Config (JSON)",
        ["apiUrl", "api_url", "secret", "key", "password", "database", "host", "token"],
    ),
    (
        "/config.js",
        "App Config (JS)",
        ["apiUrl", "API_URL", "endpoint", "secret", "key"],
    ),
    (
        "/config.yaml",
        "App Config (YAML)",
        ["secret", "password", "key", "database", "host"],
    ),
    ("/config.yml", "App Config (YAML)", ["secret", "password", "key", "database"]),
    (
        "/settings.json",
        "Settings (JSON)",
        ["secret", "key", "password", "database", "api"],
    ),
    (
        "/settings.py",
        "Settings (Python)",
        ["SECRET_KEY", "DATABASE", "ALLOWED_HOSTS", "DEBUG"],
    ),
    # API config endpoints
    (
        "/api/config",
        "API Config Endpoint",
        ["endpoint", "key", "url", "version", "secret"],
    ),
    ("/api/settings", "API Settings Endpoint", ["config", "key", "url", "secret"]),
    ("/api/v1/config", "API v1 Config", ["endpoint", "key", "url"]),
    ("/app/config", "App Config Route", ["endpoint", "key", "url"]),
    # Environment / deployment
    (
        "/env.json",
        "Environment Config",
        ["NODE_ENV", "API_URL", "DB_", "SECRET", "TOKEN"],
    ),
    ("/.env.json", "Env Config JSON", ["API_KEY", "SECRET", "DATABASE", "TOKEN"]),
    (
        "/runtime-config.json",
        "Runtime Config",
        ["apiUrl", "baseUrl", "environment", "endpoint"],
    ),
    ("/web.config", "IIS Web Config", ["connectionStrings", "appSettings", "password"]),
    # Firebase / Google Cloud
    (
        "/google-services.json",
        "Google Services Config",
        ["api_key", "project_id", "client_id", "storage_bucket"],
    ),
    (
        "/GoogleService-Info.plist",
        "Google Service Info",
        ["API_KEY", "CLIENT_ID", "BUNDLE_ID"],
    ),
    # Client-side / SPA configs
    (
        "/env-config.js",
        "Environment Config (JS)",
        ["apiUrl", "API_URL", "KEY", "SECRET"],
    ),
    ("/assets/config.json", "Assets Config", ["apiUrl", "endpoint", "key"]),
    ("/static/config.json", "Static Config", ["apiUrl", "endpoint", "key"]),
    ("/public/config.json", "Public Config", ["apiUrl", "endpoint", "key"]),
    # Mobile app / manifest
    ("/app.json", "App Manifest", ["expo", "version", "apiUrl"]),
    ("/manifest.json", "Web Manifest", ["start_url", "scope", "id"]),
    # Database / infra
    (
        "/database.json",
        "Database Config",
        ["host", "port", "user", "password", "database"],
    ),
    ("/firebase.json", "Firebase Config", ["hosting", "database", "functions"]),
]

# Content patterns that strongly indicate sensitive data is present
_SENSITIVE_CONTENT_RE = re.compile(
    r"(password|secret|api[_-]?key|access[_-]?key|private[_-]?key|"
    r"db[_-]?pass|database[_-]?url|connection[_-]?string|auth[_-]?token)",
    re.I,
)

# Admin content patterns (body keywords that confirm admin access)
_ADMIN_BODY_INDICATORS = {
    "dashboard",
    "admin panel",
    "administration",
    "manage users",
    "user management",
    "site settings",
    "phpmyadmin",
    "joomla",
    "wordpress",
    "django administration",
    "spring actuator",
    "prometheus",
    "cluster_name",
    "activeprofiles",
}


class AdminProbeScanner(BaseScanner):
    name = "admin"
    description = "Unauthenticated Admin Endpoint & Config File Exposure Scanner"

    def _base(self) -> str:
        return self.crawl_result.target_url.rstrip("/")

    def _has_admin_content(self, body: str, indicators: list[str]) -> bool:
        """Return True if body contains any known admin content indicator."""
        body_lower = body.lower()
        # Check explicit indicators for this path
        if any(ind.lower() in body_lower for ind in indicators if ind):
            return True
        # Check general admin keyword set
        return any(kw in body_lower for kw in _ADMIN_BODY_INDICATORS)

    def _has_sensitive_content(self, body: str, keys: list[str]) -> tuple[bool, str]:
        """Return (found, evidence) if body contains sensitive config keys."""
        body_lower = body.lower()
        for key in keys:
            if key.lower() in body_lower:
                # Find a snippet around the match for evidence
                idx = body_lower.find(key.lower())
                snippet = body[max(0, idx - 10) : idx + len(key) + 30].strip()
                return True, snippet
        # Also try generic secret patterns
        m = _SENSITIVE_CONTENT_RE.search(body)
        if m:
            idx = m.start()
            snippet = body[max(0, idx - 5) : idx + 50].strip()
            return True, snippet
        return False, ""

    # ── Admin endpoint probing ────────────────────────────────────

    async def _probe_admin_paths(self, client: httpx.AsyncClient) -> None:
        base = self._base()
        reported: set[str] = set()

        for path, name, indicators in ADMIN_PATHS:
            url = urljoin(base + "/", path.lstrip("/"))
            resp = await self._request(client, "GET", url, allow_redirects=False)
            if resp is None:
                continue

            # Skip redirects to login (that means auth IS enforced)
            if resp.status_code in (301, 302, 307, 308):
                location = resp.headers.get("location", "")
                if any(kw in location.lower() for kw in ("login", "signin", "auth")):
                    continue

            # Follow one level of non-login redirect
            if resp.status_code in (301, 302, 307, 308):
                resp = await self._request(client, "GET", url, allow_redirects=True)
                if resp is None:
                    continue

            if resp.status_code not in (200, 206):
                continue

            body = resp.text

            # ── SPA false-positive guard ──────────────────────────
            # If the target is a SPA and this response is the same as the
            # homepage app-shell, the path does not really exist — the SPA
            # router is just serving the default shell for unknown routes.
            # Flag these only if the body is genuinely distinct.
            if self._is_same_as_homepage(body):
                logger.debug(
                    f"[{self.name}] Skipping {url} — response matches SPA homepage"
                )
                continue

            # ── Content validation ────────────────────────────────
            # Heapdump: even an empty 200 with size > 1KB is a critical exposure
            is_heapdump = "heapdump" in path

            # For paths with empty indicator lists (existence-only), require
            # the response body to be non-trivially different from a login page
            # and not just an error / generic "not found" response.
            if not indicators and not is_heapdump:
                # Reject if body looks like a generic error or is very short
                if len(body) < 200:
                    continue
                body_lower = body.lower()
                generic_error_signals = (
                    "404",
                    "not found",
                    "page not found",
                    "403",
                    "forbidden",
                    "access denied",
                    "500",
                    "internal server error",
                )
                if any(sig in body_lower for sig in generic_error_signals):
                    continue

            has_admin = is_heapdump or self._has_admin_content(body, indicators)

            # Without explicit indicators, reduce confidence — we only know
            # the page exists, not that it's genuinely unprotected admin content.
            if not indicators and not is_heapdump:
                if not has_admin:
                    continue  # No explicit confirmation → skip entirely

            severity = Severity.CRITICAL if has_admin else Severity.HIGH
            dedup_key = path.rstrip("/").rstrip("\\")
            if dedup_key in reported:
                continue
            reported.add(dedup_key)

            # Secondary: check if response contains sensitive data patterns
            sensitive_patterns = [
                "password",
                "secret",
                "token",
                "key",
                "credential",
                "database",
                "db_",
                "mysql",
                "postgres",
                "redis",
                "api_key",
                "private",
                "internal",
            ]
            has_sensitive_data = (
                sum(1 for p in sensitive_patterns if p in body.lower()) >= 2
            )

            self._add_finding(
                Vulnerability(
                    name=f"Unauthenticated Access to {name}",
                    category="Broken Access Control",
                    severity=severity,
                    url=url,
                    method="GET",
                    evidence=(
                        f"HTTP {resp.status_code} without authentication. "
                        + (
                            "Response contains admin indicators."
                            if has_admin
                            else f"Response body: {self._snippet(body, 120)}"
                        )
                        + (
                            " Sensitive data patterns detected."
                            if has_sensitive_data
                            else ""
                        )
                    ),
                    description=(
                        f"The {name} at {url} is accessible without any "
                        f"authentication. "
                        + (
                            "Sensitive data and admin functionality are exposed."
                            if has_sensitive_data
                            else "An unauthenticated attacker can access "
                            "administrative functionality, view sensitive "
                            "operational data, or modify application state."
                        )
                    ),
                    impact=(
                        "Depending on the panel, an attacker may be able to: "
                        "enumerate all users, escalate privileges, exfiltrate "
                        "data, modify configuration, or take over the application."
                    ),
                    recommendation=(
                        "1. Require authentication on all admin/management routes.\n"
                        "2. Restrict admin paths to internal networks or VPN only.\n"
                        "3. Implement role-based access control (RBAC).\n"
                        "4. Return 401/403 (not 200) for unauthenticated requests.\n"
                        "5. For monitoring endpoints (metrics, actuator), add "
                        "auth middleware or serve them on a separate internal port."
                    ),
                    confidence="high",
                    raw_response_snippet=self._snippet(body, 300),
                )
            )

    # ── Config file probing ───────────────────────────────────────

    async def _probe_config_files(self, client: httpx.AsyncClient) -> None:
        base = self._base()
        reported: set[str] = set()

        for path, name, sensitive_keys in CONFIG_PATHS:
            url = urljoin(base + "/", path.lstrip("/"))
            resp = await self._request(client, "GET", url)
            if resp is None:
                continue

            if resp.status_code != 200:
                continue

            # Ignore empty / trivially small responses
            body = resp.text
            if len(body) < 30:
                continue

            # Check for sensitive content
            has_secrets, evidence_snippet = self._has_sensitive_content(
                body, sensitive_keys
            )

            dedup_key = path
            if dedup_key in reported:
                continue
            reported.add(dedup_key)

            severity = Severity.CRITICAL if has_secrets else Severity.MEDIUM

            self._add_finding(
                Vulnerability(
                    name=f"Public Access to {name}",
                    category="Sensitive Data Exposure",
                    severity=severity,
                    url=url,
                    method="GET",
                    evidence=(
                        "HTTP 200 without authentication. "
                        + (
                            f"Contains sensitive fields: ...{evidence_snippet}..."
                            if evidence_snippet
                            else f"File size: {len(body)} bytes"
                        )
                    ),
                    description=(
                        f"The configuration file {url} ({name}) is publicly "
                        f"accessible without authentication. "
                        + (
                            "It contains sensitive values (credentials, secrets, or keys) "
                            "that should never be publicly accessible."
                            if has_secrets
                            else "While no obvious secrets were detected, the file exposes "
                            "internal URLs, endpoint structure, or application configuration "
                            "that aids attackers in mapping the attack surface."
                        )
                    ),
                    impact=(
                        "Exposed config files can reveal API keys, database credentials, "
                        "internal service endpoints, and application secrets. "
                        "This information directly enables further attacks including "
                        "privilege escalation, data exfiltration, and service abuse."
                        if has_secrets
                        else "Application structure and internal endpoint information helps "
                        "attackers identify targets and craft precise attacks."
                    ),
                    recommendation=(
                        "1. Remove config files from the web root entirely.\n"
                        "2. If a public config is needed (e.g., SPA runtime config), "
                        "ensure it contains ONLY non-sensitive values (public URLs, "
                        "feature flags) — never secrets, keys, or passwords.\n"
                        "3. Block access to config files via web server rules:\n"
                        "   Nginx: location ~* \\.(json|yaml|yml|env)$ { deny all; }\n"
                        "4. Secrets must be injected at runtime via environment "
                        "variables, never baked into frontend-accessible files."
                    ),
                    confidence="high",
                    raw_response_snippet=self._snippet(body, 400),
                )
            )

    # ── Main scan ─────────────────────────────────────────────────

    async def scan(self) -> list[Vulnerability]:
        logger.info(f"[{self.name}] Starting admin endpoint & config file scan...")

        async with self._build_client() as client:
            await self._probe_admin_paths(client)
            await self._probe_config_files(client)

        logger.info(f"[{self.name}] Complete — {len(self.findings)} findings")
        self._log_scan_summary()
        return self.findings
