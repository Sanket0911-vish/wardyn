"""
Wardyn - Information Leakage & Version Vulnerability Scanner

Three detection classes:

1. Sensitive Field Exposure in API Responses
   Fetches JSON API endpoints and inspects response keys for fields that
   reveal private activity data: presence status, last-seen timestamps,
   read receipts, IP addresses, device info, and credential hashes.
   These are common in chat apps (Matrix, Slack-like), social platforms,
   and REST APIs that over-expose user objects.

2. Version Disclosure in Response Body
   Scans HTML meta generator tags, JSON `version`/`build` fields, and
   HTML comments for software version strings — supplementing the
   Server/X-Powered-By header checks already performed by HeadersScanner.

3. Known Vulnerable Version Detection (CVE Database)
   Matches any disclosed version (from headers or body) against a curated
   table of software versions with known critical CVEs and flags them with
   CVE ID, description, and severity. No external API call is made.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

import httpx
from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner


# ── Sensitive field definitions ───────────────────────────────────────────────

# Fields that expose personal activity / presence data
_PRESENCE_FIELDS = {
    "last_seen",
    "last_active",
    "last_active_ago",
    "last_seen_ago",
    "presence",
    "presence_status",
    "presencestatus",
    "is_online",
    "online",
    "online_status",
    "currently_active",
    "active",
    "active_at",
    "activity",
    "activity_status",
    "idle_since",
    "idle",
}

# Read receipt / delivery status fields
_READ_RECEIPT_FIELDS = {
    "read_at",
    "read_by",
    "read_receipt",
    "read_receipts",
    "seen_at",
    "seen_by",
    "delivery_status",
    "delivered_at",
    "message_read",
    "viewed_at",
}

# Personal / identity fields that should never be in unauthenticated responses
_PII_FIELDS = {
    "ip_address",
    "ip",
    "user_ip",
    "client_ip",
    "remote_ip",
    "user_agent",
    "device_info",
    "device_fingerprint",
    "fingerprint",
    "location",
    "geo_location",
    "latitude",
    "longitude",
    "geo",
    "date_of_birth",
    "dob",
    "birth_date",
    "ssn",
    "national_id",
    "phone",
    "phone_number",
    "mobile",
    "cell",
}

# Credential / secret fields that should never appear in API responses
_CREDENTIAL_FIELDS = {
    "password",
    "password_hash",
    "hashed_password",
    "passwd",
    "private_key",
    "secret_key",
    "api_key",
    "access_token",
    "refresh_token",
    "session_token",
    "auth_token",
}

# All sensitive fields combined
_ALL_SENSITIVE: set[str] = (
    _PRESENCE_FIELDS | _READ_RECEIPT_FIELDS | _PII_FIELDS | _CREDENTIAL_FIELDS
)

# Category labels for reporting
_FIELD_CATEGORY: dict[str, str] = {}
for _f in _PRESENCE_FIELDS:
    _FIELD_CATEGORY[_f] = "presence/activity"
for _f in _READ_RECEIPT_FIELDS:
    _FIELD_CATEGORY[_f] = "read-receipt/delivery"
for _f in _PII_FIELDS:
    _FIELD_CATEGORY[_f] = "PII"
for _f in _CREDENTIAL_FIELDS:
    _FIELD_CATEGORY[_f] = "credentials"

# URL path keywords that suggest JSON API responses worth scanning
_API_PATH_KEYWORDS = (
    "/api/",
    "/v1/",
    "/v2/",
    "/v3/",
    "/rest/",
    "/users",
    "/user/",
    "/profile",
    "/account",
    "/members",
    "/me",
    "/room",
    "/rooms",
    "/messages",
    "/events",
    "/timeline",
)


# ── Version extraction ────────────────────────────────────────────────────────

# Regex to find version strings in HTML meta, comments, and JSON
_META_GENERATOR_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']',
    re.I,
)
_HTML_COMMENT_VERSION_RE = re.compile(
    r"<!--[^>]*v?(\d+\.\d+[\.\d]*)[^>]*-->",
    re.I,
)
_JSON_VERSION_RE = re.compile(
    r'"(?:version|build|buildVersion|appVersion|serverVersion|sw_version)"'
    r'\s*:\s*"([^"]+)"',
    re.I,
)


# ── CVE database ─────────────────────────────────────────────────────────────
# Format: (software_keyword_lower, version_prefix) -> (CVE, description, severity)
# version_prefix uses str.startswith() — keep prefixes specific enough to avoid
# false positives but not so specific that patch releases are missed.

_CVE_DB: dict[tuple[str, str], tuple[str, str, Severity]] = {
    # ── Apache HTTP Server ────────────────────────────────────────
    ("apache", "2.4.49"): (
        "CVE-2021-41773",
        "Path traversal + RCE (Apachegeddon)",
        Severity.CRITICAL,
    ),
    ("apache", "2.4.50"): (
        "CVE-2021-42013",
        "Path traversal + RCE (incomplete fix for 41773)",
        Severity.CRITICAL,
    ),
    # ── Nginx ─────────────────────────────────────────────────────
    ("nginx", "1.18"): (
        "CVE-2021-23017",
        "DNS resolver heap buffer overflow (off-by-one)",
        Severity.HIGH,
    ),
    ("nginx", "1.20.0"): (
        "CVE-2021-23017",
        "DNS resolver heap buffer overflow",
        Severity.HIGH,
    ),
    # ── OpenSSL ───────────────────────────────────────────────────
    ("openssl", "1.0.1"): (
        "CVE-2014-0160",
        "Heartbleed — remote heap memory disclosure",
        Severity.CRITICAL,
    ),
    ("openssl", "1.0.2"): (
        "CVE-2016-0800",
        "DROWN — SSLv2 cross-protocol decryption",
        Severity.HIGH,
    ),
    ("openssl", "3.0.0"): (
        "CVE-2022-3602",
        "X.509 cert verification buffer overflow",
        Severity.HIGH,
    ),
    ("openssl", "3.0.1"): (
        "CVE-2022-3602",
        "X.509 cert verification buffer overflow",
        Severity.HIGH,
    ),
    # ── PHP ───────────────────────────────────────────────────────
    ("php", "7.4."): ("CVE-2020-7068", "Use-after-free in GD extension", Severity.HIGH),
    ("php", "8.0."): (
        "CVE-2021-21708",
        "Use-after-free in array operations",
        Severity.HIGH,
    ),
    ("php", "8.1.0"): (
        "CVE-2022-31628",
        "Heap corruption in date/time library",
        Severity.HIGH,
    ),
    # ── Spring Framework ──────────────────────────────────────────
    ("spring", "5.3."): (
        "CVE-2022-22965",
        "Spring4Shell — RCE via DataBinder",
        Severity.CRITICAL,
    ),
    ("spring", "5.2."): (
        "CVE-2022-22965",
        "Spring4Shell — RCE via DataBinder",
        Severity.CRITICAL,
    ),
    # ── Log4j ─────────────────────────────────────────────────────
    ("log4j", "2.14"): (
        "CVE-2021-44228",
        "Log4Shell — JNDI injection remote code execution",
        Severity.CRITICAL,
    ),
    ("log4j", "2.15"): (
        "CVE-2021-45046",
        "Log4Shell incomplete fix — context lookup RCE",
        Severity.CRITICAL,
    ),
    ("log4j", "2.16"): (
        "CVE-2021-45105",
        "Log4j infinite recursion DoS",
        Severity.HIGH,
    ),
    # ── WordPress ─────────────────────────────────────────────────
    ("wordpress", "5.0"): (
        "CVE-2019-8942",
        "Authenticated file upload leading to RCE",
        Severity.HIGH,
    ),
    ("wordpress", "5.8"): (
        "CVE-2022-21661",
        "SQL injection via WP_Query",
        Severity.CRITICAL,
    ),
    ("wordpress", "6.0"): (
        "CVE-2022-3590",
        "Unauthenticated blind SSRF",
        Severity.HIGH,
    ),
    # ── Drupal ────────────────────────────────────────────────────
    ("drupal", "7.5"): (
        "CVE-2014-3704",
        "Drupalgeddon — SQL injection leading to full takeover",
        Severity.CRITICAL,
    ),
    ("drupal", "8.5"): (
        "CVE-2018-7600",
        "Drupalgeddon2 — unauthenticated RCE",
        Severity.CRITICAL,
    ),
    ("drupal", "8.6"): (
        "CVE-2018-7602",
        "Drupalgeddon3 — authenticated RCE",
        Severity.CRITICAL,
    ),
    # ── Joomla ────────────────────────────────────────────────────
    ("joomla", "3.4"): (
        "CVE-2015-8562",
        "PHP object injection leading to RCE",
        Severity.CRITICAL,
    ),
    ("joomla", "3.9"): ("CVE-2019-18674", "SQL injection in com_fields", Severity.HIGH),
    # ── Apache Tomcat ─────────────────────────────────────────────
    ("tomcat", "9.0."): (
        "CVE-2020-1938",
        "Ghostcat — AJP file read/inclusion (RCE with upload)",
        Severity.HIGH,
    ),
    ("tomcat", "10.0"): (
        "CVE-2021-41079",
        "DoS via specially crafted TLS handshake packet",
        Severity.HIGH,
    ),
    # ── Redis ─────────────────────────────────────────────────────
    ("redis", "6.0"): (
        "CVE-2022-0543",
        "Lua sandbox escape via package object — RCE",
        Severity.CRITICAL,
    ),
    ("redis", "6.2."): ("CVE-2022-0543", "Lua sandbox escape — RCE", Severity.CRITICAL),
    # ── jQuery ────────────────────────────────────────────────────
    ("jquery", "1."): (
        "CVE-2019-11358",
        "Prototype pollution in jQuery.extend()",
        Severity.HIGH,
    ),
    ("jquery", "2."): (
        "CVE-2019-11358",
        "Prototype pollution in jQuery.extend()",
        Severity.HIGH,
    ),
    ("jquery", "3.0."): (
        "CVE-2019-11358",
        "Prototype pollution in jQuery.extend()",
        Severity.HIGH,
    ),
    ("jquery", "3.1."): (
        "CVE-2019-11358",
        "Prototype pollution in jQuery.extend()",
        Severity.HIGH,
    ),
    ("jquery", "3.2."): (
        "CVE-2019-11358",
        "Prototype pollution in jQuery.extend()",
        Severity.HIGH,
    ),
    ("jquery", "3.3."): (
        "CVE-2019-11358",
        "Prototype pollution in jQuery.extend()",
        Severity.HIGH,
    ),
    ("jquery", "3.4.0"): (
        "CVE-2019-11358",
        "Prototype pollution in jQuery.extend()",
        Severity.HIGH,
    ),
    # ── Node.js ───────────────────────────────────────────────────
    ("node", "14."): (
        "CVE-2021-22960",
        "HTTP request smuggling via chunked transfer encoding",
        Severity.HIGH,
    ),
    ("node", "16."): (
        "CVE-2022-32215",
        "HTTP request smuggling — LLHTTP parser",
        Severity.HIGH,
    ),
    # ── Express ───────────────────────────────────────────────────
    ("express", "4.17"): (
        "CVE-2022-24999",
        "Prototype pollution in qs query string parsing",
        Severity.MEDIUM,
    ),
    # ── Struts ────────────────────────────────────────────────────
    ("struts", "2.3"): (
        "CVE-2017-5638",
        "Jakarta Multipart RCE (Equifax breach vector)",
        Severity.CRITICAL,
    ),
    ("struts", "2.5."): (
        "CVE-2018-11776",
        "RCE via namespace value without value parameter",
        Severity.CRITICAL,
    ),
}


class InfoLeakScanner(BaseScanner):
    name = "infoleak"
    description = "Sensitive Field Exposure & Known Vulnerable Version Scanner"

    # ── Helper: collect disclosed versions ───────────────────────

    def _extract_versions_from_response(
        self, resp: httpx.Response
    ) -> list[tuple[str, str]]:
        """
        Return list of (software_keyword, version_string) pairs found in
        the response headers and body.
        """
        found: list[tuple[str, str]] = []
        body = resp.text

        # Server / X-Powered-By headers (supplement HeadersScanner)
        for header in ("server", "x-powered-by", "x-generator", "x-drupal-cache"):
            val = resp.headers.get(header, "")
            if val:
                found.append(("header:" + header, val))

        # HTML meta generator: <meta name="generator" content="WordPress 6.0.1">
        for m in _META_GENERATOR_RE.finditer(body):
            found.append(("meta:generator", m.group(1)))

        # JSON version fields
        for m in _JSON_VERSION_RE.finditer(body):
            found.append(("json:version", m.group(1)))

        # HTML comments containing version numbers
        for m in _HTML_COMMENT_VERSION_RE.finditer(body):
            found.append(("html:comment", m.group(1)))

        return found

    def _match_cve(
        self, software_hint: str, version_string: str
    ) -> list[tuple[str, str, str, Severity]]:
        """
        Match a (software, version) pair against the CVE database.
        Returns list of (cve_id, description, version_string, severity).
        """
        hint_lower = software_hint.lower()
        ver_lower = version_string.lower()
        results = []

        for (kw, prefix), (cve_id, desc, sev) in _CVE_DB.items():
            if kw in hint_lower and ver_lower.startswith(prefix):
                results.append((cve_id, desc, version_string, sev))

        # If hint is just a version string (from JSON/comment), try all keywords
        if ":" in software_hint:  # e.g., "meta:generator"
            for (kw, prefix), (cve_id, desc, sev) in _CVE_DB.items():
                if kw in ver_lower and ver_lower.find(prefix) != -1:
                    results.append((cve_id, desc, version_string, sev))

        return results

    # ── Test 1: Sensitive field exposure ─────────────────────────

    async def _scan_api_responses(self, client: httpx.AsyncClient) -> None:
        """Check API JSON responses for sensitive field exposure."""
        reported_fields: set[str] = set()
        scanned = 0

        for endpoint in self.crawl_result.endpoints:
            url = endpoint.url
            # Only scan endpoints that look like API routes
            parsed = urlparse(url)
            is_api = any(kw in parsed.path.lower() for kw in _API_PATH_KEYWORDS)
            is_json = "json" in (endpoint.content_type or "").lower()
            if not is_api and not is_json:
                continue

            resp = await self._request(client, "GET", url)
            if resp is None:
                continue

            content_type = resp.headers.get("content-type", "")
            if "json" not in content_type:
                continue

            try:
                data = resp.json()
            except Exception:
                continue

            scanned += 1
            self._check_json_for_sensitive_fields(data, url, reported_fields)

        logger.debug(
            f"[{self.name}] Scanned {scanned} API endpoints for sensitive fields"
        )

    @staticmethod
    def _is_sensitive_value(key_lower: str, value: object) -> bool:
        """
        Return True only when the field value looks genuinely sensitive.
        Filters out empty values, placeholders, booleans, and short strings
        that are clearly not real secrets/PII.
        """
        if value is None or value == "" or value == [] or value == {}:
            return False

        str_val = str(value).strip()

        # Skip obvious non-values
        if str_val.lower() in (
            "null",
            "none",
            "undefined",
            "n/a",
            "false",
            "true",
            "0",
            "1",
        ):
            return False

        if key_lower in _CREDENTIAL_FIELDS:
            # Credential values must be at least 16 chars to be a real secret
            return len(str_val) >= 16

        if key_lower in _PII_FIELDS:
            # Must have at least 3 chars and not be a trivial placeholder
            return len(str_val) >= 3

        # Presence / read-receipt: any non-trivial value is worth noting
        return True

    def _check_json_for_sensitive_fields(
        self,
        data: object,
        url: str,
        reported: set[str],
    ) -> None:
        """Recursively walk a JSON object and flag sensitive fields."""
        if isinstance(data, dict):
            for key, value in data.items():
                key_lower = key.lower().replace("-", "_")
                if key_lower in _ALL_SENSITIVE and key_lower not in reported:
                    category = _FIELD_CATEGORY.get(key_lower, "sensitive")

                    # Validate the value looks genuinely sensitive before flagging
                    if not self._is_sensitive_value(key_lower, value):
                        continue

                    reported.add(key_lower)

                    # Severity: only escalate to CRITICAL/HIGH for credentials/PII
                    # with validated values; presence/receipt fields are LOW
                    if key_lower in _CREDENTIAL_FIELDS:
                        sev = (
                            Severity.HIGH
                        )  # not CRITICAL — we can't confirm it's unauth
                        conf = "medium"
                    elif key_lower in _PII_FIELDS:
                        sev = Severity.MEDIUM
                        conf = "medium"
                    else:
                        # presence/activity and read-receipt — informational only
                        sev = Severity.LOW
                        conf = "low"

                    self._add_finding(
                        Vulnerability(
                            name=f"Sensitive Field Exposed in API Response: '{key}'",
                            category="Sensitive Data Exposure",
                            severity=sev,
                            url=url,
                            method="GET",
                            evidence=(
                                f"Field '{key}' ({category}) present in JSON response. "
                                f"Value type: {type(value).__name__}"
                            ),
                            description=(
                                f"The API endpoint at {url} returns the field '{key}' "
                                f"({category}) in its response. "
                                + {
                                    "presence/activity": (
                                        "Presence and activity fields reveal when a user "
                                        "was last online, undermining privacy and enabling "
                                        "stalking or social engineering attacks."
                                    ),
                                    "read-receipt/delivery": (
                                        "Read-receipt fields expose whether a user has "
                                        "seen a message, violating communication privacy."
                                    ),
                                    "PII": (
                                        "Personally identifiable information (IP address, "
                                        "device info, location) should never appear in API "
                                        "responses accessible to other users."
                                    ),
                                    "credentials": (
                                        "Credential fields (password hashes, tokens, keys) "
                                        "must never be included in API responses. "
                                        "This is a critical data exposure."
                                    ),
                                }.get(
                                    category,
                                    "This data is sensitive and should be access-controlled.",
                                )
                            ),
                            impact=(
                                "Users' private activity, location, or credentials are "
                                "exposed to anyone who can call this API endpoint, "
                                "enabling surveillance, account takeover, or privacy violations."
                            ),
                            recommendation=(
                                "1. Implement field-level access control — only return "
                                "fields the requesting user is authorized to see.\n"
                                "2. Use explicit response serializers/DTOs that whitelist "
                                "fields rather than serializing entire model objects.\n"
                                "3. For presence/activity: make these opt-in features with "
                                "privacy controls per user.\n"
                                "4. For credentials: never serialize secret fields — "
                                "add `@JsonIgnore` / `exclude_fields` / `write_only=True`."
                            ),
                            confidence=conf,
                        )
                    )

                # Recurse into nested objects
                elif isinstance(value, (dict, list)):
                    self._check_json_for_sensitive_fields(value, url, reported)

        elif isinstance(data, list):
            for item in data[:5]:  # Only check first 5 items
                self._check_json_for_sensitive_fields(item, url, reported)

    # ── Test 2 & 3: Version disclosure + CVE matching ────────────

    async def _scan_version_disclosure(self, client: httpx.AsyncClient) -> None:
        """Check pages for version strings and match against CVE database."""
        cve_reported: set[str] = set()
        version_reported: set[str] = set()

        urls_to_check = [self.crawl_result.target_url]
        for ep in self.crawl_result.endpoints[:5]:
            urls_to_check.append(ep.url)

        for url in urls_to_check:
            resp = await self._request(client, "GET", url)
            if resp is None:
                continue

            version_pairs = self._extract_versions_from_response(resp)
            for source, version_str in version_pairs:
                # ── CVE matching ──────────────────────────────
                for cve_id, cve_desc, matched_ver, cve_sev in self._match_cve(
                    source, version_str
                ):
                    dedup = f"{cve_id}:{matched_ver}"
                    if dedup in cve_reported:
                        continue
                    cve_reported.add(dedup)
                    self._add_finding(
                        Vulnerability(
                            name=f"Known Vulnerable Version — {cve_id}",
                            category="Vulnerable and Outdated Components",
                            severity=cve_sev,
                            url=url,
                            evidence=(
                                f"Detected version: {version_str!r} (from {source}). "
                                f"Matched CVE: {cve_id}"
                            ),
                            description=(
                                f"The application appears to be running a version of "
                                f"software with a known critical vulnerability.\n\n"
                                f"CVE: {cve_id}\n"
                                f"Summary: {cve_desc}\n"
                                f"Detected version string: {version_str}"
                            ),
                            impact=(
                                f"This CVE may allow an attacker to {cve_desc.lower()}. "
                                f"Exploit code for {cve_id} is publicly available."
                            ),
                            recommendation=(
                                f"1. Immediately update to the latest patched version.\n"
                                f"2. Check the official advisory for {cve_id} at "
                                f"https://nvd.nist.gov/vuln/detail/{cve_id}\n"
                                f"3. Review your patch management process to prevent "
                                f"running outdated software in production.\n"
                                f"4. Hide version strings to reduce attack surface "
                                f"(though this is not a fix — patching is)."
                            ),
                            confidence="medium",  # version string match, not exploitation
                        )
                    )

                # ── Version disclosure (body source only) ─────
                if source.startswith(("meta:", "json:", "html:")):
                    dedup_v = f"version_body:{version_str[:30]}"
                    if dedup_v in version_reported:
                        continue
                    version_reported.add(dedup_v)
                    self._add_finding(
                        Vulnerability(
                            name="Software Version Disclosed in Response Body",
                            category="Security Misconfiguration",
                            severity=Severity.LOW,
                            url=url,
                            evidence=f"{source}: {version_str!r}",
                            description=(
                                f"The response body at {url} discloses a software "
                                f"version string ({version_str!r}) via {source}. "
                                f"Knowing exact versions helps attackers find "
                                f"matching CVEs and tailor exploits."
                            ),
                            impact=(
                                "Version information accelerates vulnerability research "
                                "and exploit selection by attackers."
                            ),
                            recommendation=(
                                "1. Remove version strings from HTML meta tags, "
                                "comments, and JSON responses.\n"
                                "2. For CMS platforms: disable generator meta tags.\n"
                                "   WordPress: remove_action('wp_head', 'wp_generator');\n"
                                "3. Remove version fields from public API responses."
                            ),
                            confidence="high",
                        )
                    )

    # ── Main scan ─────────────────────────────────────────────────

    async def scan(self) -> list[Vulnerability]:
        logger.info(f"[{self.name}] Starting information leakage scan...")

        async with self._build_client() as client:
            await self._scan_api_responses(client)
            await self._scan_version_disclosure(client)

        logger.info(f"[{self.name}] Complete — {len(self.findings)} findings")
        self._log_scan_summary()
        return self.findings
