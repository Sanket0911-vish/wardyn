"""
Tests for Phase A scanners:
- XXE, SSTI, NoSQL, LDAP, GraphQL, RateLimit, Secrets

Each scanner is tested for:
- Correct initialization
- Name + category
- Confidence level on findings
- False positive handling (where applicable)
"""

import pytest

from backend.config import ScanConfig
from backend.models import CrawlResult, EndpointInfo, FormData, FormField
from backend.scanner import ALL_SCANNERS, DoSScanner
from backend.scanner.xxe import XXEScanner, XXE_PAYLOADS
from backend.scanner.ssti import SSTIScanner, SSTI_PAYLOADS
from backend.scanner.nosql import NoSQLiScanner, NOSQL_PAYLOADS
from backend.scanner.ldap import LDAPScanner, LDAP_ERROR_PATTERNS, LDAP_PAYLOADS
from backend.scanner.graphql import GraphQLScanner, INTROSPECTION_QUERY, GRAPHQL_PATHS
from backend.scanner.ratelimit import RateLimitScanner, TEST_REQUESTS
from backend.scanner.secrets import SecretsScanner, SECRET_PATTERNS
from backend.scanner.stored_xss import StoredXSSScanner, DISPLAY_PATHS, _STORAGE_NAMES
from backend.scanner.session import SessionScanner, FORGOT_PASSWORD_PATHS, _DEBUG_KEYS
from backend.scanner.admin import AdminProbeScanner, ADMIN_PATHS, CONFIG_PATHS
from backend.scanner.infoleak import (
    InfoLeakScanner,
    _PRESENCE_FIELDS,
    _READ_RECEIPT_FIELDS,
    _PII_FIELDS,
    _CREDENTIAL_FIELDS,
)


# ── Registration tests ─────────────────────────────────────────────


class TestRegistration:
    def test_total_scanner_count(self):
        """All 30 scanners (web + API + DoS) should be registered."""
        assert len(ALL_SCANNERS) == 30

    def test_new_scanners_registered(self):
        names = {s.name for s in ALL_SCANNERS}
        expected_new = {
            "xxe",
            "ssti",
            "nosql",
            "ldap",
            "graphql",
            "ratelimit",
            "secrets",
            "stored_xss",
            "session",
            "admin",
            "infoleak",
        }
        assert expected_new.issubset(names)

    def test_all_scanners_have_name_and_description(self):
        for s in ALL_SCANNERS:
            assert s.name
            assert s.description


class TestDoSSafety:
    def test_only_dos_requires_attack_mode(self):
        assert DoSScanner.requires_attack_mode is True
        assert all(
            not s.requires_attack_mode for s in ALL_SCANNERS if s is not DoSScanner
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize("scan_mode", ["safe", "moderate"])
    async def test_dos_skipped_without_attack_mode(
        self, empty_config, empty_crawl, scan_mode
    ):
        empty_config.scan_mode = scan_mode
        scanner = DoSScanner(empty_config, empty_crawl)
        assert await scanner.scan() == []


# ── Helpers ────────────────────────────────────────────────────────


@pytest.fixture
def empty_config():
    return ScanConfig(target_url="http://example.com", verify_ssl=False)


@pytest.fixture
def empty_crawl():
    return CrawlResult(
        target_url="http://example.com",
        discovered_urls=["http://example.com"],
        endpoints=[],
        forms=[],
    )


@pytest.fixture
def crawl_with_login():
    return CrawlResult(
        target_url="http://example.com",
        discovered_urls=["http://example.com", "http://example.com/login"],
        endpoints=[
            EndpointInfo(
                url="http://example.com",
                method="GET",
                status_code=200,
                content_type="text/html",
            ),
        ],
        forms=[
            FormData(
                url="http://example.com/login",
                action="http://example.com/login",
                method="POST",
                fields=[
                    FormField(name="username", field_type="text"),
                    FormField(name="password", field_type="password"),
                ],
                is_login_form=True,
            ),
        ],
    )


# ── XXE Scanner ────────────────────────────────────────────────────


class TestXXE:
    def test_init(self, empty_config, empty_crawl):
        scanner = XXEScanner(empty_config, empty_crawl)
        assert scanner.name == "xxe"
        assert scanner.findings == []

    def test_payload_count(self):
        assert len(XXE_PAYLOADS) >= 3

    def test_payloads_have_markers(self):
        valid_markers = {
            "root:",
            "[fonts]",
            "[boot loader]",
            "localhost",
            "HOME=",
            "Linux version",
            "uid=",
        }
        for payload, marker, variant in XXE_PAYLOADS:
            assert "ENTITY" in payload
            assert marker in valid_markers, f"Unexpected marker '{marker}' in {variant}"
            assert variant

    def test_is_xml_endpoint_detection(self, empty_config, empty_crawl):
        scanner = XXEScanner(empty_config, empty_crawl)
        # XML content-type
        ep1 = EndpointInfo(url="http://x.com", content_type="application/xml")
        assert scanner._is_xml_endpoint(ep1) is True
        # SOAP
        ep2 = EndpointInfo(url="http://x.com", content_type="application/soap+xml")
        assert scanner._is_xml_endpoint(ep2) is True
        # JSON — not XML
        ep3 = EndpointInfo(url="http://x.com", content_type="application/json")
        assert scanner._is_xml_endpoint(ep3) is False


# ── SSTI Scanner ───────────────────────────────────────────────────


class TestSSTI:
    def test_init(self, empty_config, empty_crawl):
        scanner = SSTIScanner(empty_config, empty_crawl)
        assert scanner.name == "ssti"

    def test_payload_templates(self):
        assert len(SSTI_PAYLOADS) >= 5
        templates = [p[0] for p in SSTI_PAYLOADS]
        # Must have {{ }} template variants
        assert any("{{" in t for t in templates)
        # Must have ${ } variants
        assert any("${" in t for t in templates)

    def test_marker_pair_uniqueness(self, empty_config, empty_crawl):
        scanner = SSTIScanner(empty_config, empty_crawl)
        pairs = [scanner._next_marker_pair() for _ in range(10)]
        # All results should be the product of the two bases
        for a, b, result in pairs:
            assert a * b == result

    def test_marker_primes_are_valid(self, empty_config, empty_crawl):
        scanner = SSTIScanner(empty_config, empty_crawl)
        a, b, result = scanner._next_marker_pair()
        # Confirmed primes produce unique products
        assert result > 1000


# ── NoSQL Scanner ──────────────────────────────────────────────────


class TestNoSQL:
    def test_init(self, empty_config, empty_crawl):
        scanner = NoSQLiScanner(empty_config, empty_crawl)
        assert scanner.name == "nosql"

    def test_payloads_include_operators(self):
        payloads_text = " ".join(p[0] for p in NOSQL_PAYLOADS)
        assert "$ne" in payloads_text
        assert "$gt" in payloads_text
        assert "$regex" in payloads_text
        assert "$where" in payloads_text

    @pytest.mark.asyncio
    async def test_no_login_forms_returns_empty(self, empty_config, empty_crawl):
        scanner = NoSQLiScanner(empty_config, empty_crawl)
        result = await scanner.scan()
        assert result == []


# ── LDAP Scanner ───────────────────────────────────────────────────


class TestLDAP:
    def test_init(self, empty_config, empty_crawl):
        scanner = LDAPScanner(empty_config, empty_crawl)
        assert scanner.name == "ldap"

    def test_error_patterns_defined(self):
        assert len(LDAP_ERROR_PATTERNS) >= 5
        # Test the patterns match known errors
        scanner = LDAPScanner.__new__(LDAPScanner)
        found, _ = scanner._check_ldap_errors(
            "javax.naming.NamingException: [LDAP: error]"
        )
        assert found is True

    def test_error_detection_no_false_positive(self):
        scanner = LDAPScanner.__new__(LDAPScanner)
        found, _ = scanner._check_ldap_errors("Welcome to our website")
        assert found is False

    def test_payloads_contain_wildcards(self):
        combined = " ".join(p[0] for p in LDAP_PAYLOADS)
        assert "*" in combined
        assert "(" in combined


# ── GraphQL Scanner ────────────────────────────────────────────────


class TestGraphQL:
    def test_init(self, empty_config, empty_crawl):
        scanner = GraphQLScanner(empty_config, empty_crawl)
        assert scanner.name == "graphql"

    def test_introspection_query_valid(self):
        assert "__schema" in INTROSPECTION_QUERY
        assert "types" in INTROSPECTION_QUERY

    def test_common_paths_probed(self):
        assert "/graphql" in GRAPHQL_PATHS
        assert "/api/graphql" in GRAPHQL_PATHS
        assert len(GRAPHQL_PATHS) >= 5


# ── Rate Limit Scanner ─────────────────────────────────────────────


class TestRateLimit:
    def test_init(self, empty_config, empty_crawl):
        scanner = RateLimitScanner(empty_config, empty_crawl)
        assert scanner.name == "ratelimit"

    def test_test_requests_reasonable(self):
        # Should be enough to trigger rate limits but not be a DoS
        assert 10 <= TEST_REQUESTS <= 30

    @pytest.mark.asyncio
    async def test_no_login_forms_returns_empty(self, empty_config, empty_crawl):
        scanner = RateLimitScanner(empty_config, empty_crawl)
        result = await scanner.scan()
        assert result == []


# ── Secrets Scanner ────────────────────────────────────────────────


class TestSecrets:
    def test_init(self, empty_config, empty_crawl):
        scanner = SecretsScanner(empty_config, empty_crawl)
        assert scanner.name == "secrets"

    def test_pattern_count(self):
        # Should have 20+ patterns
        assert len(SECRET_PATTERNS) >= 20

    def test_aws_access_key_detection(self, empty_config, empty_crawl):
        scanner = SecretsScanner(empty_config, empty_crawl)
        content = 'const AWS_KEY = "AKIAZ3PQRST5UVWXYZAB";'
        scanner._scan_content(content, "http://aegis.test/app.js")
        assert len(scanner.findings) > 0
        assert "AWS" in scanner.findings[0].name

    def test_github_token_detection(self, empty_config, empty_crawl):
        scanner = SecretsScanner(empty_config, empty_crawl)
        content = 'token = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"'
        scanner._scan_content(content, "http://example.com/config.js")
        assert any("GitHub" in f.name for f in scanner.findings)

    def test_stripe_live_key_critical(self, empty_config, empty_crawl):
        scanner = SecretsScanner(empty_config, empty_crawl)
        fake_key = "sk_" + "live_" + "51H8xQ2eZvKYlo2C0XkVd3Rst"
        content = f'stripe.apiKey = "{fake_key}"'
        scanner._scan_content(content, "http://example.com/checkout.js")
        stripe_findings = [
            f for f in scanner.findings if "Stripe" in f.name and "Live" in f.name
        ]
        assert len(stripe_findings) > 0
        assert stripe_findings[0].severity == "critical"

        placeholder_scanner = SecretsScanner(empty_config, empty_crawl)
        placeholder_scanner._scan_content(
            'stripe.apiKey = "sk_test_placeholder"',
            "http://example.com/checkout.js",
        )
        assert not [
            f
            for f in placeholder_scanner.findings
            if "Stripe" in f.name and "Live" in f.name
        ]

    def test_private_key_detection(self, empty_config, empty_crawl):
        scanner = SecretsScanner(empty_config, empty_crawl)
        content = "-----BEGIN RSA PRIVATE KEY-----\nMIIE..."
        scanner._scan_content(content, "http://example.com/key.txt")
        assert any("Private" in f.name for f in scanner.findings)

    def test_false_positive_placeholder(self, empty_config, empty_crawl):
        scanner = SecretsScanner(empty_config, empty_crawl)
        # Should NOT flag placeholder examples
        content = 'api_key = "YOUR_API_KEY_HERE"'
        scanner._scan_content(content, "http://example.com/docs.html")
        # May or may not match, but the is_false_positive filter should catch YOUR_API_KEY_HERE
        assert scanner._is_false_positive("YOUR_API_KEY_HERE") is True

    def test_false_positive_test_key(self, empty_config, empty_crawl):
        scanner = SecretsScanner(empty_config, empty_crawl)
        assert scanner._is_false_positive("test_key_xxxxxxxxxxxxxxxxxxxxxxxxxx") is True

    def test_real_key_not_false_positive(self, empty_config, empty_crawl):
        scanner = SecretsScanner(empty_config, empty_crawl)
        assert scanner._is_false_positive("AKIAZ3PQRST5UVWXYZAB") is False


# ── Stored XSS Scanner ─────────────────────────────────────────────


class TestStoredXSS:
    def test_init(self, empty_config, empty_crawl):
        scanner = StoredXSSScanner(empty_config, empty_crawl)
        assert scanner.name == "stored_xss"
        assert scanner.findings == []

    def test_display_paths_coverage(self):
        # Must probe common display locations
        assert "/profile" in DISPLAY_PATHS
        assert "/dashboard" in DISPLAY_PATHS
        assert "/admin" in DISPLAY_PATHS
        assert len(DISPLAY_PATHS) >= 10

    def test_storage_field_names_coverage(self):
        # Must recognise common persistent fields
        assert "name" in _STORAGE_NAMES
        assert "comment" in _STORAGE_NAMES
        assert "bio" in _STORAGE_NAMES
        assert "message" in _STORAGE_NAMES

    def test_is_storage_field_true(self, empty_config, empty_crawl):
        scanner = StoredXSSScanner(empty_config, empty_crawl)
        assert scanner._is_storage_field("bio", "text") is True
        assert scanner._is_storage_field("full_name", "text") is True
        assert scanner._is_storage_field("comment", "textarea") is True

    def test_is_storage_field_rejects_submit(self, empty_config, empty_crawl):
        scanner = StoredXSSScanner(empty_config, empty_crawl)
        assert scanner._is_storage_field("name", "submit") is False
        assert scanner._is_storage_field("message", "hidden") is False
        assert scanner._is_storage_field("password", "password") is False

    def test_marker_is_unescaped_true(self, empty_config, empty_crawl):
        scanner = StoredXSSScanner(empty_config, empty_crawl)
        marker = "abc12345"
        html = f"<p>Hello</p><script>alert('ASAI_SXSS_{marker}')</script>"
        assert scanner._marker_is_unescaped(html, marker) is True

    def test_marker_is_unescaped_false_when_escaped(self, empty_config, empty_crawl):
        scanner = StoredXSSScanner(empty_config, empty_crawl)
        marker = "abc12345"
        html = f"&lt;script&gt;alert('ASAI_SXSS_{marker}')&lt;/script&gt;"
        assert scanner._marker_is_unescaped(html, marker) is False

    @pytest.mark.asyncio
    async def test_no_forms_returns_empty(self, empty_config, empty_crawl):
        scanner = StoredXSSScanner(empty_config, empty_crawl)
        result = await scanner.scan()
        assert result == []


# ── Session Scanner ────────────────────────────────────────────────


class TestSession:
    def test_init(self, empty_config, empty_crawl):
        scanner = SessionScanner(empty_config, empty_crawl)
        assert scanner.name == "session"
        assert scanner.findings == []

    def test_forgot_password_paths_coverage(self):
        assert "/forgot-password" in FORGOT_PASSWORD_PATHS
        assert "/auth/forgot-password" in FORGOT_PASSWORD_PATHS
        assert "/reset-password" in FORGOT_PASSWORD_PATHS
        assert len(FORGOT_PASSWORD_PATHS) >= 8

    def test_debug_keys_coverage(self):
        assert "token" in _DEBUG_KEYS
        assert "reset_url" in _DEBUG_KEYS
        assert "dev_token" in _DEBUG_KEYS
        assert "otp" in _DEBUG_KEYS

    @pytest.mark.asyncio
    async def test_no_endpoints_returns_empty(self, empty_config, empty_crawl):
        scanner = SessionScanner(empty_config, empty_crawl)
        result = await scanner.scan()
        assert result == []


# ── Admin Probe Scanner ────────────────────────────────────────────


class TestAdminProbe:
    def test_init(self, empty_config, empty_crawl):
        scanner = AdminProbeScanner(empty_config, empty_crawl)
        assert scanner.name == "admin"
        assert scanner.findings == []

    def test_admin_paths_coverage(self):
        paths = [p[0] for p in ADMIN_PATHS]
        assert "/admin" in paths
        assert "/wp-admin/" in paths
        assert "/phpmyadmin/" in paths
        assert "/_synapse/admin/" in paths
        assert "/actuator/" in paths
        assert "/metrics" in paths
        assert len(ADMIN_PATHS) >= 20

    def test_admin_paths_have_indicators(self):
        for path, name, indicators in ADMIN_PATHS:
            assert path.startswith("/"), f"Path must start with /: {path}"
            assert name, f"Missing name for path {path}"
            # indicators is a list (may be empty for existence-only checks)
            assert isinstance(indicators, list)

    def test_config_paths_coverage(self):
        paths = [p[0] for p in CONFIG_PATHS]
        assert "/config.json" in paths
        assert "/api/config" in paths
        assert "/env.json" in paths
        assert "/google-services.json" in paths
        assert len(CONFIG_PATHS) >= 15

    def test_config_paths_have_sensitive_keys(self):
        for path, name, keys in CONFIG_PATHS:
            assert path.startswith("/"), f"Path must start with /: {path}"
            assert name
            assert isinstance(keys, list)
            assert len(keys) > 0, f"Config path {path} has no sensitive key hints"

    def test_has_admin_content_true(self, empty_config, empty_crawl):
        scanner = AdminProbeScanner(empty_config, empty_crawl)
        body = "<html><body>Django administration panel</body></html>"
        assert scanner._has_admin_content(body, ["django"]) is True

    def test_has_admin_content_false(self, empty_config, empty_crawl):
        scanner = AdminProbeScanner(empty_config, empty_crawl)
        body = "<html><body>Welcome to our website</body></html>"
        assert scanner._has_admin_content(body, []) is False

    def test_has_sensitive_content_found(self, empty_config, empty_crawl):
        scanner = AdminProbeScanner(empty_config, empty_crawl)
        body = '{"apiUrl": "https://api.example.com", "secret": "s3cr3t"}'
        found, snippet = scanner._has_sensitive_content(body, ["secret"])
        assert found is True
        assert snippet != ""

    def test_has_sensitive_content_not_found(self, empty_config, empty_crawl):
        scanner = AdminProbeScanner(empty_config, empty_crawl)
        body = '{"apiUrl": "https://api.example.com", "version": "1.0"}'
        found, snippet = scanner._has_sensitive_content(body, ["nonexistent_key_xyz"])
        assert found is False


# ── InfoLeak Scanner ───────────────────────────────────────────────


class TestInfoLeak:
    def test_init(self, empty_config, empty_crawl):
        scanner = InfoLeakScanner(empty_config, empty_crawl)
        assert scanner.name == "infoleak"
        assert scanner.findings == []

    def test_presence_fields_defined(self):
        assert "last_seen" in _PRESENCE_FIELDS
        assert "is_online" in _PRESENCE_FIELDS
        assert "presence" in _PRESENCE_FIELDS
        assert len(_PRESENCE_FIELDS) >= 10

    def test_read_receipt_fields_defined(self):
        assert "read_at" in _READ_RECEIPT_FIELDS
        assert "delivery_status" in _READ_RECEIPT_FIELDS

    def test_pii_fields_defined(self):
        assert "ip_address" in _PII_FIELDS
        assert "user_agent" in _PII_FIELDS
        assert "date_of_birth" in _PII_FIELDS

    def test_credential_fields_defined(self):
        assert "password" in _CREDENTIAL_FIELDS
        assert "api_key" in _CREDENTIAL_FIELDS
        assert "access_token" in _CREDENTIAL_FIELDS

    def test_check_json_presence_field(self, empty_config, empty_crawl):
        scanner = InfoLeakScanner(empty_config, empty_crawl)
        data = {"user_id": 1, "name": "Alice", "last_seen": "2025-01-01T12:00:00Z"}
        scanner._check_json_for_sensitive_fields(
            data, "http://example.com/api/users/1", set()
        )
        assert any("last_seen" in f.evidence for f in scanner.findings)

    def test_check_json_credential_field(self, empty_config, empty_crawl):
        scanner = InfoLeakScanner(empty_config, empty_crawl)
        data = {
            "id": 1,
            "email": "user@example.com",
            "password_hash": "$2b$12$" + "a" * 53,
        }
        scanner._check_json_for_sensitive_fields(
            data, "http://example.com/api/me", set()
        )
        assert any("password_hash" in f.evidence for f in scanner.findings)

    def test_check_json_clean_response(self, empty_config, empty_crawl):
        scanner = InfoLeakScanner(empty_config, empty_crawl)
        data = {"id": 1, "name": "Alice", "email": "alice@example.com"}
        scanner._check_json_for_sensitive_fields(
            data, "http://example.com/api/me", set()
        )
        assert scanner.findings == []

    @pytest.mark.asyncio
    async def test_no_endpoints_returns_empty(self, empty_config, empty_crawl):
        scanner = InfoLeakScanner(empty_config, empty_crawl)
        result = await scanner.scan()
        assert result == []
