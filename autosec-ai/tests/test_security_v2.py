"""
Tests for Phase 1 hardening:
- Field encryption (crypto.py)
- Plan tier enforcement (plans.py)
- Legal constants (legal.py)
- Docker sandbox toggle
"""

import os
from datetime import datetime, timezone, timedelta


from backend.utils.plans import (
    PLANS,
    get_plan,
    check_scan_quota,
    validate_scan_request,
    should_reset_monthly_counter,
)
from backend.utils.legal import TOS_VERSION, TOS_TEXT, PER_SCAN_AUTHORIZATION_NOTICE
from backend.tools.tool_runner import ToolRunner, DOCKER_IMAGES


# ══════════════════════════════════════════════════════════════════
# ENCRYPTION
# ══════════════════════════════════════════════════════════════════


class TestCrypto:
    def setup_method(self):
        # Ensure key is set
        os.environ["AUTOSECAI_ENCRYPTION_KEY"] = "test-key-at-least-16-chars-long"
        # Clear cache
        from backend.utils import crypto

        crypto._get_key.cache_clear()

    def test_encrypt_roundtrip(self):
        from backend.utils.crypto import encrypt_field, decrypt_field

        plain = "my-secret-api-token-abc123"
        encrypted = encrypt_field(plain)
        assert encrypted.startswith("enc:")
        assert plain not in encrypted  # plaintext not leaked
        decrypted = decrypt_field(encrypted)
        assert decrypted == plain

    def test_encrypt_empty_string(self):
        from backend.utils.crypto import encrypt_field, decrypt_field

        assert encrypt_field("") == ""
        assert decrypt_field("") == ""

    def test_decrypt_legacy_plaintext(self):
        """Legacy unencrypted values should pass through."""
        from backend.utils.crypto import decrypt_field

        assert decrypt_field("old-plaintext-value") == "old-plaintext-value"

    def test_is_encrypted(self):
        from backend.utils.crypto import is_encrypted

        assert is_encrypted("enc:ABC123") is True
        assert is_encrypted("plain text") is False
        assert is_encrypted("") is False

    def test_no_key_fails_closed(self):
        """Without a key, encryption must fail closed."""
        import pytest
        from backend.utils import crypto
        from backend.utils.crypto import (
            EncryptionConfigurationError,
            encrypt_field,
            is_configured,
        )

        os.environ.pop("AUTOSECAI_ENCRYPTION_KEY", None)
        crypto._get_key.cache_clear()
        try:
            assert is_configured() is False
            with pytest.raises(EncryptionConfigurationError):
                encrypt_field("hello")
        finally:
            os.environ["AUTOSECAI_ENCRYPTION_KEY"] = "test-key-at-least-16-chars-long"
            crypto._get_key.cache_clear()


# ══════════════════════════════════════════════════════════════════
# PLAN TIERS
# ══════════════════════════════════════════════════════════════════


class TestPlanTiers:
    def test_all_plans_defined(self):
        assert "free" in PLANS
        assert "pro" in PLANS
        assert "enterprise" in PLANS

    def test_free_plan_limits(self):
        free = get_plan("free")
        assert free.scans_per_month == 5
        assert free.max_pages_per_scan == 25
        assert free.max_crawl_depth == 2
        assert "quick" in free.allowed_policies
        assert free.allow_auth_scanning is False

    def test_pro_plan_limits(self):
        pro = get_plan("pro")
        assert pro.scans_per_month == 100
        assert pro.allow_auth_scanning is True

    def test_enterprise_plan_limits(self):
        ent = get_plan("enterprise")
        assert ent.scans_per_month >= 1000

    def test_unknown_plan_defaults_to_free(self):
        unknown = get_plan("nonexistent")
        assert unknown.name == "free"

    def test_quota_allowed_under_limit(self):
        allowed, reason = check_scan_quota("free", 3)
        assert allowed is True
        assert reason == ""

    def test_quota_denied_at_limit(self):
        allowed, reason = check_scan_quota("free", 5)
        assert allowed is False
        assert "limit" in reason.lower()

    def test_quota_denied_over_limit(self):
        allowed, reason = check_scan_quota("free", 100)
        assert allowed is False

    def test_deep_policy_blocked_on_free(self):
        allowed, reason = validate_scan_request("free", "deep", 20, 2, has_auth=False)
        assert allowed is False
        assert "deep" in reason.lower() or "policy" in reason.lower()

    def test_pages_limit_enforced(self):
        allowed, reason = validate_scan_request(
            "free", "standard", 500, 2, has_auth=False
        )
        assert allowed is False
        assert "pages" in reason.lower()

    def test_auth_scanning_blocked_on_free(self):
        allowed, reason = validate_scan_request(
            "free", "standard", 20, 2, has_auth=True
        )
        assert allowed is False
        assert "authenticated" in reason.lower() or "auth" in reason.lower()

    def test_pro_allows_auth_scanning(self):
        allowed, reason = validate_scan_request("pro", "deep", 150, 4, has_auth=True)
        assert allowed is True


# ══════════════════════════════════════════════════════════════════
# MONTHLY RESET LOGIC
# ══════════════════════════════════════════════════════════════════


class TestMonthlyReset:
    def test_reset_if_none(self):
        assert should_reset_monthly_counter(None) is True

    def test_no_reset_same_month(self):
        now = datetime.now(timezone.utc)
        assert should_reset_monthly_counter(now) is False

    def test_reset_previous_month(self):
        # Naive datetime from 60 days ago
        old = datetime.now(timezone.utc) - timedelta(days=60)
        assert should_reset_monthly_counter(old) is True


# ══════════════════════════════════════════════════════════════════
# LEGAL CONSTANTS
# ══════════════════════════════════════════════════════════════════


class TestLegal:
    def test_tos_version_set(self):
        assert TOS_VERSION
        assert len(TOS_VERSION) > 0

    def test_tos_text_has_key_clauses(self):
        lower = TOS_TEXT.lower()
        assert "authoriz" in lower
        assert "non-destructive" in lower or "non destructive" in lower
        assert "responsib" in lower
        assert "warranty" in lower

    def test_authorization_notice_exists(self):
        assert PER_SCAN_AUTHORIZATION_NOTICE
        assert "authoriz" in PER_SCAN_AUTHORIZATION_NOTICE.lower()


# ══════════════════════════════════════════════════════════════════
# DOCKER SANDBOX
# ══════════════════════════════════════════════════════════════════


class TestDockerSandbox:
    def test_docker_images_defined(self):
        assert "nmap" in DOCKER_IMAGES
        assert "nuclei" in DOCKER_IMAGES
        assert "curl" in DOCKER_IMAGES

    def test_wrap_unchanged_when_docker_disabled(self):
        """With USE_DOCKER=false, commands pass through unchanged."""
        import backend.tools.tool_runner as tr

        original_docker = tr.USE_DOCKER
        tr.USE_DOCKER = False
        try:
            wrapped = ToolRunner._wrap_with_docker(
                ["nmap", "-sV", "example.com"], "nmap"
            )
            assert wrapped == ["nmap", "-sV", "example.com"]
        finally:
            tr.USE_DOCKER = original_docker

    def test_docker_availability_check(self):
        """Should return boolean without crashing."""
        assert isinstance(ToolRunner.docker_available(), bool)
