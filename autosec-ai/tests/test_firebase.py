"""
Tests for Firebase authentication module.

These tests verify the FirebaseAuth logic WITHOUT requiring real Firebase
credentials — they mock the firebase-admin SDK.
"""

from unittest.mock import patch, MagicMock

from backend.auth_system.firebase_auth import FirebaseAuth


class TestFirebaseConfig:
    def test_not_configured_by_default(self):
        """With no env vars set, Firebase should not be available."""
        # Reset the module cache
        import backend.auth_system.firebase_auth as fb

        fb._firebase_app = None
        fb._firebase_available = False
        with patch.dict("os.environ", {}, clear=False):
            import os

            os.environ.pop("FIREBASE_CREDENTIALS_PATH", None)
            os.environ.pop("FIREBASE_CREDENTIALS_JSON", None)
            assert FirebaseAuth.is_configured() is False

    def test_invalid_json_rejected(self):
        """Invalid JSON in env var should fail gracefully."""
        import backend.auth_system.firebase_auth as fb

        fb._firebase_app = None
        fb._firebase_available = False
        with patch.dict(
            "os.environ",
            {"FIREBASE_CREDENTIALS_JSON": "{broken json"},
            clear=False,
        ):
            import os

            os.environ.pop("FIREBASE_CREDENTIALS_PATH", None)
            assert FirebaseAuth.is_configured() is False

    def test_missing_file_rejected(self):
        """Nonexistent credentials file should fail gracefully."""
        import backend.auth_system.firebase_auth as fb

        fb._firebase_app = None
        fb._firebase_available = False
        with patch.dict(
            "os.environ",
            {"FIREBASE_CREDENTIALS_PATH": "/nonexistent/firebase.json"},
            clear=False,
        ):
            assert FirebaseAuth.is_configured() is False


class TestTokenVerification:
    def test_empty_token_rejected(self):
        """Empty or None tokens should return None."""
        import backend.auth_system.firebase_auth as fb

        fb._firebase_available = False  # Force not configured
        assert FirebaseAuth.verify_token("") is None
        assert FirebaseAuth.verify_token(None) is None

    def test_not_configured_returns_none(self):
        """When Firebase isn't configured, verification should return None."""
        import backend.auth_system.firebase_auth as fb

        fb._firebase_available = False
        fb._firebase_app = None
        assert FirebaseAuth.verify_token("any.token.value") is None

    def test_valid_token_returns_user_info(self):
        """Mocked valid token should return the expected user dict."""
        import backend.auth_system.firebase_auth as fb

        fb._firebase_available = True
        fb._firebase_app = MagicMock()

        mock_decoded = {
            "uid": "firebase-uid-123",
            "email": "user@example.com",
            "name": "Test User",
            "picture": "https://photo.url/x.jpg",
            "email_verified": True,
            "firebase": {"sign_in_provider": "google.com"},
        }

        with patch("firebase_admin.auth.verify_id_token", return_value=mock_decoded):
            result = FirebaseAuth.verify_token("fake.jwt.token")
            assert result is not None
            assert result["uid"] == "firebase-uid-123"
            assert result["email"] == "user@example.com"
            assert result["name"] == "Test User"
            assert result["provider"] == "google.com"
            assert result["email_verified"] is True

    def test_token_without_email_rejected(self):
        """A token without an email claim should be rejected."""
        import backend.auth_system.firebase_auth as fb

        fb._firebase_available = True
        fb._firebase_app = MagicMock()

        mock_decoded = {"uid": "no-email-user", "name": "Anon"}
        with patch("firebase_admin.auth.verify_id_token", return_value=mock_decoded):
            assert FirebaseAuth.verify_token("fake.token") is None

    def test_expired_token_rejected(self):
        """Token verification exception should return None, not crash."""
        import backend.auth_system.firebase_auth as fb

        fb._firebase_available = True
        fb._firebase_app = MagicMock()

        with patch(
            "firebase_admin.auth.verify_id_token",
            side_effect=Exception("Token expired"),
        ):
            assert FirebaseAuth.verify_token("expired.token") is None

    def test_microsoft_provider_mapped(self):
        """Microsoft OAuth provider should be recognized."""
        import backend.auth_system.firebase_auth as fb

        fb._firebase_available = True
        fb._firebase_app = MagicMock()

        mock_decoded = {
            "uid": "ms-uid",
            "email": "user@outlook.com",
            "name": "Outlook User",
            "firebase": {"sign_in_provider": "microsoft.com"},
        }
        with patch("firebase_admin.auth.verify_id_token", return_value=mock_decoded):
            result = FirebaseAuth.verify_token("fake.token")
            assert result["provider"] == "microsoft.com"


class TestProviderDisplayName:
    def test_google_mapped(self):
        assert FirebaseAuth.provider_display_name("google.com") == "google"

    def test_microsoft_mapped(self):
        assert FirebaseAuth.provider_display_name("microsoft.com") == "microsoft"

    def test_password_mapped(self):
        assert FirebaseAuth.provider_display_name("password") == "email"

    def test_unknown_passthrough(self):
        assert (
            FirebaseAuth.provider_display_name("custom-provider") == "custom-provider"
        )
