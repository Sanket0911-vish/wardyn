"""Tests for the authentication system."""

from backend.auth_system.jwt_service import JWTService
from backend.auth_system.user_store import UserStore
from backend.auth_system.login_limiter import LoginLimiter
from backend.auth_system.oauth import GoogleOAuth
from backend.auth_system.models import UserRole


# ── JWT Tests ──────────────────────────────────────────────────────


class TestJWT:
    def test_create_and_verify_access_token(self):
        token = JWTService.create_access_token("u1", "test@x.com", "user")
        payload = JWTService.verify_token(token)
        assert payload is not None
        assert payload["sub"] == "u1"
        assert payload["email"] == "test@x.com"
        assert payload["role"] == "user"
        assert payload["token_type"] == "access"

    def test_create_and_verify_refresh_token(self):
        token = JWTService.create_refresh_token("u1", "test@x.com", "admin")
        payload = JWTService.verify_token(token, expected_type="refresh")
        assert payload is not None
        assert payload["token_type"] == "refresh"

    def test_wrong_token_type_rejected(self):
        token = JWTService.create_refresh_token("u1", "t@x.com", "user")
        # Try to use refresh token as access token
        assert JWTService.verify_token(token, expected_type="access") is None

    def test_revoke_token(self):
        token = JWTService.create_access_token("u1", "t@x.com", "user")
        assert JWTService.verify_token(token) is not None
        JWTService.revoke_token(token)
        assert JWTService.verify_token(token) is None

    def test_invalid_token_rejected(self):
        assert JWTService.verify_token("not.a.real.token") is None
        assert JWTService.verify_token("") is None


# ── User Store Tests ───────────────────────────────────────────────


class TestUserStore:
    def setup_method(self):
        self.store = UserStore()

    def test_default_admin_exists(self, monkeypatch):
        monkeypatch.setenv("AUTOSECAI_ADMIN_EMAIL", "admin@wardyn.local")
        monkeypatch.setenv("AUTOSECAI_ADMIN_PASSWORD", "Strong@1234!")
        store = UserStore()
        admin = store.get_by_email("admin@wardyn.local")
        assert admin is not None
        assert admin.role == UserRole.ADMIN

    def test_register_user(self):
        result = self.store.register("new@test.com", "Strong@123", "New User")
        assert hasattr(result, "email")
        assert result.email == "new@test.com"
        assert result.role == UserRole.USER

    def test_register_duplicate_email(self):
        self.store.register("dup@test.com", "Strong@123")
        result = self.store.register("dup@test.com", "Other@456")
        assert isinstance(result, str)  # Error message
        assert "already registered" in result

    def test_register_weak_password(self):
        assert isinstance(self.store.register("x@t.com", "123"), str)
        assert isinstance(self.store.register("x@t.com", "nouppercase1!"), str)
        assert isinstance(self.store.register("x@t.com", "NOLOWER1!"), str)
        assert isinstance(self.store.register("x@t.com", "NoDigit!!"), str)
        assert isinstance(self.store.register("x@t.com", "NoSpecial1"), str)

    def test_authenticate_success(self):
        self.store.register("auth@test.com", "Valid@1234")
        user = self.store.authenticate("auth@test.com", "Valid@1234")
        assert user is not None
        assert user.email == "auth@test.com"

    def test_authenticate_wrong_password(self):
        self.store.register("auth2@test.com", "Valid@1234")
        assert self.store.authenticate("auth2@test.com", "wrong") is None

    def test_authenticate_nonexistent_user(self):
        assert self.store.authenticate("ghost@test.com", "any") is None

    def test_register_oauth_user(self):
        user = self.store.register_oauth("oauth@g.com", "OAuth User", "google", "g123")
        assert user.email == "oauth@g.com"
        assert user.provider == "google"

    def test_oauth_user_relogin(self):
        self.store.register_oauth("re@g.com", "Re User", "google", "g456")
        user2 = self.store.register_oauth("re@g.com", "Re User", "google", "g456")
        assert user2.email == "re@g.com"  # Same user, no duplicate

    def test_invalid_email_rejected(self):
        result = self.store.register("notanemail", "Strong@123")
        assert isinstance(result, str)
        assert "email" in result.lower()


# ── Login Limiter Tests ────────────────────────────────────────────


class TestLoginLimiter:
    def test_allows_initial_attempts(self):
        lim = LoginLimiter()
        assert lim.is_locked("user@x.com") is False
        assert lim.get_remaining_attempts("user@x.com") == 5

    def test_locks_after_max_failures(self):
        lim = LoginLimiter()
        for _ in range(5):
            lim.record_failure("lock@x.com", "1.2.3.4")
        assert lim.is_locked("lock@x.com") is True

    def test_clears_on_success(self):
        lim = LoginLimiter()
        for _ in range(3):
            lim.record_failure("clear@x.com")
        lim.record_success("clear@x.com")
        assert lim.get_remaining_attempts("clear@x.com") == 5

    def test_different_emails_independent(self):
        lim = LoginLimiter()
        for _ in range(5):
            lim.record_failure("a@x.com")
        assert lim.is_locked("a@x.com") is True
        assert lim.is_locked("b@x.com") is False


# ── OAuth Tests ────────────────────────────────────────────────────


class TestOAuth:
    def test_not_configured_by_default(self):
        assert GoogleOAuth.is_configured() is False

    def test_state_verification(self):
        # State not in set should fail
        assert GoogleOAuth.verify_state("random_state", "random_state") is False
