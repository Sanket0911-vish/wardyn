"""
Wardyn - User Store

In-memory user storage with bcrypt password hashing.
Production: replace with PostgreSQL/MongoDB.

Security:
- bcrypt for password hashing (work factor 12)
- Never stores plaintext passwords
- Password strength validation
- Email uniqueness enforcement
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
from datetime import datetime, timedelta, timezone

import bcrypt
from loguru import logger

from backend.auth_system.models import User, UserRole


# Password policy
MIN_PASSWORD_LENGTH = 8
PASSWORD_REGEX = re.compile(
    r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*(),.?\":{}|<>]).{8,}$"
)

# Password reset token lifetime
RESET_TOKEN_TTL_MINUTES = 30


class UserStore:
    """In-memory user store. Production: swap for database."""

    def __init__(self) -> None:
        self._users: dict[str, User] = {}  # user_id -> User
        self._email_index: dict[str, str] = {}  # email -> user_id
        self._provider_index: dict[str, str] = {}  # "provider:id" -> user_id
        # Password reset store: sha256(token) -> (user_id, expires_at)
        self._reset_tokens: dict[str, tuple[str, datetime]] = {}

        self._create_configured_admin()

    def _create_configured_admin(self) -> None:
        """Create an admin only when credentials are explicitly configured."""
        email = os.getenv("AUTOSECAI_ADMIN_EMAIL", "").strip().lower()
        password = os.getenv("AUTOSECAI_ADMIN_PASSWORD", "")
        if not email or not password:
            logger.info("[auth] No bootstrap admin configured")
            return
        if self.validate_password_strength(password):
            logger.warning("[auth] Bootstrap admin password does not meet policy; skipped")
            return
        existing = self.get_by_email(email)
        if existing:
            return
        admin = User(
            email=email,
            name="Administrator",
            role=UserRole.ADMIN,
            password_hash=self._hash_password(password),
            provider="local",
        )
        self._users[admin.user_id] = admin
        self._email_index[admin.email] = admin.user_id
        logger.info(f"[auth] Configured bootstrap admin created: {email}")

    @staticmethod
    def _hash_password(password: str) -> str:
        """Hash password with bcrypt (work factor 12)."""
        return bcrypt.hashpw(
            password.encode("utf-8"),
            bcrypt.gensalt(rounds=12),
        ).decode("utf-8")

    @staticmethod
    def _verify_password(password: str, password_hash: str) -> bool:
        """Verify password against bcrypt hash."""
        try:
            return bcrypt.checkpw(
                password.encode("utf-8"),
                password_hash.encode("utf-8"),
            )
        except Exception:
            return False

    @staticmethod
    def validate_password_strength(password: str) -> str | None:
        """
        Validate password meets policy.
        Returns error message or None if valid.
        """
        if len(password) < MIN_PASSWORD_LENGTH:
            return f"Password must be at least {MIN_PASSWORD_LENGTH} characters"
        if not PASSWORD_REGEX.match(password):
            return (
                "Password must contain at least one uppercase letter, "
                "one lowercase letter, one digit, and one special character"
            )
        return None

    def get_by_email(self, email: str) -> User | None:
        """Look up user by email."""
        uid = self._email_index.get(email.lower())
        return self._users.get(uid) if uid else None

    def get_by_id(self, user_id: str) -> User | None:
        """Look up user by ID."""
        return self._users.get(user_id)

    def get_by_provider(self, provider: str, provider_id: str) -> User | None:
        """Look up user by OAuth provider + ID."""
        key = f"{provider}:{provider_id}"
        uid = self._provider_index.get(key)
        return self._users.get(uid) if uid else None

    def register(self, email: str, password: str, name: str = "") -> User | str:
        """
        Register a new local user.
        Returns User on success, error string on failure.
        """
        email = email.lower().strip()

        # Check duplicate
        if email in self._email_index:
            return "Email already registered"

        # Validate email format
        if "@" not in email or "." not in email.split("@")[-1]:
            return "Invalid email format"

        # Validate password
        pwd_error = self.validate_password_strength(password)
        if pwd_error:
            return pwd_error

        user = User(
            email=email,
            name=name or email.split("@")[0],
            role=UserRole.USER,
            password_hash=self._hash_password(password),
            provider="local",
        )
        self._users[user.user_id] = user
        self._email_index[email] = user.user_id

        logger.info(f"[auth] User registered: {email} (id={user.user_id})")
        return user

    def register_oauth(
        self, email: str, name: str, provider: str, provider_id: str
    ) -> User:
        """Register or update an OAuth user."""
        email = email.lower().strip()

        # Check if user exists by provider ID
        existing = self.get_by_provider(provider, provider_id)
        if existing:
            existing.last_login = (
                __import__("datetime")
                .datetime.now(__import__("datetime").timezone.utc)
                .isoformat()
            )
            return existing

        # Check if email already exists (link accounts)
        existing = self.get_by_email(email)
        if existing:
            existing.provider = provider
            existing.provider_id = provider_id
            self._provider_index[f"{provider}:{provider_id}"] = existing.user_id
            return existing

        # New user
        user = User(
            email=email,
            name=name,
            role=UserRole.USER,
            provider=provider,
            provider_id=provider_id,
        )
        self._users[user.user_id] = user
        self._email_index[email] = user.user_id
        self._provider_index[f"{provider}:{provider_id}"] = user.user_id

        logger.info(f"[auth] OAuth user registered: {email} via {provider}")
        return user

    def hydrate_from_db_user(self, db_user) -> User:
        """
        Promote a DB row into the in-memory cache so subsequent lookups
        and authenticate() calls don't have to round-trip the DB.
        Returns the cached User. Idempotent on already-hydrated users.
        """
        existing = self._users.get(db_user.id)
        if existing:
            return existing
        user = User(
            user_id=db_user.id,
            email=db_user.email,
            name=db_user.name or "",
            role=(
                UserRole(db_user.role)
                if db_user.role in ("admin", "user")
                else UserRole.USER
            ),
            password_hash=db_user.password_hash or "",
            provider=db_user.provider or "local",
            provider_id=db_user.provider_id or "",
            is_active=bool(db_user.is_active),
        )
        self._users[user.user_id] = user
        self._email_index[user.email] = user.user_id
        if user.provider != "local" and user.provider_id:
            self._provider_index[f"{user.provider}:{user.provider_id}"] = user.user_id
        logger.info(f"[auth] Hydrated user from DB: {user.email}")
        return user

    def authenticate(self, email: str, password: str) -> User | None:
        """
        Authenticate with email + password.
        Returns User on success, None on failure.
        Constant-time comparison to prevent timing attacks.
        """
        email = email.lower().strip()
        user = self.get_by_email(email)

        if not user:
            # Perform dummy hash to prevent timing attack
            self._hash_password("dummy-password-timing-attack-prevention")
            return None

        if not user.password_hash:
            return None  # OAuth-only user

        if self._verify_password(password, user.password_hash):
            from datetime import datetime, timezone

            user.last_login = datetime.now(timezone.utc).isoformat()
            return user

        return None

    # ── Password reset ────────────────────────────────────────────

    @staticmethod
    def _hash_reset_token(token: str) -> str:
        """Hash token with SHA-256 for at-rest storage (short-lived, low value)."""
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def _purge_expired_reset_tokens(self) -> None:
        now = datetime.now(timezone.utc)
        expired = [k for k, (_, exp) in self._reset_tokens.items() if exp < now]
        for k in expired:
            self._reset_tokens.pop(k, None)

    def create_password_reset_token(self, email: str) -> str | None:
        """
        Generate a password reset token for the given email.
        Returns the raw token (to be emailed), or None if:
          - the email isn't registered
          - the account is OAuth-only (no password to reset)
        Caller should NOT leak which case occurred — return a generic
        response either way to avoid user enumeration.
        """
        self._purge_expired_reset_tokens()

        user = self.get_by_email(email)
        if not user:
            return None
        if not user.password_hash:
            # OAuth-only account — can't reset a password they don't have
            logger.info(f"[auth] Reset requested for OAuth-only account: {email}")
            return None

        token = secrets.token_urlsafe(32)
        expires_at = datetime.now(timezone.utc) + timedelta(
            minutes=RESET_TOKEN_TTL_MINUTES
        )
        self._reset_tokens[self._hash_reset_token(token)] = (user.user_id, expires_at)

        logger.info(
            f"[auth] Password reset token issued for {email} "
            f"(expires {expires_at.isoformat()})"
        )
        return token

    def verify_password_reset_token(self, token: str) -> str | None:
        """Check if a reset token is valid. Returns user_id or None."""
        self._purge_expired_reset_tokens()
        entry = self._reset_tokens.get(self._hash_reset_token(token))
        if not entry:
            return None
        user_id, expires_at = entry
        if expires_at < datetime.now(timezone.utc):
            return None
        return user_id

    def reset_password(self, token: str, new_password: str) -> str | None:
        """
        Consume a reset token and set a new password.
        Returns None on success, error string on failure.
        Token is single-use — always removed after a successful reset.
        """
        user_id = self.verify_password_reset_token(token)
        if not user_id:
            return "Invalid or expired reset token"

        pwd_error = self.validate_password_strength(new_password)
        if pwd_error:
            return pwd_error

        user = self._users.get(user_id)
        if not user:
            return "User no longer exists"

        user.password_hash = self._hash_password(new_password)
        self._reset_tokens.pop(self._hash_reset_token(token), None)
        logger.info(f"[auth] Password reset completed for {user.email}")
        return None

    def set_password_hash(self, user_id: str, password_hash: str) -> None:
        """Update a cached user's password hash without touching reset tokens."""
        user = self._users.get(user_id)
        if user:
            user.password_hash = password_hash

    def remove_user(self, user_id: str) -> None:
        """Remove a user from every in-memory index."""
        user = self._users.get(user_id)
        if user:
            self._email_index.pop(user.email.lower(), None)
            if user.provider_id:
                self._provider_index.pop(f"{user.provider}:{user.provider_id}", None)
        self._users.pop(user_id, None)
        stale_emails = [k for k, uid in self._email_index.items() if uid == user_id]
        for email in stale_emails:
            self._email_index.pop(email, None)
        stale_providers = [k for k, uid in self._provider_index.items() if uid == user_id]
        for provider in stale_providers:
            self._provider_index.pop(provider, None)

    def list_users(self) -> list[dict]:
        """List all users (admin view, no password hashes)."""
        return [
            {
                "user_id": u.user_id,
                "email": u.email,
                "name": u.name,
                "role": u.role.value,
                "provider": u.provider,
                "is_active": u.is_active,
                "created_at": u.created_at,
                "last_login": u.last_login,
            }
            for u in self._users.values()
        ]
