"""
Wardyn - JWT Token Service

Handles:
- Access token generation (30 min expiry)
- Refresh token generation (7 day expiry)
- Token verification and decoding
- Token revocation (blacklist persisted to disk)
- Secure signing with configurable algorithm

Security:
- Short-lived access tokens (30 min)
- Refresh tokens for seamless UX
- JTI (JWT ID) for per-token revocation
- Blacklist survives server restarts (JSON file, auto-pruned)
- Never exposes signing secret
"""

from __future__ import annotations

import json
import os
import time
import uuid

import jwt
from loguru import logger


# Defaults — override via environment variables
_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRY = 1800  # 30 minutes
REFRESH_TOKEN_EXPIRY = 604800  # 7 days
_WEAK_SECRET_MARKERS = {
    "change-me",
    "changeme",
    "change_me",
    "replace",
    "default",
    "secret",
    "password",
    "placeholder",
    "example",
}
_MIN_SECRET_LENGTH = 32
_MIN_UNIQUE_CHARS = 10


def _is_production(app_env: str) -> bool:
    return app_env.strip().lower() in {"production", "prod"}


def _is_weak_secret(secret: str) -> bool:
    """Reject short, placeholder-like, or low-entropy signing secrets."""
    if len(secret) < _MIN_SECRET_LENGTH:
        return True
    lowered = secret.lower()
    if any(marker in lowered for marker in _WEAK_SECRET_MARKERS):
        return True
    # Guard against padded/low-entropy values such as "aaaa...a".
    if len(set(secret)) < _MIN_UNIQUE_CHARS:
        return True
    return False


def _load_secret_key() -> str:
    """Load JWT secret. Fail closed in production; ephemeral dev fallback."""
    secret = os.getenv("AUTOSECAI_JWT_SECRET", "").strip()
    app_env = os.getenv("APP_ENV", os.getenv("AUTOSECAI_ENV", "development"))
    is_prod = _is_production(app_env)

    if not secret or _is_weak_secret(secret):
        if is_prod:
            raise RuntimeError(
                "AUTOSECAI_JWT_SECRET must be set to a strong random value "
                "(>=32 chars, sufficient entropy) in production"
            )
        secret = uuid.uuid4().hex + uuid.uuid4().hex
        logger.warning(
            "[jwt] AUTOSECAI_JWT_SECRET missing/weak; using ephemeral dev secret. "
            "Tokens will be invalid after restart."
        )
    return secret


SECRET_KEY = _load_secret_key()
ALGORITHM = _ALGORITHM

# Where to persist the revoked-token blacklist.
# Override with AUTOSECAI_BLACKLIST_FILE env var.
_BLACKLIST_FILE = os.getenv(
    "AUTOSECAI_BLACKLIST_FILE",
    os.path.join(os.path.dirname(__file__), "..", "..", "aegis_blacklist.json"),
)
_USER_REVOKE_FILE = os.getenv(
    "AUTOSECAI_USER_REVOKE_FILE",
    os.path.join(os.path.dirname(__file__), "..", "..", "aegis_user_revocations.json"),
)


class JWTService:
    """JWT token creation, verification, and revocation."""

    # Maps JTI -> expiry timestamp (float).
    # Persisted to _BLACKLIST_FILE so revocations survive restarts.
    _blacklist: dict[str, float] = {}

    # Maps user_id -> epoch; tokens issued before that time are rejected.
    _user_revocations: dict[str, float] = {}

    # ── Blacklist persistence ─────────────────────────────────────

    @classmethod
    def load_blacklist(cls) -> None:
        """Load persisted blacklist from disk (call once at startup)."""
        try:
            path = os.path.abspath(_BLACKLIST_FILE)
            cls._load_user_revocations()
            if not os.path.exists(path):
                return
            with open(path, "r") as fh:
                raw: dict = json.load(fh)
            now = time.time()
            # Drop entries whose tokens have already expired — they can't
            # be used anyway, so there's no point keeping them.
            cls._blacklist = {jti: exp for jti, exp in raw.items() if exp > now}
            logger.info(
                f"[jwt] Loaded {len(cls._blacklist)} revoked token(s) from {path}"
            )
        except Exception as exc:
            logger.warning(f"[jwt] Could not load blacklist from disk: {exc}")

    @classmethod
    def _persist_blacklist(cls) -> None:
        """Write the current blacklist to disk, pruning expired entries first."""
        now = time.time()
        # Prune expired entries — they can never be presented as valid, so
        # keeping them would only grow the file unboundedly.
        cls._blacklist = {jti: exp for jti, exp in cls._blacklist.items() if exp > now}
        try:
            path = os.path.abspath(_BLACKLIST_FILE)
            tmp = path + ".tmp"
            with open(tmp, "w") as fh:
                json.dump(cls._blacklist, fh)
            os.replace(tmp, path)  # atomic on POSIX
        except Exception as exc:
            logger.warning(f"[jwt] Could not persist blacklist to disk: {exc}")

    @classmethod
    def _load_user_revocations(cls) -> None:
        try:
            path = os.path.abspath(_USER_REVOKE_FILE)
            if os.path.exists(path):
                with open(path, "r") as fh:
                    cls._user_revocations = json.load(fh)
        except Exception as exc:
            logger.warning(f"[jwt] Could not load user revocations: {exc}")

    @classmethod
    def _persist_user_revocations(cls) -> None:
        try:
            path = os.path.abspath(_USER_REVOKE_FILE)
            tmp = path + ".tmp"
            with open(tmp, "w") as fh:
                json.dump(cls._user_revocations, fh)
            os.replace(tmp, path)
        except Exception as exc:
            logger.warning(f"[jwt] Could not persist user revocations: {exc}")

    # ── Token creation ────────────────────────────────────────────

    @staticmethod
    def create_access_token(user_id: str, email: str, role: str) -> str:
        """Create a short-lived access token."""
        now = time.time()
        jti = uuid.uuid4().hex[:12]
        payload = {
            "sub": user_id,
            "email": email,
            "role": role,
            "exp": now + ACCESS_TOKEN_EXPIRY,
            "iat": now,
            "jti": jti,
            "token_type": "access",
        }
        token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
        logger.info(f"[jwt] Access token created for {email} (jti={jti})")
        return token

    @staticmethod
    def create_refresh_token(user_id: str, email: str, role: str) -> str:
        """Create a long-lived refresh token."""
        now = time.time()
        jti = uuid.uuid4().hex[:12]
        payload = {
            "sub": user_id,
            "email": email,
            "role": role,
            "exp": now + REFRESH_TOKEN_EXPIRY,
            "iat": now,
            "jti": jti,
            "token_type": "refresh",
        }
        token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
        logger.info(f"[jwt] Refresh token created for {email}")
        return token

    # ── Token verification ────────────────────────────────────────

    @staticmethod
    def verify_token(token: str, expected_type: str = "access") -> dict | None:
        """
        Verify and decode a JWT token.
        Returns the payload dict or None if invalid/expired/revoked.
        """
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])

            # Check token type
            if payload.get("token_type") != expected_type:
                logger.warning(f"[jwt] Wrong token type: expected {expected_type}")
                return None

            # Check blacklist (dict key lookup — O(1))
            jti = payload.get("jti", "")
            if jti in JWTService._blacklist:
                logger.warning(f"[jwt] Revoked token used: jti={jti}")
                return None

            cutoff = JWTService._user_revocations.get(str(payload.get("sub", "")))
            if cutoff and float(payload.get("iat", 0)) < cutoff:
                logger.warning("[jwt] Token issued before user revocation")
                return None

            return payload

        except jwt.ExpiredSignatureError:
            logger.debug("[jwt] Token expired")
            return None
        except jwt.InvalidTokenError as exc:
            logger.warning(f"[jwt] Invalid token: {exc}")
            return None

    # ── Token revocation ──────────────────────────────────────────

    @staticmethod
    def revoke_token(token: str) -> bool:
        """Add a token's JTI to the blacklist and persist to disk."""
        try:
            # Decode without exp verification so already-expired tokens
            # can still be explicitly revoked (e.g. admin force-logout).
            payload = jwt.decode(
                token,
                SECRET_KEY,
                algorithms=[ALGORITHM],
                options={"verify_exp": False},
            )
            jti = payload.get("jti", "")
            exp = float(payload.get("exp", time.time() + REFRESH_TOKEN_EXPIRY))
            if jti:
                JWTService._blacklist[jti] = exp
                JWTService._persist_blacklist()
                logger.info(f"[jwt] Token revoked: jti={jti}")
                return True
        except Exception:
            pass
        return False

    @staticmethod
    def revoke_all_for_user(user_id: str) -> None:
        """Revoke every token issued before now for a user."""
        if not user_id:
            return
        JWTService._user_revocations[user_id] = time.time()
        JWTService._persist_user_revocations()
        logger.info(f"[jwt] All tokens revoked for user {user_id}")
