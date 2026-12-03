"""
Wardyn - Firebase Authentication (Production SSO)

Verifies Firebase ID tokens issued by Google/Microsoft SSO from the frontend.

Flow:
  1. User clicks "Continue with Google" / "Continue with Microsoft" on /login
  2. Firebase JS SDK opens popup, user authenticates, receives ID token
  3. Frontend POSTs ID token to /auth/firebase/session
  4. Backend calls FirebaseAuth.verify_token() — validates signature + expiry
  5. Backend creates/updates user in DB, issues app JWT as HttpOnly cookie
  6. Frontend redirects to /ui

Security:
  - ID tokens verified via firebase-admin (signature + expiry + issuer checks)
  - Service account credentials stay server-side only
  - Tokens NEVER returned to frontend (HttpOnly cookies only)
  - Fails gracefully if Firebase not configured

Configuration (one of two):
  1. FIREBASE_CREDENTIALS_PATH — path to service account JSON file
  2. FIREBASE_CREDENTIALS_JSON — full JSON as a single-line env var
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from loguru import logger

_firebase_app = None
_firebase_available = False


def _init_firebase() -> bool:
    """Lazy-init the Firebase Admin SDK. Returns True if successful."""
    global _firebase_app, _firebase_available

    if _firebase_app is not None:
        return _firebase_available

    try:
        import firebase_admin
        from firebase_admin import credentials

        # Option 1: JSON file path
        creds_path = os.getenv("FIREBASE_CREDENTIALS_PATH", "").strip()
        if creds_path:
            path = Path(creds_path)
            if not path.is_absolute():
                path = Path(__file__).resolve().parent.parent.parent / creds_path
            if not path.exists():
                logger.warning(f"[firebase] Credentials file not found: {path}")
                _firebase_available = False
                return False
            cred = credentials.Certificate(str(path))
        # Option 2: JSON string (env var)
        elif os.getenv("FIREBASE_CREDENTIALS_JSON", "").strip():
            try:
                creds_dict = json.loads(os.getenv("FIREBASE_CREDENTIALS_JSON"))
                cred = credentials.Certificate(creds_dict)
            except json.JSONDecodeError as exc:
                logger.error(f"[firebase] FIREBASE_CREDENTIALS_JSON invalid: {exc}")
                _firebase_available = False
                return False
        else:
            logger.info(
                "[firebase] Not configured (no credentials) — Firebase SSO disabled"
            )
            _firebase_available = False
            return False

        # Initialize app (idempotent — reuses default if already initialized)
        try:
            _firebase_app = firebase_admin.initialize_app(cred)
        except ValueError:
            # Already initialized elsewhere
            _firebase_app = firebase_admin.get_app()

        _firebase_available = True
        logger.info("[firebase] Admin SDK initialized — SSO enabled")
        return True

    except ImportError:
        logger.error("[firebase] firebase-admin package not installed")
        _firebase_available = False
        return False
    except Exception as exc:
        logger.error(f"[firebase] Initialization failed: {exc}")
        _firebase_available = False
        return False


class FirebaseAuth:
    """Firebase ID token verification + user extraction."""

    @staticmethod
    def is_configured() -> bool:
        """Check if Firebase is ready to verify tokens."""
        return _init_firebase()

    @staticmethod
    def verify_token(id_token: str) -> dict | None:
        """
        Verify a Firebase ID token and return the user payload.

        Returns:
            {
                "uid": "firebase-user-id",
                "email": "user@example.com",
                "name": "User Name",
                "picture": "https://...",
                "provider": "google.com" | "microsoft.com" | "password",
                "email_verified": bool,
            }
            or None if verification fails.
        """
        if not _init_firebase():
            return None

        if not id_token or not isinstance(id_token, str):
            return None

        try:
            from firebase_admin import auth as fb_auth

            # Verifies: signature, expiry, issuer, audience
            decoded = fb_auth.verify_id_token(id_token)

            # Extract provider from firebase metadata
            provider = "firebase"
            if "firebase" in decoded and "sign_in_provider" in decoded["firebase"]:
                provider = decoded["firebase"]["sign_in_provider"]

            email = decoded.get("email", "").strip().lower()
            if not email:
                logger.warning(
                    f"[firebase] Token has no email: uid={decoded.get('uid','?')}"
                )
                return None

            return {
                "uid": decoded.get("uid", ""),
                "email": email,
                "name": decoded.get("name", "") or email.split("@")[0],
                "picture": decoded.get("picture", ""),
                "provider": provider,
                "email_verified": decoded.get("email_verified", False),
            }

        except Exception as exc:
            # Catch all token verification errors (expired, invalid signature, revoked, etc.)
            exc_name = type(exc).__name__
            logger.warning(f"[firebase] Token verification failed: {exc_name}")
            return None

    @staticmethod
    def provider_display_name(provider: str) -> str:
        """Convert Firebase provider ID to friendly name for user records."""
        mapping = {
            "google.com": "google",
            "microsoft.com": "microsoft",
            "github.com": "github",
            "apple.com": "apple",
            "password": "email",
        }
        return mapping.get(provider, provider)
