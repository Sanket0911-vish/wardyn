"""
Wardyn - Field-level Encryption

Fernet-based symmetric encryption for sensitive database fields.
Uses PBKDF2-derived key from AUTOSECAI_ENCRYPTION_KEY env var.

Security:
- AES-128 CBC + HMAC-SHA256 (via cryptography.fernet)
- Unique IV per encryption (authenticated)
- Key derivation via PBKDF2-HMAC-SHA256 (100,000 rounds)
- Keys never logged
- Graceful fallback: if key not set, fields stored plaintext with warning
"""

from __future__ import annotations

import base64
import os
from functools import lru_cache

from loguru import logger


@lru_cache(maxsize=1)
def _get_key() -> bytes | None:
    """Derive the encryption key from env var. Cached after first call."""
    secret = os.getenv("AUTOSECAI_ENCRYPTION_KEY", "").strip()
    if not secret:
        logger.warning(
            "[crypto] AUTOSECAI_ENCRYPTION_KEY not set — "
            "sensitive fields will be stored in plaintext. "
            "Set this in production!"
        )
        return None

    if len(secret) < 16:
        logger.error("[crypto] AUTOSECAI_ENCRYPTION_KEY too short (min 16 chars)")
        return None

    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

        # Fixed salt OK here — key rotation via changing the env var
        salt = b"aegis-field-encryption-v1"
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100_000,
        )
        raw_key = kdf.derive(secret.encode("utf-8"))
        # Fernet needs url-safe base64
        return base64.urlsafe_b64encode(raw_key)
    except Exception as exc:
        logger.error(f"[crypto] Key derivation failed: {type(exc).__name__}")
        return None


def encrypt_field(plaintext: str) -> str:
    """
    Encrypt a sensitive string field for DB storage.
    Returns the encrypted ciphertext with 'enc:' prefix, or plaintext if
    encryption is not configured (logged as warning).
    """
    if not plaintext:
        return ""

    key = _get_key()
    if key is None:
        return plaintext  # No encryption configured, pass through

    try:
        from cryptography.fernet import Fernet
        cipher = Fernet(key)
        token = cipher.encrypt(plaintext.encode("utf-8")).decode("utf-8")
        return f"enc:{token}"
    except Exception as exc:
        logger.error(f"[crypto] Encryption failed: {type(exc).__name__}")
        return plaintext


def decrypt_field(ciphertext: str) -> str:
    """
    Decrypt a field from DB. Handles both encrypted ('enc:...') and
    legacy plaintext values gracefully.
    """
    if not ciphertext:
        return ""

    # Legacy plaintext (no encryption prefix)
    if not ciphertext.startswith("enc:"):
        return ciphertext

    key = _get_key()
    if key is None:
        # Encrypted data but no key — return masked
        logger.warning("[crypto] Cannot decrypt: encryption key not configured")
        return "***ENCRYPTED***"

    try:
        from cryptography.fernet import Fernet
        cipher = Fernet(key)
        token = ciphertext[4:]  # strip 'enc:' prefix
        return cipher.decrypt(token.encode("utf-8")).decode("utf-8")
    except Exception as exc:
        logger.error(f"[crypto] Decryption failed: {type(exc).__name__}")
        return "***DECRYPTION_ERROR***"


def is_encrypted(value: str) -> bool:
    """Check if a field is encrypted."""
    return bool(value and value.startswith("enc:"))


def is_configured() -> bool:
    """Check if encryption is enabled (key is set)."""
    return _get_key() is not None
