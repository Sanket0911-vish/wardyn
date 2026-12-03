"""
Wardyn - Field-level Encryption

Fernet-based symmetric encryption for sensitive database fields.
Uses PBKDF2-derived key from AUTOSECAI_ENCRYPTION_KEY env var.

Security:
- AES-128 CBC + HMAC-SHA256 (via cryptography.fernet)
- Unique IV per encryption (authenticated)
- Key derivation via PBKDF2-HMAC-SHA256 (100,000 rounds)
- Keys never logged
- Fail-closed: missing, short, or unusable keys raise an error
"""

from __future__ import annotations

import base64
import os
from functools import lru_cache

from loguru import logger


class EncryptionConfigurationError(RuntimeError):
    """Raised when field encryption cannot be safely configured."""


@lru_cache(maxsize=1)
def _get_key() -> bytes:
    """Derive the encryption key from env var. Cached after first call."""
    secret = os.getenv("AUTOSECAI_ENCRYPTION_KEY", "").strip()
    if not secret:
        raise EncryptionConfigurationError(
            "AUTOSECAI_ENCRYPTION_KEY is not set; sensitive fields cannot be encrypted"
        )

    if len(secret) < 16:
        raise EncryptionConfigurationError(
            "AUTOSECAI_ENCRYPTION_KEY is too short; at least 16 characters are required"
        )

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
        raise EncryptionConfigurationError(
            f"Field encryption key derivation failed: {type(exc).__name__}"
        ) from exc


def encrypt_field(plaintext: str) -> str:
    """
    Encrypt a sensitive string field for DB storage.
    Returns the encrypted ciphertext with an 'enc:' prefix.
    Raises EncryptionConfigurationError if encryption is not configured.
    """
    if not plaintext:
        return ""

    key = _get_key()

    try:
        from cryptography.fernet import Fernet

        cipher = Fernet(key)
        token = cipher.encrypt(plaintext.encode("utf-8")).decode("utf-8")
        return f"enc:{token}"
    except Exception as exc:
        logger.error(f"[crypto] Encryption failed: {type(exc).__name__}")
        raise RuntimeError(f"Field encryption failed: {type(exc).__name__}") from exc


def decrypt_field(ciphertext: str) -> str:
    """
    Decrypt a field from DB. Legacy plaintext values pass through; encrypted
    values raise if the key is missing or decryption fails.
    """
    if not ciphertext:
        return ""

    # Legacy plaintext (no encryption prefix)
    if not ciphertext.startswith("enc:"):
        return ciphertext

    key = _get_key()

    try:
        from cryptography.fernet import Fernet

        cipher = Fernet(key)
        token = ciphertext[4:]  # strip 'enc:' prefix
        return cipher.decrypt(token.encode("utf-8")).decode("utf-8")
    except Exception as exc:
        logger.error(f"[crypto] Decryption failed: {type(exc).__name__}")
        raise RuntimeError(f"Field decryption failed: {type(exc).__name__}") from exc


def is_encrypted(value: str) -> bool:
    """Check if a field is encrypted."""
    return bool(value and value.startswith("enc:"))


def is_configured() -> bool:
    """Check if a usable encryption key is configured."""
    try:
        _get_key()
    except EncryptionConfigurationError:
        return False
    return True
