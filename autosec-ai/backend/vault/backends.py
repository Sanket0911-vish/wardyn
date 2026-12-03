"""
KEK (Key Encryption Key) backends for the vault.

The vault uses envelope encryption: each credential gets a random 256-bit
DEK, the DEK encrypts the plaintext with AES-256-GCM, then the DEK itself
is wrapped by a KEK held in the backend below. Compromising the database
exposes ciphertext + wrapped DEKs but not the KEK — so credentials remain
unrecoverable without an active call to the backend.
"""

from __future__ import annotations

import os
import secrets
from abc import ABC, abstractmethod
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from loguru import logger


class VaultBackend(ABC):
    """Abstract KEK backend. wrap_dek encrypts a DEK; unwrap_dek reverses."""

    @abstractmethod
    def key_id(self) -> str:
        """Stable identifier for the KEK in use (audit logging)."""

    @abstractmethod
    def wrap_dek(self, dek: bytes) -> bytes:
        """Encrypt a 32-byte DEK with the KEK. Returns wrapped bytes."""

    @abstractmethod
    def unwrap_dek(self, wrapped: bytes) -> bytes:
        """Decrypt a wrapped DEK back to the 32-byte DEK."""


class LocalDevBackend(VaultBackend):
    """
    File-backed KEK for local development. The master key lives on disk
    outside the repo (~/.aegis/vault.key by default) and is read on
    every startup. Production deployments MUST use KMSBackend instead.
    """

    def __init__(self, key_path: str | None = None) -> None:
        path = Path(
            key_path
            or os.getenv("AUTOSECAI_VAULT_KEY_PATH")
            or (Path.home() / ".aegis" / "vault.key")
        )
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not path.exists():
            new_key = AESGCM.generate_key(bit_length=256)
            path.write_bytes(new_key)
            path.chmod(0o600)
            logger.warning(
                f"[vault] Generated new local KEK at {path}. "
                f"This is DEV ONLY — production must use KMSBackend."
            )
        key = path.read_bytes()
        if len(key) != 32:
            raise ValueError(
                f"[vault] KEK at {path} is not 32 bytes — refusing to start"
            )
        self._aead = AESGCM(key)
        self._key_path = str(path)
        logger.info(f"[vault] LocalDevBackend ready (key={self._key_path})")

    def key_id(self) -> str:
        return f"local:{Path(self._key_path).name}"

    def wrap_dek(self, dek: bytes) -> bytes:
        nonce = secrets.token_bytes(12)
        ct = self._aead.encrypt(nonce, dek, associated_data=b"aegis-vault-dek")
        return nonce + ct

    def unwrap_dek(self, wrapped: bytes) -> bytes:
        if len(wrapped) < 12 + 16:
            raise ValueError("wrapped DEK too short")
        nonce, ct = wrapped[:12], wrapped[12:]
        return self._aead.decrypt(nonce, ct, associated_data=b"aegis-vault-dek")


class KMSBackend(VaultBackend):
    """
    AWS KMS backend. Each tenant should have a dedicated KMS alias so a
    decrypt-policy violation produces a hard error instead of cross-tenant
    leakage. Requires boto3 and AWS credentials with kms:Encrypt + kms:Decrypt
    on the alias.
    """

    def __init__(self, key_arn: str, region_name: str | None = None) -> None:
        try:
            import boto3
        except ImportError as exc:
            raise RuntimeError(
                "KMSBackend requires boto3. Install with: pip install boto3"
            ) from exc
        region = (
            region_name
            or os.getenv("AWS_REGION")
            or os.getenv("AWS_DEFAULT_REGION")
            or ""
        ).strip()
        if not region:
            raise RuntimeError(
                "KMSBackend requires AWS_REGION (or AWS_DEFAULT_REGION) to be set"
            )
        self._kms = boto3.client("kms", region_name=region)
        self._key_arn = key_arn
        self._region = region
        logger.info(f"[vault] KMSBackend ready (region={region}, arn={key_arn})")

    def key_id(self) -> str:
        return self._key_arn

    def wrap_dek(self, dek: bytes) -> bytes:
        resp = self._kms.encrypt(
            KeyId=self._key_arn,
            Plaintext=dek,
            EncryptionContext={"app": "aegis", "purpose": "vault-dek"},
        )
        return resp["CiphertextBlob"]

    def unwrap_dek(self, wrapped: bytes) -> bytes:
        resp = self._kms.decrypt(
            CiphertextBlob=wrapped,
            EncryptionContext={"app": "aegis", "purpose": "vault-dek"},
            KeyId=self._key_arn,
        )
        return resp["Plaintext"]


def _current_environment() -> str:
    return (
        (os.getenv("APP_ENV") or os.getenv("AUTOSECAI_ENV") or "development")
        .strip()
        .lower()
    )


def _is_production_env() -> bool:
    return _current_environment() in {"production", "prod"}


def build_backend_from_env() -> VaultBackend:
    """Pick a KEK backend from env.

    Production is fail-closed: it must use AWS KMS, because the local file KEK
    lives on ephemeral disk and would be lost (making credentials
    unrecoverable) on every restart/redeploy.
    """
    arn = os.getenv("AUTOSECAI_VAULT_KMS_ARN", "").strip()
    backend_name = os.getenv("AUTOSECAI_VAULT_BACKEND", "").strip().lower()

    if backend_name == "local":
        if _is_production_env():
            raise RuntimeError(
                "AUTOSECAI_VAULT_BACKEND=local is not allowed in production; "
                "configure AWS KMS instead."
            )
        return LocalDevBackend()

    if backend_name == "kms" and not arn:
        raise RuntimeError(
            "AUTOSECAI_VAULT_BACKEND=kms requires AUTOSECAI_VAULT_KMS_ARN to be set."
        )

    if arn:
        return KMSBackend(arn)

    if _is_production_env():
        raise RuntimeError(
            "Vault KEK is not configured for production. Set "
            "AUTOSECAI_VAULT_KMS_ARN to an AWS KMS key ARN; the local file "
            "backend is ephemeral and would lose access to stored credentials."
        )

    return LocalDevBackend()
