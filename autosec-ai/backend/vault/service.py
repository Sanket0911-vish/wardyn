"""
VaultService — envelope-encrypts and stores credentials, decrypts only at
scan-execution time inside the worker.

Flow:
  store(plaintext) → random DEK → AES-256-GCM(plaintext, DEK) → wrap(DEK) →
                  → row{ciphertext, nonce, wrapped_dek, kek_id} in DB
  decrypt(row)   → unwrap(wrapped_dek) → AES-256-GCM-decrypt(ct, DEK, nonce)

The plaintext lives in memory only between user upload and DB write, and
between DB read and scanner consumption. It is never logged, never echoed
back through the API, and never persisted in cleartext.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from backend.vault.backends import KMSBackend, VaultBackend


# Associated data binds ciphertext to its purpose — prevents an attacker who
# obtains a wrapped DEK from reusing it for a different ciphertext.
_AAD = b"aegis-vault-credential-v1"


@dataclass
class EncryptedBlob:
    """One stored credential. All fields go to the DB row."""

    ciphertext: bytes  # AES-GCM ciphertext + tag
    nonce: bytes  # 12-byte AES-GCM nonce
    wrapped_dek: bytes  # DEK wrapped by the KEK backend
    kek_id: str  # which KEK encrypted the DEK (audit)
    algo: str = "AES-256-GCM"


class VaultService:
    """
    Stateless wrapper over a KEK backend that does envelope encryption.
    Hold one instance app-wide; pass it to handlers. No DB calls live here —
    the caller is responsible for persistence so the service stays testable.
    """

    def __init__(
        self,
        backend: VaultBackend,
        decrypt_backends: dict[str, VaultBackend] | None = None,
    ) -> None:
        self._backend = backend
        # Routing table for rotated/legacy KEKs so old credentials stay
        # decryptable after the primary (encryption) key changes.
        self._decrypt_backends: dict[str, VaultBackend] = dict(decrypt_backends or {})
        self._decrypt_backends.setdefault(backend.key_id(), backend)

    @property
    def kek_id(self) -> str:
        return self._backend.key_id()

    def _backend_for_decrypt(self, kek_id: str) -> VaultBackend:
        backend = self._decrypt_backends.get(kek_id)
        if backend is not None:
            return backend
        # AWS KMS ciphertexts are self-describing; a rotated/legacy KEK ARN
        # can be resolved on demand and decrypted if IAM still permits it.
        if kek_id.startswith("arn:aws:kms:"):
            backend = KMSBackend(kek_id)
            self._decrypt_backends[kek_id] = backend
            return backend
        raise RuntimeError(
            f"No KEK backend configured for credential key id {kek_id!r}; "
            "register the matching decrypt backend before decrypting."
        )

    def encrypt(self, plaintext: bytes) -> EncryptedBlob:
        """Envelope-encrypt a credential. Caller persists the returned blob."""
        if not plaintext:
            raise ValueError("plaintext must be non-empty")
        if len(plaintext) > 64 * 1024:
            # 64 KB is generous for cookies/tokens; rejects accidental file uploads
            raise ValueError("credential too large (max 64 KB)")

        dek = AESGCM.generate_key(bit_length=256)
        nonce = secrets.token_bytes(12)
        aead = AESGCM(dek)
        ct = aead.encrypt(nonce, plaintext, associated_data=_AAD)
        wrapped = self._backend.wrap_dek(dek)

        # Best-effort: clear the DEK from memory promptly. Python doesn't let us
        # zero immutable bytes, so this is just a hint to the GC.
        del dek

        return EncryptedBlob(
            ciphertext=ct,
            nonce=nonce,
            wrapped_dek=wrapped,
            kek_id=self._backend.key_id(),
        )

    def decrypt(self, blob: EncryptedBlob) -> bytes:
        """Decrypt a credential. Use ONLY inside the scan worker, never logged."""
        backend = self._backend_for_decrypt(blob.kek_id or self._backend.key_id())
        dek = backend.unwrap_dek(blob.wrapped_dek)
        try:
            aead = AESGCM(dek)
            return aead.decrypt(blob.nonce, blob.ciphertext, associated_data=_AAD)
        finally:
            del dek
