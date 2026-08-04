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

from backend.vault.backends import VaultBackend


# Associated data binds ciphertext to its purpose — prevents an attacker who
# obtains a wrapped DEK from reusing it for a different ciphertext.
_AAD = b"aegis-vault-credential-v1"


@dataclass
class EncryptedBlob:
    """One stored credential. All fields go to the DB row."""
    ciphertext: bytes      # AES-GCM ciphertext + tag
    nonce: bytes           # 12-byte AES-GCM nonce
    wrapped_dek: bytes     # DEK wrapped by the KEK backend
    kek_id: str            # which KEK encrypted the DEK (audit)
    algo: str = "AES-256-GCM"


class VaultService:
    """
    Stateless wrapper over a KEK backend that does envelope encryption.
    Hold one instance app-wide; pass it to handlers. No DB calls live here —
    the caller is responsible for persistence so the service stays testable.
    """

    def __init__(self, backend: VaultBackend) -> None:
        self._backend = backend

    @property
    def kek_id(self) -> str:
        return self._backend.key_id()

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
        dek = self._backend.unwrap_dek(blob.wrapped_dek)
        try:
            aead = AESGCM(dek)
            return aead.decrypt(blob.nonce, blob.ciphertext, associated_data=_AAD)
        finally:
            del dek
