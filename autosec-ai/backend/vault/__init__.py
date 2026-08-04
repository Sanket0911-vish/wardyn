"""
Wardyn - Credential Vault

Phase 1: secure storage for authenticated-scan credentials (session cookies,
bearer tokens, custom auth headers). Built on envelope encryption with a
pluggable Key Encryption Key (KEK) backend so the same code path serves
local dev (file-based KEK) and production (cloud KMS).

NEVER stores raw passwords in this phase. NEVER logs plaintext.
"""

from backend.vault.service import VaultService
from backend.vault.backends import VaultBackend, LocalDevBackend, KMSBackend

__all__ = ["VaultService", "VaultBackend", "LocalDevBackend", "KMSBackend"]
