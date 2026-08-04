"""
Wardyn - Authentication Data Models

User model, roles, token payloads, login/register schemas.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field, EmailStr


class UserRole(str, Enum):
    ADMIN = "admin"
    USER = "user"


class User(BaseModel):
    """Stored user record."""
    user_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:16])
    email: str
    name: str = ""
    role: UserRole = UserRole.USER
    password_hash: str = ""        # Empty if OAuth-only user
    provider: str = "local"        # local / google / github
    provider_id: str = ""          # OAuth provider user ID
    is_active: bool = True
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    last_login: str = ""


class TokenPayload(BaseModel):
    """JWT token payload (claims)."""
    sub: str            # user_id
    email: str
    role: str
    exp: float          # expiry timestamp
    iat: float          # issued at timestamp
    jti: str = ""       # unique token ID (for revocation)
    token_type: str = "access"  # access / refresh


class LoginRequest(BaseModel):
    """Email + password login."""
    email: str
    password: str


class RegisterRequest(BaseModel):
    """New user registration."""
    email: str
    password: str
    name: str = ""


class TokenResponse(BaseModel):
    """JWT tokens returned after login."""
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int = 1800  # 30 minutes
    user: UserPublic


class UserPublic(BaseModel):
    """Safe user info (no password hash)."""
    user_id: str
    email: str
    name: str
    role: str
    provider: str


class RefreshRequest(BaseModel):
    """Refresh token request."""
    refresh_token: str


class ForgotPasswordRequest(BaseModel):
    """Request a password reset link by email."""
    email: str


class ResetPasswordRequest(BaseModel):
    """Complete a password reset using a token."""
    token: str
    new_password: str
