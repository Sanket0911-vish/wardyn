"""
Wardyn - Auth Middleware

FastAPI dependencies for authentication and authorization:
- get_current_user: extracts and validates JWT from request
- require_auth: blocks unauthenticated requests
- require_admin: blocks non-admin users

Token sources (checked in order):
1. Authorization: Bearer <token> header
   - First tries backend JWT (signed by JWTService)
   - Falls back to Firebase ID token (verified via Admin SDK)
2. access_token cookie (HttpOnly backend JWT)
"""

from __future__ import annotations

from fastapi import Request, HTTPException
from loguru import logger

from backend.auth_system.jwt_service import JWTService
from backend.auth_system.models import UserRole


def _extract_token(request: Request) -> str | None:
    """Extract JWT from header or cookie."""
    # 1. Authorization header
    auth = request.headers.get("authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:]

    # 2. Cookie
    return request.cookies.get("access_token")


async def get_current_user(request: Request) -> dict | None:
    """
    Extract and verify the current user from the request.
    Returns the user payload dict or None if not authenticated.
    Does NOT block — use require_auth for enforcement.

    Accepts:
    - Backend JWT (Authorization header or access_token cookie)
    - Firebase ID token (Authorization header only)
    """
    auth = request.headers.get("authorization", "")
    header_token = auth[7:] if auth.startswith("Bearer ") else ""
    cookie_token = request.cookies.get("access_token", "")
    tokens = [t for t in (header_token, cookie_token) if t]

    for token in tokens:
        payload = JWTService.verify_token(token, expected_type="access")
        if payload:
            return payload

        if token != header_token:
            continue

        try:
            from backend.auth_system.firebase_auth import FirebaseAuth

            user_info = FirebaseAuth.verify_token(token)
            if not user_info:
                continue
            provider = FirebaseAuth.provider_display_name(user_info["provider"])
            if not user_info.get("email_verified") and user_info["provider"] != "password":
                logger.warning("[auth] Firebase Bearer token with unverified email rejected")
                continue
            from backend.database.connection import async_session
            from backend.database.crud import UserCRUD

            try:
                async with async_session() as db:
                    db_user = await UserCRUD.get_by_provider(
                        db, provider, user_info["uid"]
                    )
                    if db_user:
                        return {
                            "sub": db_user.id,
                            "email": user_info["email"],
                            "role": (
                                db_user.role
                                if isinstance(db_user.role, str)
                                else db_user.role.value
                            ),
                            "provider": user_info["provider"],
                        }
            except Exception:
                pass
            return {
                "sub": user_info["uid"],
                "email": user_info["email"],
                "role": UserRole.USER.value,
                "provider": user_info["provider"],
            }
        except Exception:
            continue

    return None


async def require_auth(request: Request) -> dict:
    """
    Dependency: requires a valid JWT.
    Returns the user payload or raises 401.
    """
    user = await get_current_user(request)
    if not user:
        raise HTTPException(
            status_code=401,
            detail="Authentication required. Please login.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


async def require_admin(request: Request) -> dict:
    """
    Dependency: requires a valid JWT with admin role.
    Returns the user payload or raises 403.
    """
    user = await require_auth(request)
    if user.get("role") != UserRole.ADMIN.value:
        raise HTTPException(
            status_code=403,
            detail="Admin access required.",
        )
    return user
