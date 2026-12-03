"""
Wardyn - OAuth SSO Providers (Google + Microsoft)

Both providers use the Authorization Code flow:
1. Generate authorization URL with CSRF state
2. Redirect user to provider consent screen
3. Handle callback — exchange code for tokens
4. Fetch user profile
5. Create/login user in local store

Env vars:
  GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET
  MICROSOFT_CLIENT_ID, MICROSOFT_CLIENT_SECRET, MICROSOFT_TENANT_ID
  AUTOSECAI_BASE_URL (default: http://localhost:8899)
"""

from __future__ import annotations

import os
import secrets
from urllib.parse import urlencode

import httpx
from loguru import logger

BASE_URL = os.getenv("AUTOSECAI_BASE_URL", "http://localhost:8899")

# ── Google ─────────────────────────────────────────────────────────

GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "")
GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v2/userinfo"


class GoogleOAuth:
    """Google OAuth 2.0 SSO."""

    _states: set[str] = set()

    @staticmethod
    def is_configured() -> bool:
        return bool(GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET)

    @staticmethod
    def get_authorization_url() -> tuple[str, str]:
        state = secrets.token_urlsafe(32)
        GoogleOAuth._states.add(state)
        params = urlencode(
            {
                "client_id": GOOGLE_CLIENT_ID,
                "redirect_uri": f"{BASE_URL}/auth/google/callback",
                "response_type": "code",
                "scope": "openid email profile",
                "state": state,
                "access_type": "offline",
                "prompt": "consent",
            }
        )
        return f"{GOOGLE_AUTH_URL}?{params}", state

    @staticmethod
    def verify_state(state: str, cookie_state: str) -> bool:
        if not state or not cookie_state:
            return False
        if not secrets.compare_digest(state, cookie_state):
            return False
        if state in GoogleOAuth._states:
            GoogleOAuth._states.discard(state)
            return True
        return False

    @staticmethod
    async def exchange_code(code: str) -> dict | None:
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(
                    GOOGLE_TOKEN_URL,
                    data={
                        "code": code,
                        "client_id": GOOGLE_CLIENT_ID,
                        "client_secret": GOOGLE_CLIENT_SECRET,
                        "redirect_uri": f"{BASE_URL}/auth/google/callback",
                        "grant_type": "authorization_code",
                    },
                )
                if resp.status_code != 200:
                    logger.error(
                        f"[google-oauth] Token exchange failed: {resp.status_code} {resp.text[:200]}"
                    )
                    return None
                return resp.json()
        except Exception as exc:
            logger.error(f"[google-oauth] Token exchange error: {exc}")
            return None

    @staticmethod
    async def get_user_info(access_token: str) -> dict | None:
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(
                    GOOGLE_USERINFO_URL,
                    headers={"Authorization": f"Bearer {access_token}"},
                )
                if resp.status_code != 200:
                    logger.error(f"[google-oauth] User info failed: {resp.status_code}")
                    return None
                d = resp.json()
                return {
                    "id": d.get("id", ""),
                    "email": d.get("email", ""),
                    "name": d.get("name", ""),
                    "picture": d.get("picture", ""),
                }
        except Exception as exc:
            logger.error(f"[google-oauth] User info error: {exc}")
            return None


# ── Microsoft (Azure AD) ──────────────────────────────────────────

MS_CLIENT_ID = os.getenv("MICROSOFT_CLIENT_ID", "")
MS_CLIENT_SECRET = os.getenv("MICROSOFT_CLIENT_SECRET", "")
MS_TENANT_ID = os.getenv("MICROSOFT_TENANT_ID", "common")  # "common" = multi-tenant
MS_AUTH_URL = f"https://login.microsoftonline.com/{MS_TENANT_ID}/oauth2/v2.0/authorize"
MS_TOKEN_URL = f"https://login.microsoftonline.com/{MS_TENANT_ID}/oauth2/v2.0/token"
MS_USERINFO_URL = "https://graph.microsoft.com/v1.0/me"


class MicrosoftOAuth:
    """Microsoft / Azure AD OAuth 2.0 SSO."""

    _states: set[str] = set()

    @staticmethod
    def is_configured() -> bool:
        return bool(MS_CLIENT_ID and MS_CLIENT_SECRET)

    @staticmethod
    def get_authorization_url() -> tuple[str, str]:
        state = secrets.token_urlsafe(32)
        MicrosoftOAuth._states.add(state)
        params = urlencode(
            {
                "client_id": MS_CLIENT_ID,
                "redirect_uri": f"{BASE_URL}/auth/microsoft/callback",
                "response_type": "code",
                "scope": "openid email profile User.Read",
                "state": state,
                "response_mode": "query",
            }
        )
        return f"{MS_AUTH_URL}?{params}", state

    @staticmethod
    def verify_state(state: str, cookie_state: str) -> bool:
        if not state or not cookie_state:
            return False
        if not secrets.compare_digest(state, cookie_state):
            return False
        if state in MicrosoftOAuth._states:
            MicrosoftOAuth._states.discard(state)
            return True
        return False

    @staticmethod
    async def exchange_code(code: str) -> dict | None:
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(
                    MS_TOKEN_URL,
                    data={
                        "code": code,
                        "client_id": MS_CLIENT_ID,
                        "client_secret": MS_CLIENT_SECRET,
                        "redirect_uri": f"{BASE_URL}/auth/microsoft/callback",
                        "grant_type": "authorization_code",
                        "scope": "openid email profile User.Read",
                    },
                )
                if resp.status_code != 200:
                    logger.error(
                        f"[ms-oauth] Token exchange failed: {resp.status_code} {resp.text[:200]}"
                    )
                    return None
                return resp.json()
        except Exception as exc:
            logger.error(f"[ms-oauth] Token exchange error: {exc}")
            return None

    @staticmethod
    async def get_user_info(access_token: str) -> dict | None:
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(
                    MS_USERINFO_URL, headers={"Authorization": f"Bearer {access_token}"}
                )
                if resp.status_code != 200:
                    logger.error(f"[ms-oauth] User info failed: {resp.status_code}")
                    return None
                d = resp.json()
                return {
                    "id": d.get("id", ""),
                    "email": d.get("mail") or d.get("userPrincipalName", ""),
                    "name": d.get("displayName", ""),
                    "picture": "",
                }
        except Exception as exc:
            logger.error(f"[ms-oauth] User info error: {exc}")
            return None
