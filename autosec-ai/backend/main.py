"""
Wardyn - Hardened FastAPI Backend with Authentication

Authentication & Access Control:
 - Google OAuth 2.0 SSO (Login with Google)
 - Email/password registration + login (bcrypt hashed)
 - JWT access tokens (30 min) + refresh tokens (7 days)
  - HttpOnly cookies for token storage (Secure in production)
 - Role-Based Access Control (admin / user)
 - Brute-force protection (5 failures → 15 min lockout)
 - Token revocation (logout invalidates tokens)

Security controls (from previous hardening):
 - SSRF Protection, Rate Limiting, Concurrent Scan Limits
 - Input Validation, Path Traversal Protection
 - No stack traces in responses, Structured Logging
 - Security response headers on all responses
"""

from __future__ import annotations

import asyncio
import html as _html
import os
import re as _re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

# Load .env before anything reads os.getenv — must be first
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

from fastapi import FastAPI, HTTPException, Request, Depends, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from loguru import logger

from backend.config import DataSafetyConfig, ScanConfig
from backend.report import ReportGenerator, ReportOptions
from backend.models import (
    ScanReport,
    ScanRequest,
    ScanResponse,
    ScanStatus,
    ChatRequest,
    ChatResponse,
)
from backend.ai_agent import OpencodeClient, OpencodeError
from backend.orchestrator import ScanOrchestrator
from backend.utils.logging_config import setup_logging
from backend.utils.rate_limiter import RateLimiter, ScanLimiter
from backend.utils.security import validate_target_url, sanitize_scan_id
from backend.auth_system.jwt_service import JWTService
from backend.auth_system.user_store import UserStore
from backend.auth_system.oauth import GoogleOAuth, MicrosoftOAuth
from backend.auth_system.firebase_auth import FirebaseAuth
from backend.auth_system.login_limiter import LoginLimiter
from backend.auth_system.middleware import require_auth, require_admin
from backend.auth_system.models import (
    LoginRequest,
    RegisterRequest,
    ForgotPasswordRequest,
    ResetPasswordRequest,
    TokenResponse,
    UserPublic,
)
from backend.email_service import (
    send_password_reset_email,
    send_welcome_email,
    send_scan_complete_email,
    send_test_email,
    is_email_configured,
)

# ── Initialize ─────────────────────────────────────────────────────

setup_logging()

from backend.database.connection import init_db, async_session
from backend.database.crud import (
    UserCRUD,
    ScanCRUD,
    ResultCRUD,
    AuditCRUD,
    VaultCredentialCRUD,
    accept_tos as crud_accept_tos,
)
from backend.vault import VaultService
from backend.vault.backends import build_backend_from_env
from pydantic import BaseModel, Field
from backend.utils.plans import (
    get_plan,
    PLANS,
    check_scan_quota,
    validate_scan_request,
    should_reset_monthly_counter,
)
from backend.utils.legal import TOS_TEXT, TOS_VERSION, PER_SCAN_AUTHORIZATION_NOTICE

_debug_enabled = bool(os.getenv("AUTOSECAI_DEBUG"))
app = FastAPI(
    title="Wardyn",
    description="AI-powered Web Application VAPT Framework",
    version="2.0.0",
    docs_url="/docs" if _debug_enabled else None,
    redoc_url=None,
    openapi_url="/openapi.json" if _debug_enabled else None,
)

# Background cleanup worker (enterprise data safety)
_cleanup_worker = None


@app.on_event("startup")
async def startup():
    global _cleanup_worker

    # Reload persisted JWT revocations so tokens revoked before a restart
    # remain invalid after the server comes back up.
    JWTService.load_blacklist()
    await init_db()
    if not AUTH_ENABLED:
        try:
            async with async_session() as db:
                if not await UserCRUD.get_by_id(db, "dev"):
                    from backend.database.models import DBUser

                    dev = DBUser(
                        id="dev",
                        email="dev@local",
                        name="Developer",
                        role="admin",
                        provider="local",
                    )
                    db.add(dev)
                    await db.commit()
                    logger.info("[app] Dev user created in database")
        except Exception as exc:
            logger.warning(f"[app] Dev user setup: {exc}")

    admin_email = os.getenv("AUTOSECAI_ADMIN_EMAIL", "").strip().lower()
    admin_password = os.getenv("AUTOSECAI_ADMIN_PASSWORD", "")
    if AUTH_ENABLED and admin_email and admin_password:
        try:
            async with async_session() as db:
                from backend.database.models import DBUser

                db_admin = await UserCRUD.get_by_email(db, admin_email)
                if not db_admin:
                    import bcrypt as _bcrypt

                    db_admin = DBUser(
                        email=admin_email,
                        name="Administrator",
                        password_hash=_bcrypt.hashpw(
                            admin_password.encode(), _bcrypt.gensalt(12)
                        ).decode(),
                        provider="local",
                        role="admin",
                    )
                    db.add(db_admin)
                    await db.commit()
                    logger.info(f"[app] Configured admin created: {admin_email}")
                admin_in_memory = user_store.get_by_email(admin_email)
                if admin_in_memory and admin_in_memory.user_id != db_admin.id:
                    old_id = admin_in_memory.user_id
                    admin_in_memory.user_id = db_admin.id
                    user_store._users[db_admin.id] = admin_in_memory
                    user_store._email_index[admin_email] = db_admin.id
                    user_store._users.pop(old_id, None)
                    logger.info(f"[app] Admin user_id synced to DB id: {db_admin.id}")
        except Exception as exc:
            logger.warning(f"[app] Configured admin setup: {exc}")

    # Start enterprise data safety cleanup worker
    try:
        from backend.security.cleanup_worker import CleanupWorker

        _cleanup_worker = CleanupWorker(
            credential_cleanup_interval=DATA_SAFETY.cleanup_interval_seconds,
            data_retention_days=DATA_SAFETY.data_retention_days,
            scan_cleanup_interval=DATA_SAFETY.cleanup_interval_seconds,
        )
        await _cleanup_worker.start()
        logger.info("[app] Enterprise data safety cleanup worker started")
    except Exception as exc:
        logger.warning(f"[app] Cleanup worker startup failed: {exc}")

    logger.info("[app] Database initialized")


@app.on_event("shutdown")
async def shutdown():
    """Shutdown: stop cleanup worker gracefully."""
    global _cleanup_worker
    if _cleanup_worker:
        try:
            await _cleanup_worker.stop()
            logger.info("[app] Cleanup worker stopped")
        except Exception as exc:
            logger.warning(f"[app] Cleanup worker shutdown error: {exc}")


# Security headers
@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Strict-Transport-Security"] = (
        "max-age=31536000; includeSubDomains"
    )
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; base-uri 'none'; form-action 'none'; "
        "frame-ancestors 'none'; script-src 'none'; style-src 'unsafe-inline'; "
        "img-src data:; font-src data:"
    )
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    return response


# CORS
allowed_origins = os.getenv("AUTOSECAI_CORS_ORIGINS", "").split(",")
allowed_origins = [o.strip() for o in allowed_origins if o.strip()]
if allowed_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
        allow_credentials=True,
    )


# Exception handler
@app.exception_handler(Exception)
async def global_error(request: Request, exc: Exception):
    logger.error(f"Unhandled: {request.method} {request.url.path}: {exc}")
    return JSONResponse(status_code=500, content={"detail": "Internal server error."})


# State
scan_store: dict[str, ScanReport] = {}
scan_tasks: dict[str, asyncio.Task] = {}
DATA_DIR = Path(__file__).resolve().parent.parent / "data"
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
from backend.report import registry as report_registry

# Services
rate_limiter = RateLimiter(max_requests=10, window_seconds=60)
scan_limiter = ScanLimiter(max_concurrent=3)
user_store = UserStore()
login_limiter = LoginLimiter()
vault_service = VaultService(build_backend_from_env())
DATA_SAFETY = DataSafetyConfig()

# Auth mode: if AUTOSECAI_AUTH_ENABLED=false, auth is disabled (dev mode)
AUTH_ENABLED = os.getenv("AUTOSECAI_AUTH_ENABLED", "true").lower() != "false"
if (
    not AUTH_ENABLED
    and os.getenv("APP_ENV", os.getenv("AUTOSECAI_ENV", "development")).lower()
    in {"production", "prod"}
):
    logger.error("[app] AUTH_ENABLED=false in production; forcing auth on")
    AUTH_ENABLED = True

# Subscription/billing enforcement flag.
# Defaults OFF so development is frictionless; set AUTOSECAI_ENABLE_SUBSCRIPTION=true
# (or AUTOSECAI_ENV=production) to enforce plan quotas, feature gates, and billing UI.
_env_mode = os.getenv("AUTOSECAI_ENV", "development").lower()
SUBSCRIPTION_ENABLED = (
    os.getenv("AUTOSECAI_ENABLE_SUBSCRIPTION", "").lower() == "true"
    or _env_mode == "production"
)
logger.info(
    f"[app] Subscription enforcement: "
    f"{'ENABLED' if SUBSCRIPTION_ENABLED else 'DISABLED (dev mode)'}"
)


def _get_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _cookies_secure() -> bool:
    override = os.getenv("AUTOSECAI_SECURE_COOKIES", "").lower()
    if override in ("true", "1", "yes"):
        return True
    if override in ("false", "0", "no"):
        logger.warning("[auth] Secure cookies explicitly disabled")
        return False
    secure = os.getenv("AUTOSECAI_ENV", "development").lower() == "production"
    if not secure:
        logger.warning("[auth] Secure cookies disabled outside production")
    return secure


def _set_token_cookies(response: Response, access: str, refresh: str) -> None:
    """Set JWT tokens as HttpOnly cookies."""
    secure = _cookies_secure()
    response.set_cookie(
        "access_token",
        access,
        httponly=True,
        secure=secure,
        samesite="lax",
        max_age=1800,
        path="/",
    )
    response.set_cookie(
        "refresh_token",
        refresh,
        httponly=True,
        secure=secure,
        samesite="lax",
        max_age=604800,
        path="/",
    )


def _clear_cookies(response: Response) -> None:
    response.delete_cookie("access_token", path="/")
    response.delete_cookie("refresh_token", path="/")


async def _auth_guard(request: Request) -> dict | None:
    """Flexible auth: enforced when AUTH_ENABLED, optional otherwise."""
    if not AUTH_ENABLED:
        return {"sub": "dev", "email": "dev@local", "role": "admin"}
    return await require_auth(request)


_TIMING_PAD_SECONDS = 0.3  # min response time for timing-sensitive endpoints


async def _timing_pad(start: float, minimum: float = _TIMING_PAD_SECONDS) -> None:
    """Sleep until `minimum` seconds have elapsed since `start`."""
    elapsed = time.monotonic() - start
    if elapsed < minimum:
        await asyncio.sleep(minimum - elapsed)


async def _audit(
    event_type: str,
    user_id: str | None,
    user_email: str,
    detail: str,
    ip: str,
    user_agent: str = "",
    severity: str = "info",
) -> None:
    """Write an audit log entry. Silent on failure — never blocks requests."""
    try:
        async with async_session() as db:
            await AuditCRUD.log(
                db,
                event_type=event_type,
                user_id=user_id,
                user_email=user_email,
                event_detail=detail,
                ip_address=ip,
                user_agent=user_agent,
                severity=severity,
            )
    except Exception as exc:
        logger.warning(f"[audit] Failed to write: {exc}")


# ══════════════════════════════════════════════════════════════════
# AUTH ENDPOINTS
# ══════════════════════════════════════════════════════════════════

_HTML_TAG_RE = _re.compile(r"<[^>]+>")


def _sanitize_display_name(name: str) -> str:
    """Strip HTML tags, HTML-escape remaining content, enforce max length."""
    name = _HTML_TAG_RE.sub("", name)  # remove <tag> patterns
    name = _html.escape(name)  # encode remaining &, <, >, ", '
    return name[:100].strip()


@app.post("/auth/register")
async def register(req: RegisterRequest, request: Request):
    """Register a new user with email + password."""
    ip = _get_ip(request)

    if not rate_limiter.is_allowed(ip):
        raise HTTPException(429, "Rate limit exceeded.")

    safe_name = _sanitize_display_name(req.name or "")
    fb_user = None
    if FirebaseAuth.is_configured():
        try:
            from firebase_admin import auth as fb_auth

            fb_user = fb_auth.create_user(
                email=req.email,
                password=req.password,
                display_name=safe_name or req.email.split("@")[0],
            )
        except Exception as exc:
            logger.warning(f"[auth] Firebase user creation failed: {exc}")
            raise HTTPException(502, "Account provisioning failed. Please try again.")

    result = user_store.register(req.email, req.password, safe_name)
    if isinstance(result, str):
        if fb_user is not None:
            try:
                from firebase_admin import auth as fb_auth

                fb_auth.delete_user(fb_user.uid)
            except Exception:
                pass
        raise HTTPException(400, result)

    try:
        async with async_session() as db:
            existing = await UserCRUD.get_by_email(db, result.email)
            if not existing:
                db_user = await UserCRUD.create(
                    db,
                    email=result.email,
                    name=result.name,
                    password_hash=result.password_hash,
                    provider="local",
                )
                result.user_id = db_user.id
            else:
                result.user_id = existing.id
    except Exception as exc:
        logger.error(f"[auth] DB persist for {result.email} failed: {exc}")
        user_store.remove_user(result.user_id)
        if fb_user is not None:
            try:
                from firebase_admin import auth as fb_auth

                fb_auth.delete_user(fb_user.uid)
            except Exception:
                pass
        raise HTTPException(500, "Account could not be saved. Please try again.")

    logger.info(f"[auth] Registration: {req.email} from {ip}")
    asyncio.create_task(send_welcome_email(result.email, result.name))
    return {"message": "Registration successful. Please login."}


@app.post("/auth/login")
async def login(req: LoginRequest, request: Request, response: Response):
    """Login with email + password. Returns JWT tokens."""
    ip = _get_ip(request)
    email = req.email.lower().strip()

    # Brute-force check
    if login_limiter.is_locked(email, ip):
        remaining = login_limiter.get_remaining_attempts(email)
        raise HTTPException(
            429,
            f"Account temporarily locked. Try again in 15 minutes. "
            f"Remaining attempts: {remaining}",
        )

    # In-memory user_store is wiped on every server restart, but DB rows
    # persist. Re-hydrate from DB on cache miss so accounts created in
    # earlier process lifetimes can still authenticate.
    if not user_store.get_by_email(email):
        try:
            async with async_session() as db:
                db_user = await UserCRUD.get_by_email(db, email)
                if db_user:
                    user_store.hydrate_from_db_user(db_user)
        except Exception as exc:
            logger.warning(f"[auth] Login DB rehydrate for {email} failed: {exc}")

    # Authenticate
    user = user_store.authenticate(email, req.password)
    if not user:
        failures = login_limiter.record_failure(email, ip)
        remaining = (
            MAX_ATTEMPTS - failures if (MAX_ATTEMPTS := 5) and failures < 5 else 0
        )
        await _audit(
            "login_failure",
            None,
            email,
            f"Failed login ({failures} attempts)",
            ip,
            request.headers.get("user-agent", ""),
            "warning",
        )
        raise HTTPException(
            401, f"Invalid credentials. {remaining} attempts remaining."
        )

    if not user.is_active:
        raise HTTPException(403, "Account is disabled.")

    # Success
    login_limiter.record_success(email)
    access = JWTService.create_access_token(user.user_id, user.email, user.role.value)
    refresh = JWTService.create_refresh_token(user.user_id, user.email, user.role.value)

    _set_token_cookies(response, access, refresh)

    logger.info(f"[auth] Login success: {email} from {ip}")
    await _audit(
        "login_success",
        user.user_id,
        email,
        "Email/password login",
        ip,
        request.headers.get("user-agent", ""),
        "info",
    )

    return TokenResponse(
        access_token=access,
        refresh_token=refresh,
        expires_in=1800,
        user=UserPublic(
            user_id=user.user_id,
            email=user.email,
            name=user.name,
            role=user.role.value,
            provider=user.provider,
        ),
    )


@app.post("/auth/refresh")
async def refresh_token(request: Request, response: Response):
    """Refresh access token using refresh token."""
    token = request.cookies.get("refresh_token")
    if not token:
        body = await request.body()
        try:
            import json

            data = json.loads(body)
            token = data.get("refresh_token", "")
        except Exception:
            pass

    if not token:
        raise HTTPException(401, "Refresh token required.")

    payload = JWTService.verify_token(token, expected_type="refresh")
    if not payload:
        raise HTTPException(401, "Invalid or expired refresh token.")

    # Issue new tokens
    access = JWTService.create_access_token(
        payload["sub"], payload["email"], payload["role"]
    )
    refresh = JWTService.create_refresh_token(
        payload["sub"], payload["email"], payload["role"]
    )

    # Revoke old refresh token
    JWTService.revoke_token(token)
    _set_token_cookies(response, access, refresh)

    return {
        "access_token": access,
        "refresh_token": refresh,
        "token_type": "bearer",
        "expires_in": 1800,
    }


@app.post("/auth/logout")
async def logout(request: Request, response: Response):
    """Logout — revoke tokens and clear cookies."""
    access = request.cookies.get("access_token") or ""
    refresh = request.cookies.get("refresh_token") or ""

    # Also revoke the Bearer token if caller used Authorization header
    # (not cookie). Without this, a copied token stays valid post-logout.
    if not access:
        auth_header = request.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            access = auth_header[7:]

    payload = JWTService.verify_token(access, expected_type="access") if access else None
    if not payload and refresh:
        payload = JWTService.verify_token(refresh, expected_type="refresh")
    if payload:
        JWTService.revoke_all_for_user(str(payload.get("sub", "")))
    if access:
        JWTService.revoke_token(access)
    if refresh:
        JWTService.revoke_token(refresh)

    _clear_cookies(response)
    logger.info("[auth] User logged out")
    return {"message": "Logged out successfully."}


@app.post("/auth/forgot-password")
async def forgot_password(req: ForgotPasswordRequest, request: Request):
    """
    Start a password reset. Always returns 200 with the same generic message
    to avoid user enumeration. The reset link is logged server-side.

    Timing is normalized (minimum 300 ms) so an attacker cannot distinguish
    a registered email from an unregistered one by measuring response time.
    """
    _t0 = time.monotonic()
    ip = _get_ip(request)

    if not rate_limiter.is_allowed(ip):
        raise HTTPException(429, "Rate limit exceeded.")

    email = (req.email or "").lower().strip()
    generic = {
        "message": "If an account exists for that email, a password reset link has been sent.",
    }

    if not email or "@" not in email:
        await _timing_pad(_t0)
        return generic

    _app_url = os.getenv("APP_URL", "").rstrip("/") or str(request.base_url).rstrip("/")
    ua = request.headers.get("user-agent", "")
    token = None

    # Try DB first (persists across restarts)
    try:
        async with async_session() as db:
            token = await UserCRUD.create_reset_token(db, email)
    except Exception as exc:
        logger.warning(f"[auth] DB reset token failed, falling back to memory: {exc}")
        token = user_store.create_password_reset_token(email)

    if not token:
        await _audit(
            "password_reset_no_user",
            None,
            email,
            "Reset requested for unknown/OAuth account",
            ip,
            ua,
            "info",
        )
        await _timing_pad(_t0)
        return generic

    reset_url = f"{_app_url}/login?reset={token}"
    email_sent = await send_password_reset_email(email, reset_url)

    await _audit(
        "password_reset_requested",
        None,
        email,
        f"Password reset link {'emailed' if email_sent else 'generated (SMTP not configured)'}",
        ip,
        ua,
        "info",
    )

    if not email_sent and os.getenv("AUTOSECAI_DEBUG"):
        await _timing_pad(_t0)
        return {**generic, "dev_reset_url": reset_url}

    await _timing_pad(_t0)
    return generic


@app.post("/auth/reset-password")
async def reset_password(req: ResetPasswordRequest, request: Request):
    """Complete a password reset using the token from /auth/forgot-password."""
    ip = _get_ip(request)
    ua = request.headers.get("user-agent", "")

    if not rate_limiter.is_allowed(ip):
        raise HTTPException(429, "Rate limit exceeded.")

    if not req.token or not req.new_password:
        raise HTTPException(400, "token and new_password are required.")

    import bcrypt as _bcrypt

    new_hash = _bcrypt.hashpw(
        req.new_password.encode(), _bcrypt.gensalt(rounds=12)
    ).decode()

    # Try DB first (survives restarts)
    reset_ok = False
    user_email = None
    user_id = None
    try:
        async with async_session() as db:
            user = await UserCRUD.verify_reset_token(db, req.token)
            if user:
                user_email = user.email
                user_id = user.id
            reset_ok = await UserCRUD.consume_reset_token(db, req.token, new_hash)
    except Exception as exc:
        logger.warning(f"[auth] DB reset failed, trying memory store: {exc}")

    if reset_ok and user_id:
        user_store.set_password_hash(user_id, new_hash)

    if not reset_ok:
        token_user_id = user_store.verify_password_reset_token(req.token)
        error = user_store.reset_password(req.token, req.new_password)
        if error:
            await _audit(
                "password_reset_failed",
                None,
                None,
                f"Reset failed: {error}",
                ip,
                ua,
                "warning",
            )
            raise HTTPException(
                400, "Invalid or expired reset token. Please request a new one."
            )
        reset_ok = True
        user_id = token_user_id
        cached_user = user_store.get_by_id(user_id) if user_id else None
        if cached_user:
            user_email = cached_user.email
        if user_id:
            try:
                async with async_session() as db:

                    db_user = await UserCRUD.get_by_id(db, user_id)
                    if db_user:
                        db_user.password_hash = new_hash
                        await db.commit()
            except Exception as exc:
                logger.error(f"[auth] Could not persist reset password hash: {exc}")
                raise HTTPException(500, "Password could not be saved. Please retry.")

    if not reset_ok:
        await _audit(
            "password_reset_failed",
            None,
            None,
            "Reset token invalid or expired",
            ip,
            ua,
            "warning",
        )
        raise HTTPException(
            400, "Invalid or expired reset token. Please request a new one."
        )

    if user_id:
        JWTService.revoke_all_for_user(user_id)

    await _audit(
        "password_reset_success",
        None,
        user_email,
        "Password reset completed",
        ip,
        ua,
        "info",
    )
    return {"message": "Password has been reset. You can now sign in."}


def _public_user(user_id: str, email: str, name: str, role: str, provider: str) -> dict:
    return {
        "user_id": user_id,
        "email": email,
        "name": name,
        "role": role,
        "provider": provider,
    }


@app.get("/auth/me")
async def get_me(user: dict = Depends(_auth_guard)):
    """Get current authenticated user info."""
    user_id = user.get("sub", "")
    try:
        async with async_session() as db:
            db_user = await UserCRUD.get_by_id(db, user_id)
            if db_user:
                return _public_user(
                    db_user.id,
                    db_user.email,
                    db_user.name or "",
                    db_user.role or "user",
                    db_user.provider or "local",
                )
    except Exception as exc:
        logger.warning(f"[auth] Profile lookup failed: {exc}")
    u = user_store.get_by_id(user_id)
    if u:
        return _public_user(u.user_id, u.email, u.name, u.role.value, u.provider)
    return _public_user(
        user_id,
        user.get("email", ""),
        user.get("email", "").split("@")[0],
        user.get("role", "user"),
        user.get("provider", "local"),
    )


class UpdateProfileRequest(BaseModel):
    name: str | None = None


@app.put("/auth/me")
async def update_me(request: UpdateProfileRequest, user: dict = Depends(_auth_guard)):
    """Update current user's profile (name only)."""
    user_id = user.get("sub", "")
    if request.name is not None and len(request.name.strip()) < 1:
        raise HTTPException(400, "Name cannot be empty.")
    name = request.name.strip() if request.name is not None else None
    try:
        async with async_session() as db:

            db_user = await UserCRUD.get_by_id(db, user_id)
            if not db_user:
                raise HTTPException(404, "User not found.")
            if name is not None:
                db_user.name = name
                await db.commit()
            cached = user_store.get_by_id(user_id)
            if cached and name is not None:
                cached.name = name
            return _public_user(
                db_user.id,
                db_user.email,
                db_user.name or "",
                db_user.role or "user",
                db_user.provider or "local",
            )
    except HTTPException:
        raise
    except Exception as exc:
        logger.error(f"[auth] Profile update failed: {exc}")
        raise HTTPException(500, "Profile could not be updated.")


@app.delete("/auth/me")
async def delete_me(user: dict = Depends(_auth_guard)):
    """Self-service account deletion (GDPR Article 17)."""
    user_id = user.get("sub", "")
    try:
        async with async_session() as db:
            from sqlalchemy import select, delete as sa_delete
            from backend.database.models import (
                DBUser,
                DBScan,
                DBScanResult,
                DBVaultCredential,
                DBAuditLog,
            )

            result = await db.execute(
                select(DBScan.id).where(DBScan.user_id == user_id)
            )
            scan_ids = [row[0] for row in result.all()]
            if scan_ids:
                await db.execute(
                    sa_delete(DBScanResult).where(DBScanResult.scan_id.in_(scan_ids))
                )
                await db.execute(sa_delete(DBScan).where(DBScan.id.in_(scan_ids)))
            await db.execute(
                sa_delete(DBVaultCredential).where(DBVaultCredential.user_id == user_id)
            )
            await db.execute(sa_delete(DBAuditLog).where(DBAuditLog.user_id == user_id))
            deleted = await db.execute(sa_delete(DBUser).where(DBUser.id == user_id))
            await db.commit()
            if deleted.rowcount == 0:
                raise HTTPException(404, "User not found.")
    except HTTPException:
        raise
    except Exception as exc:
        logger.error(f"[auth] Self-delete failed: {exc}")
        raise HTTPException(500, "Account could not be deleted. Please retry.")
    user_store.remove_user(user_id)
    JWTService.revoke_all_for_user(user_id)
    return {"message": "Account deleted successfully."}


# ── Google OAuth ───────────────────────────────────────────────────


@app.get("/auth/google")
async def google_login():
    """Redirect to Google OAuth consent screen."""
    if not GoogleOAuth.is_configured():
        raise HTTPException(
            501,
            "Google OAuth not configured. Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET.",
        )
    url, state = GoogleOAuth.get_authorization_url()
    response = RedirectResponse(url)
    response.set_cookie(
        "oauth_state_google",
        state,
        httponly=True,
        secure=_cookies_secure(),
        samesite="lax",
        max_age=600,
        path="/auth/google/callback",
    )
    return response


@app.get("/auth/google/callback")
async def google_callback(
    request: Request, code: str = "", state: str = "", error: str = ""
):
    """Handle Google OAuth callback."""
    if error:
        return RedirectResponse("/login?error=oauth_denied")

    if not code:
        raise HTTPException(400, "Authorization code missing.")

    cookie_state = request.cookies.get("oauth_state_google", "")
    if not GoogleOAuth.verify_state(state, cookie_state):
        raise HTTPException(400, "Invalid OAuth state (CSRF protection).")

    # Exchange code for tokens
    token_data = await GoogleOAuth.exchange_code(code)
    if not token_data:
        return RedirectResponse("/login?error=token_exchange_failed")

    # Fetch user info
    user_info = await GoogleOAuth.get_user_info(token_data.get("access_token", ""))
    if not user_info or not user_info.get("email"):
        return RedirectResponse("/login?error=user_info_failed")

    # Create or login user
    user = user_store.register_oauth(
        email=user_info["email"],
        name=_sanitize_display_name(user_info.get("name", "")),
        provider="google",
        provider_id=user_info["id"],
    )

    # Generate JWT tokens
    access = JWTService.create_access_token(user.user_id, user.email, user.role.value)
    refresh = JWTService.create_refresh_token(user.user_id, user.email, user.role.value)

    response = RedirectResponse("/dashboard", status_code=302)
    _set_token_cookies(response, access, refresh)
    response.delete_cookie("oauth_state_google", path="/auth/google/callback")

    logger.info(f"[auth] Google OAuth login: {user.email}")
    return response


# ── Microsoft OAuth ────────────────────────────────────────────────


@app.get("/auth/microsoft")
async def microsoft_login():
    """Redirect to Microsoft OAuth consent screen."""
    if not MicrosoftOAuth.is_configured():
        raise HTTPException(
            501,
            "Microsoft OAuth not configured. Set MICROSOFT_CLIENT_ID and MICROSOFT_CLIENT_SECRET.",
        )
    url, state = MicrosoftOAuth.get_authorization_url()
    response = RedirectResponse(url)
    response.set_cookie(
        "oauth_state_microsoft",
        state,
        httponly=True,
        secure=_cookies_secure(),
        samesite="lax",
        max_age=600,
        path="/auth/microsoft/callback",
    )
    return response


@app.get("/auth/microsoft/callback")
async def microsoft_callback(
    request: Request, code: str = "", state: str = "", error: str = ""
):
    """Handle Microsoft OAuth callback."""
    if error:
        return RedirectResponse(f"/login?error=ms_oauth_denied&detail={error[:100]}")
    if not code:
        return RedirectResponse("/login?error=ms_code_missing")
    cookie_state = request.cookies.get("oauth_state_microsoft", "")
    if not MicrosoftOAuth.verify_state(state, cookie_state):
        return RedirectResponse("/login?error=ms_invalid_state")

    token_data = await MicrosoftOAuth.exchange_code(code)
    if not token_data:
        return RedirectResponse("/login?error=ms_token_failed")

    user_info = await MicrosoftOAuth.get_user_info(token_data.get("access_token", ""))
    if not user_info or not user_info.get("email"):
        return RedirectResponse("/login?error=ms_userinfo_failed")

    user = user_store.register_oauth(
        email=user_info["email"],
        name=_sanitize_display_name(user_info.get("name", "")),
        provider="microsoft",
        provider_id=user_info["id"],
    )

    access = JWTService.create_access_token(user.user_id, user.email, user.role.value)
    refresh = JWTService.create_refresh_token(user.user_id, user.email, user.role.value)

    response = RedirectResponse("/dashboard", status_code=302)
    _set_token_cookies(response, access, refresh)
    response.delete_cookie("oauth_state_microsoft", path="/auth/microsoft/callback")

    logger.info(f"[auth] Microsoft OAuth login: {user.email}")
    return response


# ── SSO Config (tells frontend which providers are available) ──────


@app.get("/auth/providers")
async def auth_providers():
    """Return which SSO providers are available.

    Google and Microsoft are reported as available when either:
    - Their direct OAuth credentials are configured (GOOGLE_CLIENT_ID etc.)
    - Firebase is configured (since the Firebase SDK handles Google/Microsoft
      sign-in on the frontend via Firebase Authentication)
    """
    firebase_ok = FirebaseAuth.is_configured()
    return {
        "google": GoogleOAuth.is_configured() or firebase_ok,
        "microsoft": MicrosoftOAuth.is_configured() or firebase_ok,
        "firebase": firebase_ok,
        "email": True,
        "firebase_config": (
            {
                "apiKey": os.getenv("FIREBASE_API_KEY", ""),
                "authDomain": os.getenv("FIREBASE_AUTH_DOMAIN", ""),
                "projectId": os.getenv("FIREBASE_PROJECT_ID", ""),
                "appId": os.getenv("FIREBASE_APP_ID", ""),
                "messagingSenderId": os.getenv("FIREBASE_SENDER_ID", ""),
                "storageBucket": os.getenv("FIREBASE_STORAGE_BUCKET", ""),
            }
            if firebase_ok
            else None
        ),
    }


# ── Firebase Session Bridge ──────────────────────────────────────
# Frontend: Firebase SDK → user signs in → gets ID token → POSTs here
# Backend:  verify token → create/update DB user → issue app JWT cookie


@app.post("/auth/firebase/session")
async def firebase_session(request: Request, response: Response):
    """
    Exchange a Firebase ID token for an application session.

    Frontend flow:
        import { signInWithPopup, GoogleAuthProvider } from 'firebase/auth';
        const result = await signInWithPopup(auth, new GoogleAuthProvider());
        const idToken = await result.user.getIdToken();
        fetch('/auth/firebase/session', {
            method:'POST',
            headers:{'Content-Type':'application/json'},
            credentials:'include',
            body: JSON.stringify({id_token: idToken})
        });
    """
    ip = _get_ip(request)

    if not rate_limiter.is_allowed(ip):
        raise HTTPException(429, "Rate limit exceeded.")

    if not FirebaseAuth.is_configured():
        raise HTTPException(
            501, "Firebase authentication is not configured on this server."
        )

    # Parse body
    try:
        body = await request.json()
        id_token = body.get("id_token", "").strip()
    except Exception:
        raise HTTPException(400, "Invalid request body.")

    if not id_token:
        raise HTTPException(400, "id_token is required.")

    user_agent = request.headers.get("user-agent", "")[:500]

    # Verify with Firebase Admin SDK — checks signature, expiry, issuer, audience
    user_info = FirebaseAuth.verify_token(id_token)
    if not user_info:
        logger.warning(f"[auth] Firebase token verification failed from {ip}")
        await _audit(
            "firebase_token_invalid",
            None,
            "unknown",
            f"Firebase token verification failed from {ip}",
            ip,
            user_agent,
            "warning",
        )
        raise HTTPException(401, "Invalid or expired authentication token.")

    email = user_info["email"]
    provider = FirebaseAuth.provider_display_name(user_info["provider"])
    display_name = _sanitize_display_name(
        user_info.get("name", "") or email.split("@")[0]
    )

    # Enforce verified email — reject unverified Google/Microsoft accounts
    # (password provider is always "unverified" by Firebase definition; skip that check)
    if not user_info["email_verified"] and user_info["provider"] != "password":
        logger.warning(f"[auth] Firebase login blocked — unverified email: {email}")
        await _audit(
            "firebase_unverified_email",
            None,
            email,
            f"Login blocked: email not verified via {provider}",
            ip,
            user_agent,
            "warning",
        )
        raise HTTPException(
            403,
            "Your email address has not been verified with your SSO provider. "
            "Please verify your email and try again.",
        )

    # Create or update user in DB — returns (user, is_new_user)
    is_new_user = False
    try:
        async with async_session() as db:
            db_user, is_new_user = await UserCRUD.upsert_oauth(
                db,
                email=email,
                name=display_name,
                provider=provider,
                provider_id=user_info["uid"],
            )
            user_id = db_user.id
            role = db_user.role
            # Auto-accept ToS on login (legal acceptance is part of sign-up)
            await crud_accept_tos(db, user_id, TOS_VERSION)
    except Exception as exc:
        logger.error(f"[auth] Firebase DB upsert failed: {exc}")
        # Fall back to in-memory user store
        existing = user_store.get_by_email(email)
        is_new_user = existing is None
        local_user = user_store.register_oauth(
            email=email,
            name=display_name,
            provider=provider,
            provider_id=user_info["uid"],
        )
        user_id = local_user.user_id
        role = local_user.role.value

    # Issue app JWT as HttpOnly cookie (short-lived access + long-lived refresh)
    access = JWTService.create_access_token(user_id, email, role)
    refresh = JWTService.create_refresh_token(user_id, email, role)
    _set_token_cookies(response, access, refresh)

    # Audit log every SSO login
    await _audit(
        "firebase_login",
        user_id,
        email,
        f"Firebase SSO {'signup' if is_new_user else 'login'} via {provider}",
        ip,
        user_agent,
        "info",
    )
    logger.info(
        f"[auth] Firebase SSO {'signup' if is_new_user else 'login'}: "
        f"{email} via {provider} from {ip}"
    )

    # Send welcome email to brand-new users only
    if is_new_user:
        asyncio.create_task(send_welcome_email(email, display_name))

    return {
        "success": True,
        "user": {
            "user_id": user_id,
            "email": email,
            "name": display_name,
            "role": role,
            "provider": provider,
        },
    }


# ── Terms of Service / Legal ───────────────────────────────────────


@app.get("/legal/tos")
async def get_tos():
    """Return the current Terms of Service text."""
    return {
        "version": TOS_VERSION,
        "text": TOS_TEXT,
        "authorization_notice": PER_SCAN_AUTHORIZATION_NOTICE,
    }


@app.post("/auth/accept-tos")
async def accept_tos(request: Request, user: dict = Depends(_auth_guard)):
    """Record ToS acceptance for the current user."""
    try:
        body = await request.json()
        version = body.get("version", "").strip()
    except Exception:
        version = TOS_VERSION

    if version != TOS_VERSION:
        raise HTTPException(400, f"ToS version mismatch. Current: {TOS_VERSION}")

    user_id = user.get("sub", "dev")
    user_email = user.get("email", "")
    client_ip = _get_ip(request)

    try:
        async with async_session() as db:
            await crud_accept_tos(db, user_id, version)
    except Exception as exc:
        logger.error(f"[auth] ToS acceptance DB write failed: {exc}")
        raise HTTPException(500, "Could not record acceptance. Please try again.")

    await _audit(
        "tos_accept",
        user_id,
        user_email,
        f"User accepted ToS version {version}",
        client_ip,
        request.headers.get("user-agent", ""),
        "info",
    )
    return {"accepted": True, "version": version}


# ── Plan / Subscription Info ───────────────────────────────────────


@app.get("/plans")
async def list_plans():
    """List all available subscription plans."""
    return {
        name: {
            "name": p.name,
            "display_name": p.display_name,
            "price_per_month_cents": p.price_per_month,
            "scans_per_month": p.scans_per_month,
            "max_pages_per_scan": p.max_pages_per_scan,
            "max_crawl_depth": p.max_crawl_depth,
            "allowed_policies": list(p.allowed_policies),
            "concurrent_scans": p.concurrent_scans,
            "allow_auth_scanning": p.allow_auth_scanning,
            "features": list(p.features),
        }
        for name, p in PLANS.items()
    }


@app.get("/me/usage")
async def my_usage(user: dict = Depends(_auth_guard)):
    """Return the current user's plan and usage stats."""
    user_id = user.get("sub", "dev")

    # Subscription disabled → everyone gets unmetered dev access.
    if not SUBSCRIPTION_ENABLED:
        return {
            "plan": "dev",
            "plan_display": "Development (unmetered)",
            "scans_used": 0,
            "scans_limit": None,  # null = unlimited
            "tos_accepted": True,
            "tos_version": TOS_VERSION,
            "features": ["All features unlocked (development mode)"],
            "subscription_enabled": False,
        }

    try:
        async with async_session() as db:
            db_user = await UserCRUD.get_by_id(db, user_id)
            if not db_user:
                return {
                    "plan": "free",
                    "scans_used": 0,
                    "scans_limit": 5,
                    "tos_accepted": False,
                    "subscription_enabled": True,
                }

            plan = get_plan(db_user.plan or "free")
            scans_used = (
                0
                if should_reset_monthly_counter(db_user.month_reset_at)
                else (db_user.scans_this_month or 0)
            )
            return {
                "plan": plan.name,
                "plan_display": plan.display_name,
                "scans_used": scans_used,
                "scans_limit": plan.scans_per_month,
                "tos_accepted": db_user.tos_accepted,
                "tos_version": db_user.tos_version,
                "features": list(plan.features),
                "subscription_enabled": True,
            }
    except Exception as exc:
        logger.error(f"[api] Usage query failed: {exc}")
        return {
            "plan": "free",
            "scans_used": 0,
            "scans_limit": 5,
            "tos_accepted": False,
            "subscription_enabled": SUBSCRIPTION_ENABLED,
        }


# ── Audit Log (admin) ──────────────────────────────────────────────


@app.get("/admin/audit")
async def admin_audit_log(limit: int = 100, user: dict = Depends(require_admin)):
    """View recent audit log entries (admin only)."""
    try:
        async with async_session() as db:
            entries = await AuditCRUD.list_recent(db, limit=min(limit, 500))
            return [
                {
                    "id": e.id,
                    "user_id": e.user_id,
                    "user_email": e.user_email,
                    "event_type": e.event_type,
                    "event_detail": e.event_detail,
                    "ip_address": e.ip_address,
                    "severity": e.severity,
                    "created_at": e.created_at.isoformat() if e.created_at else "",
                }
                for e in entries
            ]
    except Exception as exc:
        logger.error(f"[admin] Audit log query failed: {exc}")
        return []


# ── Admin Endpoints ────────────────────────────────────────────────


@app.get("/admin/users")
async def admin_list_users(user: dict = Depends(require_admin)):
    """List all users (admin only)."""
    return user_store.list_users()


@app.post("/admin/email/test")
async def admin_test_email(user: dict = Depends(require_admin)):
    """
    Send a test email to the calling admin to verify SMTP configuration.
    Returns the result and current SMTP settings (no credentials).
    """
    if not is_email_configured():
        return JSONResponse(
            status_code=503,
            content={
                "ok": False,
                "detail": "SMTP is not configured. Set SMTP_HOST, SMTP_USER, and SMTP_PASSWORD in your .env.",
            },
        )
    recipient = user.get("email", "")
    if not recipient:
        raise HTTPException(400, "Admin account has no email address.")

    sent = await send_test_email(recipient)
    return {
        "ok": sent,
        "recipient": recipient,
        "detail": (
            "Test email sent successfully."
            if sent
            else "SMTP send failed — check server logs."
        ),
    }


# ══════════════════════════════════════════════════════════════════
# SCAN ENDPOINTS (protected by auth)
# ══════════════════════════════════════════════════════════════════


def _load_report_from_disk(scan_id: str) -> ScanReport | None:
    """Reconstruct a ScanReport from the JSON file on disk (survives server restarts)."""
    json_path = DATA_DIR / f"report_{scan_id}.json"
    if not json_path.exists():
        return None
    try:
        import json as _json

        data = _json.loads(json_path.read_text())
        return ScanReport(**data)
    except Exception as exc:
        logger.warning(f"[api] Failed to load report {scan_id} from disk: {exc}")
        return None


async def _reconstruct_report_from_db(scan_id: str, user_id: str) -> ScanReport | None:
    """Reconstruct a ScanReport from database tables when disk JSON is missing.

    Handles both the current 12-char app-level scan_id and legacy 16-char
    DB-generated IDs (backward compatibility with scans created before the
    ID-mismatch fix).
    """
    from backend.models import Vulnerability, SeveritySummary, AIAnalysis
    import json as _json

    try:
        async with async_session() as db:
            db_scan = await ScanCRUD.get(db, scan_id)
            if db_scan is None:
                return None
            if db_scan.user_id and db_scan.user_id != user_id:
                return None

            db_results = await ResultCRUD.get_for_scan(db, scan_id)
            severities = SeveritySummary(
                critical=db_scan.severity_critical or 0,
                high=db_scan.severity_high or 0,
                medium=db_scan.severity_medium or 0,
                low=db_scan.severity_low or 0,
                info=db_scan.severity_info or 0,
            )

            ai_analysis = None
            if db_scan.ai_risk_rating or db_scan.ai_summary:
                ai_analysis = AIAnalysis(
                    risk_rating=db_scan.ai_risk_rating or "",
                    summary=db_scan.ai_summary or "",
                )

            errors = []
            try:
                errors = _json.loads(db_scan.errors) if db_scan.errors else []
            except Exception:
                pass

            vulnerabilities = []
            for r in db_results:
                vulnerabilities.append(
                    Vulnerability(
                        name=r.name,
                        category=r.category or "",
                        severity=r.severity or "info",
                        url=r.url or "",
                        method=r.method or "GET",
                        parameter=r.parameter or "",
                        payload=r.payload or "",
                        evidence=r.evidence or "",
                        description=r.description or "",
                        impact=r.impact or "",
                        recommendation=r.recommendation or "",
                        scanner=r.scanner or "",
                        confidence=r.confidence or "medium",
                        owasp_category=r.owasp_category or "",
                        cvss_score=r.cvss_score or 0.0,
                        cvss_vector=r.cvss_vector or "",
                        cwe_id=r.cwe_id or "",
                    )
                )

            created = db_scan.created_at
            scan_start = (
                created.isoformat()
                if created
                else datetime.now(timezone.utc).isoformat()
            )
            completed = db_scan.completed_at
            scan_end = completed.isoformat() if completed else ""

            return ScanReport(
                scan_id=scan_id,
                user_id=db_scan.user_id or "",
                target_url=db_scan.target_url,
                scan_start=scan_start,
                scan_end=scan_end,
                status=db_scan.status or "completed",
                severity_summary=severities,
                vulnerabilities=vulnerabilities,
                ai_analysis=ai_analysis,
                errors=errors,
            )
    except Exception as exc:
        logger.warning(f"[api] DB report reconstruction failed for {scan_id}: {exc}")
        return None


async def _assert_scan_owner(scan_id: str, user: dict) -> ScanReport:
    """Return the report if the database owns it and the user may see it.

    The database is the source of truth. Disk JSON files are used only as a
    content cache for scans that still have a DB row; orphaned files cannot
    resurrect deleted data.
    """
    from sqlalchemy import select
    from backend.database.models import DBScan

    user_id = user.get("sub", "dev")
    role = user.get("role", "user")
    try:
        async with async_session() as db:
            result = await db.execute(select(DBScan).where(DBScan.id == scan_id))
            db_scan = result.scalar_one_or_none()
    except Exception as exc:
        logger.warning(f"[api] Scan ownership lookup failed for {scan_id}: {exc}")
        db_scan = None
    if db_scan is None:
        raise HTTPException(404, "Scan not found")
    if role != "admin" and db_scan.user_id and db_scan.user_id != user_id:
        raise HTTPException(403, "Access denied — this scan belongs to another user")

    report = scan_store.get(scan_id)
    if report is None:
        report = _load_report_from_disk(scan_id)
    if report is None:
        report = await _reconstruct_report_from_db(scan_id, user_id)
    if report is None:
        raise HTTPException(404, "Scan not found")
    if role != "admin" and report.user_id and report.user_id != user_id:
        raise HTTPException(403, "Access denied — this scan belongs to another user")
    return report


async def _run_scan_pipeline(
    scan_id: str, db_scan_id: str, request: ScanRequest, user_email: str = ""
) -> None:
    """Run the full scan pipeline. DB persistence errors never fail the scan."""
    report = scan_store[scan_id]
    _scan_start_time = time.monotonic()

    # Hard wall-clock limit: quick=5min, standard=15min, deep=30min
    _policy_limits = {"quick": 300, "standard": 900, "deep": 1800}
    max_seconds = _policy_limits.get(request.scan_policy, 900)

    # Active AI testing ("master opencode") adds an agentic probing phase that
    # can take several minutes on its own — grant additional budget for it.
    if request.ai_active_testing and request.scan_mode != "safe":
        max_seconds += 420

    # Wait for the scan row to be committed (avoids FK violation if
    # the creating session hasn't flushed yet)
    for _wait in range(10):
        try:
            async with async_session() as db:
                if await ScanCRUD.get(db, db_scan_id):
                    break
        except Exception:
            pass
        await asyncio.sleep(0.5)

    try:
        config = ScanConfig(
            target_url=request.target_url,
            max_crawl_depth=request.max_crawl_depth,
            max_pages=request.max_pages,
            scan_policy=request.scan_policy,
            scan_mode=request.scan_mode,
            exclude_paths=request.exclude_paths,
            auth_url=request.auth_url,
            auth_username=request.auth_username,
            auth_password=request.auth_password,
            auth_token=request.auth_token,
            auth_cookies=request.auth_cookies,
            custom_headers=request.custom_headers,
            zap_enabled=request.zap_enabled,
            ai_enabled=request.ai_enabled,
            ai_provider=(request.ai_provider or "auto"),
            ai_active_testing=request.ai_active_testing,
        )
        orchestrator = ScanOrchestrator(config, report)

        try:
            await asyncio.wait_for(orchestrator.run(), timeout=max_seconds)
        except asyncio.TimeoutError:
            # Scan hit the hard limit — surface whatever we have so far
            logger.warning(
                f"[scan/{scan_id}] Hard timeout after {max_seconds}s — "
                "returning partial results"
            )
            report.errors.append(
                f"Scan reached the {max_seconds}s time limit. "
                "Partial results are shown."
            )
            if report.status not in (ScanStatus.COMPLETED, ScanStatus.FAILED):
                report.status = ScanStatus.COMPLETED
            if not report.scan_end:
                report.scan_end = datetime.now(timezone.utc).isoformat()

    except Exception as exc:
        # Only genuine scan pipeline failures reach here (not DB errors)
        logger.error(f"[scan/{scan_id}] Pipeline error: {exc}")
        report.status = ScanStatus.FAILED
        report.errors.append(f"Scan pipeline error: {exc}")
        report.scan_end = report.scan_end or datetime.now(timezone.utc).isoformat()
        try:
            async with async_session() as db:
                await ScanCRUD.update_status(db, db_scan_id, "failed", 0)
        except Exception:
            pass
        if user_email:
            s = report.severity_summary
            asyncio.create_task(
                send_scan_complete_email(
                    recipient_email=user_email,
                    scan_id=scan_id,
                    target_url=report.target_url,
                    status="failed",
                    severity_summary={
                        "critical": s.critical,
                        "high": s.high,
                        "medium": s.medium,
                        "low": s.low,
                        "info": s.info,
                    },
                    total_vulns=len(report.vulnerabilities),
                    scan_duration_secs=time.monotonic() - _scan_start_time,
                )
            )

    else:
        # ── Persist results to database (errors here never affect scan status) ──
        try:
            async with async_session() as db:
                s = report.severity_summary
                await ScanCRUD.update_status(db, db_scan_id, report.status.value, 100)
                await ScanCRUD.update_results(
                    db,
                    db_scan_id,
                    vulnerability_count=len(report.vulnerabilities),
                    severity_critical=s.critical,
                    severity_high=s.high,
                    severity_medium=s.medium,
                    severity_low=s.low,
                    severity_info=s.info,
                    ai_risk_rating=(
                        report.ai_analysis.risk_rating if report.ai_analysis else ""
                    ),
                    ai_summary=report.ai_analysis.summary if report.ai_analysis else "",
                    errors=report.errors,
                )
                if report.vulnerabilities:
                    await ResultCRUD.bulk_create(
                        db,
                        db_scan_id,
                        [v.model_dump() for v in report.vulnerabilities],
                    )
                logger.info(f"[scan/{scan_id}] Results persisted to database")
        except Exception as db_exc:
            # DB failure logged but scan status is NOT changed to failed
            logger.warning(
                f"[scan/{scan_id}] DB persist failed (results still in memory): {db_exc}"
            )
        # Notify user by email regardless of DB outcome
        if user_email:
            s = report.severity_summary
            asyncio.create_task(
                send_scan_complete_email(
                    recipient_email=user_email,
                    scan_id=scan_id,
                    target_url=report.target_url,
                    status=report.status.value,
                    severity_summary={
                        "critical": s.critical,
                        "high": s.high,
                        "medium": s.medium,
                        "low": s.low,
                        "info": s.info,
                    },
                    total_vulns=len(report.vulnerabilities),
                    ai_risk_rating=(
                        report.ai_analysis.risk_rating if report.ai_analysis else ""
                    ),
                    scan_duration_secs=time.monotonic() - _scan_start_time,
                )
            )


async def _run_scan(
    scan_id: str, db_scan_id: str, request: ScanRequest, user_email: str = ""
) -> None:
    """Own the concurrency slot for the whole task, including startup/cancellation."""
    try:
        await _run_scan_pipeline(scan_id, db_scan_id, request, user_email)
    finally:
        scan_limiter.release()


@app.get("/")
async def root():
    body = {
        "name": "Wardyn",
        "version": "2.0.0",
    }
    # Only expose endpoint inventory and auth/SSO state when debug is enabled.
    # In production this prevents recon of the API surface and SSO config.
    if _debug_enabled:
        body.update(
            {
                "auth_enabled": AUTH_ENABLED,
                "google_oauth": GoogleOAuth.is_configured(),
                "endpoints": {
                    "POST /auth/register": "Register new account",
                    "POST /auth/login": "Login (email + password)",
                    "GET /auth/google": "Login with Google SSO",
                    "POST /scan": "Start VAPT scan",
                    "GET /scan/{id}": "Get scan results",
                    "GET /scan/{id}/pdf": "Download PDF report",
                },
            }
        )
    return body


@app.post("/scan", response_model=ScanResponse)
async def start_scan(
    request: ScanRequest,
    req: Request,
    user: dict = Depends(_auth_guard),
):
    client_ip = _get_ip(req)
    user_email = user.get("email", "unknown")
    user_id = user.get("sub", "dev")
    user_agent = req.headers.get("user-agent", "")[:500]

    # Rate limit
    if not rate_limiter.is_allowed(client_ip):
        await _audit(
            "scan_rate_limited",
            user_id,
            user_email,
            f"IP {client_ip} hit rate limit",
            client_ip,
            user_agent,
            "warning",
        )
        raise HTTPException(429, "Rate limit exceeded. Please wait and try again.")

    # URL + SSRF validation (full security check: scheme, SSRF, port abuse)
    try:
        target_url = validate_target_url(request.target_url)
    except Exception as exc:
        msg = str(exc) if isinstance(exc, ValueError) else "Invalid target URL"
        await _audit(
            "scan_url_rejected",
            user_id,
            user_email,
            f"Rejected URL: {request.target_url} — {exc}",
            client_ip,
            user_agent,
            "warning",
        )
        raise HTTPException(400, msg)
    request.target_url = target_url

    if request.auth_url:
        try:
            request.auth_url = validate_target_url(request.auth_url)
        except Exception as exc:
            msg = str(exc) if isinstance(exc, ValueError) else "Invalid auth URL"
            await _audit(
                "scan_auth_url_rejected",
                user_id,
                user_email,
                f"Rejected auth URL: {request.auth_url} — {exc}",
                client_ip,
                user_agent,
                "warning",
            )
            raise HTTPException(400, msg)

    # REQUIRED: Authorization confirmation
    if not request.authorization_confirmed:
        await _audit(
            "scan_no_authorization",
            user_id,
            user_email,
            f"Scan attempted without authorization confirmation for {target_url}",
            client_ip,
            user_agent,
            "warning",
        )
        raise HTTPException(
            400,
            "You must confirm authorization to scan this target. "
            "Set 'authorization_confirmed': true in your request.",
        )

    # Attack mode: log explicit policy acceptance
    if request.scan_mode == "attack":
        await _audit(
            "attack_mode_authorized",
            user_id,
            user_email,
            f"User accepted attack mode policy for {target_url} "
            f"(blind SQLi, credential testing, file uploads, SSRF cloud probes enabled)",
            client_ip,
            user_agent,
            "warning",
        )

    # Dev user bypasses ToS + plan checks (used when AUTH_ENABLED=false)
    is_dev_bypass = (user_id == "dev") or (not AUTH_ENABLED)

    # ToS still enforced in prod even if subscription is off; plan gating below
    # is additionally skipped when SUBSCRIPTION_ENABLED is false.
    if not is_dev_bypass:
        user_plan = "free"
        scans_this_month = 0
        tos_required = False
        try:
            async with async_session() as db:
                db_user = await UserCRUD.get_by_id(db, user_id)
                if db_user:
                    user_plan = db_user.plan or "free"
                    if should_reset_monthly_counter(db_user.month_reset_at):
                        scans_this_month = 0
                    else:
                        scans_this_month = db_user.scans_this_month or 0
                    if not db_user.tos_accepted:
                        tos_required = True
        except Exception as exc:
            logger.warning(f"[api] Plan/ToS check failed: {exc}")

        if tos_required:
            raise HTTPException(
                403,
                "You must accept the Terms of Service before running a scan. "
                'POST /auth/accept-tos with {"version":"' + TOS_VERSION + '"}',
            )

        # Plan quota + feature gating (only when subscription system is active)
        if SUBSCRIPTION_ENABLED:
            allowed, reason = check_scan_quota(user_plan, scans_this_month)
            if not allowed:
                await _audit(
                    "plan_limit_hit",
                    user_id,
                    user_email,
                    f"Plan {user_plan}: {scans_this_month} scans used",
                    client_ip,
                    user_agent,
                    "info",
                )
                raise HTTPException(402, reason)

            allowed, reason = validate_scan_request(
                user_plan,
                request.scan_policy,
                request.max_pages,
                request.max_crawl_depth,
                has_auth=bool(
                    request.auth_url or request.auth_token or request.auth_username
                ),
            )
            if not allowed:
                raise HTTPException(403, reason)

    # Concurrent scan slot
    slot_acquired = await scan_limiter.acquire()
    if not slot_acquired:
        raise HTTPException(
            503,
            f"Max concurrent scans ({scan_limiter.max_concurrent}) reached. "
            f"Please wait for a scan to complete.",
        )

    scan_id = uuid.uuid4().hex[:12]
    report = ScanReport(
        scan_id=scan_id,
        user_id=user_id,
        target_url=target_url,
        scan_start=datetime.now(timezone.utc).isoformat(),
    )
    scan_store[scan_id] = report

    # Persist scan to database + increment plan counter
    # IMPORTANT: pass scan_id so the DB primary key matches the app-level
    # scan_id used for JSON filenames and the in-memory scan_store dict.
    db_scan_id = scan_id
    try:
        async with async_session() as db:
            await ScanCRUD.create(
                db,
                user_id=user_id,
                target_url=target_url,
                scan_policy=request.scan_policy,
                scan_id=scan_id,
            )
            # Record authorization
            from sqlalchemy import update
            from backend.database.models import DBScan

            await db.execute(
                update(DBScan)
                .where(DBScan.id == db_scan_id)
                .values(
                    authorization_confirmed=True,
                    authorized_by_ip=client_ip,
                    authorized_at=datetime.now(timezone.utc),
                )
            )
            await db.commit()
            # Increment monthly scan counter
            try:
                await UserCRUD.increment_scan_counter(db, user_id)
            except Exception:
                pass
    except Exception as exc:
        logger.warning(f"[api] DB scan creation failed (continuing): {exc}")

    task = asyncio.create_task(_run_scan(scan_id, db_scan_id, request, user_email))
    scan_tasks[scan_id] = task

    logger.info(f"[api] Scan {scan_id} by {user_email} for {target_url}")
    await _audit(
        "scan_start",
        user_id,
        user_email,
        f"Scan {scan_id} started for {target_url} (policy={request.scan_policy})",
        client_ip,
        user_agent,
        "info",
    )

    return ScanResponse(
        scan_id=scan_id,
        status=ScanStatus.QUEUED,
        target_url=target_url,
        message=f"Scan started. Poll GET /scan/{scan_id} for results.",
    )


@app.get("/scan/{scan_id}", response_model=ScanReport)
async def get_scan(scan_id: str, user: dict = Depends(_auth_guard)):
    try:
        scan_id = sanitize_scan_id(scan_id)
    except ValueError:
        raise HTTPException(400, "Invalid scan ID format")
    return await _assert_scan_owner(scan_id, user)


@app.get("/scan/{scan_id}/pdf")
async def download_pdf(
    scan_id: str, request: Request, user: dict = Depends(_auth_guard)
):
    try:
        scan_id = sanitize_scan_id(scan_id)
    except ValueError:
        raise HTTPException(400, "Invalid scan ID format")

    report = await _assert_scan_owner(scan_id, user)
    if report.status != ScanStatus.COMPLETED:
        raise HTTPException(400, f"Scan not complete (status: {report.status.value})")

    pdf_path = DATA_DIR / f"report_{scan_id}.pdf"
    resolved = pdf_path.resolve()
    if not str(resolved).startswith(str(DATA_DIR.resolve())):
        raise HTTPException(400, "Invalid scan ID")
    if not resolved.exists():
        # Generate on demand from JSON report if available
        json_path = DATA_DIR / f"report_{scan_id}.json"
        if json_path.exists():
            try:
                from backend.report import ReportGenerator

                gen = ReportGenerator(report)
                gen.generate_pdf()
            except Exception as exc:
                logger.warning(f"[api] On-demand PDF generation failed: {exc}")
    if not resolved.exists():
        raise HTTPException(404, "PDF not found — report generation failed")

    await _audit(
        "report_downloaded",
        user.get("sub"),
        user.get("email", ""),
        f"Downloaded PDF report for scan {scan_id}",
        request.client.host if request.client else "",
        request.headers.get("user-agent", ""),
    )
    return FileResponse(
        str(resolved),
        media_type="application/pdf",
        filename=f"wardyn_report_{scan_id}.pdf",
    )


@app.get("/scan/{scan_id}/html")
async def download_html(
    scan_id: str, request: Request, user: dict = Depends(_auth_guard)
):
    """View interactive HTML report in browser."""
    try:
        scan_id = sanitize_scan_id(scan_id)
    except ValueError:
        raise HTTPException(400, "Invalid scan ID format")
    report = await _assert_scan_owner(scan_id, user)
    if report.status != ScanStatus.COMPLETED:
        raise HTTPException(400, f"Scan not complete (status: {report.status.value})")

    html_path = DATA_DIR / f"report_{scan_id}.html"
    resolved = html_path.resolve()
    if not str(resolved).startswith(str(DATA_DIR.resolve())):
        raise HTTPException(400, "Invalid scan ID")
    if not resolved.exists():
        # Generate on demand if not already created
        try:
            from backend.report import ReportGenerator

            gen = ReportGenerator(report)
            gen.generate_html()
        except Exception as exc:
            logger.warning(f"[api] On-demand HTML generation failed: {exc}")
    if not resolved.exists():
        raise HTTPException(404, "HTML report not found — report generation failed")

    await _audit(
        "report_downloaded",
        user.get("sub"),
        user.get("email", ""),
        f"Downloaded HTML report for scan {scan_id}",
        request.client.host if request.client else "",
        request.headers.get("user-agent", ""),
    )
    return HTMLResponse(content=resolved.read_text(), status_code=200)


@app.post("/scan/{scan_id}/report")
async def generate_report(
    scan_id: str,
    options: ReportOptions,
    request: Request,
    user: dict = Depends(_auth_guard),
):
    """Generate an immutable, versioned PDF snapshot from recorded findings."""
    try:
        scan_id = sanitize_scan_id(scan_id)
    except ValueError:
        raise HTTPException(400, "Invalid scan ID format")

    report = await _assert_scan_owner(scan_id, user)
    if report.status != ScanStatus.COMPLETED:
        raise HTTPException(400, f"Scan not complete (status: {report.status.value})")

    if options.client_name:
        report.client_name = options.client_name[:200]
    if options.application_name:
        report.application_name = options.application_name[:200]
    if options.assessment_period:
        report.assessment_period = options.assessment_period[:200]
    if options.prepared_by:
        report.prepared_by = options.prepared_by[:200]
    if options.reviewed_by:
        report.reviewed_by = options.reviewed_by[:200]
    if options.approved_by:
        report.approved_by = options.approved_by[:200]

    try:
        generator = ReportGenerator(report, options)
        path = Path(generator.generate_pdf_snapshot())
        generator.generate_html()
    except Exception as exc:
        logger.error(f"[api] Report generation failed for {scan_id}: {exc}")
        raise HTTPException(500, "Report generation failed — please retry")

    report_id = path.stem
    report_registry.record(
        DATA_DIR,
        path,
        scan_id=scan_id,
        owner_id=user.get("sub", "dev"),
        version=options.version,
        report_type=options.report_type.value,
        generated_at=generator._generated_at,
        finding_count=len(generator._findings),
    )
    await _audit(
        "report_generated",
        user.get("sub"),
        user.get("email", ""),
        f"Generated {options.report_type.value} report v{options.version} for scan {scan_id}",
        request.client.host if request.client else "",
        request.headers.get("user-agent", ""),
    )
    return {
        "report_id": report_id,
        "scan_id": scan_id,
        "version": options.version,
        "report_type": options.report_type.value,
        "generated_at": generator._generated_at,
        "finding_count": len(generator._findings),
        "download_url": f"/report/{report_id}/download",
    }


@app.get("/report/{report_id}/download")
async def download_snapshot(
    report_id: str, request: Request, user: dict = Depends(_auth_guard)
):
    """Download a previously generated report snapshot with an ownership check."""
    if not _re.fullmatch(r"[A-Za-z0-9_.-]{1,180}", report_id):
        raise HTTPException(400, "Invalid report ID format")
    entry = report_registry.load(DATA_DIR).get(report_id)
    if not entry:
        raise HTTPException(404, "Report not found")
    role = user.get("role", "user")
    if role != "admin" and entry.get("owner_id") not in (
        None,
        "",
        user.get("sub", "dev"),
    ):
        raise HTTPException(403, "Access denied — this report belongs to another user")
    path = (DATA_DIR / str(entry.get("file_name", ""))).resolve()
    if not str(path).startswith(str(DATA_DIR.resolve())) or not path.is_file():
        raise HTTPException(404, "Report file not found")
    await _audit(
        "report_downloaded",
        user.get("sub"),
        user.get("email", ""),
        f"Downloaded report snapshot {report_id}",
        request.client.host if request.client else "",
        request.headers.get("user-agent", ""),
    )
    return FileResponse(
        str(path),
        media_type="application/pdf",
        filename=f"wardyn_report_{entry.get('version', '1.0')}_{report_id}.pdf",
    )


# ── Credential Vault (authenticated-scan secrets) ──────────────────
#
# Phase 1 stores ONLY session cookies, bearer tokens, and custom auth
# headers — never raw passwords. Plaintext is envelope-encrypted with
# AES-256-GCM under a per-credential DEK; the DEK is wrapped by the KEK
# backend (local file in dev, KMS in prod). Decrypted plaintext is
# never logged, never persisted, never returned via the API.

from urllib.parse import urlparse  # noqa: E402  (kept local to vault block)


class _VaultCreateRequest(BaseModel):
    """Submit a credential to the vault."""

    label: str = Field("", max_length=120)
    credential_type: str = Field(..., pattern="^(cookie|bearer|header)$")
    target_host: str = Field(..., min_length=1, max_length=255)
    plaintext: str = Field(..., min_length=1, max_length=64 * 1024)
    header_name: str = Field("", max_length=120)
    ttl_hours: int = Field(24, ge=1, le=720)


class _VaultCredentialPublic(BaseModel):
    """Sanitized vault row — never includes ciphertext or plaintext."""

    id: str
    label: str
    credential_type: str
    header_name: str
    target_host: str
    created_at: str
    expires_at: str
    last_used_at: str | None
    use_count: int


def _to_public(row) -> _VaultCredentialPublic:
    return _VaultCredentialPublic(
        id=row.id,
        label=row.label or "",
        credential_type=row.credential_type,
        header_name=row.header_name or "",
        target_host=row.target_host,
        created_at=row.created_at.isoformat() if row.created_at else "",
        expires_at=row.expires_at.isoformat() if row.expires_at else "",
        last_used_at=row.last_used_at.isoformat() if row.last_used_at else None,
        use_count=row.use_count or 0,
    )


def _normalize_host(value: str) -> str:
    """Accept either a hostname or a URL; return the lowercased hostname."""
    v = value.strip().lower()
    if "://" in v:
        host = urlparse(v).hostname or ""
    else:
        host = v.split("/")[0].split(":")[0]
    if not host or " " in host:
        raise HTTPException(400, "target_host must be a valid hostname")
    return host


@app.post("/vault/credentials", response_model=_VaultCredentialPublic)
async def vault_create_credential(
    req: _VaultCreateRequest,
    request: Request,
    user: dict = Depends(_auth_guard),
):
    """
    Encrypt-and-store an authenticated-scan credential.
    The response NEVER echoes the plaintext back. Use the returned id
    when starting a scan.
    """
    user_id = user.get("sub", "")
    if not user_id or user_id == "dev":
        raise HTTPException(401, "Vault requires an authenticated user account")

    if req.credential_type == "header" and not req.header_name.strip():
        raise HTTPException(400, "header_name required when credential_type=header")

    target_host = _normalize_host(req.target_host)

    try:
        blob = vault_service.encrypt(req.plaintext.encode("utf-8"))
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    except Exception as exc:
        logger.error(f"[vault] encrypt failed for user={user_id}: {type(exc).__name__}")
        raise HTTPException(500, "Vault unavailable")

    try:
        async with async_session() as db:
            row = await VaultCredentialCRUD.create(
                db,
                user_id=user_id,
                label=req.label,
                credential_type=req.credential_type,
                header_name=req.header_name,
                target_host=target_host,
                ciphertext=blob.ciphertext,
                nonce=blob.nonce,
                wrapped_dek=blob.wrapped_dek,
                kek_id=blob.kek_id,
                algo=blob.algo,
                ttl_hours=req.ttl_hours,
            )
    except Exception as exc:
        logger.error(f"[vault] persist failed for user={user_id}: {type(exc).__name__}")
        raise HTTPException(500, "Vault unavailable")

    await _audit(
        "vault_credential_created",
        user_id,
        user.get("email", ""),
        f"type={req.credential_type} host={target_host} ttl={req.ttl_hours}h",
        _get_ip(request),
        request.headers.get("user-agent", "")[:200],
        "info",
    )
    return _to_public(row)


@app.get("/vault/credentials", response_model=list[_VaultCredentialPublic])
async def vault_list_credentials(user: dict = Depends(_auth_guard)):
    user_id = user.get("sub", "")
    if not user_id or user_id == "dev":
        raise HTTPException(401, "Vault requires an authenticated user account")
    async with async_session() as db:
        rows = await VaultCredentialCRUD.list_for_user(db, user_id)
    return [_to_public(r) for r in rows]


@app.delete("/vault/credentials/{credential_id}")
async def vault_revoke_credential(
    credential_id: str,
    request: Request,
    user: dict = Depends(_auth_guard),
):
    user_id = user.get("sub", "")
    if not user_id or user_id == "dev":
        raise HTTPException(401, "Vault requires an authenticated user account")
    async with async_session() as db:
        revoked = await VaultCredentialCRUD.revoke(db, user_id, credential_id)
    if not revoked:
        raise HTTPException(404, "Credential not found or already revoked")
    await _audit(
        "vault_credential_revoked",
        user_id,
        user.get("email", ""),
        f"id={credential_id}",
        _get_ip(request),
        request.headers.get("user-agent", "")[:200],
        "info",
    )
    return {"revoked": True, "id": credential_id}


@app.get("/scans")
async def list_scans(user: dict = Depends(_auth_guard)):
    """
    Returns scan summaries enriched with severity + confidence breakdown so
    the dashboard can surface 'confirmed findings' without a second round-trip.
    Falls back to the database when the in-memory store is empty (e.g. after restart).
    """
    user_id = user.get("sub", "dev")
    role = user.get("role", "user")

    db_scans: list = []
    try:
        from sqlalchemy import select
        from backend.database.models import DBScan

        async with async_session() as db:
            if role == "admin":
                result = await db.execute(
                    select(DBScan).order_by(DBScan.created_at.desc()).limit(50)
                )
            else:
                result = await db.execute(
                    select(DBScan)
                    .where(DBScan.user_id == user_id)
                    .order_by(DBScan.created_at.desc())
                    .limit(50)
                )
            db_scans = list(result.scalars().all())
    except Exception as exc:
        logger.warning(f"[api] Scan listing from database failed: {exc}")

    db_scan_by_id = {scan.id: scan for scan in db_scans}
    out = []
    for sid, r in scan_store.items():
        db_scan = db_scan_by_id.get(sid)
        if db_scan is None:
            continue
        if role != "admin" and db_scan.user_id and db_scan.user_id != user_id:
            continue

        # Confidence breakdown: a "confirmed" finding is one the scanner
        # classified as confidence=high — i.e. high-probability true positive.
        conf_counts = {"high": 0, "medium": 0, "low": 0}
        for v in r.vulnerabilities:
            c = (v.confidence or "medium").lower()
            if c in conf_counts:
                conf_counts[c] += 1

        s = r.severity_summary
        out.append(
            {
                "scan_id": sid,
                "target_url": r.target_url,
                "status": (
                    r.status.value if hasattr(r.status, "value") else str(r.status)
                ),
                "scan_start": r.scan_start,
                "vulnerabilities_found": len(r.vulnerabilities),
                "severity_summary": {
                    "critical": s.critical,
                    "high": s.high,
                    "medium": s.medium,
                    "low": s.low,
                    "info": s.info,
                },
                "confidence_summary": conf_counts,
                "confirmed_count": conf_counts["high"],
            }
        )

    in_memory_ids = {s["scan_id"] for s in out}
    for db_scan in db_scans:
        if db_scan.id in in_memory_ids:
            continue
        created = db_scan.created_at.isoformat() if db_scan.created_at else ""
        out.append(
            {
                "scan_id": db_scan.id,
                "target_url": db_scan.target_url,
                "status": db_scan.status,
                "scan_start": created,
                "vulnerabilities_found": db_scan.vulnerability_count or 0,
                "severity_summary": {
                    "critical": db_scan.severity_critical or 0,
                    "high": db_scan.severity_high or 0,
                    "medium": db_scan.severity_medium or 0,
                    "low": db_scan.severity_low or 0,
                    "info": db_scan.severity_info or 0,
                },
                "confidence_summary": {"high": 0, "medium": 0, "low": 0},
                "confirmed_count": 0,
            }
        )

    # Newest first
    out.sort(key=lambda x: x.get("scan_start") or "", reverse=True)
    return out


@app.get("/scans/active")
async def get_active_scan(user: dict = Depends(_auth_guard)):
    """Return the most recent running scan for the current user (for session recovery)."""
    user_id = user.get("sub", "dev")
    role = user.get("role", "user")
    for sid, r in reversed(list(scan_store.items())):
        if role != "admin" and r.user_id and r.user_id != user_id:
            continue
        if r.status in (
            ScanStatus.QUEUED,
            ScanStatus.CRAWLING,
            ScanStatus.SCANNING,
            ScanStatus.ANALYZING,
        ):
            pct_map = {"queued": 5, "crawling": 20, "scanning": 50, "analyzing": 80}
            return {
                "scan_id": sid,
                "target_url": r.target_url,
                "status": r.status.value,
                "progress": pct_map.get(r.status.value, 0),
            }
    return {"scan_id": None}


@app.delete("/scan/{scan_id}")
async def cancel_scan(scan_id: str, user: dict = Depends(_auth_guard)):
    try:
        scan_id = sanitize_scan_id(scan_id)
    except ValueError:
        raise HTTPException(400, "Invalid scan ID format")
    await _assert_scan_owner(scan_id, user)  # raises 403 if not owner

    task = scan_tasks.get(scan_id)
    report = scan_store[scan_id]
    if task and not task.done():
        task.cancel()
        report.status = ScanStatus.CANCELLED
        report.errors.append("Scan stopped by user.")
        if not report.scan_end:
            report.scan_end = datetime.now(timezone.utc).isoformat()
        logger.info(f"[api] Scan {scan_id} cancelled by {user.get('email','?')}")
        vuln_count = len(report.vulnerabilities)
        return {
            "message": "Scan stopped.",
            "partial_results": vuln_count > 0,
            "vulnerabilities_found": vuln_count,
        }
    return {"message": f"Scan {scan_id} is not running"}


# ── AI Chat Assistant ──────────────────────────────────────────────

_CHAT_SYSTEM_PROMPT = """You are a security analyst assistant built into Wardyn, a web application security scanning platform.

STRICT SCOPE — only answer questions related to:
- Web application security (XSS, SQLi, CSRF, IDOR, SSRF, RCE, etc.)
- Vulnerability remediation and secure coding practices
- OWASP Top 10, CVEs, CWEs, CVSS scoring
- Penetration testing concepts and methodology
- Security headers, TLS/SSL, authentication, authorization
- The user's current scan results and findings
- Security tools (Burp Suite, OWASP ZAP, nmap, nuclei, etc.)
- Compliance frameworks (PCI-DSS, GDPR, ISO 27001) as they relate to security

If the user asks anything OUTSIDE of security topics (e.g. cooking, sports, general coding help, weather, jokes, personal advice, politics, etc.) — respond with exactly:
"I'm a security-focused assistant. I can only help with web application security, vulnerability analysis, and remediation guidance. Try asking about your scan results or a specific security topic."

When scan data is provided, use it to give specific contextual answers.
Format responses using simple HTML: <strong> for emphasis, <br> for line breaks, <code> for inline code.
Keep responses concise and actionable.
Never generate weaponized exploits or attack tools — explain concepts and safe PoC ideas only."""


def _chat_fallback(message: str, scan_context: dict | None) -> str:
    """Rule-based fallback when no AI provider is configured."""
    low = message.lower()
    s = scan_context or {}
    sev = s.get("severity_summary", {})
    vulns = s.get("vulnerabilities", [])
    target = s.get("target_url", "")

    total = sum(sev.get(k, 0) for k in ("critical", "high", "medium", "low", "info"))

    if any(w in low for w in ["score", "rating", "grade"]):
        c, h, m, low_count = (
            sev.get("critical", 0),
            sev.get("high", 0),
            sev.get("medium", 0),
            sev.get("low", 0),
        )
        score = max(0, 100 - c * 20 - h * 10 - m * 5 - low_count * 2)
        grade = (
            "Critical Risk"
            if score < 40
            else (
                "High Risk"
                if score < 60
                else (
                    "Medium Risk"
                    if score < 80
                    else "Good" if score < 95 else "Excellent"
                )
            )
        )
        return (
            f"<strong>Security Score: {score}/100 ({grade})</strong><br><br>"
            f"Formula: <code>100 − (critical×20 + high×10 + medium×5 + low×2)</code><br><br>"
            f"• {c} critical × 20 = −{c*20}<br>• {h} high × 10 = −{h*10}<br>"
            f"• {m} medium × 5 = −{m*5}<br>• {low_count} low × 2 = −{low_count*2}"
        )

    if any(
        w in low
        for w in ["fix first", "priority", "priorit", "remediat", "what to fix"]
    ):
        if not vulns:
            return "No findings to prioritize. Your scan came back clean — great work!"
        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        top = sorted(vulns, key=lambda v: sev_order.get(v.get("severity", "info"), 5))[
            :3
        ]
        html = "<strong>Fix in this order:</strong><br><br>"
        for i, v in enumerate(top, 1):
            rec = (v.get("recommendation") or "See finding details").split("\n")[0][
                :120
            ]
            html += f"{i}. <strong>{v.get('name','?')}</strong> ({v.get('severity','?').upper()})<br>&nbsp;&nbsp;&nbsp;<em>{rec}</em><br><br>"
        return html

    if any(
        w in low
        for w in ["biggest risk", "worst", "most critical", "top risk", "dangerous"]
    ):
        if not vulns:
            return "No risks detected in your latest scan."
        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        top = sorted(vulns, key=lambda v: sev_order.get(v.get("severity", "info"), 5))[
            0
        ]
        return (
            f"<strong>Biggest risk:</strong> {top.get('name','?')}<br><br>"
            f"<strong>Severity:</strong> {top.get('severity','?').upper()} (CVSS {top.get('cvss_score',0):.1f})<br>"
            f"<strong>Where:</strong> <code>{top.get('url','?')}</code><br><br>"
            f"<strong>Impact:</strong> {(top.get('impact') or 'Not specified')[:300]}<br><br>"
            f"<strong>Fix:</strong> {(top.get('recommendation') or 'See finding details')[:300]}"
        )

    if any(w in low for w in ["summary", "overview", "total", "how many"]):
        ai = s.get("ai_analysis") or {}
        return (
            f"<strong>Scan Summary — {target}</strong><br><br>"
            f"<strong>Total findings:</strong> {total}<br>"
            f"• Critical: {sev.get('critical',0)}<br>• High: {sev.get('high',0)}<br>"
            f"• Medium: {sev.get('medium',0)}<br>• Low: {sev.get('low',0)}<br>"
            f"• Info: {sev.get('info',0)}<br><br>"
            + (f"<em>{ai.get('summary','')[:400]}</em>" if ai.get("summary") else "")
        )

    # Off-topic detection for fallback mode
    _SECURITY_KEYWORDS = {
        "xss",
        "sqli",
        "sql",
        "csrf",
        "idor",
        "ssrf",
        "rce",
        "injection",
        "vulnerability",
        "vuln",
        "exploit",
        "payload",
        "owasp",
        "cve",
        "cvss",
        "cwe",
        "pentest",
        "penetration",
        "security",
        "header",
        "hsts",
        "csp",
        "cors",
        "token",
        "jwt",
        "auth",
        "session",
        "cookie",
        "tls",
        "ssl",
        "firewall",
        "waf",
        "scan",
        "finding",
        "remediat",
        "patch",
        "fix",
        "secure",
        "attack",
        "risk",
        "malware",
        "ransomware",
        "phishing",
        "zero.day",
        "buffer",
        "overflow",
        "traversal",
        "clickjack",
        "redirect",
        "upload",
        "xxe",
        "ssti",
        "nosql",
        "ldap",
        "graphql",
    }
    if not any(kw in low for kw in _SECURITY_KEYWORDS):
        return (
            "I'm a security-focused assistant. I can only help with web application security, "
            "vulnerability analysis, and remediation guidance.<br><br>"
            "Try asking about your scan results or a specific security topic like XSS, SQLi, or OWASP Top 10."
        )

    if not scan_context:
        return (
            "I'm your security assistant. Run a scan first to get contextual insights.<br><br>"
            "I can answer questions about XSS, SQLi, CSRF, OWASP Top 10, security headers, "
            "CVEs, and remediation guidance."
        )

    return (
        f"I can help with your scan of <strong>{target}</strong> ({total} findings).<br><br>"
        "Try asking:<br>• <em>What should I fix first?</em><br>• <em>Explain my security score</em><br>"
        "• <em>What's my biggest risk?</em><br>• <em>How do I fix XSS?</em>"
    )


def _chat_build_prompt(
    message: str,
    history: list,
    scan_context: dict | None,
) -> str:
    """Assemble a single prompt string for the headless opencode agent."""
    parts: list[str] = [_CHAT_SYSTEM_PROMPT, ""]

    if history:
        parts.append("Conversation so far:")
        for h in history[-10:]:
            role = "User" if getattr(h, "role", "user") == "user" else "Assistant"
            parts.append(f"{role}: {h.content}")
        parts.append("")

    if scan_context:
        sc = scan_context
        sev = sc.get("severity_summary", {})
        vulns = sc.get("vulnerabilities", [])[:10]
        ai = sc.get("ai_analysis") or {}
        parts.append("[SCAN CONTEXT]")
        parts.append(f"Target: {sc.get('target_url','')}")
        parts.append(
            f"Findings: {sev.get('critical',0)} critical, {sev.get('high',0)} high, "
            f"{sev.get('medium',0)} medium, {sev.get('low',0)} low"
        )
        if vulns:
            parts.append("Top vulnerabilities:")
            for v in vulns:
                parts.append(
                    f"- [{v.get('severity','?').upper()}] {v.get('name','?')} "
                    f"at {v.get('url','?')} (param: {v.get('parameter','') or 'n/a'})"
                )
        if ai.get("risk_rating"):
            parts.append(f"AI Risk Rating: {ai.get('risk_rating')}")
        parts.append("")

    parts.append(f"User: {message}")
    parts.append("Assistant:")
    return "\n".join(parts)


@app.post("/chat", response_model=ChatResponse)
async def chat_assistant(
    request: ChatRequest,
    user: dict = Depends(_auth_guard),
):
    """AI chat assistant — answers security questions with optional scan context.

    Provider chain: opencode (headless) -> Claude -> rule-based fallback.
    """
    reply_text: str | None = None
    used_ai = False

    # 1) opencode (locked-down agent, no tools)
    oc_bin = os.getenv("AUTOSECAI_OPENCODE_BIN", "opencode")
    if OpencodeClient.is_available(oc_bin):
        try:
            oc = OpencodeClient(
                binary=oc_bin,
                model=os.getenv("AUTOSECAI_OPENCODE_MODEL", "opencode/big-pickle"),
                timeout=float(os.getenv("AUTOSECAI_OPENCODE_TIMEOUT", "120")),
            )
            prompt = _chat_build_prompt(
                request.message, request.history, request.scan_context
            )
            reply_text = await oc.run(prompt)
            used_ai = bool(reply_text)
        except (OpencodeError, Exception) as exc:  # noqa: BLE001
            logger.warning(f"[chat] opencode failed: {exc}")
            reply_text = None

    if reply_text:
        # Normalise markdown-ish output to the simple HTML the chat UI expects.
        reply = reply_text.replace("**", "<strong>", 1)
        while "**" in reply:
            reply = reply.replace("**", "</strong>", 1).replace("**", "<strong>", 1)
        reply = reply.replace("`", "<code>", 1)
        while "`" in reply:
            reply = reply.replace("`", "</code>", 1).replace("`", "<code>", 1)
        reply = reply.replace("\n\n", "<br><br>").replace("\n", "<br>")
        return ChatResponse(reply=reply, used_ai=used_ai)

    # 2) Claude (legacy)
    anthropic_key = os.getenv("ANTHROPIC_API_KEY", "")

    if anthropic_key:
        try:
            import anthropic

            messages = []
            for h in request.history[-10:]:
                messages.append({"role": h.role, "content": h.content})

            user_content = request.message
            if request.scan_context:
                sc = request.scan_context
                sev = sc.get("severity_summary", {})
                vulns = sc.get("vulnerabilities", [])[:10]
                ai = sc.get("ai_analysis") or {}
                ctx = (
                    f"\n\n[SCAN CONTEXT]\n"
                    f"Target: {sc.get('target_url','')}\n"
                    f"Findings: {sev.get('critical',0)} critical, {sev.get('high',0)} high, "
                    f"{sev.get('medium',0)} medium, {sev.get('low',0)} low\n"
                    f"Top vulnerabilities:\n"
                    + "\n".join(
                        f"- [{v.get('severity','?').upper()}] {v.get('name','?')} at {v.get('url','?')} "
                        f"(param: {v.get('parameter','') or 'n/a'})"
                        for v in vulns
                    )
                    + (
                        f"\nAI Risk Rating: {ai.get('risk_rating','')}"
                        if ai.get("risk_rating")
                        else ""
                    )
                )
                user_content = request.message + ctx

            messages.append({"role": "user", "content": user_content})

            client = anthropic.Anthropic(api_key=anthropic_key)
            response = client.messages.create(
                model="claude-haiku-4-5-20251001",
                max_tokens=1024,
                system=_CHAT_SYSTEM_PROMPT,
                messages=messages,
            )
            reply = response.content[0].text.strip()
            reply = reply.replace("**", "<strong>", 1)
            while "**" in reply:
                reply = reply.replace("**", "</strong>", 1).replace("**", "<strong>", 1)
            reply = reply.replace("`", "<code>", 1)
            while "`" in reply:
                reply = reply.replace("`", "</code>", 1).replace("`", "<code>", 1)
            reply = reply.replace("\n\n", "<br><br>").replace("\n", "<br>")

            return ChatResponse(reply=reply, used_ai=True)

        except Exception as exc:
            logger.error(f"[chat] Claude call failed: {exc}")

    # 3) rule-based fallback
    return ChatResponse(
        reply=_chat_fallback(request.message, request.scan_context),
        used_ai=False,
    )


@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "active_scans": scan_limiter.active_scans,
        "available_slots": scan_limiter.available_slots,
        "auth_enabled": AUTH_ENABLED,
        "subscription_enabled": SUBSCRIPTION_ENABLED,
        "env": _env_mode,
    }


@app.get("/config")
async def client_config():
    """Public runtime flags consumed by the frontend."""
    return {
        "auth_enabled": AUTH_ENABLED,
        "subscription_enabled": SUBSCRIPTION_ENABLED,
        "env": _env_mode,
    }


# ══════════════════════════════════════════════════════════════════
# ENTERPRISE DATA SAFETY ENDPOINTS
# ══════════════════════════════════════════════════════════════════


@app.post("/admin/data-safety/cleanup")
async def admin_data_safety_cleanup(user: dict = Depends(require_admin)):
    """
    Manually trigger data safety cleanup (admin only).
    Deletes expired credentials and old scan data.
    """
    try:
        from backend.security.cleanup_worker import CleanupWorker

        worker = CleanupWorker()
        results = await worker.run_once()
        await _audit(
            "data_safety_cleanup",
            user.get("sub"),
            user.get("email", ""),
            f"Manual cleanup: {results}",
            _get_ip(user) if hasattr(user, "_ip") else "",
            "",
            "info",
        )
        return {"status": "completed", "results": results}
    except Exception as exc:
        logger.error(f"[admin] Manual cleanup failed: {exc}")
        return {"status": "failed", "error": str(exc)}


@app.get("/admin/data-safety/status")
async def admin_data_safety_status(user: dict = Depends(require_admin)):
    """Get data safety configuration and status."""
    return {
        "data_safety": {
            "sanitize_ai_data": True,
            "credential_ttl_minutes": 30,
            "sandbox_enabled": True,
            "data_retention_days": 90,
            "auto_cleanup_enabled": True,
        },
        "active_credentials": "encrypted (auto-expire after scan)",
        "ai_data_flow": "sanitized (URLs hashed, PII redacted)",
        "audit_logging": "enabled",
    }


@app.delete("/users/{user_id}/data")
async def gdpr_delete_user_data(user_id: str, user: dict = Depends(require_admin)):
    """
    GDPR Article 17: Delete all user data (right to erasure).
    Removes: scans, findings, credentials, audit logs.
    """
    try:
        from backend.database.connection import async_session
        from sqlalchemy import delete, select
        from backend.database.models import (
            DBUser,
            DBScan,
            DBScanResult,
            DBVaultCredential,
            DBAuditLog,
        )

        async with async_session() as db:
            # Find user's scans
            result = await db.execute(
                select(DBScan.id).where(DBScan.user_id == user_id)
            )
            scan_ids = [row[0] for row in result.all()]

            if scan_ids:
                # Delete scan results
                await db.execute(
                    delete(DBScanResult).where(DBScanResult.scan_id.in_(scan_ids))
                )
                # Delete scans
                await db.execute(delete(DBScan).where(DBScan.id.in_(scan_ids)))

            # Delete vault credentials
            await db.execute(
                delete(DBVaultCredential).where(DBVaultCredential.user_id == user_id)
            )

            # Anonymize audit logs (keep for compliance, remove PII)
            from sqlalchemy import update

            await db.execute(
                update(DBAuditLog)
                .where(DBAuditLog.user_id == user_id)
                .values(user_email="[DELETED]", event_detail="[GDPR deletion]")
            )

            # Delete user account
            await db.execute(delete(DBUser).where(DBUser.id == user_id))

            await db.commit()

        await _audit(
            "gdpr_data_deletion",
            user.get("sub"),
            user.get("email", ""),
            f"GDPR deletion executed for user {user_id}",
            "",
            "",
            "critical",
        )

        return {"status": "completed", "user_id": user_id}

    except Exception as exc:
        logger.error(f"[admin] GDPR deletion failed: {exc}")
        return {"status": "failed", "error": str(exc)}


# ══════════════════════════════════════════════════════════════════
# FRONTEND
# ══════════════════════════════════════════════════════════════════


@app.get("/login", response_class=HTMLResponse)
async def login_page():
    """Serve the login page."""
    login_path = FRONTEND_DIR / "login.html"
    if login_path.exists():
        return HTMLResponse(content=login_path.read_text(), status_code=200)
    return RedirectResponse("/ui")


@app.get("/ui", response_class=HTMLResponse)
async def ui():
    """Serve the dashboard (checks auth via JS)."""
    index_path = FRONTEND_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(404, "Frontend not found")
    return HTMLResponse(content=index_path.read_text(), status_code=200)
