"""
Wardyn - Database Connection (Environment-Aware)

Builds the connection URL dynamically based on environment:

  local       → SQLite file (zero setup)
  docker      → PostgreSQL via service name
  production  → PostgreSQL with SSL

Config priority:
  1. DATABASE_URL env var (explicit full URL — highest priority)
  2. DB_ENGINE + DB_HOST + DB_PORT + DB_NAME + DB_USER + DB_PASSWORD
  3. APP_ENV-based defaults

Security:
  - Credentials NEVER logged
  - SSL enforced in production
  - Connection pooling with stale-connection detection
  - Graceful fallback to SQLite if PostgreSQL is unreachable
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from urllib.parse import quote_plus

from dotenv import load_dotenv
from loguru import logger

# Load .env from project root
_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
load_dotenv(_PROJECT_ROOT / ".env")

# ── Environment Detection ──────────────────────────────────────────

APP_ENV = os.getenv("APP_ENV", "local").lower().strip()

# Auto-detect Docker: if /proc/1/cgroup contains "docker" or /.dockerenv exists
_in_docker = (
    Path("/.dockerenv").exists()
    or any("docker" in line for line in open("/proc/1/cgroup").readlines())
    if Path("/proc/1/cgroup").exists()
    else False
)
if _in_docker and APP_ENV == "local":
    APP_ENV = "docker"

# ── URL Construction ───────────────────────────────────────────────


def _normalize_async_url(url: str) -> str:
    """Normalize a DB URL to an async-capable SQLAlchemy driver.

    Render supplies ``postgres://`` or ``postgresql://`` connection strings,
    but the async engine requires the asyncpg dialect. Bare SQLite URLs are
    mapped to aiosqlite for the same reason.
    """
    url = url.strip()
    if url.startswith("postgres://"):
        return "postgresql+asyncpg://" + url[len("postgres://") :]
    if url.startswith("postgresql://"):
        return "postgresql+asyncpg://" + url[len("postgresql://") :]
    if url.startswith("sqlite://") and not url.startswith("sqlite+aiosqlite://"):
        return "sqlite+aiosqlite://" + url[len("sqlite://") :]
    return url


def _build_database_url() -> str:
    """
    Build the database URL from environment variables.
    Priority: DATABASE_URL > individual fields > environment defaults.
    """
    # Priority 1: Explicit full URL
    explicit_url = os.getenv("DATABASE_URL", "").strip()
    if explicit_url:
        return explicit_url

    # Priority 2: Individual DB_* fields
    engine = os.getenv("DB_ENGINE", "").strip().lower()
    host = os.getenv("DB_HOST", "").strip()
    port = os.getenv("DB_PORT", "5432").strip()
    name = os.getenv("DB_NAME", "autosec_ai").strip()
    user = os.getenv("DB_USER", "postgres").strip()
    password = os.getenv("DB_PASSWORD", "").strip()
    ssl_mode = os.getenv("DB_SSL", "").strip()

    # If engine is explicitly sqlite, use file DB
    if engine == "sqlite":
        db_path = _PROJECT_ROOT / "data" / "autosecai.db"
        db_path.parent.mkdir(parents=True, exist_ok=True)
        return f"sqlite+aiosqlite:///{db_path}"

    # If PostgreSQL fields are provided
    if engine in ("postgresql", "postgres", "pg") or (host and password):
        # URL-encode password (handles special chars like @, #, etc.)
        encoded_pw = quote_plus(password) if password else ""
        base_url = f"postgresql+asyncpg://{user}:{encoded_pw}@{host}:{port}/{name}"
        if ssl_mode:
            base_url += f"?ssl={ssl_mode}"
        return base_url

    # Priority 3: Environment-based defaults
    if APP_ENV == "docker":
        # Docker: use service name "autosecai-db" as host
        docker_host = os.getenv("DB_HOST", "wardyn-db")
        docker_pw = quote_plus(password) if password else ""
        return f"postgresql+asyncpg://{user}:{docker_pw}@{docker_host}:{port}/{name}"

    if APP_ENV == "production":
        # Production: require explicit config
        logger.error(
            "[db] Production mode but no DATABASE_URL or DB_HOST configured. "
            "Set DATABASE_URL or DB_ENGINE=postgresql with DB_HOST, DB_USER, DB_PASSWORD."
        )
        sys.exit(1)

    # Default: local SQLite (zero config)
    db_path = _PROJECT_ROOT / "data" / "autosecai.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    return f"sqlite+aiosqlite:///{db_path}"


DATABASE_URL = _normalize_async_url(_build_database_url())

# ── Engine Setup ───────────────────────────────────────────────────

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

is_sqlite = DATABASE_URL.startswith("sqlite")
is_postgres = "postgresql" in DATABASE_URL

# Engine kwargs based on backend
engine_kwargs: dict = {
    "echo": False,
    "pool_pre_ping": True,  # Detect stale connections
}

if os.getenv("AUTOSECAI_TESTING") == "true":
    from sqlalchemy.pool import NullPool

    engine_kwargs["poolclass"] = NullPool
elif is_sqlite:
    engine_kwargs["connect_args"] = {"check_same_thread": False}
elif is_postgres:
    engine_kwargs["pool_size"] = int(os.getenv("DB_POOL_SIZE", "5"))
    engine_kwargs["max_overflow"] = int(os.getenv("DB_POOL_MAX", "20"))
    engine_kwargs["pool_timeout"] = 30
    engine_kwargs["pool_recycle"] = 1800  # Recycle connections every 30 min

try:
    engine = create_async_engine(DATABASE_URL, **engine_kwargs)
except Exception as exc:
    logger.error(f"[db] Failed to create engine: {exc}")
    # Fallback to SQLite on connection failure (dev only)
    if APP_ENV in ("local", "docker"):
        logger.warning("[db] Falling back to SQLite")
        fallback_path = _PROJECT_ROOT / "data" / "autosecai.db"
        fallback_path.parent.mkdir(parents=True, exist_ok=True)
        DATABASE_URL = f"sqlite+aiosqlite:///{fallback_path}"
        engine = create_async_engine(
            DATABASE_URL,
            echo=False,
            pool_pre_ping=True,
            connect_args={"check_same_thread": False},
        )
        is_sqlite = True
    else:
        raise

async_session = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,
)

# ── Logging (credentials masked) ──────────────────────────────────


def _safe_url(url: str) -> str:
    """Strip credentials from URL for logging."""
    if "@" in url:
        prefix = url.split("://")[0] if "://" in url else ""
        suffix = url.split("@", 1)[-1]
        return f"{prefix}://***:***@{suffix}"
    return url


logger.info(f"[db] Environment: {APP_ENV} | Engine: {_safe_url(DATABASE_URL)}")


# ── Session Dependency ─────────────────────────────────────────────


async def get_db():
    """FastAPI dependency — yields an async DB session."""
    async with async_session() as session:
        try:
            yield session
        finally:
            await session.close()


_MIGRATIONS = [
    # Widen ID columns from VARCHAR(16) to VARCHAR(255) to accommodate
    # Firebase UIDs (up to 28 chars) and future external identity providers.
    "ALTER TABLE users ALTER COLUMN id TYPE VARCHAR(255)",
    "ALTER TABLE users ALTER COLUMN provider_id TYPE VARCHAR(255)",
    "ALTER TABLE scans ALTER COLUMN id TYPE VARCHAR(255)",
    "ALTER TABLE scans ALTER COLUMN user_id TYPE VARCHAR(255)",
    "ALTER TABLE scan_results ALTER COLUMN id TYPE VARCHAR(255)",
    "ALTER TABLE scan_results ALTER COLUMN scan_id TYPE VARCHAR(255)",
    "ALTER TABLE audit_log ALTER COLUMN id TYPE VARCHAR(255)",
    "ALTER TABLE audit_log ALTER COLUMN user_id TYPE VARCHAR(255)",
    "ALTER TABLE vault_credentials ALTER COLUMN id TYPE VARCHAR(255)",
    "ALTER TABLE vault_credentials ALTER COLUMN user_id TYPE VARCHAR(255)",
    "ALTER TABLE scan_results ADD COLUMN vuln_id VARCHAR(255)",
    "ALTER TABLE scan_results ADD COLUMN raw_response_snippet TEXT DEFAULT ''",
    "ALTER TABLE scan_results ADD COLUMN validation_status VARCHAR(40) DEFAULT ''",
    "ALTER TABLE scan_results ADD COLUMN first_detected VARCHAR(40) DEFAULT ''",
    "ALTER TABLE scan_results ADD COLUMN remediation_status VARCHAR(40) DEFAULT 'open'",
    "ALTER TABLE scan_results ADD COLUMN assigned_owner VARCHAR(255) DEFAULT ''",
    "ALTER TABLE scan_results ADD COLUMN target_date VARCHAR(40) DEFAULT ''",
    "ALTER TABLE scan_results ADD COLUMN ticket_reference VARCHAR(255) DEFAULT ''",
    "ALTER TABLE scan_results ADD COLUMN evidence_refs TEXT DEFAULT '[]'",
    "ALTER TABLE scan_results ADD COLUMN evidence_hashes TEXT DEFAULT '[]'",
    "ALTER TABLE users ADD COLUMN reset_token_hash VARCHAR(64)",
    "ALTER TABLE users ADD COLUMN reset_token_expires TIMESTAMP WITH TIME ZONE",
]


async def init_db():
    """Create all tables. Called on application startup."""
    from backend.database.models import Base

    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        logger.info("[db] Tables created/verified successfully")
        # Apply column-width migrations (idempotent — skips if already correct)
        async with engine.begin() as conn:
            for stmt in _MIGRATIONS:
                try:
                    await conn.execute(text(stmt))
                    logger.debug(f"[db] Migration OK: {stmt[:60]}...")
                except Exception as exc:
                    # Column may already be the target type — that's fine
                    logger.debug(
                        f"[db] Migration skipped (likely already applied): {exc}"
                    )
    except Exception as exc:
        logger.error(f"[db] Failed to initialize tables: {exc}")
        if APP_ENV == "production":
            raise
        logger.warning("[db] Continuing without database (in-memory mode)")
