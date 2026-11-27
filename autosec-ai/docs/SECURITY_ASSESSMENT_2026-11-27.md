# Wardyn Security Assessment (Pre-Push)

- **Date**: 2026-11-27
- **Repo**: `/home/sanket/Documents/AISecurity` (`main...origin/main`, dirty worktree)
- **Scope**: Static/config/code review + local automated checks available in environment. No production deployment, no external pentest, no cloud config audit.
- **Constraint**: No secrets exposed. No commit/push performed.

## Executive Summary
**Decision: NOT PUSH-SAFE as a whole worktree.** Targeted security fixes were applied and core tests pass, but the audit is incomplete for a full push of the current dirty tree (240+ changed/deleted/untracked files, generated report deletions, missing security scanners/CI, unresolved dependency vulns).

## Verification Executed
| Check | Result |
|---|---|
| `cd autosec-ai && ../autosec-ai/venv/bin/python -m pytest -q` | **PASS** (285 passed, 9 warnings) |
| `cd autosec-ai && ../autosec-ai/venv/bin/python -m ruff check backend alembic benchmark tests` | **PASS** |
| `cd autosec-ai/autosec-frontend && npm run -s typecheck` | **PASS** |
| `cd autosec-ai/autosec-frontend && npm audit --omit=dev --audit-level=high` | **FAIL/UNRESOLVED** (10 vulns; remaining require breaking upgrades/review) |
| Secret scan (redacted pattern scan + git history checks for env/keys/service accounts) | **No confirmed live secrets in tracked files**; local ignored secret files exist intentionally |
| gitleaks/trufflehog/semgrep/bandit/pip-audit/trivy | **NOT RUN** (tools unavailable) |

## OWASP Top 10:2025 Coverage (Code Review)

| Category | Status | Evidence / Notes | Risk |
|---|---|---|---|
| A01 Broken Access Control | **Partial** | Most scan/report/vault/admin endpoints use `_auth_guard`/`require_admin`; `_assert_scan_owner` enforces DB ownership (`backend/main.py`). Need full endpoint-by-endpoint authz test and object-level checks for all report/data paths. | Medium |
| A02 Security Misconfiguration | **Improved** | Added frontend CSP/HSTS/security headers (`autosec-frontend/next.config.ts`); backend has security headers, debug docs gated by `AUTOSECAI_DEBUG`; auth forced on in prod env (`backend/main.py`). CORS allowlist env-driven with credentials; review prod origins. | Medium |
| A03 Software Supply Chain Failures | **Open** | `npm audit` reports unresolved vulns; Python dependency audit not run (`pip-audit` unavailable); no lockfile/SCA CI gate. | High |
| A04 Cryptographic Failures | **Improved** | JWT secret fail-closed in prod/ephemeral dev fallback (`backend/auth_system/jwt_service.py`); cookies HttpOnly/SameSite and secure in prod. Fernet/encryption key management still env-dependent; rotate/validate secrets in deployment. | Medium |
| A05 Injection | **Partial** | ORM/parameterized SQLAlchemy used; command execution constrained by allowlist/no shell in `backend/tools/tool_runner.py`; scanner base now validates redirect targets. Needs full Semgrep/Bandit and manual review of all subprocess/report/template sinks. | Medium |
| A06 Insecure Design | **Open** | DAST platform inherently high-risk: SSRF/abuse/resource exhaustion. Has rate/scan limiters, authorization confirmation, scan mode consent; deployment requires isolated workers/egress controls and stronger abuse controls. | High |
| A07 Authentication Failures | **Partial** | JWT access/refresh, revocation/blacklist, login limiter, OAuth/Firebase verification present. Need CSRF strategy review for cookie-auth flows, session fixation/rotation tests, password reset/token lifecycle tests. | Medium |
| A08 Software/Data Integrity Failures | **Partial** | No CI/workflow integrity checks; report generation uses local files; Docker/tool image pulls not pinned/digested. | Medium |
| A09 Security Logging & Alerting Failures | **Partial** | Audit log CRUD/events exist; loguru used; global exception handler avoids detail leak. Need centralized alerting, tamper-resistant audit storage, sensitive-field logging review. | Medium |
| A10 Mishandling of Exceptional Conditions | **Partial** | Many endpoints catch/log and return safe errors; some fallbacks return empty/default data. Needs exhaustive failure-mode review for authz/SSRF/scanner timeouts. | Low/Med |

## Key Findings / Fixes

### Fixed in this pass
1. **JWT weak default secret** - `autosec-ai/backend/auth_system/jwt_service.py`: production now requires strong `AUTOSECAI_JWT_SECRET`; dev uses ephemeral secret with warning.
2. **Auth bypass risk in prod config** - `autosec-ai/backend/main.py`: if `AUTH_ENABLED=false` in production/prod env, app forces auth enabled and logs error.
3. **Missing browser hardening on Next frontend** - `autosec-ai/autosec-frontend/next.config.ts`: added CSP, HSTS, XFO, XCTO, Referrer-Policy, Permissions-Policy.
4. **Scanner redirect SSRF hardening** - `autosec-ai/backend/scanner/base.py`: redirect targets validated via `validate_target_url`; redirects no longer blindly followed by client.
5. **Crawler SSL fallback tightened** - `autosec-ai/backend/crawler/crawler.py`: `verify=False` fallback only when `config.verify_ssl` is explicitly false.
6. **CORS method gap** - `autosec-ai/backend/main.py`: added `PUT, OPTIONS` for existing API behavior.
7. **Runtime revocation artifacts exposure** - `.gitignore`, `autosec-ai/.gitignore`: ignore `aegis_blacklist.json`, `aegis_user_revocations.json`; untracked tracked blacklist file.

### Open / Requires Follow-up
1. **Dependency vulnerabilities** - frontend npm audit unresolved (high/critical transitive). Run controlled upgrades, test, and pin.
2. **Missing automated security CI** - add secret scan, SAST, dependency audit, container scan, and test gates.
3. **Dirty worktree / generated artifacts** - many deleted `autosec-ai/data/report_*.html` files and unrelated modified/untracked files. Create a clean, reviewed security commit scope; do not push whole tree blindly.
4. **SSRF/DAST abuse controls** - validate all outbound fetchers (tools, AI agent, webhook/report exporters, OAuth callbacks/base URL assumptions) against DNS rebinding, redirects, metadata IPs, IPv6-mapped, alternate encodings.
5. **AuthZ coverage tests** - add explicit tests for every scan/report/vault/admin endpoint, including IDOR and role bypass.
6. **Secrets/config hygiene** - `.env` and Firebase service account exist locally but are ignored; confirm never staged. Provide deployment secret-manager guidance.
7. **Legacy frontend** - `autosec-ai/frontend` contains `innerHTML` patterns; assess XSS/data-flow before exposing publicly.

## WARDYN-Specific DAST Audit (Initial)

| Area | Status | Notes |
|---|---|---|
| Target URL validation / SSRF | Partial | `validate_target_url` and private-IP checks exist in `backend/utils/security.py`; scanner/crawler redirect validation improved. Still needs full redirect/DNS-rebinding/IPv6-mapped/toctou coverage across all HTTP clients/tools. |
| Scan authorization | Good | Scan requires `authorization_confirmed`; attack mode has explicit consent. |
| Command execution | Good/Partial | `tool_runner.py` uses allowlist, arg metachar checks, no shell; Docker best-effort. Ensure tool outputs and args are never shell-interpolated elsewhere. |
| Rate limiting / abuse | Partial | Per-IP rate limiter, scan concurrency limiter, login limiter exist; in-memory only, resets on restart/multi-instance. |
| Isolation / resource exhaustion | Open | Background tasks in-process; no container/queue isolation by default. Timeouts exist but need hard CPU/memory/file quotas. |
| Report storage/download | Partial | Ownership checks on report endpoints; path traversal guarded; local `data/` storage sensitive. |
| AI prompt/output handling | Partial | Sanitizer exists; ensure untrusted scan data cannot drive tool execution or unsafe rendering. |

## Files Changed by This Security Pass
- `autosec-ai/backend/auth_system/jwt_service.py` - strong JWT secret requirement/fallback behavior.
- `autosec-ai/backend/main.py` - force auth in prod; CORS methods.
- `autosec-ai/backend/scanner/base.py` - redirect target validation.
- `autosec-ai/backend/crawler/crawler.py` - SSL fallback only when verify_ssl disabled.
- `autosec-ai/autosec-frontend/next.config.ts` - CSP/HSTS/security headers.
- `.gitignore`, `autosec-ai/.gitignore` - ignore runtime revocation files.
- `SECURITY.md` - added security policy.
- `autosec-ai/docs/SECURITY_ASSESSMENT_2026-11-27.md` - this report.

## Push-Safety Decision
**NO-GO for pushing current worktree.**
- GO only after: complete remaining audit items, resolve/triage dependency vulns, add CI security gates, separate generated artifact deletions/unrelated changes into reviewed commits, and obtain explicit user approval.

## Proposed Next Safe Steps
1. Create clean branch/scope for security-only changes.
2. Run SAST/dependency/secret scans in CI or install tools.
3. Add endpoint authz regression tests.
4. Review/triage `autosec-ai/data/report_*` deletions separately from code.
5. Obtain explicit approval before any commit/push.
