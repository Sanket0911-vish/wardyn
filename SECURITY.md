# Security Policy

## Supported Scope
- Wardyn application: `autosec-ai/backend`, `autosec-ai/autosec-frontend`, `autosec-ai/frontend` (legacy), configs, and deployment artifacts in this repository.
- This repository currently has no formal release support window documented. Treat `main` as active development unless maintainers publish release policy.

## Reporting a Vulnerability
- Do **not** open public GitHub issues for suspected vulnerabilities.
- Report privately to the repository maintainers/owners through a private channel. If no private channel exists, create a minimal-impact private disclosure request to the owner and avoid posting exploit details publicly.
- Include: affected component/file, impact, reproduction steps, prerequisites, proof-of-concept (safe/non-destructive), suggested remediation, and logs/screenshots with secrets redacted.

## Response Targets (best effort)
- Acknowledgement: within 3 business days.
- Initial triage: within 7 business days.
- Remediation target: based on severity and exploitability.

| Severity | Target |
|---|---|
| Critical | ASAP / emergency patch |
| High | 7 days |
| Medium | 30 days |
| Low | Next planned maintenance |

## Security Requirements for Contributors
- Never commit secrets, private keys, service-account JSON, tokens, or real credentials. Use `.env.example` placeholders only.
- Keep `AUTH_ENABLED=true` in production; set strong `AUTOSECAI_JWT_SECRET` (>=32 random chars).
- Validate/sanitize all external input. Use SSRF protections for any user-controlled URL fetches/scans.
- Preserve authorization checks on scan/report/vault/admin endpoints; do not add unauthenticated sensitive routes.
- Do not use `shell=True`, unsafe deserialization, raw SQL string interpolation with untrusted input, or disabled TLS verification by default.
- For scanners, enforce scope, rate limits, timeouts, and explicit authorization consent.
- Run before PR/push: backend `ruff`, `pytest`; frontend `typecheck`, `build`; dependency audit; secret scan.

## Secrets & Data Handling
- Local secrets must stay in ignored files (`.env`, `.env.local`, Firebase service account JSON). Runtime revocation files (`aegis_blacklist.json`, `aegis_user_revocations.json`) are sensitive and ignored.
- Reports/logs may contain security findings; treat `autosec-ai/data/report_*` as sensitive artifacts and do not publish.
- AI features must sanitize/redact sensitive data before external provider calls.

## Deployment Security Checklist
- Set production env: strong JWT/encryption keys, secure cookies, explicit `AUTOSECAI_CORS_ORIGINS`, TLS/HTTPS, debug/docs disabled.
- Use managed DB/secret storage; rotate keys; enable backups and least-privilege IAM.
- Run scanners in isolated worker/sandbox with egress controls; do not expose internal metadata/private networks.
- Enable centralized logging, audit logs, alerting, and rate limiting/WAF at edge.
