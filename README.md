# Wardyn

### AI-Powered Web Application Security Testing Platform

Wardyn is an AI-powered DAST (Dynamic Application Security Testing) platform built for QA engineers and development teams who need to ship secure software without dedicated pentesters on staff.

It combines **automated DAST** with **AI-driven attacker-mindset analysis** to surface real, exploitable vulnerabilities — not noise. Enter a URL, the platform runs 24+ concurrent security scanners, correlates the findings through an AI layer, and produces an investor-grade report with CVSS scores, OWASP mapping, and remediation steps.

## Key Features

- **Web Scan (DAST)** — 24+ concurrent scanners covering the OWASP Top 10 and beyond (injection, XSS, IDOR, SSRF, XXE, JWT misconfigs, header gaps, info disclosure)
- **AI Vulnerability Analysis** — Anthropic Claude-powered attack chain mapping, exploitability scoring, and context-aware remediation
- **Accurate Reporting** — PDF executive reports and interactive HTML reports with CVSS 3.1, OWASP category, CWE mapping
- **Low False Positive Engine** — engineered for precision: baseline comparison, value-length validation, URL-normalized dedup, removed-noise heuristics (<15% FP rate)
- **Benchmark Validation System** — regression-tested against OWASP Juice Shop, DVWA, and known-safe targets

## How It Works

1. Enter a target URL (optionally with auth credentials)
2. Authorization is gated — user attests they have permission to scan
3. The crawler discovers pages and fingerprints the tech stack
4. The scanner engine fires 24+ concurrent scanners (optionally with OWASP ZAP + Nuclei)
5. Findings are deduplicated and correlated across tools
6. Claude analyzes findings into attack chains with exploitability scores
7. PDF and interactive HTML reports are generated

A full standard scan against a 50-page target completes in 3–8 minutes.

## Tech Stack

| Layer | Technology |
|---|---|
| Frontend | Next.js (App Router), React, TypeScript, Tailwind CSS |
| Backend API | FastAPI (async), Python 3.12, Pydantic v2 |
| Scanner Engine | Async Python workers, pluggable scanner modules |
| AI Integration | Anthropic Claude API |
| Database | PostgreSQL, SQLAlchemy 2.x async ORM, Alembic migrations |
| Auth | Firebase Authentication (Google + Microsoft SSO) |
| Packaging | Docker, docker-compose |

## Repository Structure

```
autosec-ai/
├── backend/            # FastAPI backend + scanner engine
├── frontend/           # Next.js frontend
├── autosec-frontend/   # Next.js frontend (alternate)
├── alembic/            # Database migrations
├── benchmark/          # Benchmark validation targets
├── tests/              # Test suite
└── PRODUCT.md          # Product documentation & pitch
```

## Getting Started

Documentation on local setup, deployment, and configuration is maintained alongside the product documentation in `autosec-ai/PRODUCT.md`.

## Security Design

- Non-destructive scanning by default (time-based SQLi, read-only IDOR testing)
- Rate-limited HTTP to prevent accidental DoS
- Scanner processes run inside Docker containers with network locked to the target
- Server-verified Firebase ID tokens and HTTPOnly session cookies
- Per-scan authorization attestation and ToS enforcement
- Credentials encrypted at rest (AES-256); full audit log

---

**Wardyn — Find real vulnerabilities before attackers do.**
