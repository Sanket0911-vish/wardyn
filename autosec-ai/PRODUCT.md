# Wardyn
### AI-Powered Web Application Security Testing Platform

*Product Documentation · Technical Overview · Pitch*
*Version 1.0*

---

## 1. Executive Summary

**Wardyn** is an AI-powered web application security testing platform built for QA engineers and development teams who need to ship secure software without dedicated pentesters on staff.

It combines **automated DAST (Dynamic Application Security Testing)** with **AI-driven attacker-mindset analysis** to surface real, exploitable vulnerabilities — not noise. A user enters a URL, the platform runs 24+ concurrent security scanners, correlates the findings through an AI layer, and produces an investor-grade report with CVSS scores, OWASP mapping, and remediation steps.

The core value proposition is **precision**: Wardyn was engineered to reduce the industry-standard 40–70% false positive rate of DAST tools to **under 15%**, so that every finding a QA engineer reviews is worth reviewing.

**Who it's for:**
- QA engineers running pre-release security checks
- Startups without a dedicated security team
- Mid-scale engineering orgs whose security team is bottlenecked by triage

---

## 2. Problem Statement

Modern application security testing is broken for most teams. The industry-standard workflow assumes access to expensive tools and security expertise that most QA and engineering teams simply don't have.

**Specific pain points:**

| Problem | Impact |
|---|---|
| **Tool fragmentation** — ZAP for DAST, Burp Suite for manual testing, Nmap for network, Nuclei for templates, Snyk for SCA | Engineers must learn, license, and correlate results across 4–6 tools |
| **High false positive rates** — open-source DAST scanners routinely report 50%+ noise | Triage burns hours per scan; real issues get lost in the pile |
| **Not QA-friendly** — output assumes pentester domain knowledge (CVE numbers, attack taxonomy) | QA engineers can't act on findings without escalating to security |
| **Manual correlation** — a SQLi on the login endpoint + an IDOR on the profile endpoint is a *chain*; tools report them as isolated findings | Real risk is invisible until a human connects the dots |
| **Reports are templates, not narratives** — machine-generated reports give raw evidence but no business-context prioritization | Leadership can't make funding or remediation decisions from them |

The result: security testing either gets skipped, outsourced at great expense, or generates noise the team learns to ignore.

---

## 3. Solution

Wardyn unifies the DAST pipeline — scanning, correlation, analysis, and reporting — into a single platform with one UX contract: **enter a URL, get a prioritized report**.

**What makes Wardyn different:**

1. **Unified platform.** 24+ in-house scanners plus integrations with OWASP ZAP and Nuclei templates, orchestrated through a single async engine. No switching between tools.

2. **AI-powered analysis.** Every scan's raw findings are fed into an Anthropic Claude-powered analysis layer that thinks like an attacker — mapping multi-step attack chains, estimating real-world exploitability, and deprioritizing findings that are theoretically valid but practically unreachable.

3. **Accuracy-first engineering.** Rather than chase scanner coverage, Wardyn has been engineered for precision: baseline comparison instead of keyword matching, value-length validation, URL-normalized deduplication, and removed-noise heuristics.

4. **QA-first UX.** The interface, report format, and severity ratings are written for engineers who don't have a security background. No CVE lookups required. Every finding answers three questions: *what's wrong, how bad is it, how do I fix it*.

---

## 4. Key Features

### 🛡️ Web Scan (DAST)
Concurrent, async scanner engine covering the OWASP Top 10 and beyond:

- **Injection**: SQL injection (error-based, time-based, blind), NoSQL injection, command injection, SSTI
- **XSS**: Reflected, stored, DOM-based
- **Access control**: IDOR, broken function-level auth, forced browsing
- **Server-side**: SSRF, XXE, deserialization
- **Session / auth**: JWT misconfigurations, weak session tokens, debug-token leakage
- **Headers**: Missing HSTS / CSP / X-Frame-Options, Subresource Integrity (SRI) gaps
- **Information disclosure**: Credential leakage, PII exposure, debug endpoint detection

### 🧠 AI Vulnerability Analysis
Anthropic Claude is layered on top of raw findings to produce:

- **Attack chain mapping** — isolated findings grouped into multi-step exploit paths
- **Exploitability scoring** — real-world probability, not just CVSS theoretical severity
- **Business-impact framing** — what an attacker gains if this is exploited
- **Context-aware remediation** — fix recommendations tailored to the detected tech stack

### 📄 Accurate Reporting
Every scan produces two report formats:

- **PDF** — a 14-section enterprise VAPT report with cover, document control, table of contents, executive summary, scope, methodology, risk model, charts, findings, remediation roadmap, retesting, conclusion, and appendix
- **Interactive HTML** — filterable, expandable findings with recorded reproduction steps and evidence

Reports are generated from recorded assessment data only. Missing owners, dates, evidence, approvals, or validation results are labelled as not recorded. CVSS v3.1 values are shown only when a score and vector were recorded; Wardyn does not invent scores or vectors. AI-assisted analysis is clearly marked as unverified and carries a human review status.

Users can generate immutable, versioned PDF snapshots with a chosen report type, branding, sign-off names, section toggles, finding filter, and optional inline logo. Snapshots are registered with a SHA-256 digest and downloaded through a protected endpoint. See `docs/REPORTING.md` for the full reporting contract.

### 🎯 Low False Positive Engine
The engine was designed for precision from day one. Specific techniques:

- **Baseline comparison**: A control request (known wrong credentials) is issued; an "injection success" is only flagged if the injection response *differs materially* from baseline — not just because a keyword appears
- **Value-length validation**: A field named `password` containing `"null"` is not a leaked credential; credentials must be ≥16 characters to count
- **URL-normalized deduplication**: `/api/users/` and `/api/users` are the same endpoint — dedup via canonical URL rather than string match
- **Removed-noise heuristics**: HS256 JWT alone is not a finding (it's acceptable with a strong secret); flagged only when chained with weak-secret evidence

### ✅ Benchmark Validation System
Every scanner change is regression-tested against known-vulnerable reference apps (OWASP Juice Shop, DVWA) and known-safe targets. A PR that increases false positives on safe targets is rejected automatically.

---

## 5. How It Works

The user experience is one URL, one button, one report. Under the hood:

1. **URL input.** User enters a target URL and (optionally) auth credentials. A standard scan or a deeper attack-mode scan can be selected.
2. **Authorization gating.** User attests they have permission to scan this target; Terms of Service are enforced before any traffic leaves the platform.
3. **Crawling & fingerprinting.** The crawler discovers up to `max_pages` pages (default 50), detects the tech stack (framework, server, CMS), and builds an endpoint map.
4. **Scanner orchestration.** The scanner engine fires 24+ concurrent scanners, each focused on a specific vulnerability class. Scanners respect a global rate limit and per-target concurrency cap.
5. **Tool integration.** Optionally, **OWASP ZAP** active scan runs in parallel, and **Nuclei** templates are matched against discovered endpoints. Results are merged into the internal finding stream.
6. **Deduplication & correlation.** Findings are deduplicated by `(name, canonical-URL, parameter, category)`. Duplicates across tools are merged with a combined confidence score.
7. **AI analysis.** The consolidated finding set is sent to Claude with a structured prompt: *here are the raw findings, here is the app context, produce attack chains and exploitability scores*.
8. **Report generation.** A PDF and interactive HTML report are rendered. Reports are stored against the user's account and can be downloaded or shared.

A full standard scan against a 50-page target completes in 3–8 minutes.

---

## 6. System Architecture

**Tech stack:**

| Layer | Technology |
|---|---|
| **Frontend** | Next.js 16 (App Router), React 19, TypeScript, Tailwind CSS v4, Framer Motion |
| **Backend API** | FastAPI (async), Python 3.12, Pydantic v2 |
| **Scanner Engine** | Async Python workers, pluggable scanner modules (`backend/scanner/*.py`) |
| **AI Integration** | Anthropic Claude API (Claude Opus / Sonnet) |
| **Database** | PostgreSQL 16, SQLAlchemy 2.x async ORM, Alembic migrations |
| **Auth** | Firebase Authentication (Google + Microsoft SSO), HTTPOnly session cookies, server-verified ID tokens |
| **Queue** | In-process async; Redis-backed queue optional for horizontal scaling |
| **Packaging** | Docker, docker-compose for local; stateless API for K8s / Fly.io deploy |
| **Observability** | Structured JSON logs, per-scan audit trail, Grafana-ready metrics |

**Component boundaries:**

```
┌──────────────────┐         ┌─────────────────────┐
│  Next.js (SSR)   │ ──────▶ │  FastAPI Gateway    │
│  Landing / Auth  │  HTTPS  │  /scan  /reports    │
│  Dashboard       │         │  /auth  /legal      │
└──────────────────┘         └──────────┬──────────┘
                                        │
                ┌───────────────────────┼───────────────────────┐
                │                       │                       │
        ┌───────▼───────┐     ┌─────────▼─────────┐     ┌───────▼────────┐
        │   Scanner      │     │   AI Layer         │     │  PostgreSQL    │
        │   Orchestrator │     │   (Claude API)     │     │  users/scans/  │
        │   24+ modules  │     │   Attack chains    │     │  findings/tos  │
        │   + ZAP/Nuclei │     │   Exploitability   │     │  + audit_log   │
        └───────┬────────┘     └────────────────────┘     └────────────────┘
                │
        ┌───────▼────────┐
        │  Target App    │
        │  (HTTP/HTTPS)  │
        └────────────────┘
```

The scanner engine is stateless — scans can be distributed across horizontally-scaled worker pods. All persistence lives in PostgreSQL.

---

## 7. Security Design

Wardyn scans other people's applications — which means the platform itself must be exemplary. Security principles baked into the design:

### Non-destructive scanning by default
- **Time-based SQLi** (`SLEEP(5)`) instead of destructive payloads (no `DROP TABLE`)
- **Read-only IDOR** testing — we read other users' data as evidence but never modify
- **Rate-limited HTTP** — per-target concurrency cap prevents accidental DoS
- **Destructive payloads gated behind "Attack Mode"** — requires explicit multi-checkbox consent and a separate auditable authorization record

### Sandbox execution
- Scanner processes run inside **Docker containers** with no host filesystem mounts
- Container network is locked to the target domain only
- Resource limits (CPU, memory, open connections) per scan

### Authentication & authorization
- **Firebase ID tokens** verified server-side on every request (no trust of client-side claims)
- **HTTPOnly session cookies** — JavaScript can't read them
- **Per-scan authorization attestation** — user confirms they own/are authorized on the target
- **Terms of Service enforcement** — scans blocked until ToS v1.0 is explicitly accepted; accepted version + timestamp stored in the audit log

### Data protection
- Credentials passed to scanners are **encrypted at rest** (AES-256)
- Scan findings scoped per-user; cross-tenant access is impossible by schema
- **Audit log** records every scan start, ToS acceptance, login, and permission-changing action with user ID, IP, user-agent, timestamp
- User can export or delete their data (GDPR-aligned)

---

## 8. Accuracy & Validation

Accuracy is the core of the product. Claims are validated empirically, not marketed.

### Benchmark corpus
Wardyn is regression-tested against:

- **OWASP Juice Shop** — known-vulnerable Node app with 80+ documented vulnerabilities
- **DVWA (Damn Vulnerable Web Application)** — classic PHP vuln target
- **Known-safe reference targets** — hardened applications where any finding is a false positive

### False positive reduction: 74% → <15%
The scanner engine was rebuilt to reject noise patterns:

| Technique | What it fixed |
|---|---|
| **Baseline comparison** | NoSQL injection scanner now compares the injection response to a wrong-credentials control; only flags when the response *differs* from baseline — not just when "welcome" appears in the body |
| **Value-length validation** | A field named `token` containing `"null"` or `"success"` is not a leaked token; strings must be ≥16 characters with ≥12 alphanumeric chars to count |
| **URL-normalized dedup** | `/api/users/` and `/api/users` are deduplicated as one endpoint; case-insensitive host matching |
| **Noise removal** | HS256 JWT alone is no longer flagged (it's acceptable with a strong secret); only flagged when chained with brute-forceable evidence |
| **Severity downgrade** | Field-name-only "leakage" downgraded from HIGH to MEDIUM or LOW; only value-confirmed leakage is HIGH+ |

### Confidence scoring
Every finding carries a confidence label — `high`, `medium`, `low` — based on:
- Whether the vulnerability was confirmed by a positive exploitation attempt
- Whether the response signature is unambiguous (status change, body diff)
- Whether it was corroborated across multiple scanners

### Multi-tool correlation
A SQLi flagged by both the internal scanner *and* OWASP ZAP scores higher than either alone. Conversely, a finding flagged by only one tool gets confidence dampened.

---

## 9. Competitive Advantage

The DAST market is mature, but Wardyn is positioned for a distinct audience: **QA engineers and small dev teams without a dedicated security function**.

| Dimension | Burp Suite Pro | OWASP ZAP | Snyk | **Wardyn** |
|---|---|---|---|---|
| **Primary user** | Pentester | Security engineer | Developer | **QA engineer** |
| **AI analysis** | None | None | Limited (SCA only) | **Claude-powered** |
| **False positive rate** | Medium (manual triage) | High | Medium | **<15%** |
| **Setup time** | Hours | Hours | Days (integration) | **Minutes** |
| **Report audience** | Security team | Security team | Dev team | **QA + product** |
| **Attack chain mapping** | Manual | None | None | **Automatic** |
| **Free-form URL scan** | Yes | Yes | No (repo-based) | **Yes** |
| **Starting price** | $449/user/yr | Free | $$$ | **TBD** |

**Where Wardyn wins:**
- **Simplicity**: No plugin marketplace, no proxy configuration, no certificate juggling. Paste a URL.
- **AI does the work a Burp operator does manually**: correlating findings, drafting attack narratives, prioritizing by exploitability.
- **QA-focused language**: reports say *"this login endpoint allows an attacker to log in as any user"*, not *"CVE-2024-12345: Authentication Bypass via Parameter Tampering"*.

**Where others still win:**
- Burp has deeper *manual* testing capability for expert pentesters
- ZAP has a massive plugin ecosystem
- Snyk has stronger SCA (dependency scanning) and IDE integration

Wardyn is not trying to replace these tools for their core users. It's aimed at the orgs those tools don't serve well.

---

## 10. Use Cases

### QA engineers
**Context**: A QA engineer at a Series B startup needs to verify the login flow is secure before a release.
**Workflow**: Enter the staging URL, click Scan. 4 minutes later, reviews 6 findings — 2 critical, 4 medium. Files a Jira ticket with the PDF report attached. No security background required.

### Startups (seed / Series A)
**Context**: A 12-person startup has no security engineer but needs to answer enterprise customers' security questionnaires.
**Workflow**: Monthly scans of production, quarterly deep scans including attack mode. Wardyn reports satisfy most customer due-diligence requests. Saves the $20k–$60k cost of a one-time pentest until a dedicated hire is justified.

### Mid-scale engineering orgs
**Context**: A 200-person company has a 2-person security team drowning in triage.
**Workflow**: Engineering teams self-serve scans before merging to main. Security team only sees findings with `confidence: high`. Triage load drops by 4–6× because the AI filters noise upstream.

### Bug bounty reconnaissance (authorized)
**Context**: A security researcher wants to rapidly profile a target's attack surface.
**Workflow**: Paste the program URL, review the AI attack-chain summary, then drill into high-confidence findings manually with Burp. Wardyn becomes the first-pass filter.

---

## 11. Future Roadmap

**Q2 2026 — Static analysis (SAST)**
- GitHub / GitLab integration: scan source code on every PR
- Language coverage: JavaScript/TypeScript, Python, Go, Java
- Merged DAST + SAST view: trace a runtime vulnerability back to the line of code

**Q3 2026 — API security testing**
- OpenAPI / Swagger spec ingestion
- Authenticated API scanning with OAuth2 / JWT flow handling
- GraphQL query introspection and injection testing
- gRPC endpoint fuzzing

**Q4 2026 — SaaS subscription model**
- Tiered plans: Free (5 scans/mo), Pro ($49/mo), Team ($199/mo), Enterprise (custom)
- Billing: Stripe
- Usage-based overage for high-volume teams

**Q1 2027 — Team collaboration**
- Shared workspaces with role-based access (viewer, scanner, admin)
- Jira / Linear / GitHub Issues integration for one-click ticket creation
- Slack / Teams notifications on scan completion
- Approval workflows for attack-mode scans

**Ongoing**
- Scanner library growth (new CVE classes as they emerge)
- Claude model upgrades as Anthropic releases new capabilities
- Community scanner contributions (opt-in marketplace)

---

## 12. Conclusion

Security testing has historically demanded either a large budget (Burp Suite licenses + pentester salaries) or a large tolerance for noise (open-source DAST output). Most teams have neither.

**Wardyn closes that gap.** It delivers pentester-grade DAST coverage to teams that don't have pentesters, wrapped in a UX a QA engineer can use on day one, and validated by a false-positive rate that's low enough to take seriously.

The product exists because application security shouldn't be a privilege reserved for teams that can afford a dedicated security function. With AI, that's finally economically possible.

**What Wardyn is:** a precision-engineered DAST platform that outputs signal, not noise.
**Who it's for:** the 90% of engineering teams that currently have no good answer to *"is our app secure?"*.
**Why it matters:** every week, small companies ship software with preventable vulnerabilities because security testing is too expensive or too noisy to be worth doing. Wardyn makes it affordable, accurate, and accessible.

---

*For technical details, code, and deployment instructions, see the repository README. For partnership, investment, or integration inquiries, contact the founding team.*

**Wardyn — Find real vulnerabilities before attackers do.**
