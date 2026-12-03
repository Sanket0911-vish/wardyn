# Frontend Audit and Redesign Plan

Scope: `autosec-ai/autosec-frontend` (Next.js `16.2.4`, App Router, Turbopack, TypeScript, Tailwind CSS, `framer-motion`, `lucide-react`, `recharts`).

This audit was performed before changing frontend code. It covers the current shell, routes, styling, data flow, supported backend endpoints, data-integrity problems, and a staged implementation plan.

## 1. Current architecture

### Routes

| Route | File | Current purpose |
| --- | --- | --- |
| `/` | `app/page.tsx` | Marketing landing page |
| `/login` | `app/login/page.tsx` | Firebase email sign-in |
| `/dashboard` | `app/dashboard/page.tsx` | Overview, empty state and active scan analytics |
| `/dashboard/scans` | `app/dashboard/scans/page.tsx` | Scan list with summary stats |
| `/dashboard/scans/new` | `app/dashboard/scans/new/page.tsx` | Scan wizard |
| `/dashboard/scans/[id]` | `app/dashboard/scans/[id]/page.tsx` | Scan tracking / detail |
| `/dashboard/analytics` | `app/dashboard/analytics/page.tsx` | Scan-derived analytics |
| `/dashboard/reports` | `app/dashboard/reports/page.tsx` | Report center and enterprise report options |
| `/dashboard/notifications` | `app/dashboard/notifications/page.tsx` | Static notification UI |
| `/dashboard/billing` | `app/dashboard/billing/page.tsx` | Static billing UI |
| `/dashboard/profile` | `app/dashboard/profile/page.tsx` | Profile UI |
| `/dashboard/settings` | `app/dashboard/settings/page.tsx` | Settings UI with sidebar component |

There are no `error.tsx`, `loading.tsx`, or `template.tsx` files inside `/dashboard`.

### Shell

- `app/dashboard/layout.tsx` is a client component that gates on `useAuth()`, renders `Sidebar`, `TopNavbar`, and one scrollable main region.
- `app/components/dashboard/Sidebar.tsx` contains the primary navigation, mobile overlay support, search trigger, and user card.
- `app/components/dashboard/TopNavbar.tsx` contains global search trigger, "New Scan" link, theme switcher, notification dropdown, profile dropdown, and `CommandPalette`.
- `app/components/dashboard/CommandPalette.tsx` is keyboard accessible (`Cmd/Ctrl+K`, arrows, Enter, Escape) but currently contains static navigation items only.
- `app/components/dashboard/Breadcrumbs.tsx` exists and is used in the overview.

### Styling

- `app/globals.css` contains an extensive token system, Tailwind import, component classes (`card`, `stat-card`, `btn`, `chip`, `input`, `table-wrap`, `sidebar`, `skeleton`), keyframes, and responsive rules.
- Current default tokens are light; `.dark` and `.landing-dark` provide dark variants.
- Existing visual language is already close to the requested direction but fragmented: light default, mixed blue/purple gradients, hardcoded inline styles, inconsistent spacing and radius scales.

### Data flow

- All dashboard data is fetched client-side from `/api/*`.
- `next.config.ts` rewrites `/api/:path*` to `${NEXT_PUBLIC_API_URL}/:path*` (normally `http://localhost:8000`).
- Pages call `user.getIdToken()` and send `Authorization: Bearer <token>` with `credentials: "include"`.
- `proxy.ts` protects `["/dashboard", "/scan", "/reports"]` with a structural JWT/expiry check only. It is not authoritative; backend auth is authoritative.
- `/scan` and `/reports` matcher prefixes do not correspond to real routes (real routes are under `/dashboard`).

## 2. Backend capabilities available to the UI

Confirmed endpoints in `backend/main.py`:

- `POST /scan` — start scan.
- `GET /scan/{scan_id}` — full `ScanReport` including `severity_summary`, `vulnerabilities`, `ai_analysis`, `errors`, `retests`, and assessment context.
- `GET /scan/{scan_id}/pdf`, `/html`, `/csv`, `/json` — report downloads.
- `POST /scan/{scan_id}/report` — generate immutable enterprise report snapshot.
- `GET /report/{report_id}/download` — download snapshot.
- `GET /scans`, `GET /scans/active` — scan lists.
- `POST /chat` — AI assistant with optional serialized scan context.
- Auth, profile/settings-related endpoints exist elsewhere in `main.py`.

`backend/models.py` provides real fields for vulnerability triage and reporting: `severity`, `cvss_score`, `owasp_category`, `cwe_id`, `validation_status`, `remediation_status`, `assigned_owner`, `target_date`, `ticket_reference`, `evidence_refs`, `evidence_hashes`, `first_detected`, and `RetestRecord`.

## 3. Capability gaps and forbidden fake data

The following requested experiences have no dedicated backend endpoints and must not be presented as CRUD-capable:

- Project/target create-edit-delete.
- Evidence vault upload/download beyond scanner-recorded references.
- Team member management and invitations.
- Integrations with GitHub/Jira/Slack.
- Remediation status mutation, ticket creation, owner assignment.
- Retest execution and result mutation.
- Billing and subscription state.
- Notification feed / mark-as-read.

Acceptable approach:

- Derive read-only views from real scan data and clearly label them as derived.
- Hide unsupported navigation items instead of exposing dead routes.
- Use explicit `Not available` / `Backend endpoint required` states where a route remains directly accessible.
- Never invent target lists, findings, trends, progress, evidence, team members, plan names, or notification counts.

Current violations to remove:

- `TopNavbar.tsx` hardcodes four notifications and an unread count.
- `Sidebar.tsx` hardcodes a notifications badge of `2`.
- `TopNavbar.tsx` hardcodes `Pro Plan`.
- `dashboard/page.tsx` onboarding checklist uses all-false static items and "Connect Project" links to settings even though settings does not connect projects.
- `CommandPalette.tsx` exposes phantom `/dashboard/notifications` and `/dashboard/billing` actions plus a duplicate "Security Status" action that only opens settings.
- `dashboard/scans/[id]/page.tsx` derives a percentage progress from status order; this should become a factual phase/status timeline with no invented percentage.

## 4. UX and implementation weaknesses

- Dashboard grid uses eight small stat cards at XL; too dense and visually noisy for an executive overview.
- Empty states are functional but generic and include fake onboarding steps.
- Scans page is functional but visually flat; severity chips and score are not prominent enough.
- Reports page already has the enterprise report builder but the modal is dense and not organized into steps.
- Analytics and dashboard charts compute real data, but some labels ("blocked", "threats prevented") imply data the backend does not provide.
- Scan detail shows status phases but with derived progress percentage.
- No findings/evidence/remediation/retest/AI pages exist even though real data is available in `ScanReport`.
- No route-level error/loading boundaries under `/dashboard`; client fetch failures silently render empty state in some pages.
- No shared API helper/types; each page repeats fetch, token, and formatting logic.
- Responsive shell exists, but sidebar collapse/mobile state is not persisted and topbar actions crowd small screens.
- Accessibility: buttons/icons often lack labels; command palette has no `role="dialog"`/`aria-modal`; color contrast in muted text should be improved in dark mode.
- Motion is used broadly; reduced-motion CSS exists but Framer Motion animations should still be restrained.

## 5. Redesign direction

Visual system:

- Premium dark enterprise SaaS, primary background `#07111F`, secondary `#0B1726`, card `#101F30`, elevated `#14263A`.
- Primary cyan `#00D5F2`, secondary blue `#3478F6`.
- Severity: critical `#F04452`, high `#FF7849`, medium `#F5B942`, low `#4B9CF5`, success `#22C78A`.
- Text `#F1F5F9` / `#94A3B8`; borders `#20344A`.
- Linear/Vercel/Stripe/Datadog-level restraint: crisp borders, subtle elevation, small radii, one accent gradient, no cyberpunk glow/blur.
- Keep light theme as an explicit override, not the default.

Information architecture:

1. **Overview** — real KPIs, risk posture, active scans, recent scans, severity distribution, quick actions.
2. **Scans** — New Scan, history, status, severity, score, target, duration; detail with factual phase timeline.
3. **Findings** — flatten `vulnerabilities` from completed scans; filter by severity, validation, remediation status, target, search.
4. **Evidence** — scanner-recorded evidence, references, hashes, affected URL/parameter; read-only.
5. **AI Analysis** — per-scan AI summary, attack chains, prioritized vulnerabilities, quick wins; live `/chat` grounded on selected scan.
6. **Reports** — report snapshots and builder; preserve existing backend options.
7. **Remediation** — read-only tracker derived from finding fields; state clearly that mutation requires a backend endpoint.
8. **Retests** — read-only records from `ScanReport.retests`.
9. **Targets** — read-only groups derived from `target_url` values; state that no project CRUD API exists.
10. **Settings / Profile** — refine existing pages without inventing data.
11. Hide Notifications and Billing from navigation; keep routes but mark unsupported if directly visited.

## 6. Staged implementation plan

### Stage 1 — Audit (this document)

Complete. Record exact routes, data sources, unsupported capabilities, and plan.

### Stage 2 — Design system and shell

- Apply dark-first token overrides to `app/globals.css`.
- Add shared primitives: `PageHeader`, `SectionCard`, `StatusPill`, `SeverityBar`, `ScoreGauge`, `EmptyState` refinements, `Toast`.
- Rewrite `Sidebar`, `TopNavbar`, `CommandPalette`, and `dashboard/layout.tsx` around the new IA.
- Remove hardcoded notifications, plan, badge, and duplicate commands.
- Add route-level `loading.tsx` and `error.tsx` for `/dashboard`.

### Stage 3 — Core screens

- Rewrite dashboard overview with real scan-derived metrics only.
- Refine scans list and scan detail; replace derived progress percentage with factual phase timeline.
- Add findings, evidence, remediation, retests, targets, and AI pages from real `ScanReport` data.
- Centralize API/token/format helpers in `lib/vapt-data.ts`.

### Stage 4 — Reports and polish

- Restructure report center around "Generate" and "Snapshots" without losing existing options.
- Improve empty, loading, error, success, and download feedback states.
- Add keyboard shortcuts, focus states, reduced-motion-friendly transitions, and responsive tables/cards.

### Stage 5 — Verification

- `npm run build`.
- `npm run lint` if configured.
- Live API smoke check against `http://localhost:8000` using the configured admin account.
- Confirm no mock data or dead navigation remains.

## 7. Current data state

The configured PostgreSQL database `autosec_ai` was cleaned during the preceding reporting cleanup: `users=0`, `scans=0`, `scan_results=0`, `audit_log=0`, `vault_credentials=0`; `GET /scans` returns an empty list. The redesigned UI must therefore be excellent in its empty state while still fully supporting populated data when scans exist.

The database schema in the live PostgreSQL instance matches the application models (revision `ef1cbde44d0a`; `scans` includes `authorization_confirmed`, `authorized_by_ip`, and `authorized_at`). No backend migration is part of this frontend redesign.
