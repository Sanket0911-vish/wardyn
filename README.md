# Wardyn

AI-assisted dynamic application security testing (DAST) platform. It crawls an
authorized target, runs a registry of security scanners, correlates findings,
and generates HTML/PDF reports with CVSS and OWASP mappings.

## Technology stack

| Layer | Technology |
| --- | --- |
| API | FastAPI, Pydantic v2, Python 3.12 |
| Scanner engine | Async Python workers, pluggable scanner modules |
| AI analysis | Headless `opencode` (default/fallback chain) with Anthropic as an optional provider |
| Database | PostgreSQL (SQLite also supported for local dev), SQLAlchemy 2 async, Alembic |
| Auth | Firebase ID tokens, JWT sessions, HttpOnly cookies |
| Web app | Next.js 16 (App Router), React 19, TypeScript, Tailwind CSS 4, Firebase SDK |
| Reporting | ReportLab (PDF), standalone HTML snapshots |

## Repository structure

```
.
├── autosec-ai/
│   ├── backend/            FastAPI app, auth, scanners, tools, reporting, security
│   │   ├── main.py         API entry point (uvicorn backend.main:app)
│   │   ├── scanner/        30 registered scanners (web, API, DoS)
│   │   ├── auth_system/    Firebase/JWT/OAuth and access control
│   │   ├── database/       Async models, CRUD, session factory
│   │   ├── report/         JSON/HTML/PDF generation and snapshot registry
│   │   ├── security/       Sandbox, vault, cleanup worker, sanitizers
│   │   └── tools/          Crawler helpers and external security tools
│   ├── alembic/            Database migrations
│   ├── autosec-frontend/   Active Next.js application
│   ├── frontend/           Legacy static HTML pages served by FastAPI at /login and /ui
│   ├── benchmark/          Accuracy benchmark data and runner
│   ├── docs/               Frontend/reporting design notes
│   ├── tests/              pytest suite
│   └── requirements.txt    Python dependencies
└── (root)                  Standalone marketing page and overview README
```

## Setup

### Backend

```bash
cd autosec-ai
python3.12 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # fill in real values; never commit .env
alembic upgrade head
uvicorn backend.main:app --reload --port 8000
```

`backend/config.py` and `.env.example` document the supported environment
variables. The important groups are database, auth/JWT/encryption, Firebase,
AI provider, SMTP, and data-safety retention settings.

### Frontend

```bash
cd autosec-ai/autosec-frontend
npm ci
npm run dev
```

Create `.env.local` with `NEXT_PUBLIC_API_URL=http://localhost:8000` and the
`NEXT_PUBLIC_FIREBASE_*` web config values. These are public client identifiers,
not Admin SDK credentials. `/api/*` is rewritten to the backend by
`next.config.ts`; Firebase auth is enforced by `proxy.ts` and the API.

## Verification

Run from `autosec-ai/`:

```bash
./venv/bin/python -m pytest -q                    # backend tests
cd autosec-frontend && ./node_modules/.bin/tsc --noEmit
npm run build                                     # production frontend build
```

Tests that touch the database require the configured PostgreSQL instance and a
valid user row for the dev-auth identity; pure scanner/model tests run offline.

### Formatting and lint

Install the pinned dev tools and check formatting from `autosec-ai/`:

```bash
./venv/bin/python -m pip install -r requirements-dev.txt
./venv/bin/python -m ruff check backend alembic benchmark tests
./venv/bin/python -m black --check backend alembic benchmark tests
cd autosec-frontend && npm run format:check
```

Use `black backend alembic benchmark tests` and `npm run format` to apply
formatting.

## Scan safety

`scan_mode` controls aggressiveness: `safe` (passive), `moderate` (reflection /
error-based probes), and `attack` (full tests). Resource-exhaustion testing
(`dos` scanner) only runs in `attack` mode and requires explicit authorization.
Do not run `attack` mode against systems you do not own or are not authorized to
test.

## Notes

- There is no Dockerfile or docker-compose configuration in this repository;
  the sandbox uses Docker opportunistically when `AUTOSECAI_SANDBOX_DOCKER=true`.
- Generated reports and logs are ignored by Git because they contain scan data.
- See `autosec-ai/docs/REPORTING.md` for report generation details and
  `autosec-ai/PRODUCT.md` for product-level documentation.
