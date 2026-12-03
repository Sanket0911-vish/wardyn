# Engineering Review — Wardyn

Date: 2026-11-24. Scope: `/home/sanket/Documents/AISecurity` and `autosec-ai/`.
This is a read-only audit record plus the limited set of corrective changes
applied in this session. No commits were created.

## 1. Project understanding

Wardyn is an AI-assisted DAST platform:

- `autosec-ai/backend/main.py` is the FastAPI entry point. It owns auth guards,
  scan lifecycle, report generation/download, chat, admin/data-safety routes,
  and serving the legacy static UI.
- `backend/orchestrator.py` crawls the target, fingerprints it, then runs the
  scanner registry concurrently. `backend/scanner/` contains 30 scanners
  (web, API, DoS). Scanner aggressiveness is controlled by `SCAN_MODES` in
  `backend/config.py`.
- `backend/auth_system/` handles Firebase ID tokens, JWT, OAuth, login limiting
  and RBAC; `backend/database/` holds async SQLAlchemy models/CRUD and the
  session factory; `alembic/` holds two migrations.
- `backend/report/` generates JSON/HTML/PDF report snapshots;
  `docs/REPORTING.md` documents the format.
- `autosec-frontend/` is the active Next.js 16 / React 19 app (App Router).
  `proxy.ts` protects `/dashboard`, `/scan`, `/reports` using the HttpOnly
  `access_token` cookie; `next.config.ts` rewrites `/api/*` to the backend.
- `autosec-ai/frontend/` is a legacy static HTML UI still served by FastAPI at
  `/login` and `/ui`.
- `benchmark/`, `logs/`, `data/`, `pitch.html`, `autosecai-rebuild.html` and
  `logos/` are supporting/legacy material; the root `index.html` is a
  standalone marketing page.
- Tests are pytest + pytest-asyncio (281 collected at baseline, 285 now);
  frontend has no test or lint script but has TypeScript and a production
  build.

The working tree was already dirty at the start of this review: 36 modified
files, 58 deleted tracked report HTML files and 22 untracked new source files
(including the reporting and opencode modules that current code imports). All
of those user changes were left intact.

## 2. Audit findings

### Critical

1. **DoS scanner ran by default in every scan mode.** `dos.py` sends bodies up
   to 10 MB, headers/query strings up to 100 KB and 10 rapid requests per
   endpoint, with no mode gate (`dos.py:35-37, 498-527`), while it was in the
   default registry (`scanner/__init__.py:72`). This contradicts the documented
   "non-destructive by default" behavior and could degrade authorized targets.
   **Fixed** with an attack-mode-only flag and orchestrator filter.
2. **Concurrency slot leak on cancellation.** `cancel_scan()` released
   `scan_limiter` while `_run_scan()` also released it in `finally`; worse, the
   `finally` only covered code after a 5-second DB wait loop, so cancellation
   during startup never released the slot. A leaked slot permanently reduced
   the scan capacity. **Fixed** by moving release into a wrapper that owns it
   for the whole task and removing the endpoint-level release.
3. **GDPR deletion endpoint raised `NameError`.** `gdpr_delete_user_data()`
   used `select(DBScan.id)` but imported only `delete` locally
   (`main.py:2308-2319`). The broad `except` hid the failure and returned a
   "failed" response. **Fixed** by importing `select`.

### High

4. **Uncommitted source is required to run the app.** `backend/ai_agent/` and
   `backend/report/` contain untracked modules imported by `main.py` and
   `orchestrator.py`. A checkout that only contains committed files will fail
   to import. No commit was created in this session; this remains a release
   blocker.
5. **Scanner redirect chain is not revalidated.** `BaseScanner._request()`
   follows redirects by default (`scanner/base.py:101-138`); only the initial
   scan URL is checked for SSRF in `main.py`. A redirect to an internal address
   bypasses that check. Not changed (requires a design decision about scan
   coverage vs. redirect validation).
6. **Stale tests masked regressions.** Four tests failed at baseline: two hard
   coded 24 scanners vs. 30 registered, and two used placeholder fixtures
   (`sk_test_placeholder`, a 10-character "password_hash") that the new
   false-positive filters correctly ignore. **Fixed** by updating fixtures to
   realistic values and asserting all 30 registered names, without lowering
   coverage.
7. **Cross-loop async DB pool caused flaky tests.** The module-level SQLAlchemy
   async pool was reused across pytest-asyncio's per-test event loops, causing
   intermittent `Event loop is closed` errors. **Fixed** with `NullPool` in
   test mode (`AUTOSECAI_TESTING`), set by `tests/conftest.py`.

### Medium

8. `README.md` and `PRODUCT.md` described Anthropic-only AI, Docker packaging,
   a `frontend/` Next.js app, and CI benchmark gating that do not exist. README
   was rewritten against actual code; PRODUCT.md still needs review.
9. `.env.example` omitted variables the code reads (AI provider, Firebase,
   encryption key, CORS, subscriptions). It was updated with placeholders only.
10. Generated report HTML was not ignored by Git; 57 such files were still
    tracked at HEAD (already deleted in the working tree). `.gitignore` now
    ignores `data/report_*.html` and `data/report_registry.json`.
11. `DoSScanner._measure_baseline()` is synchronous but calls an async request
    and is unused; several dashboard components/assets have no references.
12. `main.py` (2.4k lines) and `report/generator.py` are large; report metadata
    mutations on the shared in-memory `ScanReport` can leak between report
    generations.

### Low

13. FastAPI `@app.on_event` startup/shutdown hooks are deprecated (warnings in
    every test run); migrate to lifespan handlers.
14. There is no lint script, no Dockerfile/compose, and no CI workflow despite
    documentation referring to them.
15. `PRODUCT.pdf` still uses the old AutoSecAI branding.

### Verified non-issues

- Real `.env`, `.env.local`, Firebase service-account JSON and logs are ignored
  by Git and were not found in any commit. Placeholder JWT/encryption values in
  `.env` are not production-safe but are not secrets.
- The AI chat reply is sanitized on the client
  (`lib/vapt-data.ts:356-364`), so unescaped HTML in `_chat_fallback` does not
  become stored XSS through that page; escaping the backend output would still
  be defense in depth.

## 3. Proposed file structure (not executed)

The existing backend layout is already responsibility-oriented and should be
kept. Recommended minimal changes, in order, once the working tree is
checkpointed:

```
AISecurity/
├── README.md                       (updated)
└── autosec-ai/
    ├── backend/                    (keep: auth_system, config, crawler,
    │   │                            database, report, scanner, security,
    │   │                            tools, utils, vault, zap)
    │   ├── api/                    ← split route modules out of main.py
    │   │   ├── auth.py  scans.py  reports.py  admin.py  chat.py  ui.py
    │   └── main.py                 ← app factory + router includes only
    ├── autosec-frontend/           (active Next.js app; keep)
    ├── frontend/                   ← archive/ (legacy static UI, still served;
    │                                 update its FastAPI paths first)
    ├── alembic/  benchmark/  docs/  tests/
    └── marketing/                  ← pitch.html, autosecai-rebuild.html,
                                       logos/, PRODUCT.pdf, root index.html
```

Additional proposals: merge `auth/session.py` into `auth_system/`, centralize
the duplicated auth guard logic, consolidate `models.py` and
`database/models.py` behind one API type module, and add a `pytest.ini` with
`asyncio_default_fixture_loop_scope = function` once pytest-asyncio is upgraded.
None of these moves were performed: they would touch the 94 files of
uncommitted user work and create a large, hard-to-review diff.

## 4. Deletion report

No files were deleted in this session. The 57 `data/report_*.html` files and
`autosec-frontend/middleware.ts` already appear as deleted in the user's
pre-existing working-tree changes and were preserved as-is. Candidate files
listed in the audit (legacy marketing HTML, `PRODUCT.pdf`, unused public SVG
assets, `autosecai_blacklist.json`) were retained because they are tracked,
documented, or not conclusively unreferenced at runtime. Only Git-ignored
cache files were left untouched rather than removed.

## 5. Changes applied in this session

- `backend/scanner/base.py`, `dos.py`, `orchestrator.py`: attack-mode-only gate
  for resource-exhaustion scanning, with tests.
- `backend/main.py`: concurrency slot ownership wrapper; removed duplicate
  release; fixed missing `select` import in GDPR deletion.
- `backend/database/connection.py`, `tests/conftest.py`: NullPool in test mode.
- Tests: corrected stale scanner-count and placeholder fixtures; added
  regression tests for DoS gating and cancellation slot release.
- `.gitignore` files: ignore generated reports/caches and local secrets.
- `.env.example`: added missing placeholder-only configuration groups.
- `README.md`: accurate stack, structure, setup, verification and scan safety.

## 6. Verification

| Check | Baseline | After changes |
| --- | --- | --- |
| `./venv/bin/python -m pytest -q` | 277 passed, 4 failed | **285 passed, 0 failed** |
| `./venv/bin/python -m ruff check backend alembic benchmark tests` | not run | **pass** |
| `./venv/bin/python -m black --check backend alembic benchmark tests` | not run | **pass** |
| `./node_modules/.bin/tsc --noEmit` | pass | **pass** (with `noUnusedLocals`/`noUnusedParameters`) |
| `npm run format:check` | none defined | **pass** |
| `npm run build` | not run | **pass** (20 static pages, 1 dynamic route) |
| App startup | not executed (requires configured DB/Firebase) | not executed |

## 7. Remaining risks / next steps

1. Commit or otherwise checkpoint the 94 pre-existing working-tree changes;
   untracked modules are currently required for the app to import.
2. Revalidate redirect hops for SSRF and add tests for redirect chains.
3. Split `main.py` into API route modules and migrate to FastAPI lifespan.
4. Review `PRODUCT.md`/`PRODUCT.pdf` for stale branded claims and remove or
   archive legacy marketing assets after explicit confirmation.
5. Add dependency pinning for Python and document Docker/deployment if that is
   a delivery requirement; no Dockerfile exists today.
6. Run a live end-to-end scan against an authorized staging target; this
   session verified unit/integration tests and the production build only.
