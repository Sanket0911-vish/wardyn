"""
Wardyn - SPA / API Architecture Detector

Problem this solves
-------------------
Modern Single Page Applications (React, Vue, Angular, Next.js, Nuxt) serve
the *same* HTML app-shell for every client-side route.  A crawler that visits
/dashboard, /users/123, and /settings all gets back identical HTML — but the
URL appears in `discovered_urls` like a real endpoint.  Scanners then fire
injection payloads at these SPA routes, get back the app-shell HTML, find no
injection reflection, and occasionally flag keyword matches as vulnerabilities.

How detection works
-------------------
1. Framework signatures  – Scan the homepage for React/Vue/Angular/Next markers.
2. Same-content test     – Fetch two random non-existent paths.  If both return
   HTTP 200 with the same body as the homepage → SPA confirmed.
3. API endpoint classification – For each endpoint in CrawlResult:
   • Always real API: path starts with /api/, /_matrix/, /v1/, /graphql, etc.
   • JSON/XML Content-Type: real API regardless of SPA flag.
   • HTML with same body hash as homepage: SPA route → skipped.
   • HTML with *different* body hash: real distinct page → kept.

Results are written directly into the CrawlResult object so every subsequent
scanner can read `crawl_result.is_spa` and `crawl_result.api_endpoints`.
"""

from __future__ import annotations

import hashlib
import re
from urllib.parse import urlparse

import httpx
from loguru import logger

from backend.models import CrawlResult


# ── SPA framework detection patterns ──────────────────────────────
#
# STRONG signatures — unambiguous proof of a specific SPA framework.
# These alone are sufficient to classify a site as SPA (no same-content
# confirmation needed) because they are never present in non-SPA HTML.
_STRONG_SPA_SIGNATURES: list[tuple[re.Pattern, str]] = [
    # Next.js (global JSON payload injected into every page)
    (re.compile(r'__NEXT_DATA__'),              "next"),
    (re.compile(r'id=["\']__next["\']'),        "next"),
    # Nuxt (Vue-based SSR/SPA)
    (re.compile(r'__NUXT__'),                   "nuxt"),
    (re.compile(r'id=["\']__nuxt["\']'),        "nuxt"),
    # Angular (generated attribute on host element — never in non-Angular HTML)
    (re.compile(r'ng-version='),               "angular"),
    (re.compile(r'_nghost-[a-z]+-c\d+'),       "angular"),
    # SvelteKit
    (re.compile(r'__SVELTEKIT_'),              "svelte"),
    (re.compile(r'data-sveltekit'),            "svelte"),
]

# WEAK signatures — common HTML patterns that often appear in SPAs
# but also in non-SPA pages.  A weak signature alone does NOT trigger SPA
# detection; it must be combined with a same-content confirmation.
#
# NOTE: data-reactroot is intentionally weak because embedded React widgets
# (Swagger UI, Storybook, etc.) emit it even in non-SPA apps.
_WEAK_SPA_SIGNATURES: list[tuple[re.Pattern, str]] = [
    (re.compile(r'data-reactroot'),            "react"),   # also in Swagger UI / embedded widgets
    (re.compile(r'id=["\']root["\']'),         "react"),   # too generic alone
    (re.compile(r'id=["\']app["\']'),           "vue"),     # too generic alone
    (re.compile(r'app-root'),                   "angular"), # too generic alone
    (re.compile(r'data-v-[0-9a-f]{6,}'),       "vue"),
]

# Keep a combined alias used by the endpoint classifier
_SPA_SIGNATURES = _STRONG_SPA_SIGNATURES + _WEAK_SPA_SIGNATURES

# Path prefixes that are *always* real API/backend routes, never SPA client routes
_API_PATH_RE = re.compile(
    r"^(/api/|/_matrix/|/_synapse/|/v\d+/|/graphql|/rest/|/rpc/|/swagger|/openapi)",
    re.I,
)

# Content-types that confirm an endpoint is a real API (not a SPA route)
_API_CONTENT_TYPES = ("application/json", "application/xml", "text/xml", "text/plain")


def _body_hash(text: str) -> str:
    """Stable MD5 of the first 5 KB, lowercased — enough to detect identical app-shells."""
    return hashlib.md5(text[:5000].lower().encode(), usedforsecurity=False).hexdigest()


async def detect_spa_and_apis(
    target_url: str,
    crawl_result: CrawlResult,
    verify_ssl: bool = False,
) -> None:
    """
    Detect SPA architecture and classify real API endpoints.

    Mutates *crawl_result* in-place:
      • crawl_result.is_spa             – True when SPA confirmed
      • crawl_result.spa_framework      – "react" | "vue" | … | ""
      • crawl_result.homepage_body_hash – hash used for route de-dup
      • crawl_result.api_endpoints      – list of confirmed real API URLs
    """
    base = target_url.rstrip("/")

    try:
        async with httpx.AsyncClient(
            verify=verify_ssl,
            timeout=10.0,
            follow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (Wardyn SPA Detector)"},
        ) as client:
            await _run_detection(base, crawl_result, client)
    except Exception as exc:
        logger.warning(f"[spa_detector] Detection failed (non-fatal): {exc}")


async def _run_detection(
    base: str,
    crawl_result: CrawlResult,
    client: httpx.AsyncClient,
) -> None:

    # ── Step 1: Fetch homepage ─────────────────────────────────────
    try:
        home_resp = await client.get(base)
        home_body = home_resp.text
        home_hash = _body_hash(home_body)
        crawl_result.homepage_body_hash = home_hash
    except Exception as exc:
        logger.debug(f"[spa_detector] Homepage fetch failed: {exc}")
        return

    # ── Step 2: Framework signature detection ──────────────────────
    strong_framework = ""
    weak_framework = ""

    for pattern, fw_name in _STRONG_SPA_SIGNATURES:
        if pattern.search(home_body):
            strong_framework = fw_name
            break

    if not strong_framework:
        for pattern, fw_name in _WEAK_SPA_SIGNATURES:
            if pattern.search(home_body):
                weak_framework = fw_name
                break

    # ── Step 3: Same-content test (SPA serves app-shell for 404s) ──
    # Fetch two random non-existent paths.  If the server returns HTTP 200
    # with the same body hash as the homepage, it's serving the SPA app-shell
    # for unknown routes — definitive SPA confirmation.
    test_paths = [
        "/wardyn-spa-probe-11111",
        "/wardyn-spa-probe-22222",
    ]
    same_as_homepage = 0
    for path in test_paths:
        try:
            resp = await client.get(f"{base}{path}")
            if resp.status_code == 200:
                if _body_hash(resp.text) == home_hash:
                    same_as_homepage += 1
        except Exception:
            continue

    # ── Decision logic ─────────────────────────────────────────────
    # Strong signature alone  → SPA (unambiguous framework marker)
    # Weak signature + same-content (≥1) → SPA
    # Same-content (both probes) alone → SPA (framework-agnostic catch-all)
    # Weak signature alone, or same-content on only 1 probe → NOT flagged
    is_spa = (
        bool(strong_framework)
        or (bool(weak_framework) and same_as_homepage >= 1)
        or (same_as_homepage >= 2)
    )
    framework = strong_framework or (weak_framework if is_spa else "")

    crawl_result.is_spa = is_spa
    crawl_result.spa_framework = framework

    if is_spa:
        logger.info(
            "[spa_detector] SPA detected — "
            + (f"framework: {framework}" if framework else "same-content for unknown paths")
        )
    else:
        logger.info("[spa_detector] Not a SPA — treating all endpoints as real pages")

    # ── Step 4: Classify each endpoint ─────────────────────────────
    api_endpoints: list[str] = []

    for endpoint in crawl_result.endpoints:
        url = endpoint.url
        parsed = urlparse(url)
        path = parsed.path

        # Always real: API path prefix
        if _API_PATH_RE.match(path):
            api_endpoints.append(url)
            continue

        # Already known from crawl: JSON content-type
        if any(ct in (endpoint.content_type or "") for ct in _API_CONTENT_TYPES):
            api_endpoints.append(url)
            continue

        if not is_spa:
            # Non-SPA: every crawled endpoint is a distinct real page
            api_endpoints.append(url)
            continue

        # SPA: probe the endpoint to check if it returns something unique
        try:
            resp = await client.get(url)
            ct = resp.headers.get("content-type", "")

            if any(act in ct for act in _API_CONTENT_TYPES):
                # JSON/XML → real API
                api_endpoints.append(url)
            elif "html" in ct:
                if _body_hash(resp.text) != home_hash:
                    # Distinct HTML page, not the app-shell
                    api_endpoints.append(url)
                # else: same as homepage → SPA client route, skip
            else:
                # Unknown content type → include conservatively
                api_endpoints.append(url)
        except Exception:
            # Can't probe → include conservatively
            api_endpoints.append(url)

    crawl_result.api_endpoints = api_endpoints

    logger.info(
        f"[spa_detector] API endpoint classification: "
        f"{len(api_endpoints)} real / {len(crawl_result.endpoints)} total"
        + (f" (SPA routes excluded)" if is_spa else "")
    )
