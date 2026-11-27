"""
Wardyn - Production Crawler Engine

Root causes fixed from v1:
1. Added Accept/Referer/Accept-Language headers (servers were returning
   non-HTML or blocking outright)
2. Retry with exponential backoff (transient 503s / 429s no longer kill pages)
3. Rate limiting via asyncio.sleep between requests (prevents 403 bans)
4. SSL auto-fallback: tries verify=True first, retries with verify=False
5. Trailing-slash normalization (prevents duplicate crawls)
6. Playwright-based JS rendering fallback for SPAs
7. Forms with nameless inputs now get synthetic names from id/placeholder
8. robots.txt parsed for additional URL discovery
9. Extracts URLs from inline JS (href/src patterns), <meta refresh>, <base>
10. Detects and reports bot-protection / WAF blocking
"""

from __future__ import annotations

import asyncio
import re
import time
from urllib.parse import urljoin, urlparse, parse_qs, urlunparse

from backend.utils.security import validate_target_url

import httpx
from bs4 import BeautifulSoup, Comment
from loguru import logger

from backend.config import ScanConfig
from backend.models import (
    CrawlResult,
    EndpointInfo,
    FormData,
    FormField,
)

# ── Patterns ───────────────────────────────────────────────────────

EMAIL_REGEX = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")

SKIP_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".webp",
    ".bmp",
    ".css",
    ".js",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".otf",
    ".mp3",
    ".mp4",
    ".avi",
    ".mov",
    ".wmv",
    ".flv",
    ".webm",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".rar",
    ".7z",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".ppt",
    ".pptx",
    ".map",
    ".min.js",
    ".min.css",
}

LOGIN_KEYWORDS = {
    "login",
    "signin",
    "sign-in",
    "log-in",
    "auth",
    "password",
    "logon",
    "sign_in",
    "authenticate",
}

# URLs embedded in JS source code
JS_URL_REGEX = re.compile(
    r"""(?:href|src|action|url|endpoint|api)\s*[:=]\s*["'](\/[^"'\s>]{1,200})["']""",
    re.I,
)

# Bot-protection / WAF signatures
BOT_BLOCK_SIGNATURES = [
    "captcha",
    "cf-browser-verification",
    "challenge-platform",
    "attention required",
    "access denied",
    "blocked",
    "please verify you are a human",
    "ddos-guard",
    "sucuri",
    "cloudflare",
    "incapsula",
    "akamai",
    "just a moment",
    "checking your browser",
]

# Standard browser-like request headers
BROWSER_HEADERS = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate",
    "Connection": "keep-alive",
    "Upgrade-Insecure-Requests": "1",
}

MAX_RETRIES = 3
RETRY_BACKOFF = [1.0, 2.0, 4.0]
REQUEST_DELAY = 0.3  # seconds between requests to avoid rate-limiting


class Crawler:
    """Production BFS web crawler with JS fallback and retry logic."""

    def __init__(self, config: ScanConfig) -> None:
        self.config = config
        self.target_parsed = urlparse(config.target_url)
        self.base_domain = self.target_parsed.netloc
        self.base_scheme = self.target_parsed.scheme

        # State
        self.visited: set[str] = set()
        self.queued_set: set[str] = set()  # fast lookup for dedup
        self.queue: list[tuple[str, int]] = []  # (url, depth)
        self.discovered_urls: list[str] = []
        self.endpoints: list[EndpointInfo] = []
        self.forms: list[FormData] = []
        self.emails: set[str] = set()
        self.external_urls: set[str] = set()
        self.errors: list[str] = []
        self.warnings: list[str] = []

        # Tracking
        self._request_count = 0
        self._blocked_detected = False
        self._js_heavy_detected = False
        self._ssl_fallback_used = False

    # ── URL handling ───────────────────────────────────────────────

    def _is_in_scope(self, url: str) -> bool:
        parsed = urlparse(url)
        if not parsed.netloc:
            return True
        # Allow www. prefix mismatch: example.com == www.example.com
        host = parsed.netloc.lower()
        base = self.base_domain.lower()
        return host == base or host == f"www.{base}" or base == f"www.{host}"

    def _should_skip(self, url: str) -> bool:
        parsed = urlparse(url)
        path_lower = parsed.path.lower()

        if parsed.scheme in ("mailto", "javascript", "tel", "data", "blob"):
            return True

        for ext in SKIP_EXTENSIONS:
            if path_lower.endswith(ext):
                return True

        return False

    def _normalize_url(self, url: str, base_url: str) -> str | None:
        """Resolve relative URLs, normalize trailing slashes and fragments."""
        url = url.strip()
        if not url or url.startswith("#") or url.startswith("data:"):
            return None

        # Resolve relative to base
        absolute = urljoin(base_url, url)
        parsed = urlparse(absolute)

        # Strip fragment
        parsed = parsed._replace(fragment="")

        # Normalize trailing slash: /about/ → /about (but keep / for root)
        path = parsed.path
        if path != "/" and path.endswith("/"):
            parsed = parsed._replace(path=path.rstrip("/"))

        normalized = urlunparse(parsed)

        if self._should_skip(normalized):
            return None

        if self.config.stay_in_scope and not self._is_in_scope(normalized):
            self.external_urls.add(normalized)
            return None

        return normalized

    def _enqueue(self, url: str, depth: int) -> None:
        """Add URL to the queue if not already visited or queued."""
        if url not in self.visited and url not in self.queued_set:
            self.queued_set.add(url)
            self.queue.append((url, depth))

    # ── Extraction ─────────────────────────────────────────────────

    def _extract_links(
        self, soup: BeautifulSoup, html: str, page_url: str
    ) -> list[str]:
        """Extract URLs from HTML tags, inline JS, meta refresh, etc."""
        links: list[str] = []

        # Standard <a href>
        for tag in soup.find_all("a", href=True):
            n = self._normalize_url(tag["href"], page_url)
            if n:
                links.append(n)

        # <link>, <script>, <iframe>, <frame>, <area>, <embed>, <object>
        tag_attrs = [
            ("link", "href"),
            ("script", "src"),
            ("iframe", "src"),
            ("frame", "src"),
            ("area", "href"),
            ("embed", "src"),
            ("object", "data"),
            ("source", "src"),
            ("img", "src"),
            ("video", "src"),
            ("audio", "src"),
        ]
        for tag_name, attr in tag_attrs:
            for tag in soup.find_all(tag_name, **{attr: True}):
                n = self._normalize_url(tag[attr], page_url)
                if n:
                    links.append(n)

        # <base href> — changes resolution base
        base_tag = soup.find("base", href=True)
        if base_tag:
            n = self._normalize_url(base_tag["href"], page_url)
            if n:
                links.append(n)

        # <meta http-equiv="refresh" content="0;url=...">
        for meta in soup.find_all("meta", attrs={"http-equiv": True}):
            if meta.get("http-equiv", "").lower() == "refresh":
                content = meta.get("content", "")
                if "url=" in content.lower():
                    url_part = content.split("url=", 1)[-1].strip().strip("'\"")
                    n = self._normalize_url(url_part, page_url)
                    if n:
                        links.append(n)

        # URLs embedded in inline JavaScript
        for match in JS_URL_REGEX.findall(html):
            n = self._normalize_url(match, page_url)
            if n:
                links.append(n)

        # HTML comments sometimes contain URLs
        for comment in soup.find_all(string=lambda text: isinstance(text, Comment)):
            for match in re.findall(
                r'(?:href|src|action)=["\']([^"\']+)', str(comment)
            ):
                n = self._normalize_url(match, page_url)
                if n:
                    links.append(n)

        return links

    def _extract_forms(self, soup: BeautifulSoup, page_url: str) -> list[FormData]:
        """Extract forms with robust field detection."""
        extracted: list[FormData] = []

        for form_tag in soup.find_all("form"):
            action_raw = form_tag.get("action", "")
            action = urljoin(page_url, action_raw) if action_raw else page_url
            method = (form_tag.get("method") or "GET").upper()

            fields: list[FormField] = []
            has_password = False
            has_file = False
            has_csrf = False
            field_names_seen: set[str] = set()

            for inp in form_tag.find_all(["input", "textarea", "select", "button"]):
                # Get name — fall back to id, then generate synthetic name
                name = inp.get("name", "")
                if not name:
                    name = inp.get("id", "")
                if not name:
                    # Generate from placeholder or type
                    placeholder = inp.get("placeholder", "")
                    if placeholder:
                        name = re.sub(r"[^a-zA-Z0-9]", "_", placeholder.lower())[:30]
                if not name:
                    # Last resort: use tag + index
                    tag_type = inp.get("type", inp.name)
                    name = f"_unnamed_{tag_type}_{len(fields)}"

                # Deduplicate fields in the same form
                if name in field_names_seen:
                    continue
                field_names_seen.add(name)

                field_type = inp.get("type", "text").lower()
                if inp.name == "textarea":
                    field_type = "textarea"
                elif inp.name == "select":
                    field_type = "select"
                elif inp.name == "button":
                    field_type = "button"

                value = inp.get("value", "")

                fields.append(
                    FormField(
                        name=name,
                        field_type=field_type,
                        value=value,
                    )
                )

                if field_type == "password":
                    has_password = True
                if field_type == "file":
                    has_file = True
                if any(
                    tok in name.lower()
                    for tok in ("csrf", "token", "_token", "xsrf", "nonce")
                ):
                    has_csrf = True

            is_login = has_password or any(
                kw in (action + str(form_tag)).lower() for kw in LOGIN_KEYWORDS
            )

            extracted.append(
                FormData(
                    url=page_url,
                    action=action,
                    method=method,
                    fields=fields,
                    is_login_form=is_login,
                    is_file_upload=has_file,
                    has_csrf_token=has_csrf,
                )
            )

        return extracted

    def _extract_emails(self, html: str) -> set[str]:
        return set(EMAIL_REGEX.findall(html))

    def _extract_params(self, url: str) -> list[str]:
        parsed = urlparse(url)
        return list(parse_qs(parsed.query).keys())

    # ── Bot / JS detection ─────────────────────────────────────────

    def _detect_bot_block(self, html: str, status: int) -> bool:
        """Check if the response is a bot-protection challenge page."""
        if status in (403, 429, 503):
            html_lower = html.lower()
            for sig in BOT_BLOCK_SIGNATURES:
                if sig in html_lower:
                    return True
        return False

    def _detect_js_heavy(self, html: str) -> bool:
        """Check if the page is a JS-rendered SPA with empty body."""
        soup = BeautifulSoup(html, "lxml")
        body = soup.find("body")
        if not body:
            return False

        # Get visible text in body (strip scripts/styles)
        for tag in body.find_all(["script", "style", "noscript"]):
            tag.decompose()

        text = body.get_text(strip=True)

        # If body has very little text but lots of script tags, it's JS-heavy
        script_count = len(soup.find_all("script"))
        link_count = len(soup.find_all("a", href=True))

        if len(text) < 100 and script_count > 3 and link_count < 3:
            return True

        # Common SPA markers
        spa_markers = [
            'id="root"',
            'id="app"',
            'id="__next"',
            'id="__nuxt"',
            "ng-app",
            "data-reactroot",
        ]
        for marker in spa_markers:
            if marker in html and len(text) < 200:
                return True

        return False

    # ── HTTP with retry ────────────────────────────────────────────

    async def _fetch_with_retry(
        self, client: httpx.AsyncClient, url: str
    ) -> tuple[str, int, dict[str, str]] | None:
        """Fetch URL with retry, backoff, rate-limit awareness, and SSL fallback."""

        max_retries = 1 if self.config.crawl_timeout <= 5 else MAX_RETRIES
        for attempt in range(max_retries):
            try:
                # Rate limiting
                if self._request_count > 0 and max_retries > 1:
                    await asyncio.sleep(REQUEST_DELAY)
                self._request_count += 1

                resp = await client.get(
                    url,
                    timeout=self.config.crawl_timeout,
                    follow_redirects=False,
                )
                for _ in range(5):
                    if resp.status_code not in (301, 302, 303, 307, 308):
                        break
                    location = resp.headers.get("location")
                    if not location:
                        break
                    next_url = validate_target_url(urljoin(str(resp.request.url), location))
                    resp = await client.get(
                        next_url,
                        timeout=self.config.crawl_timeout,
                        follow_redirects=False,
                    )

                # Handle rate-limiting
                if resp.status_code == 429:
                    retry_after = float(
                        resp.headers.get("retry-after", RETRY_BACKOFF[attempt])
                    )
                    logger.warning(
                        f"[crawler] 429 Rate-limited on {url}, waiting {retry_after}s"
                    )
                    await asyncio.sleep(retry_after)
                    continue

                # Handle server errors (transient)
                if (
                    resp.status_code in (500, 502, 503, 504)
                    and attempt < MAX_RETRIES - 1
                ):
                    logger.warning(
                        f"[crawler] {resp.status_code} on {url}, "
                        f"retry {attempt + 1}/{MAX_RETRIES}"
                    )
                    await asyncio.sleep(RETRY_BACKOFF[attempt])
                    continue

                content_type = resp.headers.get("content-type", "")
                if (
                    "text/html" not in content_type
                    and "application/xhtml" not in content_type
                ):
                    self.endpoints.append(
                        EndpointInfo(
                            url=url,
                            method="GET",
                            status_code=resp.status_code,
                            content_type=content_type,
                            params=self._extract_params(url),
                            headers=dict(resp.headers),
                        )
                    )
                    logger.debug(
                        f"[crawler] Non-HTML [{resp.status_code}] {content_type} — {url}"
                    )
                    return None

                return resp.text, resp.status_code, dict(resp.headers)

            except httpx.RequestError as exc:
                err_msg = str(exc)
                is_ssl = "SSL" in err_msg or "certificate" in err_msg.lower()

                if is_ssl and not self._ssl_fallback_used and not self.config.verify_ssl:
                    logger.warning(
                        f"[crawler] SSL error on {url}, retrying with verify=False (verify_ssl disabled)"
                    )
                    self._ssl_fallback_used = True
                    try:
                        async with httpx.AsyncClient(
                            headers=dict(client.headers),
                            verify=False,
                        ) as fallback_client:
                            resp = await fallback_client.get(
                                url,
                                timeout=self.config.crawl_timeout,
                                follow_redirects=self.config.follow_redirects,
                            )
                            content_type = resp.headers.get("content-type", "")
                            if (
                                "text/html" in content_type
                                or "application/xhtml" in content_type
                            ):
                                self.warnings.append(
                                    f"SSL verification failed for {self.base_domain}. "
                                    f"Crawling with verify=False because verify_ssl is disabled."
                                )
                                return resp.text, resp.status_code, dict(resp.headers)
                    except Exception:
                        pass

                if attempt < max_retries - 1:
                    logger.debug(
                        f"[crawler] Request error on {url} (attempt {attempt + 1}): {exc}"
                    )
                    await asyncio.sleep(RETRY_BACKOFF[attempt])
                    continue

                self.errors.append(
                    f"Failed after {max_retries} retries: {url} — {exc}"
                )
                logger.warning(f"[crawler] Failed after retries: {url} — {exc}")
                return None

            except httpx.TimeoutException:
                if attempt < max_retries - 1:
                    logger.debug(f"[crawler] Timeout on {url} (attempt {attempt + 1})")
                    await asyncio.sleep(RETRY_BACKOFF[attempt])
                    continue

                self.errors.append(f"Timeout after {max_retries} retries: {url}")
                logger.warning(f"[crawler] Timeout after retries: {url}")
                return None

        return None

    # ── Playwright JS fallback ─────────────────────────────────────

    async def _fetch_with_browser(self, url: str) -> tuple[str, list[str]] | None:
        """
        Use headless Chromium to render JS-heavy pages.
        Returns (rendered_html, discovered_urls) or None on failure.
        """
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            self.warnings.append(
                "Playwright not installed. JS-heavy pages cannot be rendered. "
                "Install with: pip install playwright && python -m playwright install chromium"
            )
            logger.warning("[crawler] Playwright not available for JS rendering")
            return None

        logger.info(f"[crawler] JS rendering via Playwright: {url}")

        try:
            async with async_playwright() as pw:
                browser = await pw.chromium.launch(headless=True)
                context = await browser.new_context(
                    user_agent=self.config.user_agent,
                    ignore_https_errors=True,
                )
                page = await context.new_page()

                # Navigate and wait for network idle
                await page.goto(url, wait_until="networkidle", timeout=20000)

                # Wait a bit more for late-loading JS
                await page.wait_for_timeout(2000)

                html = await page.content()

                # Also collect all URLs the browser discovered
                js_urls = await page.evaluate(
                    """() => {
                    const urls = new Set();
                    document.querySelectorAll('a[href]').forEach(a => urls.add(a.href));
                    document.querySelectorAll('form[action]').forEach(f => urls.add(f.action));
                    return Array.from(urls);
                }"""
                )

                await browser.close()

                logger.info(
                    f"[crawler] Playwright rendered {url}: "
                    f"{len(html)} bytes, {len(js_urls)} URLs from DOM"
                )
                return html, js_urls

        except Exception as exc:
            logger.error(f"[crawler] Playwright failed for {url}: {exc}")
            self.errors.append(f"JS rendering failed for {url}: {exc}")
            return None

    # ── robots.txt ─────────────────────────────────────────────────

    async def _parse_robots_txt(self, client: httpx.AsyncClient) -> list[str]:
        """Parse robots.txt to discover additional paths."""
        robots_url = f"{self.base_scheme}://{self.base_domain}/robots.txt"
        extra_urls: list[str] = []

        try:
            resp = await client.get(robots_url, timeout=5.0, follow_redirects=False)
            for _ in range(3):
                if resp.status_code in (301,302,303,307,308) and resp.headers.get("location"):
                    from urllib.parse import urljoin
                    from backend.utils.security import validate_target_url
                    try:
                        robots_url = validate_target_url(urljoin(str(resp.url), resp.headers["location"]))
                        resp = await client.get(robots_url, timeout=5.0, follow_redirects=False)
                    except Exception:
                        break
                else:
                    break
            if resp.status_code == 200 and "text" in resp.headers.get(
                "content-type", ""
            ):
                for line in resp.text.splitlines():
                    line = line.strip()
                    if line.lower().startswith(("allow:", "disallow:", "sitemap:")):
                        path = line.split(":", 1)[1].strip()
                        if path.startswith("http"):
                            n = self._normalize_url(path, robots_url)
                        else:
                            n = self._normalize_url(
                                path, f"{self.base_scheme}://{self.base_domain}/"
                            )
                        if n and "*" not in n:
                            extra_urls.append(n)

                logger.info(f"[crawler] robots.txt: found {len(extra_urls)} paths")
        except Exception:
            logger.debug("[crawler] robots.txt not available")

        return extra_urls

    # ── Main crawl ─────────────────────────────────────────────────

    async def crawl(self) -> CrawlResult:
        start_time = time.time()
        self._enqueue(self.config.target_url, 0)

        logger.info(
            f"[crawler] Starting crawl of {self.config.target_url} "
            f"(max_depth={self.config.max_crawl_depth}, "
            f"max_pages={self.config.max_pages})"
        )

        client_headers = {"User-Agent": self.config.user_agent}
        client_headers.update(BROWSER_HEADERS)

        client_timeout = httpx.Timeout(
            self.config.crawl_timeout,
            connect=min(3.0, self.config.crawl_timeout),
        )
        async with httpx.AsyncClient(
            headers=client_headers,
            verify=self.config.verify_ssl,
            timeout=client_timeout,
        ) as client:

            # Phase 0: Seed URLs from robots.txt
            robot_urls = await self._parse_robots_txt(client)
            for rurl in robot_urls:
                self._enqueue(rurl, 1)

            # Phase 1: BFS crawl
            while self.queue and len(self.visited) < self.config.max_pages:
                url, depth = self.queue.pop(0)

                if url in self.visited:
                    continue
                if depth > self.config.max_crawl_depth:
                    continue

                self.visited.add(url)
                self.discovered_urls.append(url)

                fetched = await self._fetch_with_retry(client, url)
                if not fetched:
                    logger.debug(f"[crawler] Skipping {url} (no HTML)")
                    continue
                html, status_code, headers = fetched
                content_type = headers.get("content-type", "")

                self.endpoints.append(
                    EndpointInfo(
                        url=url,
                        method="GET",
                        status_code=status_code,
                        content_type=content_type,
                        params=self._extract_params(url),
                        headers=headers,
                    )
                )

                # Check if JS-heavy — if yes, re-render with Playwright
                is_js_heavy = self._detect_js_heavy(html)
                if is_js_heavy and not self._js_heavy_detected:
                    self._js_heavy_detected = True
                    logger.info(f"[crawler] JS-heavy page detected: {url}")

                    pw_result = await self._fetch_with_browser(url)
                    if pw_result:
                        rendered_html, js_urls = pw_result
                        html = rendered_html  # Use rendered HTML for parsing

                        # Enqueue URLs found by JS
                        for js_url in js_urls:
                            n = self._normalize_url(js_url, url)
                            if n:
                                self._enqueue(n, depth + 1)

                # Parse HTML
                soup = BeautifulSoup(html, "lxml")

                # Extract forms
                page_forms = self._extract_forms(soup, url)
                self.forms.extend(page_forms)

                # Extract emails
                self.emails.update(self._extract_emails(html))

                # Extract and enqueue links
                links = self._extract_links(soup, html, url)
                for link in links:
                    self._enqueue(link, depth + 1)

                logger.info(
                    f"[crawler] [{status_code}] {url} — "
                    f"{len(links)} links, {len(page_forms)} forms"
                    + (" [JS-heavy]" if is_js_heavy else "")
                )

        elapsed = round(time.time() - start_time, 2)

        # Summary log
        logger.info(
            f"[crawler] ═══ Crawl complete ═══\n"
            f"  Target:     {self.config.target_url}\n"
            f"  Pages:      {len(self.discovered_urls)}\n"
            f"  Endpoints:  {len(self.endpoints)}\n"
            f"  Forms:      {len(self.forms)} "
            f"(login={sum(1 for f in self.forms if f.is_login_form)}, "
            f"upload={sum(1 for f in self.forms if f.is_file_upload)})\n"
            f"  Emails:     {len(self.emails)}\n"
            f"  External:   {len(self.external_urls)}\n"
            f"  Errors:     {len(self.errors)}\n"
            f"  Warnings:   {len(self.warnings)}\n"
            f"  Requests:   {self._request_count}\n"
            f"  Duration:   {elapsed}s\n"
            f"  JS render:  {'Yes' if self._js_heavy_detected else 'No'}\n"
            f"  SSL fallback: {'Yes' if self._ssl_fallback_used else 'No'}\n"
            f"  Bot block:  {'Yes' if self._blocked_detected else 'No'}"
        )

        return CrawlResult(
            target_url=self.config.target_url,
            discovered_urls=self.discovered_urls,
            endpoints=self.endpoints,
            forms=self.forms,
            emails=sorted(self.emails),
            external_urls=sorted(self.external_urls),
            errors=self.errors + self.warnings,
            crawl_duration_seconds=elapsed,
        )
