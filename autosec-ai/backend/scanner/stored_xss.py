"""
Wardyn - Stored (Persistent) XSS Scanner

Unlike reflected XSS (payload echoed in the same response), stored XSS
persists server-side and is served to every user who views the affected page.

Detection approach:
- Injects a unique marker into non-login form fields that likely store data
  (name, bio, comment, message, address, etc.)
- After submission, fetches the form page, any redirect target, and common
  display pages (/profile, /dashboard, /comments, etc.)
- Reports unescaped marker appearances as stored XSS findings
"""

from __future__ import annotations

import uuid
from urllib.parse import urljoin, urlparse

import httpx
from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner


# Pages that commonly render user-submitted stored data
DISPLAY_PATHS = [
    "/",
    "/dashboard",
    "/home",
    "/profile",
    "/account",
    "/account/profile",
    "/user/profile",
    "/settings",
    "/me",
    "/myaccount",
    "/admin",
    "/admin/users",
    "/admin/dashboard",
    "/comments",
    "/messages",
    "/inbox",
    "/feed",
    "/posts",
    "/submissions",
    "/entries",
    "/search",
    "/results",
]

# Field names that indicate data is stored server-side (not just echoed)
_STORAGE_NAMES = {
    "name",
    "fullname",
    "full_name",
    "firstname",
    "first_name",
    "lastname",
    "last_name",
    "username",
    "display_name",
    "displayname",
    "bio",
    "about",
    "description",
    "message",
    "comment",
    "feedback",
    "address",
    "company",
    "organisation",
    "organization",
    "title",
    "subject",
    "notes",
    "note",
    "text",
    "body",
    "content",
    "review",
    "reply",
    "post",
    "entry",
}


class StoredXSSScanner(BaseScanner):
    name = "stored_xss"
    description = "Stored (Persistent) Cross-Site Scripting Scanner"

    def _is_storage_field(self, name: str, field_type: str) -> bool:
        if field_type in ("submit", "button", "file", "hidden", "password"):
            return False
        return any(kw in name.lower().replace("-", "_") for kw in _STORAGE_NAMES)

    def _marker_is_unescaped(self, html: str, marker: str) -> bool:
        """
        Return True if the marker string appears in a context where a script
        tag would execute (i.e., not HTML-entity-escaped).
        """
        tag = f"<script>alert('ASAI_SXSS_{marker}')</script>"
        if tag not in html:
            return False
        # Sanity-check: the surrounding content should NOT be escaped
        idx = html.find(tag)
        snippet = html[max(0, idx - 30) : idx + len(tag) + 30]
        return "&lt;" not in snippet and "&#60;" not in snippet

    async def _check_page(
        self,
        client: httpx.AsyncClient,
        url: str,
        marker: str,
    ) -> bool:
        """Fetch URL and return True if the XSS marker appears unescaped."""
        resp = await self._request(client, "GET", url)
        if resp is None:
            return False
        return self._marker_is_unescaped(resp.text, marker)

    async def _test_form(self, client: httpx.AsyncClient, form) -> None:
        storage_fields = [
            f for f in form.fields if self._is_storage_field(f.name, f.field_type)
        ]
        if not storage_fields:
            return

        marker = uuid.uuid4().hex[:8]
        payload = f"<script>alert('ASAI_SXSS_{marker}')</script>"

        # Build submit data: inject payload into storage fields, fill others
        data: dict[str, str] = {}
        for field in form.fields:
            if field.field_type in ("submit", "button", "file"):
                continue
            if field.field_type == "hidden":
                data[field.name] = field.value or ""
            elif self._is_storage_field(field.name, field.field_type):
                data[field.name] = payload
            elif field.field_type == "email":
                data[field.name] = f"test_{marker}@wardyn-test.invalid"
            elif field.field_type == "password":
                data[field.name] = f"Wardyn_Test_{marker}!"
            else:
                data[field.name] = f"wardyn_test_{marker}"

        resp = await self._request(
            client,
            form.method.upper(),
            form.action,
            data=data,
            allow_redirects=True,
        )

        # Build list of pages to check for stored marker
        parsed = urlparse(form.action)
        base = f"{parsed.scheme}://{parsed.netloc}"

        pages_to_check: list[str] = [form.url, form.action]
        if resp is not None:
            pages_to_check.append(str(resp.url))  # final redirect target

        for path in DISPLAY_PATHS:
            pages_to_check.append(urljoin(base + "/", path.lstrip("/")))

        # Deduplicate while preserving order
        seen: set[str] = set()
        ordered: list[str] = []
        for p in pages_to_check:
            if p not in seen:
                seen.add(p)
                ordered.append(p)

        for page_url in ordered:
            if await self._check_page(client, page_url, marker):
                injected = ", ".join(f"'{f.name}'" for f in storage_fields)
                self._add_finding(
                    Vulnerability(
                        name=f"Stored XSS via {injected}",
                        category="XSS",
                        severity=Severity.HIGH,
                        url=page_url,
                        method=form.method.upper(),
                        parameter=", ".join(f.name for f in storage_fields),
                        payload=payload,
                        evidence=(
                            f"Marker ASAI_SXSS_{marker} found unescaped at "
                            f"{page_url} after injection via {form.action}"
                        ),
                        description=(
                            f"A script payload injected into {injected} via the "
                            f"form at {form.action} was stored and later reflected "
                            f"unescaped at {page_url}. Every user who views that "
                            f"page will execute the attacker's script."
                        ),
                        impact=(
                            "Every visitor to the affected page automatically runs "
                            "the attacker's JavaScript. This enables cookie theft, "
                            "session hijacking, credential harvesting, and page "
                            "defacement — with no interaction required from the victim."
                        ),
                        recommendation=(
                            "1. HTML-encode all stored user input before rendering "
                            "(use context-aware output encoding).\n"
                            "2. Sanitize input server-side: strip HTML tags from "
                            "fields that do not accept markup.\n"
                            "3. Implement a strict Content-Security-Policy header.\n"
                            "4. Use a templating engine with auto-escaping enabled."
                        ),
                        confidence="high",
                        raw_response_snippet=self._snippet(
                            resp.text if resp else "", 300
                        ),
                    )
                )
                return  # one finding per form is enough

    async def scan(self) -> list[Vulnerability]:
        logger.info(f"[{self.name}] Starting stored XSS scan (mode={self.mode})...")
        if not self._mode_allows("inject_payloads"):
            logger.info(
                f"[{self.name}] Safe mode — skipping stored XSS injection tests"
            )
            return self.findings

        # Exclude login forms to avoid creating fake accounts
        candidate_forms = [f for f in self.crawl_result.forms if not f.is_login_form]
        logger.info(f"[{self.name}] Testing {len(candidate_forms)} non-login forms")

        async with self._build_client() as client:
            for form in candidate_forms:
                await self._test_form(client, form)

        logger.info(f"[{self.name}] Complete — {len(self.findings)} findings")
        self._log_scan_summary()
        return self.findings
