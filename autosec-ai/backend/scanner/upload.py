"""
Wardyn - File Upload Vulnerability Scanner

Tests file upload forms for dangerous file type acceptance.

Detection approach:
- Identifies file upload forms from crawl results
- Attempts uploading files with dangerous extensions
- Checks if the server accepts or rejects them
- Does NOT upload actual malware — uses harmless content
  with dangerous extensions/MIME types
"""

from __future__ import annotations

import httpx
from loguru import logger

from backend.config import Severity
from backend.models import Vulnerability
from backend.scanner.base import BaseScanner

# Test files: harmless content, dangerous extensions
TEST_FILES = [
    {
        "filename": "test.php",
        "content": b"<?php echo 'WARDYN_TEST'; ?>",
        "content_type": "application/x-php",
        "risk": "PHP web shell execution",
    },
    {
        "filename": "test.jsp",
        "content": b'<% out.println("WARDYN_TEST"); %>',
        "content_type": "application/jsp",
        "risk": "JSP code execution",
    },
    {
        "filename": "test.aspx",
        "content": b'<%@ Page Language="C#" %><% Response.Write("WARDYN_TEST"); %>',
        "content_type": "application/aspx",
        "risk": "ASPX code execution",
    },
    {
        "filename": "test.html",
        "content": b"<script>alert('WARDYN_TEST')</script>",
        "content_type": "text/html",
        "risk": "Stored XSS via HTML upload",
    },
    {
        "filename": "test.svg",
        "content": (
            b'<svg xmlns="http://www.w3.org/2000/svg">'
            b'<script>alert("WARDYN_TEST")</script></svg>'
        ),
        "content_type": "image/svg+xml",
        "risk": "Stored XSS via SVG upload",
    },
    {
        "filename": "test.php.jpg",
        "content": b"<?php echo 'WARDYN_TEST'; ?>",
        "content_type": "image/jpeg",
        "risk": "Double extension bypass — PHP execution",
    },
    {
        "filename": "test.pHp",
        "content": b"<?php echo 'WARDYN_TEST'; ?>",
        "content_type": "application/x-php",
        "risk": "Case variation bypass — PHP execution",
    },
    {
        "filename": "test.shtml",
        "content": b'<!--#exec cmd="id" -->',
        "content_type": "text/html",
        "risk": "Server-Side Includes (SSI) injection",
    },
]


class UploadScanner(BaseScanner):
    name = "upload"
    description = "File Upload Vulnerability Scanner"

    async def scan(self) -> list[Vulnerability]:
        logger.info(f"[{self.name}] Starting file upload scan (mode={self.mode})...")
        if not self._mode_allows("file_uploads"):
            logger.info(
                f"[{self.name}] Mode '{self.mode}' — file upload testing "
                "disabled (requires attack mode)"
            )
            return self.findings

        upload_forms = [f for f in self.crawl_result.forms if f.is_file_upload]
        logger.info(f"[{self.name}] Found {len(upload_forms)} upload forms")

        if not upload_forms:
            return self.findings

        async with self._build_client() as client:
            for form in upload_forms:
                # Find the file input field
                file_field = None
                for field in form.fields:
                    if field.field_type == "file":
                        file_field = field.name
                        break

                if not file_field:
                    continue

                for test_file in TEST_FILES:
                    # Build multipart form data
                    other_fields = {}
                    for field in form.fields:
                        if field.field_type not in ("file", "submit", "button"):
                            other_fields[field.name] = field.value or "test"

                    files = {
                        file_field: (
                            test_file["filename"],
                            test_file["content"],
                            test_file["content_type"],
                        )
                    }

                    try:
                        resp = await client.post(
                            form.action,
                            data=other_fields,
                            files=files,
                            timeout=self.config.scan_timeout,
                            follow_redirects=False,
                        )
                    except (httpx.TimeoutException, httpx.RequestError) as exc:
                        logger.debug(
                            f"[{self.name}] Upload failed for "
                            f"{test_file['filename']}: {exc}"
                        )
                        continue

                    # Check if upload was accepted
                    if resp.status_code in (200, 201, 301, 302, 303):
                        body_lower = resp.text.lower()
                        rejection_indicators = [
                            "not allowed",
                            "invalid file",
                            "extension not",
                            "rejected",
                            "forbidden",
                            "file type",
                            "unsupported",
                            "blocked",
                        ]
                        was_rejected = any(
                            ind in body_lower for ind in rejection_indicators
                        )

                        if not was_rejected:
                            # Secondary verification: check if the file
                            # was actually saved (response references it)
                            file_saved = False
                            save_indicators = [
                                test_file["filename"].lower(),
                                "upload",
                                "saved",
                                "stored",
                                "file_path",
                                "url",
                                "href",
                            ]
                            body_lower_check = resp.text.lower()
                            file_saved = any(
                                ind in body_lower_check
                                for ind in save_indicators[:3]
                                if ind in body_lower_check
                            )

                            # Check for file path disclosure
                            path_disclosed = any(
                                pattern in resp.text
                                for pattern in [
                                    "/uploads/",
                                    "/files/",
                                    "/tmp/",
                                    "C:\\",
                                    "/var/",
                                ]
                            )

                            evidence = (
                                f"File '{test_file['filename']}' with "
                                f"Content-Type '{test_file['content_type']}' "
                                f"was accepted (HTTP {resp.status_code})"
                                + (
                                    ". Server response indicates file was saved."
                                    if file_saved
                                    else ""
                                )
                                + (
                                    ". File path disclosed in response."
                                    if path_disclosed
                                    else ""
                                )
                            )

                            self._add_finding(
                                Vulnerability(
                                    name=(
                                        f"Dangerous File Upload Accepted: "
                                        f"{test_file['filename']}"
                                    ),
                                    category="File Upload Vulnerability",
                                    severity=Severity.HIGH,
                                    url=form.action,
                                    method="POST",
                                    parameter=file_field,
                                    payload=test_file["filename"],
                                    evidence=evidence,
                                    description=(
                                        f"The upload form accepted a file with "
                                        f"extension '{test_file['filename'].split('.')[-1]}' "
                                        f"and MIME type '{test_file['content_type']}'. "
                                        f"Risk: {test_file['risk']}. "
                                        + (
                                            "Server response indicates the file was "
                                            "actually saved."
                                            if file_saved
                                            else ""
                                        )
                                        + (
                                            "File path disclosed in response."
                                            if path_disclosed
                                            else ""
                                        )
                                    ),
                                    impact=(
                                        f"If the uploaded file is served by the web "
                                        f"server, it could lead to: {test_file['risk']}. "
                                        f"This can result in remote code execution "
                                        f"or stored XSS attacks."
                                    ),
                                    recommendation=(
                                        "1. Validate file extensions against a strict "
                                        "allowlist (not blocklist).\n"
                                        "2. Validate MIME type AND file content "
                                        "(magic bytes).\n"
                                        "3. Store uploaded files outside the web root.\n"
                                        "4. Rename uploaded files with random names.\n"
                                        "5. Serve uploads from a separate domain.\n"
                                        "6. Set Content-Disposition: attachment header."
                                    ),
                                    confidence="high",
                                    raw_response_snippet=self._snippet(resp.text, 300),
                                )
                            )

        logger.info(f"[{self.name}] Complete — {len(self.findings)} findings")
        self._log_scan_summary()
        return self.findings
