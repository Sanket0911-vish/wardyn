"""
Wardyn - Report generation options.

These options are additive: every field has a safe default so existing callers
of ``ReportGenerator(report)`` and the original download endpoints keep working
exactly as before.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from enum import Enum
from pathlib import Path

from pydantic import BaseModel, Field, field_validator, model_validator


class ReportType(str, Enum):
    EXECUTIVE = "executive"
    FULL = "full"
    REMEDIATION = "remediation"
    COMPLETE = "complete"


class ReviewStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    EDITED = "edited"
    REJECTED = "rejected"


class ReportOptions(BaseModel):
    """User-selectable options for a single report generation run."""

    report_type: ReportType = ReportType.FULL
    title: str = Field("", max_length=300)
    client_name: str = Field("", max_length=200)
    application_name: str = Field("", max_length=200)
    assessment_period: str = Field("", max_length=200)
    version: str = Field("1.0", max_length=20)
    prepared_by: str = Field("", max_length=200)
    reviewed_by: str = Field("", max_length=200)
    approved_by: str = Field("", max_length=200)
    include_evidence: bool = True
    include_retest: bool = True
    include_ai_analysis: bool = True
    ai_review_status: ReviewStatus = ReviewStatus.PENDING
    finding_ids: list[str] = Field(default_factory=list, max_length=500)
    template: str = Field("enterprise", max_length=40)
    # Inline image only. Remote URLs are never fetched by the PDF renderer.
    logo_data_url: str = Field("", max_length=2_000_000)

    @field_validator("version")
    @classmethod
    def _validate_version(cls, v: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,20}", v or ""):
            raise ValueError(
                "version may only contain letters, digits, '.', '_' and '-'"
            )
        return v

    @field_validator("template")
    @classmethod
    def _validate_template(cls, v: str) -> str:
        if v not in {"enterprise", "classic"}:
            raise ValueError("template must be 'enterprise' or 'classic'")
        return v

    @field_validator("finding_ids")
    @classmethod
    def _validate_finding_ids(cls, v: list[str]) -> list[str]:
        cleaned = [str(x)[:64] for x in v if str(x).strip()]
        return list(dict.fromkeys(cleaned))

    @field_validator("logo_data_url")
    @classmethod
    def _validate_logo(cls, v: str) -> str:
        if not v:
            return ""
        match = re.fullmatch(
            r"data:(image/(?:png|jpeg|jpg));base64,([A-Za-z0-9+/=\s]+)", v.strip()
        )
        if not match:
            raise ValueError("logo must be a base64 data URL of a PNG or JPEG image")
        try:
            payload = base64.b64decode(match.group(2), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("logo image data is not valid base64") from exc
        if not payload or len(payload) > 2_000_000:
            raise ValueError("logo image must be non-empty and under 2 MB")
        return match.group(1) + ";base64," + re.sub(r"\s+", "", match.group(2))

    @model_validator(mode="after")
    def _validate_title(self) -> "ReportOptions":
        if not self.title.strip():
            self.title = "WEB APPLICATION VULNERABILITY ASSESSMENT AND PENETRATION TESTING REPORT"
        return self

    def options_fingerprint(self) -> str:
        """Stable short fingerprint used to make generated files immutable."""
        payload = self.model_dump(mode="json", exclude={"logo_data_url"})
        raw = repr(sorted(payload.items())).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()[:12]


def decode_logo(options: ReportOptions, dest_dir: Path) -> Path | None:
    """Write a validated inline logo to disk. Returns None when absent."""
    if not options.logo_data_url:
        return None
    mime, b64 = options.logo_data_url.split(";base64,", 1)
    suffix = ".jpg" if "jpeg" in mime or "jpg" in mime else ".png"
    dest_dir.mkdir(parents=True, exist_ok=True)
    path = (
        dest_dir
        / f"client_logo_{hashlib.sha256(b64.encode()).hexdigest()[:16]}{suffix}"
    )
    if not path.exists():
        path.write_bytes(base64.b64decode(b64, validate=True))
    return path
