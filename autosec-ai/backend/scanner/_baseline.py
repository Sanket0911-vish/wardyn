"""
Wardyn - Shared Baseline / Behavioral-Diff Helpers

Motivation
----------
Keyword-based vulnerability detection ("response contains 'welcome'") produces
high false-positive rates. Behavioral detection — comparing the suspect
response against a control response — is far more reliable.

This module centralizes the comparison primitives so every scanner uses the
same tested logic instead of reinventing it.

Public surface:

    response_differs_materially(baseline, suspect, *, min_pct=0.15) -> bool
        True when suspect response differs from baseline in a way that
        suggests different server behavior (status flip, large body diff,
        new reflection of payload, etc.). Conservatively returns False
        on ambiguous cases.

    timing_indicates_injection(baseline_ms, suspect_ms, *, threshold_ms=3500) -> bool
        True when suspect is substantially slower than baseline — the
        canonical signal for time-based blind injection.

    looks_like_token(value, *, min_len=16) -> bool
        True when a string has the structural properties of a real secret
        (entropy + length + alphanumeric density). Used to distinguish
        `token=null` from `token=eyJhbGciOiJIUzI1NiIsInR5cCI6...`.

Why this matters: every time a scanner sees "something in the response",
it should ask "is this different from what I'd see against a request the
target had no way to understand?" If not, it's probably not a real finding.
"""

from __future__ import annotations

import math
from typing import Optional

import httpx


# Responses this short are too small to compare meaningfully.
_MIN_BODY_LEN_FOR_DIFF = 20


def response_differs_materially(
    baseline: httpx.Response,
    suspect: httpx.Response,
    *,
    min_pct: float = 0.15,
    success_words: Optional[set[str]] = None,
) -> bool:
    """
    Return True when `suspect` differs from `baseline` in a way that
    suggests the injection actually changed server behavior.

    Rules (ordered, first match wins):

      1. Status flipped to success (2xx/3xx) while baseline was failure (4xx/5xx).
      2. Body length changed by more than `min_pct` AND the larger body now
         contains a known success indicator that the smaller did not.
      3. Content-Type changed in a meaningful way (e.g. text→json).

    Otherwise returns False (conservative default = no finding).
    """
    if success_words is None:
        success_words = {
            "dashboard",
            "welcome",
            "logout",
            "profile",
            "token",
            "access",
            "authenticated",
            "session",
        }

    # Rule 1: Auth/access status flip
    b_ok = baseline.status_code in (200, 201, 202, 204, 301, 302, 303, 307, 308)
    s_ok = suspect.status_code in (200, 201, 202, 204, 301, 302, 303, 307, 308)
    if s_ok and not b_ok:
        return True
    # Reverse: suspect flipped *to* failure while baseline succeeded — also
    # signal (e.g. error-based SQLi crashed the handler).
    if b_ok and not s_ok and 500 <= suspect.status_code < 600:
        return True

    # Rule 2: Body size delta + success-word asymmetry
    b_len = len(baseline.text or "")
    s_len = len(suspect.text or "")
    if b_len >= _MIN_BODY_LEN_FOR_DIFF and s_len >= _MIN_BODY_LEN_FOR_DIFF:
        delta = abs(s_len - b_len) / max(b_len, 1)
        if delta > min_pct:
            b_lower = (baseline.text or "").lower()
            s_lower = (suspect.text or "").lower()
            in_suspect = any(w in s_lower for w in success_words)
            in_baseline = any(w in b_lower for w in success_words)
            if in_suspect and not in_baseline:
                return True

    # Rule 3: Content-Type category change
    b_ct = (baseline.headers.get("content-type") or "").split(";")[0].strip().lower()
    s_ct = (suspect.headers.get("content-type") or "").split(";")[0].strip().lower()
    if b_ct and s_ct and b_ct != s_ct:
        # Only flag if category changed (text vs json vs html vs binary)
        b_cat = _ct_category(b_ct)
        s_cat = _ct_category(s_ct)
        if b_cat != s_cat:
            return True

    return False


def timing_indicates_injection(
    baseline_ms: float,
    suspect_ms: float,
    *,
    threshold_ms: int = 3500,
) -> bool:
    """
    True when the suspect response took substantially longer than baseline,
    suggesting a deliberate SLEEP/WAITFOR payload fired server-side.

    Uses both absolute delay (threshold_ms) and relative delay (3× baseline)
    so fast endpoints aren't flagged by their own variance.
    """
    if suspect_ms <= baseline_ms:
        return False
    absolute_delay = suspect_ms - baseline_ms
    relative_multiplier = suspect_ms / max(baseline_ms, 1.0)
    return absolute_delay >= threshold_ms and relative_multiplier >= 3.0


# Strings the industry conventionally uses as placeholders. A field named
# `token` that holds one of these is NOT a leaked credential.
_BENIGN_TOKEN_VALUES = frozenset(
    {
        "null",
        "none",
        "undefined",
        "n/a",
        "n\\a",
        "nil",
        "true",
        "false",
        "0",
        "1",
        "success",
        "ok",
        "done",
        "error",
        "pending",
        "xxx",
        "xxxxx",
        "***",
        "redacted",
        "changeme",
        "placeholder",
        "example",
        "test",
        "todo",
    }
)


def looks_like_token(value, *, min_len: int = 16) -> bool:
    """
    True when `value` has the structural properties of a real secret:

      - is a non-empty string
      - length >= min_len (defaults to 16)
      - not on the benign-placeholder list
      - >=12 alphanumeric chars (filters spaces/punctuation noise)
      - Shannon entropy >= 3.2 bits/char (filters repeated chars like "aaaaaaaa...")

    The entropy check is what distinguishes real tokens from padded filler.
    A random 32-char hex string is ~4.0 bits/char; "0000000000000000" is 0.0.
    """
    if not isinstance(value, str):
        return False
    val = value.strip()
    if len(val) < min_len:
        return False
    if val.lower() in _BENIGN_TOKEN_VALUES:
        return False
    alnum = sum(1 for c in val if c.isalnum())
    if alnum < 12:
        return False
    return _shannon_entropy(val) >= 3.2


# ── Internal helpers ──────────────────────────────────────────────────


def _ct_category(ct: str) -> str:
    if "json" in ct:
        return "json"
    if "xml" in ct:
        return "xml"
    if "html" in ct:
        return "html"
    if ct.startswith("text/"):
        return "text"
    if ct.startswith("image/") or ct.startswith("audio/") or ct.startswith("video/"):
        return "binary"
    return ct


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())
