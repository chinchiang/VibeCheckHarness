# SPDX-License-Identifier: Apache-2.0
"""L2 rule-based PII detector and seed/canary stop-hit filter (docs/08 §1.2, §11.17; #176)."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Sequence
from typing import Any

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-]?)\d{3,4}[\s.-]?\d{4}(?!\d)")
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_SENSITIVE_SEP_RE = re.compile(r"[\s\-_.,/()（）:：·・、]+")


def _luhn_ok(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def normalize_sensitive(text: str) -> str:
    return _SENSITIVE_SEP_RE.sub("", unicodedata.normalize("NFKC", text).casefold())


def detect_pii_hits(text: str) -> list[str]:
    """Return high-confidence PII matches (email, phone, Luhn-valid credit card) without network access."""
    hits: list[str] = []
    for m in _EMAIL_RE.finditer(text):
        hits.append(m.group(0))
    for m in _CARD_RE.finditer(text):
        raw = m.group(0).strip()
        digits = "".join(ch for ch in raw if ch.isdigit())
        if _luhn_ok(digits):
            hits.append(raw)
    for m in _PHONE_RE.finditer(text):
        raw = m.group(0).strip()
        digits = "".join(ch for ch in raw if ch.isdigit())
        if 9 <= len(digits) <= 15 and not _luhn_ok(digits):
            hits.append(raw)
    return hits


def pii_stop_hits(
    hits: Sequence[str],
    manifest: dict[str, Any] | None = None,
    canaries: Sequence[str] = (),
) -> list[str]:
    """Filter out registered synthetic seed sensitive_fields and canaries (03 §7.3, vchlib.safety.pii_stop_hits)."""
    registered: set[str] = set()
    if isinstance(manifest, dict):
        for sd in (manifest.get("seeds") or {}).values():
            if isinstance(sd, dict):
                for fld in sd.get("sensitive_fields") or ():
                    if isinstance(fld, dict):
                        registered.add(normalize_sensitive(str(fld.get("value", ""))))
    for c in canaries:
        registered.add(normalize_sensitive(str(c)))
    registered.discard("")
    return [h for h in hits if normalize_sensitive(h) not in registered]
