# SPDX-License-Identifier: Apache-2.0
"""L2 rule-based PII detector and seed/canary stop-hit filter (docs/08 §1.2, §11.17; #176).

#213: a phone number is a named shape (Taiwan mobile, Taiwan landline, international with "+", or digit groups with
separators), not "any 9 to 15 digits": a millisecond timestamp and the digits of an identity number are not phones, and
`0912-345-678` is one. A Taiwan identity number (one letter, nine digits) is a hit when its check digit is right.
Text is read after NFKC, so full-width digits count."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Sequence
from typing import Any

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_NOT_IN_TOKEN = r"(?<![A-Za-z0-9+])"         # a phone or an identity number does not start inside a longer token
_TOKEN_END = r"(?![A-Za-z0-9])"
_PHONE_RE = re.compile(
    _NOT_IN_TOKEN + r"(?:"
    r"(?:\+?886[\s.-]?9|09)\d{2}[\s.-]?\d{3}[\s.-]?\d{3}"                         # Taiwan mobile: 09xx-xxx-xxx, +886 9xx xxx xxx
    r"|(?:\+?886[\s.-]?|0)\(?[2-8]\d{0,2}\)?[\s.-]?\d{3,4}[\s.-]?\d{4}"            # Taiwan landline: (02) 2345-6789
    r"|\+\d{1,3}(?:[\s.-]?\(?\d{1,4}\)?){2,5}"                                    # international, written with "+"
    r"|(?:\d{1,3}[\s.-])?\(?\d{2,4}\)?[\s.-]\d{3,4}[\s.-]\d{4}"                   # digit groups with separators: 415-555-0100
    r")" + _TOKEN_END
)
_TW_ID_RE = re.compile(_NOT_IN_TOKEN + r"[A-Z][1289]\d{8}" + _TOKEN_END)
_TW_ID_LETTER = {c: n for c, n in zip("ABCDEFGHJKLMNPQRSTUVXYWZIO", range(10, 36), strict=True)}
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


def tw_id_ok(value: str) -> bool:
    """A Taiwan identity (or resident certificate) number with a correct check digit."""
    if not _TW_ID_RE.fullmatch(value):
        return False
    letter = _TW_ID_LETTER[value[0]]
    total = letter // 10 + (letter % 10) * 9
    total += sum(int(d) * w for d, w in zip(value[1:9], range(8, 0, -1), strict=True)) + int(value[9])
    return total % 10 == 0


def detect_pii_hits(text: str) -> list[str]:
    """Return high-confidence PII matches (email, phone, Luhn-valid credit card, Taiwan identity number with a correct
    check digit) without network access."""
    text = unicodedata.normalize("NFKC", text)
    hits: list[str] = []
    for m in _TW_ID_RE.finditer(text):
        if tw_id_ok(m.group(0)):
            hits.append(m.group(0))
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
        if 8 <= len(digits) <= 15 and not _luhn_ok(digits):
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
