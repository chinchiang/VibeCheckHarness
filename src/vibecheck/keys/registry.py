# SPDX-License-Identifier: Apache-2.0
"""Signature checks against the key registry, ported from tools/vchlib (docs/08 section 2.4; issue #111).

signature_ok is vchlib's silent_verify: the rules of checks_signatures.verify_signature without the report. A
signature counts when its key is in the registry, belongs to the signer, is not revoked as compromised nor revoked
before the signature time, the time lies inside the key's validity, the role (when one is needed) is the key's, and
the Ed25519 signature verifies. tests/contract/test_vchlib_parity.py keeps the two equal.
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Iterable
from typing import Any

from . import crypto

_RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$")


def parse_dt(value: Any) -> dt.datetime | None:
    """An RFC 3339 date-time with an explicit offset, else None (vchlib timeutil.parse_dt, which raises instead)."""
    if not isinstance(value, str) or not _RFC3339.match(value):
        return None
    try:
        parsed = dt.datetime.fromisoformat(value.replace("z", "Z").replace("t", "T"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def by_fingerprint(registry: dict[str, Any]) -> dict[Any, dict[str, Any]]:
    entries: Iterable[Any] = registry.get("entries") or []
    return {e.get("fingerprint"): e for e in entries if isinstance(e, dict)}


def signature_ok(registry: dict[str, Any], payload: bytes, sig: dict[str, Any], at: dt.datetime | None,
                 need_role: str | None = None) -> bool:
    e = by_fingerprint(registry).get(sig.get("key_fingerprint"))
    if e is None:
        return False
    ok = True
    if e.get("person_id") != sig.get("signer"):
        ok = False
    revoked = parse_dt(e.get("revoked_at"))
    if e.get("revocation_reason") == "compromised":
        ok = False
    elif revoked is not None and at is not None and at >= revoked:
        ok = False
    nb, na = parse_dt(e.get("not_before")), parse_dt(e.get("not_after"))
    if at is None:
        ok = False
    elif nb and na and not (nb <= at <= na):
        ok = False
    if sig.get("alg") != "ed25519" or not crypto.verify_bytes(e.get("public_key", ""), payload, sig.get("value", "")):
        ok = False
    if need_role and need_role not in e.get("roles", []):
        ok = False
    return ok
