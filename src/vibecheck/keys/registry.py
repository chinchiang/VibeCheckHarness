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
from .canonical import signing_payload

_RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$")
MAX_CLOCK_SKEW = dt.timedelta(minutes=5)
REQUIRED_AUTOMATION = frozenset({"run-controller", "scheduler", "ci-bot"})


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


def registry_problems(registry: dict[str, Any], toolkit: dict[str, Any]) -> list[str]:
    """Why the key registry itself cannot be trusted (vchlib checks_integrity.g_key_registry: E-KR-ROOT-PIN,
    E-KR-ROOT-SIG, E-KR-ROLLBACK, E-KR-LOCATION). A registry nobody verified makes every signature check against it
    worthless: replacing the file would let any key sign."""
    problems: list[str] = []
    root_pk = registry.get("org_root_public_key", "")
    try:
        root_fp: str | None = crypto.fingerprint(crypto.unb64(root_pk))
    except Exception:  # noqa: BLE001 - a public key that does not decode has no fingerprint
        root_fp = None
    pinned = (toolkit.get("org_root_key") or {}).get("fingerprint")
    if root_fp is None or root_fp != pinned:
        problems.append("registry_root_pin")
    sigs = registry.get("signatures") or []
    one = len(sigs) == 1 and sigs[0].get("signer") == "org_root" and sigs[0].get("key_fingerprint") == pinned
    payload = signing_payload(registry)
    if not one or not all(crypto.verify_bytes(root_pk, payload, s.get("value", "")) for s in sigs):
        problems.append("registry_root_signature")
    settings = toolkit.get("key_registry") or {}
    version = registry.get("version")
    if type(version) is not int or version < settings.get("min_version", 0):
        problems.append("registry_rollback")
    if registry.get("registry_id") != settings.get("location"):
        problems.append("registry_location")
    entries = [e for e in (registry.get("entries") or []) if isinstance(e, dict)]
    fps = [e.get("fingerprint") for e in entries]
    if len(fps) != len(set(fps)):
        problems.append("registry_duplicate_fingerprint")
    accounts = toolkit.get("automation_accounts", [])
    automation = {a for a in (accounts if isinstance(accounts, list) else []) if isinstance(a, str)} | REQUIRED_AUTOMATION
    services = {e.get("person_id") for e in entries
                if isinstance(e.get("person_id"), str) and isinstance(e.get("roles"), list) and "z3_executor" in e.get("roles", [])}
    issued = parse_dt(registry.get("issued_at"))
    for e in entries:
        try:
            real_fp: str | None = crypto.fingerprint(crypto.unb64(e.get("public_key", "")))
        except Exception:  # noqa: BLE001 - a public key that does not decode has no fingerprint
            real_fp = None
        if real_fp != e.get("fingerprint"):
            problems.append("registry_entry_fingerprint")
        if e.get("alg") != "ed25519":
            problems.append("registry_entry_alg")
        if (e.get("revoked_at") is None) != (e.get("revocation_reason") is None):
            problems.append("registry_entry_revocation")
        nb, na = parse_dt(e.get("not_before")), parse_dt(e.get("not_after"))
        if nb is not None and na is not None and not (nb < na):
            problems.append("registry_entry_validity")
        rv = parse_dt(e.get("revoked_at"))
        if rv is not None and issued is not None and rv > issued:
            problems.append("registry_entry_revocation")
        if e.get("person_id") in automation:
            problems.append("registry_automation_key")
        if e.get("person_id") in services and (e.get("roles") != ["z3_executor"] or e.get("person_id") != crypto.ANCHOR_SIGNER):
            problems.append("registry_service_role")
    return problems


def test_only_keys(registry: dict[str, Any]) -> list[str]:
    """Names of the published TEST ONLY keys the registry trusts, the root first (vchlib E-KR-TEST-ONLY). Their private
    keys are in the repository, so anyone can sign with them."""
    encoded = [registry.get("org_root_public_key")] + [e.get("public_key") for e in registry.get("entries") or [] if isinstance(e, dict)]
    names = [crypto.test_only_key_name(pk) for pk in encoded if isinstance(pk, str)]
    return [name for name in names if name is not None]


def test_only_private_name(key: Any) -> str | None:
    """The name of the published TEST ONLY key this private key is, else None."""
    return crypto.test_only_key_name(crypto.b64(crypto.raw_public(key)))


def signatory_problems(registry: dict[str, Any], payload: bytes, signatures: list[dict[str, Any]], signatories: list[dict[str, Any]],
                       at: dt.datetime | None) -> tuple[list[list[str]], list[str]]:
    """(problems of each signature, in order; signatories who have not signed): vchlib checks_signatures.check_signed_doc.
    A signature counts only when it is the one a named signatory owes, by that person's key, in the signatory's role
    (E-SIG-EXTRA, E-SIG-MISSING, the role of verify_signature)."""
    wanted = {(s.get("person_id"), s.get("key_fingerprint")): s for s in signatories if isinstance(s, dict)}
    per_signature: list[list[str]] = []
    for sig in signatures:
        who = (sig.get("signer"), sig.get("key_fingerprint"))
        if who not in wanted:
            per_signature.append(["unexpected_signer"])
        elif signature_ok(registry, payload, sig, at) and not signature_ok(registry, payload, sig, at, wanted[who].get("role")):
            per_signature.append(["role_mismatch"])
        else:
            per_signature.append([])
    have = {(sig.get("signer"), sig.get("key_fingerprint")) for sig in signatures}
    missing = [f"missing_signatory:{s.get('person_id')}" for who, s in wanted.items() if who not in have]
    return per_signature, missing
