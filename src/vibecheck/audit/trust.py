# SPDX-License-Identifier: Apache-2.0
"""The audit log verified before it is trusted: before a gate is taken from it (#262) and before Z3 is asked to
countersign a run_end over it (#277, #281).

Who can write the state directory can write a line and an anchor with no valid countersignature (N-15 / LG-05). The
key registry is trusted as G0a trusts it (its root pin and signature, version and location against the toolkit; no
TEST ONLY key unless allowed): a registry nobody verified would let any key countersign. The log is read once, and
what is used is what was verified: its bytes (`verified_bytes`) or the hash it ends with (`tail_of`), which
AuditWriter.anchor_after checks again under its lock (`verified_tail`), so that a line put in after the check is not
sent to Z3.

A key revoked as compromised makes every signature it gave invalid (03 section 6.1, step 5), so the log of a run it
signed in does not verify again. Such a run ends ABORTED (06 section 1.9, item 1; #278): when that is what its run_end
says, and every line the log fails on is one a compromised key signed before it was revoked, Z3 countersigns the end
(`compromised_ends_aborted`). The validator still reports the log (E-SIG-COMPROMISED): nothing is taken from it.
The Z3 executor's own key revoked as compromised is not taken so: Z3 would countersign that end with it.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..errors import IntegrityError
from ..keys import jsonstrict
from ..keys.registry import registry_problems, test_only_keys
from .countersign import sha256_text
from .verify import verify_audit_log


def untrusted_registry(run_id: str, registry: dict[str, Any], toolkit: dict[str, Any], *, allow_test_keys: bool) -> None:
    """IntegrityError when the key registry is not trusted as G0a trusts it (#262): its root pin and signature, version
    and location against the toolkit, and no TEST ONLY key unless allowed."""
    untrusted = registry_problems(registry, toolkit) + (
        [] if allow_test_keys else [f"test_only_key:{name}" for name in test_only_keys(registry)])
    if untrusted:
        raise IntegrityError(f"run {run_id}: the key registry cannot be trusted ({', '.join(untrusted)}), and nothing "
                             "is taken from the audit log or sent to Z3")


Z3_ROLE = "z3_executor"


def _z3_compromised(registry: dict[str, Any]) -> list[str]:
    """The fingerprints of the Z3 executor's keys revoked as compromised."""
    return [str(entry.get("fingerprint")) for entry in registry.get("entries") or []
            if isinstance(entry, dict) and entry.get("revocation_reason") == "compromised"
            and Z3_ROLE in (entry.get("roles") or [])]


def compromised_as_revoked(registry: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """A copy of the key registry in which a key revoked as compromised is revoked as any other key is: the signatures
    it gave before its `revoked_at` count, those after it do not. With the fingerprints of those keys. The registry
    itself, and its org_root signature, are not changed: it was trusted as it is (untrusted_registry).

    The Z3 executor's own key is not one of them: Z3 would countersign the run_end with it, after it was revoked (no
    other key can go on with Z3's state). Its anchors stay invalid, and the run is not ended over them."""
    relaxed = copy.deepcopy(registry)
    fingerprints: list[str] = []
    for entry in relaxed.get("entries") or []:
        if (isinstance(entry, dict) and entry.get("revocation_reason") == "compromised" and entry.get("revoked_at")
                and Z3_ROLE not in (entry.get("roles") or [])):
            entry["revocation_reason"] = "retired"
            fingerprints.append(str(entry.get("fingerprint")))
    return relaxed, fingerprints


def verified_bytes(path: Path, *, run_id: str, engagement_id: str, registry: dict[str, Any], toolkit: dict[str, Any],
                   allow_test_keys: bool, compromised_ends_aborted: bool = False) -> bytes:
    """The bytes of the run's audit log, read once and verified: its hash chain, schema, anchor counters, and the
    signatures and Z3 countersignatures against the key registry, every line of this run and engagement.

    `compromised_ends_aborted` (the run_end of an ABORTED run, #278): a log that verifies once the keys revoked as
    compromised are taken as revoked at their `revoked_at` (compromised_as_revoked) is the log's bytes too. A log that
    does not verify either way is IntegrityError, with what the strict check found."""
    untrusted_registry(run_id, registry, toolkit, allow_test_keys=allow_test_keys)
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        raise IntegrityError(f"run {run_id}: the audit log cannot be read: {exc}") from exc
    run_record = {"run_id": run_id, "engagement_id": engagement_id}
    result = verify_audit_log(Path(path), registry=registry, data=data, run_record=run_record)
    if result.ok:
        return data
    relaxed, compromised = compromised_as_revoked(registry)
    only_compromised = bool(compromised) and verify_audit_log(Path(path), registry=relaxed, data=data,
                                                              run_record=run_record).ok
    if only_compromised and compromised_ends_aborted:
        return data
    z3_keys = _z3_compromised(registry)
    hint = (f" (every line it fails on was signed by a key revoked as compromised, {', '.join(compromised)}: the run "
            "is ended ABORTED by `run abort` with the countersigner and --toolkit, 06 section 1.9, #278)"
            if only_compromised else
            f" (the Z3 executor's key {', '.join(z3_keys)} is revoked as compromised: Z3 countersigns no end with it, "
            "and every anchor it gave is invalid; the run is not ended: it is run again as a new run, 06 section 1.9, "
            "item 3, #285)"
            if z3_keys else "")
    raise IntegrityError(f"run {run_id}: the audit log does not verify, and nothing is taken from it or "
                         "sent to Z3: " + "; ".join(result.problems[:3]) + hint)


def tail_of(run_id: str, data: bytes) -> str:
    """The hash the next line of a log of these bytes chains to, as the audit writer computes it (AuditWriter._tail)."""
    text = data.decode("utf-8")
    return sha256_text(text[:-1].split("\n")[-1].rstrip("\r")) if text else sha256_text(run_id)


def verified_tail(path: Path, *, run_id: str, engagement_id: str, registry: dict[str, Any], toolkit: dict[str, Any],
                  allow_test_keys: bool, compromised_ends_aborted: bool = False) -> str:
    """Verify the log (verified_bytes), and return the hash it ends with: give it to anchor_after as `verified_tail`."""
    return tail_of(run_id, verified_bytes(path, run_id=run_id, engagement_id=engagement_id, registry=registry,
                                          toolkit=toolkit, allow_test_keys=allow_test_keys,
                                          compromised_ends_aborted=compromised_ends_aborted))


@dataclass(frozen=True)
class VerifiedLog:
    """A run's audit log, read once and verified. `own`: the seqs of the lines that have an anchor of their own."""

    events: list[dict[str, Any]]
    tail: str
    own: frozenset[int]


def has_own_anchor(events: list[dict[str, Any]], i: int) -> bool:
    """Whether the anchor of line i's own step is the line after it (AuditWriter.anchor_after writes the two together).

    A line that nobody signed (`actor.kind: system`) and that some later anchor covers proves nothing: who can write the
    state directory puts it in, and the next step of the run has Z3 countersign it with its own lines. The reason and the
    idempotency key of an anchor are what Z3 countersigned, and they name the step it was made for."""
    if i + 1 >= len(events) or events[i + 1].get("event_type") != "audit_anchor":
        return False
    event, anchor = events[i], events[i + 1]
    kind, base = str(event["event_type"]), f"{event['run_id']}:{event['node']}:"
    step = str(event.get("idempotency_key")).removeprefix(base)
    if kind == "run_status_changed":                # the one change that lets a run go on is written with its run_resume
        kind, step = "run_resume", step.replace("run_status_changed:", "run_resume:", 1)
    elif kind != "gate_decision":                   # a gate's anchor is named after the gate record alone
        step = step.replace(f"{kind}:", f"{kind}-", 1)
    return bool(anchor["payload"].get("reason") == kind and anchor.get("idempotency_key") == f"{base}audit_anchor:{step}")


def verified_log(path: Path, *, run_id: str, engagement_id: str, registry: dict[str, Any], toolkit: dict[str, Any],
                 allow_test_keys: bool) -> VerifiedLog:
    """Verify the log (verified_bytes), and return its events, the hash it ends with (for anchor_after) and which lines
    have an anchor of their own (has_own_anchor)."""
    data = verified_bytes(path, run_id=run_id, engagement_id=engagement_id, registry=registry, toolkit=toolkit,
                          allow_test_keys=allow_test_keys)
    events = [dict(jsonstrict.loads(line)) for line in data.decode("utf-8").split("\n") if line.strip()]
    return VerifiedLog(events, tail_of(run_id, data),
                       frozenset(int(e["seq"]) for i, e in enumerate(events) if has_own_anchor(events, i)))
