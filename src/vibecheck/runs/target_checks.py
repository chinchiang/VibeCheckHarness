# SPDX-License-Identifier: Apache-2.0
"""The two checks a B4 job needs on its target before it runs, recorded in the run (#302; docs/02 B0, docs/03 sections
5.5 and 7.6): the ownership of the ROE's targets (`ownership_check`, run.ownership_results) and the restore drill of the
ROE's database (`restore_drill`, run.restore_drill_ref).

What touches the target is behind two interfaces, OwnershipVerifier and DrillDriver. There is no real implementation
yet: it needs the Scope Proxy gate (BL-32) and the exclusive restore scope (BL-28) first, and is #304. The commands
refuse without one (configured_verifier, configured_drill_driver).

A step: everything that can refuse it is checked before the target is touched; the results are signed with the Z3 key
and written to `out`; the event and its anchor are written together (AuditWriter.anchor_after); then the run record is
filled in. A step that stopped half way is run again with the same `out`: the signed results in it are used, at the time
they were made, and the target is not touched a second time.

Not here (B4_preflight, #303): skipping the jobs of a target that failed, STOPPED when every target failed, the kill
switch, the drill's 7 days.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .. import timeutil
from ..audit import AnchorCountersigner, AuditWriter, PendingEvent
from ..keys import crypto, jsonstrict
from ..keys.canonical import jcs, sha256_ref
from ..keys.registry import parse_dt, test_only_private_name
from ..roe_rules import cname_platform_problem
from ..snapshot.service import SnapshotService
from .atomic import write_text_atomic
from .jobs import PLANNABLE_STATES
from .manifest import note_anchor

OWNERSHIP_DOMAIN = "vibecheck/ownership_result/v1"
DRILL_DOMAIN = "vibecheck/restore_drill/v1"
Z3_EXECUTOR = {"kind": "system", "id": "z3-executor"}
SNAPSHOT_SERVICE = {"kind": "system", "id": "snapshot-service"}
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


@dataclass(frozen=True)
class OwnershipObservation:
    """What a verifier saw of one target. `cname_chain`: the CNAME names its host resolved through, in order."""

    ok: bool
    cname_chain: tuple[str, ...] = ()
    detail: str = ""


class OwnershipVerifier(Protocol):
    """Checks a ROE target with the method the ROE declares for it (target["ownership_proof"]), through the Scope
    Proxy. An exception is a failed check; its message is kept, so it must not carry a credential."""

    def verify(self, target: dict[str, Any]) -> OwnershipObservation: ...


class DrillDriver(Protocol):
    """The restore drill's four steps on the ROE's database. An exception is a failed step; its message is kept, so it
    must not carry a credential."""

    def snapshot(self) -> str: ...
    def mutate(self) -> None: ...
    def restore(self, snapshot_ref: str) -> None: ...
    def checksum(self) -> str: ...


def configured_verifier() -> OwnershipVerifier | None:
    """The verifier `run ownership-check` uses: none until #304."""
    return None


def configured_drill_driver() -> DrillDriver | None:
    """The driver `run restore-drill` uses: none until #304."""
    return None


def _payload(result: dict[str, Any]) -> bytes:
    return jcs({k: v for k, v in result.items() if k != "signature"})


def _signed(result: dict[str, Any], key: Ed25519PrivateKey) -> dict[str, Any]:
    signature = {"signer": crypto.ANCHOR_SIGNER, "key_fingerprint": crypto.fingerprint(crypto.raw_public(key)),
                 "alg": crypto.ALG, "value": crypto.sign_bytes(key, _payload(result))}
    return {**result, "signature": signature}


def _is_signed(result: Any, key: Ed25519PrivateKey) -> bool:
    signature = result.get("signature") if isinstance(result, dict) else None
    return isinstance(signature, dict) and signature.get("alg") == crypto.ALG and crypto.verify_bytes(
        crypto.b64(crypto.raw_public(key)), _payload(result), str(signature.get("value")))


def result_ref(result: dict[str, Any]) -> str:
    """The hash that names a signed result (signed_result_ref, restore_drill_ref), its signature included."""
    return sha256_ref(jcs(result))


def _stored(out: Path, key: Ed25519PrivateKey, expected: dict[str, Any]) -> list[dict[str, Any]] | None:
    """The signed results an earlier try of this step left in `out`, or None. Anything else in it is refused."""
    if not out.exists():
        return None
    try:
        doc = jsonstrict.loads(out.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as error:
        raise ValueError(f"{out}: cannot read it: {error}") from error
    results = doc.get("results") if isinstance(doc, dict) else None
    if not isinstance(results, list) or not results or not all(_is_signed(r, key) for r in results):
        raise ValueError(f"{out} exists and does not hold results signed with this Z3 key: it is not used, and not "
                         "written over")
    for result in results:
        other = {k: result.get(k) for k, v in expected.items() if result.get(k) != v}
        if other:
            raise ValueError(f"{out} holds the results of another step ({other}, not {expected}): name another --out")
    return results


def _since_resume(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    last = max((i for i, e in enumerate(events) if e.get("event_type") == "run_resume"), default=-1)
    return events[last + 1:]


def _roe_in_force(root: Path, record: dict[str, Any], events: list[dict[str, Any]]) -> dict[str, Any]:
    """The ROE the run's target may be touched under now, or ValueError."""
    from ..gates.writer import verified_roe          # gates import runs: imported where it is used

    rid = record["run_id"]
    if record.get("status") not in PLANNABLE_STATES:
        raise ValueError(f"run {rid} is {record.get('status')}: its target is touched while it is RUNNING or WAITING_GATE")
    roe = verified_roe(root, record)
    if roe is None:
        raise ValueError(f"run {rid} has no ROE its last G0b verified (roe_ref): verify it before the target is touched")
    since = _since_resume(events)
    if len(since) != len(events) and not any(
            e.get("event_type") == "gate_decision" and (e.get("payload") or {}).get("gate") == "G0b"
            and (e.get("payload") or {}).get("outcome") == "VERIFIED" for e in since):
        raise ValueError(f"run {rid} was resumed and its G0b was not verified again since (E-RUN-RESUME)")
    return roe


def _refuse_time(roe: dict[str, Any], at: str) -> None:
    validity, when = roe.get("validity") or {}, parse_dt(at)
    if when is None:
        raise ValueError(f"not an RFC 3339 time with an offset: {at!r}")
    not_before, not_after = parse_dt(validity.get("not_before")), parse_dt(validity.get("not_after"))
    if not_before is None or not_after is None or not not_before <= when <= not_after \
            or not timeutil.in_any_window(when, validity.get("windows") or []):
        raise ValueError(f"{at} is outside the ROE validity ({validity.get('not_before')} .. {validity.get('not_after')}) "
                         "or its time windows: the target is not touched (E-RUN-WINDOW)")


def _refuse_unwritable(writer: AuditWriter, events: list[dict[str, Any]], at: str, countersigner: AnchorCountersigner) -> None:
    """What the audit log would refuse afterwards, found before the target is touched."""
    last, when = parse_dt(events[-1].get("ts")) if events else None, parse_dt(at)
    if last is not None and when is not None and when < last:
        raise ValueError(f"{at} is before the log's last line ({events[-1].get('ts')}): the check could not be recorded (E-AUDIT-TS)")
    flight = writer.in_flight(countersigner)
    if flight is not None:
        raise ValueError(f"another step's anchor request is in flight ({flight.get('key')}): finish that step first")


def _refuse_test_key(key: Ed25519PrivateKey, allow_test_keys: bool) -> None:
    name = None if allow_test_keys else test_only_private_name(key)
    if name is not None:
        raise ValueError(f"z3_key is the published TEST ONLY key {name!r}: it proves nothing (allow_test_keys is for tests)")


def _event_of(events: list[dict[str, Any]], event_type: str, step_id: str) -> dict[str, Any] | None:
    """The event an earlier try of this step wrote, whichever node it was at: its key ends with the step's own id."""
    return next((e for e in events if e.get("event_type") == event_type
                 and str(e.get("idempotency_key", "")).split(":", 2)[-1] == f"{event_type}:{step_id}"), None)


def _step(writer: AuditWriter, events: list[dict[str, Any]], roe: dict[str, Any], *, event_type: str, step_id: str, out: Path,
          key: Ed25519PrivateKey, expected: dict[str, Any], at: str, countersigner: AnchorCountersigner,
          touch: Callable[[], list[dict[str, Any]]]) -> tuple[list[dict[str, Any]], str]:
    """The step's signed results and the time they were made: those in `out`, or those of `touch`, written there."""
    results = _stored(out, key, expected)
    if results is None:
        if _event_of(events, event_type, step_id) is not None:
            raise ValueError(f"{event_type} {step_id} is in the log already and {out} does not hold its results: name another id")
        _refuse_time(roe, at)
        _refuse_unwritable(writer, events, at, countersigner)
        results = [_signed({**expected, "checked_at": at, **seen}, key) for seen in touch()]
        write_text_atomic(out, json.dumps({"results": results}, ensure_ascii=False, indent=2) + "\n")
    made_at = str(results[0]["checked_at"])
    _refuse_time(roe, made_at)
    return results, made_at


def _refuse_id(what: str, value: str) -> None:
    if not _ID.fullmatch(value):
        raise ValueError(f"{what} {value!r}: letters, digits, '.', '_' and '-' only")


def check_ownership(root: Path, writer: AuditWriter, record: dict[str, Any], *, verifier: OwnershipVerifier, batch_id: str,
                    out: Path, at: str, z3_key: Ed25519PrivateKey, countersigner: AnchorCountersigner,
                    target_ids: Sequence[str] = (), allow_test_keys: bool = False) -> list[dict[str, Any]]:
    """Check the ownership of `target_ids` (default: every ROE target) as batch `batch_id`; returns the batch's
    run.ownership_results. A target that fails is recorded with ok false. ValueError when the step is refused."""
    _refuse_test_key(z3_key, allow_test_keys)
    _refuse_id("batch id", batch_id)
    events, rid = writer.events(), record["run_id"]
    roe = _roe_in_force(root, record, events)
    targets = {t["id"]: t for t in roe["targets"]}
    chosen = list(dict.fromkeys(target_ids)) or list(targets)
    unknown = [t for t in chosen if t not in targets]
    if unknown:
        raise ValueError(f"not a target of the ROE: {unknown} (E-RUN-OWNERSHIP)")

    def touch() -> list[dict[str, Any]]:
        return [_observed(roe, targets[tid], verifier) for tid in chosen]

    results, made_at = _step(
        writer, events, roe, event_type="ownership_check", step_id=batch_id, out=out, key=z3_key, at=at,
        expected={"domain": OWNERSHIP_DOMAIN, "run_id": rid, "roe_sha256": record["roe_ref"], "batch_id": batch_id},
        countersigner=countersigner, touch=touch)
    if [r["target_id"] for r in results] != chosen:
        raise ValueError(f"{out} holds batch {batch_id} of {[r['target_id'] for r in results]}, not of {chosen}: name another "
                         "batch and another --out")
    earlier = _event_of(events, "ownership_check", batch_id)
    # B0 checks the targets once the ROE is verified, at the start of the B phase and after a resume; a later batch is B4's
    node = earlier["node"] if earlier is not None else \
        "B4" if any(e.get("event_type") == "ownership_check" for e in _since_resume(events)) else "B0"
    refs = [result_ref(r) for r in results]
    event = PendingEvent(
        "ownership_check", made_at, Z3_EXECUTOR, node, "Z3", f"{rid}:{node}:ownership_check:{batch_id}",
        {"batch_id": batch_id, "results": [{k: r[k] for k in ("target_id", "method", "ok")} for r in results],
         "ok": all(r["ok"] for r in results)}, payload_refs=tuple(refs))
    note_anchor(record, writer.anchor_after([event], ts=made_at, node=node, zone="Z1", reason="ownership_check",
                                            anchor_id=f"ownership_check-{batch_id}", countersigner=countersigner))
    rows = [{**{k: r[k] for k in ("target_id", "method", "ok", "checked_at", "batch_id")}, "signed_result_ref": ref,
             "cname_chain": r["cname_chain"]} for r, ref in zip(results, refs, strict=True)]
    record["ownership_results"].extend(row for row in rows if row not in record["ownership_results"])
    return rows


def _observed(roe: dict[str, Any], target: dict[str, Any], verifier: OwnershipVerifier) -> dict[str, Any]:
    """One target's result: the method is the ROE's, and a host that resolves into a shared platform the ROE does not
    declare is not ok, whatever the verifier found (E-ROE-PLATFORM, docs/08 section 11.9)."""
    try:
        seen = verifier.verify(target)
    except Exception as error:  # noqa: BLE001 -- a check that could not be made is a failed check of this target
        seen = OwnershipObservation(False, (), f"{type(error).__name__}: {error}")
    ok, detail = seen.ok is True, seen.detail
    problem = cname_platform_problem(roe, target, seen.cname_chain) if ok else None
    if problem is not None:
        ok, detail = False, problem
    return {"target_id": target["id"], "method": target["ownership_proof"]["method"], "ok": ok,
            "cname_chain": list(seen.cname_chain), "detail": detail}


def _owned_now(events: list[dict[str, Any]], target_id: str) -> bool:
    """The last ownership_check of the target since the run was last resumed found it ok."""
    found = [r.get("ok") for e in _since_resume(events) if e.get("event_type") == "ownership_check"
             for r in (e.get("payload") or {}).get("results") or [] if r.get("target_id") == target_id]
    return bool(found) and found[-1] is True


def run_restore_drill(root: Path, writer: AuditWriter, record: dict[str, Any], *, driver: DrillDriver, drill_id: str,
                      out: Path, at: str, z3_key: Ed25519PrivateKey, countersigner: AnchorCountersigner,
                      allow_test_keys: bool = False) -> dict[str, Any]:
    """Run the restore drill `drill_id` on the ROE's database (db_access.target_id); returns the signed result. A drill
    that fails is recorded with ok false. ValueError when the step is refused."""
    _refuse_test_key(z3_key, allow_test_keys)
    _refuse_id("drill id", drill_id)
    events, rid = writer.events(), record["run_id"]
    roe = _roe_in_force(root, record, events)
    target_id = (roe.get("db_access") or {}).get("target_id")
    if not target_id:
        raise ValueError("the ROE has no db_access: there is no database to restore, and no S2 job runs under it")

    def touch() -> list[dict[str, Any]]:
        if not _owned_now(events, target_id):
            raise ValueError(f"{target_id} has no ok ownership check in run {rid} (since its last resume): check it before "
                             "anything is changed in it")
        drill = SnapshotService().restore_drill(target_id, snapshot_fn=driver.snapshot, mutate_fn=driver.mutate,
                                                restore_fn=driver.restore, checksum_fn=driver.checksum, at=at)
        return [{"ok": drill.ok, "detail": drill.detail}]

    results, made_at = _step(
        writer, events, roe, event_type="restore_drill", step_id=drill_id, out=out, key=z3_key, at=at,
        expected={"domain": DRILL_DOMAIN, "run_id": rid, "roe_sha256": record["roe_ref"], "drill_id": drill_id,
                  "target_id": target_id}, countersigner=countersigner, touch=touch)
    result, ref = results[0], result_ref(results[0])
    event = PendingEvent("restore_drill", made_at, SNAPSHOT_SERVICE, "B4", "Z3", f"{rid}:B4:restore_drill:{drill_id}",
                         {"target_id": target_id, "ok": result["ok"]}, payload_refs=(ref,))
    note_anchor(record, writer.anchor_after([event], ts=made_at, node="B4", zone="Z1", reason="restore_drill",
                                            anchor_id=f"restore_drill-{drill_id}", countersigner=countersigner))
    record["restore_drill_ref"] = ref
    return result
