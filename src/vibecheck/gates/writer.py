# SPDX-License-Identifier: Apache-2.0
"""G0a and G1 gate writers (see the package docstring)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..audit import AnchorCountersigner, AuditWriter
from ..keys import crypto, yamlstrict
from ..keys.canonical import approval_hash, content_hash, invariants_approval_hash, signing_payload
from ..keys.registry import (MAX_CLOCK_SKEW, parse_dt, registry_problems, signatory_problems, signature_ok, test_only_keys,
                             test_only_private_name)
from ..models import validate_record
from ..runs.atomic import write_text_atomic
from ..runs.manifest import config_dir_of, config_path
from .decisions import validate_decisions

RUN_CONTROLLER = {"kind": "system", "id": "run-controller"}
GATE_SERVICE = {"kind": "system", "id": "gate-service"}


def _load(root: Path, record: dict[str, Any], name: str) -> Any:
    # the directory the run was started with (config_refs), not a second, separately given one
    return yamlstrict.load((config_path(root, config_dir_of(record)) / name).read_text(encoding="utf-8"))


def _initiator(record: dict[str, Any]) -> str:
    if not record["initiators"]:
        raise ValueError(f"run {record['run_id']} has no initiator: claim it first (claim_run)")
    return str(record["initiators"][0])


def _local_key(countersigner: AnchorCountersigner) -> dict[str, Ed25519PrivateKey]:
    """The Z3 key when the countersigner holds it in this process (LocalCountersigner), so that a published TEST ONLY key
    is refused before anything is written; a countersigner in another process answers for its own key."""
    key = getattr(countersigner, "key", None)
    return {"z3_key": key} if isinstance(key, Ed25519PrivateKey) else {}


def _decide(writer: AuditWriter, record: dict[str, Any], gate_record: dict[str, Any], *, node: str, at: str,
            countersigner: AnchorCountersigner) -> None:
    rid, gid = record["run_id"], gate_record["gate_record_id"]
    writer.append("gate_decision", ts=at, actor=GATE_SERVICE, node=node, zone="Z1", idempotency_key=f"{rid}:{node}:{gid}",
                  payload={"gate": gate_record["gate"], "gate_record_id": gid, "outcome": gate_record["outcome"],
                           "gate_record_sha256": content_hash(gate_record)})
    record["audit_anchors"].append(writer.anchor(ts=at, node=node, zone="Z1", reason="gate_decision",
                                                 countersigner=countersigner, anchor_id=gid))
    record["gate_records"].append({
        "gate": gate_record["gate"], "gate_record_id": gid, "outcome": gate_record["outcome"], "round": gate_record["round"],
        "subject_hash": gate_record["artifact"]["sha256"], "job_id": None, "opened_at": gate_record["opened_at"],
        "decided_at": gate_record["timestamp"],
    })


def _refuse_test_keys(allow_test_keys: bool, **keys: Ed25519PrivateKey) -> None:
    """A private key handed to a gate must not be one of the published TEST ONLY keys (anyone can sign with those)."""
    for label, key in keys.items():
        name = None if allow_test_keys else test_only_private_name(key)
        if name is not None:
            raise ValueError(f"{label} is the published TEST ONLY key {name!r}: it proves nothing (allow_test_keys is for tests)")


def verify_g0a(root: Path, writer: AuditWriter, record: dict[str, Any], *, gate_record_id: str, opened_at: str, at: str,
               countersigner: AnchorCountersigner, allow_test_keys: bool = False) -> dict[str, Any]:
    """Verify the engagement's signatures, log the G0a decision and return the gate record (VERIFIED or VERIFY_FAILED).

    VERIFIED means what the validator means by it, and no less (2026-12-07 review R1-R3): the key registry is the one the
    toolkit pins and the organisation root signed; every signatory of the engagement signed, with their own key, in their
    role, and nobody else did; the keys were valid when the engagement was issued and, the first time this engagement is
    verified, are still valid now (issued_at is self-declared: vchlib check_backdating); and, unless allow_test_keys,
    the registry trusts none of the published TEST ONLY keys.

    signer_results lists the signatures on the document with the outcome of each at issued_at, as the validator
    recomputes it (E-GATE-G0-VERIFY). Anything else that fails the verification is a `reason`: on the signature it is
    about, or on the first entry when it is about the registry or a signatory who did not sign."""
    _refuse_test_keys(allow_test_keys, **_local_key(countersigner))
    rid = record["run_id"]
    engagement, registry, toolkit = (_load(root, record, name) for name in ("engagement.yaml", "key-registry.yaml", "toolkit.yaml"))
    signatures = [s for s in engagement.get("signatures") or [] if isinstance(s, dict)]
    if not signatures:
        raise ValueError("engagement.yaml carries no signature: there is nothing for G0a to verify")
    payload, signed_at, now = signing_payload(engagement), parse_dt(engagement.get("issued_at")), parse_dt(at)
    subject = content_hash(engagement)
    first_time = not any(g["gate"] == "G0a" and g["outcome"] == "VERIFIED" and g["subject_hash"] == subject
                         for g in record["gate_records"])
    reasons, missing = signatory_problems(registry, payload, signatures, engagement.get("signatories") or [], signed_at)
    oks = [signature_ok(registry, payload, sig, signed_at) for sig in signatures]
    for sig, ok, why in zip(signatures, oks, reasons):
        if ok and first_time and not signature_ok(registry, payload, sig, now):
            why.append("key_not_valid_at_verification")
    general = registry_problems(registry, toolkit) + missing
    if engagement.get("key_registry_ref") != registry.get("registry_id"):
        general.append("engagement_registry_location")
    if signed_at is not None and now is not None and signed_at > now + MAX_CLOCK_SKEW:
        general.append("issued_at_in_future")
    validity = engagement.get("validity") if isinstance(engagement.get("validity"), dict) else {}
    v_nb, v_na = parse_dt(validity.get("not_before")), parse_dt(validity.get("not_after"))
    if now is None or v_nb is None or v_na is None or not (v_nb <= now <= v_na):
        general.append("engagement_outside_validity")
    general += [] if allow_test_keys else [f"test_only_key:{name}" for name in test_only_keys(registry)]
    reasons[0] = general + reasons[0]
    verified = all(oks) and not any(reasons)
    trusted = [] if general else [sig.get("signer") for sig, ok, why in zip(signatures, oks, reasons) if ok and not why]
    results = [{"person_id": sig.get("signer"), "key_fingerprint": sig.get("key_fingerprint"), "ok": ok,
                "reason": "; ".join(why) or None} for sig, ok, why in zip(signatures, oks, reasons)]
    # G0a is verified again at every start and resume (docs/02 section 1.6): each verification of the run has its own
    # number, so its events are new ones, while the same verification run again (a restarted node) repeats its keys.
    nth = 1 + sum(1 for g in record["gate_records"] if g["gate"] == "G0a")
    writer.append("config_loaded", ts=opened_at, actor=RUN_CONTROLLER, node="G0a", zone="Z1",
                  idempotency_key=f"{rid}:G0a:config_loaded:{nth}", payload={"file": "toolkit.yaml"})
    writer.append("key_registry_loaded", ts=opened_at, actor=RUN_CONTROLLER, node="G0a", zone="Z1",
                  idempotency_key=f"{rid}:G0a:key_registry_loaded:{nth}", payload={"version": registry["version"]})
    writer.append("engagement_verified", ts=at, actor=GATE_SERVICE, node="G0a", zone="Z1",
                  idempotency_key=f"{rid}:G0a:engagement_verified:{nth}",
                  payload={"engagement_id": engagement["engagement_id"], "signers": trusted})
    gate_record = {
        "gate_record_id": gate_record_id, "gate": "G0a", "engagement_id": engagement["engagement_id"], "run_id": rid,
        "round": 1, "artifact": {"kind": "engagement", "sha256": subject}, "job_id": None, "g4_gate_record_id": None,
        "initiator": _initiator(record),
        "approvers": [{"person_id": s["person_id"], "role": s["role"], "key_fingerprint": s["key_fingerprint"]}
                      for s in engagement.get("signatories") or []],
        "outcome": "VERIFIED" if verified else "VERIFY_FAILED",
        "decisions": [{"item_id": engagement["engagement_id"], "item_sha256": subject,
                       "decision": "accept" if verified else "reject", "risk_override": None, "note": None,
                       "carried_from": None}],
        "gb": None,
        "verification": {"document_ref": subject, "key_registry_version": registry["version"], "signer_results": results},
        "opened_at": opened_at, "timestamp": at, "signatures": [],
    }
    validate_record("gate-record", gate_record)
    _decide(writer, record, gate_record, node="G0a", at=at, countersigner=countersigner)
    return gate_record


@dataclass(frozen=True)
class Approver:
    """A person who decides a gate, in a role, with their own key (injected until the Lite key store exists)."""

    person_id: str
    role: str
    key: Ed25519PrivateKey


def decide_g1(root: Path, writer: AuditWriter, record: dict[str, Any], *, invariants: str, approvers: list[Approver],
              gate_record_id: str, opened_at: str, at: str, countersigner: AnchorCountersigner,
              decisions_doc: dict[str, Any] | None = None,
              allow_test_keys: bool = False) -> dict[str, Any]:
    """Open G1 on the invariants at `invariants` (a path under `root`), record every item as accepted (or per
    `decisions_doc`, BL-84), have each approver sign the record, log the decision and return the gate record."""
    _refuse_test_keys(allow_test_keys, **_local_key(countersigner), **{f"the key of approver {a.person_id}": a.key for a in approvers})
    if not approvers:
        raise ValueError("decide_g1 needs at least one approver")
    rid = record["run_id"]
    path = (root / invariants).resolve()
    if Path(invariants).is_absolute() or not path.is_relative_to(root.resolve()):
        # the file is rewritten with the signoffs, and the run record pins `invariants` as a path under the root
        raise ValueError(f"{invariants!r} is not a path inside {root}")
    doc = yamlstrict.load(path.read_text(encoding="utf-8"))
    if doc.get("run_id") != rid:
        raise ValueError(f"{invariants} was drafted for run {doc.get('run_id')!r}, not {rid!r}")
    items = doc.get("invariants") or []
    dec_by_id: dict[str, dict[str, Any]] = {}
    outcome = "APPROVED"
    if decisions_doc is not None:
        validate_decisions(decisions_doc, run_id=rid, expected_gate="G1", expected_gate_id=gate_record_id,
                           valid_item_ids=[str(item["requirement_id"]) for item in items])
        for entry in decisions_doc["decisions"]:
            dec_by_id[entry["item_id"]] = entry
            if entry.get("edited_item") is not None:
                for idx, item in enumerate(items):
                    if item["requirement_id"] == entry["item_id"]:
                        items[idx] = dict(entry["edited_item"])
                        break
        statuses = {e["decision"] for e in decisions_doc["decisions"]}
        core_unknown = any(a["question_id"] in (1, 2, 3) and a["answer"] is None for a in decisions_doc.get("answers") or [])
        if "needs_info" in statuses or core_unknown:
            outcome = "NEEDS_INFO"
        elif "reject" in statuses:
            outcome = "REJECTED"
    writer.append("gate_opened", ts=opened_at, actor=GATE_SERVICE, node="G1", zone="Z1",
                  idempotency_key=f"{rid}:G1:gate_opened:{gate_record_id}", payload={"gate": "G1"})
    decision_rows = []
    for item in items:
        iid = item["requirement_id"]
        spec = dec_by_id.get(iid)
        decision_rows.append({
            "item_id": iid,
            "item_sha256": approval_hash(item),
            "decision": spec["decision"] if spec else "accept",
            "risk_override": spec["risk_override"] if spec else None,
            "note": spec["note"] if spec else None,
            "carried_from": spec["carried_from"] if spec else None,
        })
    gate_record: dict[str, Any] = {
        "gate_record_id": gate_record_id, "gate": "G1", "engagement_id": record["engagement_id"], "run_id": rid,
        "round": 1, "artifact": {"kind": "invariants", "sha256": invariants_approval_hash(doc)}, "job_id": None,
        "g4_gate_record_id": None, "initiator": _initiator(record),
        "approvers": [{"person_id": a.person_id, "role": a.role, "key_fingerprint": crypto.fingerprint(crypto.raw_public(a.key))}
                      for a in approvers],
        "outcome": outcome,
        "decisions": decision_rows,
        "gb": None, "verification": None, "opened_at": opened_at, "timestamp": at,
    }
    gate_record["signatures"] = [crypto.sign_document(gate_record, a.person_id, a.key) for a in approvers]
    validate_record("gate-record", gate_record)
    signoff_map = {"accept": "ACCEPTED", "reject": "REJECTED", "needs_info": "NEEDS_INFO"}
    for item, row in zip(items, decision_rows):
        item["signoff"] = {"gate": "G1", "gate_record_id": gate_record_id, "status": signoff_map[row["decision"]]}
    doc["signoff"] = {"gate_record_id": gate_record_id, "status": "ACCEPTED" if outcome == "APPROVED" else outcome}
    # The signed-off file is in place before the decision is anchored: a crash in between leaves a signoff that no
    # anchored decision backs (nothing is approved), never an anchored APPROVED over invariants that carry no signoff.
    write_text_atomic(path, json.dumps(doc, ensure_ascii=False, indent=2) + "\n")
    _decide(writer, record, gate_record, node="G1", at=at, countersigner=countersigner)
    record["config_refs"]["invariants"] = {"path": invariants, "sha256": content_hash(doc)}
    record["invariants_ref"] = content_hash(doc)
    return gate_record
