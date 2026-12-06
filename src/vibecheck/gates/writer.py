# SPDX-License-Identifier: Apache-2.0
"""G0a and G1 gate writers (see the package docstring)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..audit import AuditWriter
from ..keys import crypto, yamlstrict
from ..keys.canonical import approval_hash, content_hash, signing_payload
from ..keys.registry import parse_dt, signature_ok

CONFIG_DIR = "docs/examples"
RUN_CONTROLLER = {"kind": "system", "id": "run-controller"}
GATE_SERVICE = {"kind": "system", "id": "gate-service"}


def _load(root: Path, name: str) -> Any:
    return yamlstrict.load((root / CONFIG_DIR / name).read_text(encoding="utf-8"))


def _initiator(record: dict[str, Any]) -> str:
    if not record["initiators"]:
        raise ValueError(f"run {record['run_id']} has no initiator: claim it first (claim_run)")
    return str(record["initiators"][0])


def _decide(writer: AuditWriter, record: dict[str, Any], gate_record: dict[str, Any], *, node: str, at: str,
            anchor_counter: int, z3_key: Ed25519PrivateKey) -> None:
    rid, gid = record["run_id"], gate_record["gate_record_id"]
    writer.append("gate_decision", ts=at, actor=GATE_SERVICE, node=node, zone="Z1", idempotency_key=f"{rid}:{node}:{gid}",
                  payload={"gate": gate_record["gate"], "gate_record_id": gid, "outcome": gate_record["outcome"],
                           "gate_record_sha256": content_hash(gate_record)})
    record["audit_anchors"].append(writer.anchor(ts=at, node=node, zone="Z1", reason="gate_decision",
                                                 anchor_counter=anchor_counter, key=z3_key))
    record["gate_records"].append({
        "gate": gate_record["gate"], "gate_record_id": gid, "outcome": gate_record["outcome"], "round": gate_record["round"],
        "subject_hash": gate_record["artifact"]["sha256"], "job_id": None, "opened_at": gate_record["opened_at"],
        "decided_at": gate_record["timestamp"],
    })


def verify_g0a(root: Path, writer: AuditWriter, record: dict[str, Any], *, gate_record_id: str, opened_at: str, at: str,
               anchor_counter: int, z3_key: Ed25519PrivateKey) -> dict[str, Any]:
    """Verify the engagement's signatures, log the G0a decision and return the gate record (VERIFIED or VERIFY_FAILED)."""
    rid = record["run_id"]
    engagement, registry = _load(root, "engagement.yaml"), _load(root, "key-registry.yaml")
    signed_at = parse_dt(engagement.get("issued_at"))
    results = [{"person_id": s.get("signer"), "key_fingerprint": s.get("key_fingerprint"),
                "ok": signature_ok(registry, signing_payload(engagement), s, signed_at), "reason": None}
               for s in engagement.get("signatures") or []]
    verified = bool(results) and all(r["ok"] for r in results)
    subject = content_hash(engagement)
    writer.append("config_loaded", ts=opened_at, actor=RUN_CONTROLLER, node="G0a", zone="Z1",
                  idempotency_key=f"{rid}:G0a:config_loaded:1", payload={"file": "toolkit.yaml"})
    writer.append("key_registry_loaded", ts=opened_at, actor=RUN_CONTROLLER, node="G0a", zone="Z1",
                  idempotency_key=f"{rid}:G0a:key_registry_loaded:1", payload={"version": registry["version"]})
    writer.append("engagement_verified", ts=at, actor=GATE_SERVICE, node="G0a", zone="Z1",
                  idempotency_key=f"{rid}:G0a:engagement_verified:1",
                  payload={"engagement_id": engagement["engagement_id"], "signers": [r["person_id"] for r in results if r["ok"]]})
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
    _decide(writer, record, gate_record, node="G0a", at=at, anchor_counter=anchor_counter, z3_key=z3_key)
    return gate_record


@dataclass(frozen=True)
class Approver:
    """A person who decides a gate, in a role, with their own key (injected until the Lite key store exists)."""

    person_id: str
    role: str
    key: Ed25519PrivateKey


def decide_g1(root: Path, writer: AuditWriter, record: dict[str, Any], *, invariants: str, approvers: list[Approver],
              gate_record_id: str, opened_at: str, at: str, anchor_counter: int, z3_key: Ed25519PrivateKey) -> dict[str, Any]:
    """Open G1 on the invariants at `invariants` (a path under `root`), record every item as accepted, have each approver
    sign the record, log the decision and return the APPROVED gate record.

    The signoff of each item and of the invariants names the record (E-TRACE-INVARIANT). The reference implementation's
    approval view strips only the top-level signoff (canonical.strip is shallow), so the items' signoffs are written
    before the artifact hash is taken and the top-level one after; invariants.yaml's header says both are stripped (a
    spec mismatch noted in the CHANGELOG; the validator decides). The file is rewritten as JSON (a YAML subset), and
    the run's config_refs.invariants and invariants_ref pin its final content."""
    rid = record["run_id"]
    path = root / invariants
    doc = yamlstrict.load(path.read_text(encoding="utf-8"))
    if doc.get("run_id") != rid:
        raise ValueError(f"{invariants} was drafted for run {doc.get('run_id')!r}, not {rid!r}")
    for item in doc.get("invariants") or []:
        item["signoff"] = {"gate": "G1", "gate_record_id": gate_record_id, "status": "ACCEPTED"}
    writer.append("gate_opened", ts=opened_at, actor=GATE_SERVICE, node="G1", zone="Z1",
                  idempotency_key=f"{rid}:G1:gate_opened:{gate_record_id}", payload={"gate": "G1"})
    gate_record: dict[str, Any] = {
        "gate_record_id": gate_record_id, "gate": "G1", "engagement_id": record["engagement_id"], "run_id": rid,
        "round": 1, "artifact": {"kind": "invariants", "sha256": approval_hash(doc)}, "job_id": None,
        "g4_gate_record_id": None, "initiator": _initiator(record),
        "approvers": [{"person_id": a.person_id, "role": a.role, "key_fingerprint": crypto.fingerprint(crypto.raw_public(a.key))}
                      for a in approvers],
        "outcome": "APPROVED",
        "decisions": [{"item_id": item["requirement_id"], "item_sha256": approval_hash(item), "decision": "accept",
                       "risk_override": None, "note": None, "carried_from": None} for item in doc.get("invariants") or []],
        "gb": None, "verification": None, "opened_at": opened_at, "timestamp": at,
    }
    gate_record["signatures"] = [crypto.sign_document(gate_record, a.person_id, a.key) for a in approvers]
    _decide(writer, record, gate_record, node="G1", at=at, anchor_counter=anchor_counter, z3_key=z3_key)
    doc["signoff"] = {"gate_record_id": gate_record_id, "status": "ACCEPTED"}
    path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    record["config_refs"]["invariants"] = {"path": invariants, "sha256": content_hash(doc)}
    record["invariants_ref"] = content_hash(doc)
    return gate_record
