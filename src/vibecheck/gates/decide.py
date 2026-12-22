# SPDX-License-Identifier: Apache-2.0
"""Generic G2/G3/G4/G5 signed GateRecord writer (Phase 3B H-1b)."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from ..audit import AnchorCountersigner, AuditWriter
from ..keys import crypto, yamlstrict
from ..keys.canonical import content_hash
from ..models import validate_record
from .writer import (GATE_SERVICE, Approver, _decide, _initiator, _job_problems, _local_key, _opening_key,
                     _opening_problems, _refuse_test_keys, g5_g4_problems, opening_payload, recorded_opening,
                     refuse_unauthorised_approvers)

_GATE_ARTIFACT_KIND: dict[str, str] = {
    "G2": "disputed_clusters",
    "G3": "threat_model",
    "G4": "test_plan",
    "G5": "s2_job",
}


def decide_gate(
    root: Path,
    writer: AuditWriter,
    record: dict[str, Any],
    *,
    gate: str,
    subject: str,
    approvers: list[Approver],
    gate_record_id: str,
    opened_at: str,
    at: str,
    countersigner: AnchorCountersigner,
    outcome: str = "APPROVED",
    job_id: str | None = None,
    g4_gate_record_id: str | None = None,
    allow_test_keys: bool = False,
) -> dict[str, Any]:
    """Open and Ed25519-sign a G2/G3/G4/G5 GateRecord, pin it in the audit log, and return the record (Phase 3B H-1b)."""
    if gate not in _GATE_ARTIFACT_KIND:
        raise ValueError(f"decide_gate supports {sorted(_GATE_ARTIFACT_KIND)}, got {gate!r} (use decide_g1 for G1)")
    _refuse_test_keys(allow_test_keys, **_local_key(countersigner), **{f"approver {a.person_id}": a.key for a in approvers})
    if not approvers:
        raise ValueError(f"decide_gate({gate}) needs at least one approver")
    if gate == "G5":
        distinct_ids = {a.person_id for a in approvers}
        if len(distinct_ids) < 2:
            raise ValueError("G5 requires at least 2 distinct approvers (dual-approval SoD)")
        if not job_id or not g4_gate_record_id:
            raise ValueError("G5 requires --job-id and --g4-gate-record-id")
    rid = record["run_id"]
    recorded = recorded_opening(writer, rid, gate, gate_record_id)          # open_gate's time, if it opened
    job = job_id if gate == "G5" else None
    opening = (_opening_problems(writer, record, gate, gate_record_id, opened_at, job) if recorded is None
               else _job_problems(writer, rid, gate, gate_record_id, job))
    opened_at = recorded or opened_at
    if gate == "G5":         # the G4 it names (E-G5-G4, #250): refused with the approvers' and the times' problems
        opening = opening + g5_g4_problems(writer, record, g4_gate_record_id=g4_gate_record_id or "", job_id=job_id,
                                           opened_at=opened_at, approvers=approvers)
    refuse_unauthorised_approvers(root, record, gate, approvers, at, opened_at, opening, writer)

    target_path = (root / subject).resolve()
    if Path(subject).is_absolute() or not target_path.is_relative_to(root.resolve()):
        raise ValueError(f"{subject!r} is not a path inside {root}")
    raw_bytes = target_path.read_bytes()
    try:
        parsed_doc = yamlstrict.load(raw_bytes.decode("utf-8"))
        subject_sha = content_hash(parsed_doc)
    except Exception:
        subject_sha = "sha256:" + hashlib.sha256(raw_bytes).hexdigest()

    writer.append("gate_opened", ts=opened_at, actor=GATE_SERVICE, node=gate, zone="Z1",
                  idempotency_key=_opening_key(rid, gate, gate_record_id), payload=opening_payload(gate, job))
    decision_val = "accept" if outcome == "APPROVED" else ("needs_info" if outcome == "NEEDS_INFO" else "reject")
    gate_record: dict[str, Any] = {
        "gate_record_id": gate_record_id,
        "gate": gate,
        "engagement_id": record["engagement_id"],
        "run_id": rid,
        "round": 1,
        "artifact": {"kind": _GATE_ARTIFACT_KIND[gate], "sha256": subject_sha},
        "job_id": job_id if gate == "G5" else None,
        "g4_gate_record_id": g4_gate_record_id if gate == "G5" else None,
        "initiator": _initiator(record),
        "approvers": [
            {"person_id": a.person_id, "role": a.role, "key_fingerprint": crypto.fingerprint(crypto.raw_public(a.key))}
            for a in approvers
        ],
        "outcome": outcome,
        "decisions": [
            {
                "item_id": job_id or Path(subject).name,
                "item_sha256": subject_sha,
                "decision": decision_val,
                "risk_override": None,
                "note": None,
                "carried_from": None,
            }
        ],
        "gb": None,
        "verification": None,
        "opened_at": opened_at,
        "timestamp": at,
    }
    gate_record["signatures"] = [crypto.sign_document(gate_record, a.person_id, a.key) for a in approvers]
    validate_record("gate-record", gate_record)
    _decide(writer, record, gate_record, node=gate, at=at, countersigner=countersigner)
    return gate_record
