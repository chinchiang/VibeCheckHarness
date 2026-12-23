# SPDX-License-Identifier: Apache-2.0
"""Generic G2/G3/G4/G5 signed GateRecord writer (Phase 3B H-1b)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml

from ..audit import AnchorCountersigner, AuditWriter
from ..keys import crypto, jsonstrict, yamlstrict
from ..keys.canonical import approval_hash, content_hash, set_digest
from ..models import validate_record
from ..runs.atomic import write_text_atomic
from .decisions import validate_decisions
from .writer import (GATE_SERVICE, Approver, _decide, _initiator, _job_problems, _local_key, _opening_key,
                     _opening_problems, _refuse_test_keys, g4_threat_problems, g5_g4_problems, g5_job_problems, note_g4_decision,
                     note_g5_decision, opening_payload, recorded_opening, refuse_unauthorised_approvers)

_GATE_ARTIFACT_KIND: dict[str, str] = {
    "G2": "disputed_clusters",
    "G3": "threat_model",
    "G4": "test_plan",
    "G5": "s2_job",
}
# G3 and G4 decide item by item (#295): the threats and testcases the validator looks up by these ids (E-TRACE,
# E-RUN-G3, E-RUN-G4, E-G5-G4); a decision on the subject file's name matched none of them
_GATE_ITEMS: dict[str, tuple[str, str]] = {"G3": ("threat", "threat_id"), "G4": ("testcase", "testcase_id")}
_DECISION = {"APPROVED": "accept", "REJECTED": "reject", "NEEDS_INFO": "needs_info"}
# a threat's review after the G3 that decided it (#298; checks_gates E-TRACE-THREAT-REVIEW, docs/02 over_cap: rejected)
_REVIEW = {"accept": "ACCEPTED", "reject": "REJECTED", "over_cap": "REJECTED"}


def _inside(root: Path, rel: str, what: str) -> Path:
    path = (root / rel).resolve()
    if Path(rel).is_absolute() or not path.is_relative_to(root.resolve()):
        raise ValueError(f"{what} {rel!r} is not a path inside {root}")
    return path


def gate_items(root: Path, gate: str, items: Sequence[str]) -> list[tuple[str, str, dict[str, Any]]]:
    """(item id, approval hash, document) of each threat (G3) or testcase (G4) file in `items`, paths under `root`, each
    a valid document of its schema; none twice. The approval hash is the item as shown at the gate (derive.item_hash)."""
    kind, key = _GATE_ITEMS[gate]
    if not items:
        raise ValueError(f"{gate} decides its {kind}s one by one: name at least one {kind} file (--item)")
    out: list[tuple[str, str, dict[str, Any]]] = []
    for rel in items:
        text = _inside(root, rel, f"{kind} file").read_text(encoding="utf-8")
        doc = jsonstrict.loads(text) if rel.endswith(".json") else yamlstrict.load(text)
        validate_record(kind, doc)
        if any(doc[key] == seen for seen, _, _ in out):
            raise ValueError(f"{kind} {doc[key]} is named twice")
        out.append((str(doc[key]), approval_hash(doc), doc))
    return out


def note_g3_reviews(root: Path, items: Sequence[str], decided_items: list[tuple[str, str, dict[str, Any]]],
                    gate_record: dict[str, Any]) -> None:
    """Each threat file a G3 decided, its review set by the decision (#298): accept ACCEPTED, reject and over_cap
    REJECTED, anything else NEEDS_INFO, by the record that reviewed it (a carried decision's carried_from record, as
    checks_gates E-TRACE-THREAT-REVIEW wants). Written once the G3 record is anchored, so a G3 refused changes no threat
    file; review is outside the approval hash (APPROVAL_EXCLUDED), so the G3's item hashes and artifact hold. The file
    keeps its format (JSON or YAML)."""
    rows = {x["item_id"]: x for x in gate_record["decisions"]}
    for rel, (iid, _, doc) in zip(items, decided_items, strict=True):
        row = rows[iid]
        owner = (row.get("carried_from") or {}).get("gate_record_id") or gate_record["gate_record_id"]
        threat = {**doc, "review": {"status": _REVIEW.get(row["decision"], "NEEDS_INFO"), "gate_record_id": owner}}
        validate_record("threat", threat)
        if rel.endswith(".json"):
            text = json.dumps(threat, ensure_ascii=False, indent=2) + "\n"
        else:
            text = yaml.safe_dump(threat, allow_unicode=True, sort_keys=False)
        write_text_atomic(_inside(root, rel, "threat file"), text)


def item_decisions(gate: str, gate_record_id: str, run_id: str, items: list[tuple[str, str]], outcome: str,
                   decisions_doc: dict[str, Any] | None) -> tuple[str, list[dict[str, Any]]]:
    """The outcome and the decisions[] of a G3 / G4 record. Without a decisions file every item takes the outcome's
    decision (APPROVED: accept, REJECTED: reject); with one, each item its own (an item it leaves out is accepted, as
    decide_g1 does), and the outcome follows them as the validator derives it (checks_gates, E-GATE-OUTCOME): only accept
    APPROVED, only reject REJECTED, anything else (needs_info among them) PARTIALLY_APPROVED."""
    spec: dict[str, dict[str, Any]] = {}
    if decisions_doc is not None:
        validate_decisions(decisions_doc, run_id=run_id, expected_gate=gate, expected_gate_id=gate_record_id,
                           valid_item_ids=[i for i, _ in items])
        spec = {e["item_id"]: e for e in decisions_doc["decisions"]}
    elif outcome not in ("APPROVED", "REJECTED"):
        raise ValueError(f"{gate} {outcome} is decided item by item: give the decisions file (--decisions), whose "
                         "decisions make the outcome (E-GATE-OUTCOME)")
    rows = [{"item_id": iid, "item_sha256": sha,
             "decision": spec[iid]["decision"] if iid in spec else ("accept" if spec else _DECISION[outcome]),
             "risk_override": (spec.get(iid) or {}).get("risk_override"), "note": (spec.get(iid) or {}).get("note"),
             "carried_from": None} for iid, sha in items]
    if decisions_doc is None:
        return outcome, rows
    made = {r["decision"] for r in rows}
    derived = "APPROVED" if made == {"accept"} else "REJECTED" if made == {"reject"} else "PARTIALLY_APPROVED"
    if outcome not in ("APPROVED", derived):          # APPROVED is the default: the file decides
        raise ValueError(f"the decisions file makes {gate_record_id} {derived}, not {outcome}")
    return derived, rows


def decide_gate(
    root: Path,
    writer: AuditWriter,
    record: dict[str, Any],
    *,
    gate: str,
    subject: str | None = None,
    approvers: list[Approver],
    gate_record_id: str,
    opened_at: str,
    at: str,
    countersigner: AnchorCountersigner,
    outcome: str = "APPROVED",
    job_id: str | None = None,
    g4_gate_record_id: str | None = None,
    items: Sequence[str] = (),
    decisions_doc: dict[str, Any] | None = None,
    allow_test_keys: bool = False,
) -> dict[str, Any]:
    """Open and Ed25519-sign a G2/G3/G4/G5 GateRecord, pin it in the audit log, and return the record (Phase 3B H-1b).

    G3 and G4 decide the threat / testcase files `items` one by one (#295), as `decisions_doc` says or all with the
    outcome; a G4 then updates the run record's testcase_ids and approved_testcase_ids. A G5 decides one S2 job the run
    record holds AWAITING_G5 (runs.jobs.plan_job), and the job then carries its G5 (E-G5-JOB, checks_runs.s2_not_run)."""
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
    if (items or decisions_doc is not None) and gate not in _GATE_ITEMS:
        raise ValueError(f"{gate} decides no items one by one: items and a decisions file are for G3 and G4")
    if (subject is None) != (gate != "G2"):
        raise ValueError(f"{gate} {'takes no' if gate != 'G2' else 'needs a'} subject: G3 / G4 approve their items, "
                         "G5 its job; G2 the subject file")
    rid = record["run_id"]
    decided_items = gate_items(root, gate, items) if gate in _GATE_ITEMS else []
    recorded = recorded_opening(writer, rid, gate, gate_record_id)          # open_gate's time, if it opened
    job = job_id if gate == "G5" else None
    opening = (_opening_problems(writer, record, gate, gate_record_id, opened_at, job) if recorded is None
               else _job_problems(writer, rid, gate, gate_record_id, job))
    opened_at = recorded or opened_at
    if gate == "G4":         # each testcase's threat accepted in this run's G3 (E-RUN-G3): refused before anything is written
        opening = opening + g4_threat_problems(writer, record, {iid: doc["threat_id"] for iid, _, doc in decided_items})
    if gate == "G5":         # the G4 it names (E-G5-G4, #250): refused with the approvers' and the times' problems
        opening = opening + g5_job_problems(record, job_id, gate_record_id) + g5_g4_problems(
            writer, record, g4_gate_record_id=g4_gate_record_id or "", job_id=job_id, opened_at=opened_at,
            approvers=approvers)
    refuse_unauthorised_approvers(root, record, gate, approvers, at, opened_at, opening, writer)

    # what is approved, as the validator derives it (derive.gate_artifact, item_hash), worked out before anything is
    # written: G3 / G4 the set digest of their items, G5 its job and the testcase G4 approved for it (#295)
    if gate in _GATE_ITEMS:
        outcome, rows = item_decisions(gate, gate_record_id, rid, [(i, sha) for i, sha, _ in decided_items], outcome,
                                       decisions_doc)
        subject_sha = set_digest([{"id": r["item_id"], "sha256": r["item_sha256"]} for r in rows])
    elif gate == "G5":
        tcid = record["jobs"][job_id]["testcase_id"]
        tc_sha = (record.get("artifact_hashes") or {})[tcid]       # g5_g4_problems: a testcase a G4 of the run decided
        subject_sha = content_hash({"job_id": job_id, "testcase_sha256": tc_sha})
        rows = [{"item_id": tcid, "item_sha256": tc_sha, "decision": _DECISION.get(outcome, "reject"),
                 "risk_override": None, "note": None, "carried_from": None}]
    else:
        raw_bytes = _inside(root, subject or "", "subject").read_bytes()
        try:
            subject_sha = content_hash(yamlstrict.load(raw_bytes.decode("utf-8")))
        except Exception:
            subject_sha = "sha256:" + hashlib.sha256(raw_bytes).hexdigest()
        rows = [{"item_id": Path(subject or "").name, "item_sha256": subject_sha, "decision": _DECISION.get(outcome, "reject"),
                 "risk_override": None, "note": None, "carried_from": None}]

    writer.append("gate_opened", ts=opened_at, actor=GATE_SERVICE, node=gate, zone="Z1",
                  idempotency_key=_opening_key(rid, gate, gate_record_id), payload=opening_payload(gate, job))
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
        "decisions": rows,
        "gb": None,
        "verification": None,
        "opened_at": opened_at,
        "timestamp": at,
    }
    gate_record["signatures"] = [crypto.sign_document(gate_record, a.person_id, a.key) for a in approvers]
    validate_record("gate-record", gate_record)
    _decide(writer, record, gate_record, node=gate, at=at, countersigner=countersigner)
    if gate == "G3":
        record["threat_model_ref"] = subject_sha                   # the run's latest G3 artifact (expectations)
        note_g3_reviews(root, items, decided_items, gate_record)
    elif gate == "G4":
        note_g4_decision(writer, record, gate_record)
    elif gate == "G5":
        note_g5_decision(record, gate_record)
    return gate_record
