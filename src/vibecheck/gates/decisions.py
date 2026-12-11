# SPDX-License-Identifier: Apache-2.0
"""BL-84: validate gate decision files (`decisions.schema.json`) before `vibecheck gate approve` builds a GateRecord."""

from __future__ import annotations

from collections.abc import Collection
from typing import Any

from ..models import validate_record


def validate_decisions(doc: dict[str, Any], *, run_id: str, expected_gate: str, expected_gate_id: str,
                       valid_item_ids: Collection[str]) -> dict[str, Any]:
    """Check schema and business bindings of a `decisions` file (BL-84; docs/08 section 4.2)."""
    validate_record("decisions", doc)
    if doc["run_id"] != run_id:
        raise ValueError(f"decisions.run_id {doc['run_id']!r} != expected {run_id!r}")
    if doc["gate"] != expected_gate:
        raise ValueError(f"decisions.gate {doc['gate']!r} != expected {expected_gate!r}")
    if doc["gate_id"] != expected_gate_id:
        raise ValueError(f"decisions.gate_id {doc['gate_id']!r} != pending gate {expected_gate_id!r}")

    allowed = set(valid_item_ids)
    seen_items: set[str] = set()
    for entry in doc["decisions"]:
        iid = entry["item_id"]
        if iid not in allowed:
            raise ValueError(f"decisions item_id {iid!r} is not an item of {expected_gate_id}")
        if iid in seen_items:
            raise ValueError(f"duplicate decisions item_id {iid!r}")
        seen_items.add(iid)
        if entry["decision"] in ("reject", "needs_info") and not (isinstance(entry.get("note"), str) and entry["note"].strip()):
            raise ValueError(f"decisions item {iid!r}: note is required for {entry['decision']!r}")
        if expected_gate != "G1" and entry.get("edited_item") is not None:
            raise ValueError(f"decisions item {iid!r}: edited_item is only allowed on G1")

    answers = doc.get("answers") or []
    if expected_gate != "G1" and answers:
        raise ValueError(f"answers are only allowed on G1, got {len(answers)} on {expected_gate}")
    seen_q: set[int] = set()
    for ans in answers:
        qid = ans["question_id"]
        if qid in seen_q:
            raise ValueError(f"duplicate answers question_id {qid}")
        seen_q.add(qid)
    return doc
