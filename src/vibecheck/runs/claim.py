# SPDX-License-Identifier: Apache-2.0
"""claim_run: a person claims a run and becomes its initiator (docs/02 section 1.5, D7; issue #111).

The claim is an initiator_claim event at node claim_run, signed with the person's own key, written together with the
anchor that follows it, or not at all (#264):
run.initiators may only list people with an anchored, signed claim, and a Lane B run makes no G1 decision before one
(E-RUN-CLAIM). The keys are injected by the caller until the Lite key store exists.
"""

from __future__ import annotations

from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..audit import AnchorCountersigner, AuditWriter, PendingEvent
from ..keys.registry import test_only_private_name
from .manifest import note_anchor


def _refuse_test_keys(allow_test_keys: bool, countersigner: AnchorCountersigner, key: Ed25519PrivateKey, person_id: str) -> None:
    if allow_test_keys:
        return
    z3_key = getattr(countersigner, "key", None)
    checks: list[tuple[str, Any]] = [(f"the key of claimant {person_id}", key)]
    if isinstance(z3_key, Ed25519PrivateKey):
        checks.append(("z3_key", z3_key))
    for label, priv in checks:
        name = test_only_private_name(priv)
        if name is not None:
            raise ValueError(f"{label} is the published TEST ONLY key {name!r}: it proves nothing (allow_test_keys is for tests)")


def claim_run(writer: AuditWriter, record: dict[str, Any], *, person_id: str, role: str, key: Ed25519PrivateKey, at: str,
              countersigner: AnchorCountersigner, allow_test_keys: bool = False) -> None:
    _refuse_test_keys(allow_test_keys, countersigner, key, person_id)
    rid = record["run_id"]
    claim = PendingEvent("initiator_claim", at, {"kind": "human", "id": person_id}, "claim_run", "Z1",
                         f"{rid}:claim_run:claim:{person_id}", {"person_id": person_id, "role": role}, signer_key=key)
    # the anchor is this person's: with one key for every claim of the run, the second claim found "its" anchor in the
    # log and was not written, and the record named an initiator the log did not have (#357)
    note_anchor(record, writer.anchor_after([claim], ts=at, node="claim_run", zone="Z1", reason="initiator_claim",
                                            countersigner=countersigner, anchor_id=f"initiator_claim:{person_id}"))
    if person_id not in record["initiators"]:
        record["initiators"].append(person_id)
