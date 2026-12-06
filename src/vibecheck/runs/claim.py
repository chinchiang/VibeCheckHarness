# SPDX-License-Identifier: Apache-2.0
"""claim_run: a person claims a run and becomes its initiator (docs/02 section 1.5, D7; issue #111).

The claim is an initiator_claim event at node claim_run, signed with the person's own key, and an anchor follows it:
run.initiators may only list people with an anchored, signed claim, and a Lane B run makes no G1 decision before one
(E-RUN-CLAIM). The keys are injected by the caller until the Lite key store exists.
"""

from __future__ import annotations

from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..audit import AuditWriter


def claim_run(writer: AuditWriter, record: dict[str, Any], *, person_id: str, role: str, key: Ed25519PrivateKey, at: str,
              anchor_counter: int, z3_key: Ed25519PrivateKey) -> None:
    rid = record["run_id"]
    writer.append("initiator_claim", ts=at, actor={"kind": "human", "id": person_id}, node="claim_run", zone="Z1",
                  idempotency_key=f"{rid}:claim_run:claim:{person_id}", payload={"person_id": person_id, "role": role},
                  signer_key=key)
    record["audit_anchors"].append(writer.anchor(ts=at, node="claim_run", zone="Z1", reason="initiator_claim",
                                                 anchor_counter=anchor_counter, key=z3_key))
    record["initiators"].append(person_id)
