# SPDX-License-Identifier: Apache-2.0
"""claim_run: a person claims a run and becomes its initiator (docs/02 section 1.5, D7; issue #111).

The claim is an initiator_claim event at node claim_run, signed with the person's own key, and an anchor follows it:
run.initiators may only list people with an anchored, signed claim, and a Lane B run makes no G1 decision before one
(E-RUN-CLAIM). The keys are injected by the caller until the Lite key store exists.
"""

from __future__ import annotations

from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..audit import AnchorCountersigner, AuditWriter
from ..keys.registry import test_only_private_name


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
    writer.append("initiator_claim", ts=at, actor={"kind": "human", "id": person_id}, node="claim_run", zone="Z1",
                  idempotency_key=f"{rid}:claim_run:claim:{person_id}", payload={"person_id": person_id, "role": role},
                  signer_key=key)
    record["audit_anchors"].append(writer.anchor(ts=at, node="claim_run", zone="Z1", reason="initiator_claim",
                                                 countersigner=countersigner))
    record["initiators"].append(person_id)
