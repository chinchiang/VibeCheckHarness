# SPDX-License-Identifier: Apache-2.0
"""AuditWriter: append events to a run's audit log and anchor them (issue #109; docs/08 section 2.3).

Each line is the compact JSON of one event. seq counts from 1; prev_hash is sha256(run_id) on the first line and the
sha256 of the previous raw line after that (the validator's E-AUDIT-CHAIN). An audit_anchor carries the Z3 executor's
countersignature over {domain, run_id, seq, prev_hash, event_sha256} (keys.crypto.anchor_payload). The signing key and
the anchor counter come from the caller: the key until the Lite key store exists, the counter because it is Z3 state
numbered across all runs of the engagement (E-AUDIT-ANCHOR-GAP).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..keys import crypto

Z3_ACTOR = {"kind": "system", "id": crypto.ANCHOR_SIGNER}


def _sha256(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _line(event: dict[str, Any]) -> str:
    return json.dumps(event, ensure_ascii=False, separators=(",", ":"))


class AuditWriter:
    def __init__(self, path: Path, *, run_id: str, engagement_id: str, data_class: str) -> None:
        self._path, self._run_id, self._engagement_id, self._data_class = path, run_id, engagement_id, data_class
        lines = [line.rstrip("\r") for line in path.read_text(encoding="utf-8").split("\n") if line.strip()] if path.exists() else []
        self._seq = len(lines)
        self._prev = _sha256(lines[-1]) if lines else _sha256(run_id)

    def append(self, event_type: str, *, ts: str, actor: dict[str, str], node: str, zone: str, idempotency_key: str,
               payload: dict[str, Any], payload_refs: Sequence[str] = (),
               signer_key: Ed25519PrivateKey | None = None) -> dict[str, Any]:
        """Append one event; with `signer_key` the actor signs it (a human's initiator_claim, E-AUDIT-SIG)."""
        event = self._event(event_type, ts, actor, node, zone, idempotency_key, payload, payload_refs)
        if signer_key is not None:
            event["signature"] = crypto.sign_event(event, actor["id"], signer_key)
        self._write(event)
        return event

    def anchor(self, *, ts: str, node: str, zone: str, reason: str, anchor_counter: int, key: Ed25519PrivateKey) -> dict[str, Any]:
        """Write an audit_anchor countersigned with `key`; returns the run record's audit_anchors entry {seq, line_sha256}."""
        event = self._event("audit_anchor", ts, Z3_ACTOR, node, zone, f"{self._run_id}:{node}:audit_anchor:{anchor_counter}",
                            {"reason": reason, "anchor_counter": anchor_counter, "z3_countersignature": None}, ())
        event["payload"]["z3_countersignature"] = crypto.countersign_anchor(event, key)
        line = self._write(event)
        return {"seq": event["seq"], "line_sha256": _sha256(line)}

    def _event(self, event_type: str, ts: str, actor: dict[str, str], node: str, zone: str, idempotency_key: str,
               payload: dict[str, Any], payload_refs: Sequence[str]) -> dict[str, Any]:
        return {"seq": self._seq + 1, "ts": ts, "run_id": self._run_id, "engagement_id": self._engagement_id,
                "event_type": event_type, "actor": actor, "node": node, "zone": zone, "data_class": self._data_class,
                "idempotency_key": idempotency_key, "payload": payload, "payload_refs": list(payload_refs),
                "prev_hash": self._prev, "signature": None}

    def _write(self, event: dict[str, Any]) -> str:
        line = _line(event)
        with self._path.open("a", encoding="utf-8", newline="\n") as log:
            log.write(line + "\n")
        self._seq, self._prev = event["seq"], _sha256(line)
        return line
