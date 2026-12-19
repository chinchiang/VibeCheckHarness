# SPDX-License-Identifier: Apache-2.0
"""resume_suspended_run: a person lets a SUSPENDED run go on (docs/03 section 5.6; docs/02 sections 1.4 and 1.6; #238).

Leaving SUSPENDED takes a run_resume event signed by the run's run_owner or one of its initiators, received before the
engagement's validity ends, and anchored (the validator's E-RUN-RESUME and E-AUDIT-ACTOR). The run_resume, the status
change to RUNNING and the anchor over both are written together or not at all. The run then stands where it stood, and
the next thing it does is verify G0a again; a run with a B stage verifies G0b again after that (gates.verify_g0b).

This is the resume of a run driven command by command (run init, run claim, gate verify, gate approve). `run resume`
is the M1 graph's, on its own state directory. A STOPPED run is resumed by the ROE's test lead once the stop condition
has been dealt with; nothing driven command by command stops a run yet, and this function refuses one.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..audit import AnchorCountersigner, AuditWriter
from ..audit.writer import PendingEvent
from ..keys import crypto, yamlstrict
from ..keys.registry import parse_dt, signature_ok, test_only_private_name
from .manifest import config_dir_of, config_path, note_anchor

RUN_CONTROLLER = {"kind": "system", "id": "run-controller"}


def resume_suspended_run(root: Path, writer: AuditWriter, record: dict[str, Any], *, person_id: str, key: Ed25519PrivateKey,
                         at: str, countersigner: AnchorCountersigner, allow_test_keys: bool = False,
                         node: str = "resume") -> None:
    """Write the signed run_resume of `person_id`, the change SUSPENDED -> RUNNING and their anchor; update `record`.

    ValueError, and nothing written: the run is not SUSPENDED; the person is neither its run_owner nor an initiator;
    `at` is after the engagement's validity (that run is closed with `run expire`); the key is not the person's valid
    key in the key registry, or is a published TEST ONLY key (unless allow_test_keys).

    `node`: where the lines are; the graph resumes a run that was SUSPENDED before its first VERIFIED G0a at G0a, the
    node it goes on at (nothing but G0a happens before it verified, E-GATE-ORDER; #264)."""
    rid = record["run_id"]
    z3_key = getattr(countersigner, "key", None)
    for label, priv in ((f"the key of {person_id}", key), ("z3_key", z3_key)):
        name = None if allow_test_keys or not isinstance(priv, Ed25519PrivateKey) else test_only_private_name(priv)
        if name is not None:
            raise ValueError(f"{label} is the published TEST ONLY key {name!r}: it proves nothing (allow_test_keys is for tests)")
    if record["status"] != "SUSPENDED":
        stopped = ": a STOPPED run is resumed by the ROE's test lead, which this command does not do" if record["status"] == "STOPPED" else ""
        raise ValueError(f"run {rid} is {record['status']}, not SUSPENDED{stopped}")
    if person_id != record.get("run_owner") and person_id not in record["initiators"]:
        raise ValueError(f"{person_id} is neither the run_owner nor an initiator of run {rid}: they cannot resume it")
    base = config_path(root, config_dir_of(record))
    engagement, registry = (yamlstrict.load((base / name).read_text(encoding="utf-8")) for name in ("engagement.yaml", "key-registry.yaml"))
    received, not_after = parse_dt(at), parse_dt((engagement.get("validity") or {}).get("not_after"))
    if received is None or not_after is None or received > not_after:
        raise ValueError(f"run {rid} cannot be resumed at {at}: the engagement's validity ended "
                         f"{(engagement.get('validity') or {}).get('not_after')} (close the run with `run expire`)")
    probe = f"run_resume:{rid}".encode()
    if not signature_ok(registry, probe, {"signer": person_id, "alg": "ed25519", "value": crypto.sign_bytes(key, probe),
                                          "key_fingerprint": crypto.fingerprint(crypto.raw_public(key))}, received):
        raise ValueError(f"the key given for {person_id} is not a key the registry holds for them, valid at {at}")
    # each suspension is left once: a resume that is written again (the command ran twice) repeats its keys
    nth = sum(1 for e in writer.events() if e["event_type"] == "run_status_changed" and e["payload"].get("to") == "SUSPENDED")
    events = [
        PendingEvent("run_resume", at, {"kind": "human", "id": person_id}, node, "Z1", f"{rid}:{node}:run_resume:{nth}",
                     {"from_status": "SUSPENDED"}, key),
        PendingEvent("run_status_changed", at, RUN_CONTROLLER, node, "Z1", f"{rid}:{node}:run_status_changed:{nth}",
                     {"from": "SUSPENDED", "to": "RUNNING"}),
    ]
    note_anchor(record, writer.anchor_after(events, ts=at, node=node, zone="Z1", reason="run_resume",
                                            countersigner=countersigner, anchor_id=f"run_resume:{nth}"))
    record["status"], record["status_reason"] = "RUNNING", None
