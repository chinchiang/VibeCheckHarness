# SPDX-License-Identifier: Apache-2.0
"""Offline audit hash-chain and Z3 anchor verification (`vibecheck audit verify`; docs/08 §4.2, §7.4; T-05; #149).

Rules enforced:
  - Split strictly on LF (`\\n`), never `str.splitlines()` (docs/08 §7.4).
  - Strict JSON parsing (`jsonstrict.loads`) and schema validation (`validate_record("audit-event", ...)`) on every line.
  - Consecutive `seq` starting at 1, consistent `run_id` / `engagement_id`, unique `idempotency_key`.
  - Exact `prev_hash` chain (`sha256(run_id)` on line 1, `sha256(previous raw line)` thereafter).
  - Strictly increasing `anchor_counter` on `audit_anchor` events; when `key_registry` is provided, verify every
    `z3_countersignature` (with `z3_executor` role) and every signed event's `signature`.
  - When `run_record` is provided, verify `run_record.audit_anchors` `{seq, line_sha256}` entries match the log.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from ..keys import crypto, jsonstrict
from ..keys.registry import parse_dt, registry_problems, signature_ok
from ..models import RecordInvalid, validate_record
from .countersign import sha256_text


@dataclass(frozen=True)
class AuditVerifyResult:
    ok: bool
    events_checked: int
    anchors_checked: int
    problems: tuple[str, ...]
    exit_code: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def verify_audit_log(
    log_path: Path,
    *,
    registry: dict[str, Any] | None = None,
    toolkit: dict[str, Any] | None = None,
    run_record: dict[str, Any] | None = None,
    data: bytes | None = None,
) -> AuditVerifyResult:
    """Verify an audit JSONL log's hash chain, schema validity, anchor counters, and (optionally) signatures.

    `data`: the log's bytes, read by the caller, which goes on with the very bytes that were verified (#262); the file
    at `log_path` is then not read."""
    problems: list[str] = []

    if registry is not None and toolkit is not None:
        reg_probs = registry_problems(registry, toolkit)
        if reg_probs:
            problems.append(f"untrusted key-registry: {', '.join(reg_probs)}")

    try:
        raw_bytes = log_path.read_bytes() if data is None else data
    except OSError as exc:
        return AuditVerifyResult(False, 0, 0, (f"cannot read {log_path}: {exc}",), 6)

    if not raw_bytes:
        return AuditVerifyResult(False, 0, 0, ("audit log is empty",), 8)
    if not raw_bytes.endswith(b"\n"):
        problems.append("audit log does not end with LF (\\n)")

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        return AuditVerifyResult(False, 0, 0, (f"audit log is not valid UTF-8: {exc}",), 8)

    raw_lines = text.split("\n")
    if raw_lines and raw_lines[-1] == "":
        raw_lines = raw_lines[:-1]
    if not raw_lines:
        return AuditVerifyResult(False, 0, 0, ("audit log has no events",), 8)

    expected_run_id: str | None = run_record.get("run_id") if isinstance(run_record, dict) else None
    expected_eng_id: str | None = run_record.get("engagement_id") if isinstance(run_record, dict) else None
    prev_hash: str | None = None
    seen_idem: set[str] = set()
    last_counter = 0
    anchors_by_seq: dict[int, str] = {}
    anchors_checked = 0

    for idx, raw_line in enumerate(raw_lines, start=1):
        if "\r" in raw_line:
            problems.append(f"line {idx}: contains CR (\\r); audit logs must use LF line endings only")
        try:
            event = jsonstrict.loads(raw_line)
        except ValueError as exc:
            problems.append(f"line {idx}: invalid strict JSON: {exc}")
            prev_hash = sha256_text(raw_line)
            continue
        if not isinstance(event, dict):
            problems.append(f"line {idx}: event is not a JSON object")
            prev_hash = sha256_text(raw_line)
            continue

        try:
            validate_record("audit-event", event)
        except RecordInvalid as exc:
            problems.append(f"line {idx}: schema invalid: {exc}")

        rid = event.get("run_id")
        eid = event.get("engagement_id")
        if expected_run_id is None and isinstance(rid, str):
            expected_run_id = rid
        elif rid != expected_run_id:
            problems.append(f"line {idx}: run_id {rid!r} != {expected_run_id!r}")
        if expected_eng_id is None and isinstance(eid, str):
            expected_eng_id = eid
        elif eid != expected_eng_id:
            problems.append(f"line {idx}: engagement_id {eid!r} != {expected_eng_id!r}")

        if event.get("seq") != idx:
            problems.append(f"line {idx}: seq {event.get('seq')!r} != {idx}")

        want_prev = sha256_text(expected_run_id or "") if idx == 1 else prev_hash
        if event.get("prev_hash") != want_prev:
            problems.append(f"line {idx}: prev_hash mismatch (got {event.get('prev_hash')!r}, expected {want_prev!r})")

        idem = event.get("idempotency_key")
        if isinstance(idem, str):
            if idem in seen_idem:
                problems.append(f"line {idx}: duplicate idempotency_key {idem!r}")
            seen_idem.add(idem)

        line_hash = sha256_text(raw_line)
        ev_ts = parse_dt(event.get("ts"))

        if isinstance(event.get("signature"), dict) and registry is not None:
            if not signature_ok(registry, crypto.event_payload(event), event["signature"], ev_ts):
                problems.append(f"line {idx}: invalid event signature by {event['signature'].get('signer')!r}")

        if event.get("event_type") == "audit_anchor":
            anchors_checked += 1
            anchors_by_seq[idx] = line_hash
            payload = event.get("payload") or {}
            counter = payload.get("anchor_counter") if isinstance(payload, dict) else None
            if type(counter) is not int or counter <= last_counter:
                problems.append(f"line {idx}: anchor_counter {counter!r} must exceed previous {last_counter}")
            else:
                last_counter = counter
            cs = payload.get("z3_countersignature") if isinstance(payload, dict) else None
            if not isinstance(cs, dict) or cs.get("signer") != crypto.ANCHOR_SIGNER:
                problems.append(f"line {idx}: audit_anchor missing z3_countersignature by {crypto.ANCHOR_SIGNER}")
            elif registry is not None:
                if not signature_ok(registry, crypto.anchor_payload(event), cs, ev_ts, need_role="z3_executor"):
                    problems.append(f"line {idx}: invalid z3_countersignature on audit_anchor")

        prev_hash = line_hash

    if isinstance(run_record, dict):
        for ref in run_record.get("audit_anchors") or []:
            if not isinstance(ref, dict):
                continue
            seq = ref.get("seq")
            want_hash = ref.get("line_sha256")
            actual_hash = anchors_by_seq.get(seq) if isinstance(seq, int) else None
            if actual_hash != want_hash:
                problems.append(f"run.audit_anchors seq={seq}: expected {want_hash!r}, log has {actual_hash!r}")

    ok = not problems
    return AuditVerifyResult(ok, len(raw_lines), anchors_checked, tuple(problems), 0 if ok else 8)
