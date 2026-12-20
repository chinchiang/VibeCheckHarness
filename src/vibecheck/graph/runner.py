# SPDX-License-Identifier: Apache-2.0
"""M1 orchestration (docs/08 §4.2, §7.1, T-09; #151): every run goes along its gates, held by gates.writer (#258):
run_init -> G0a_engagement_check [-> G1_invariant_gate [-> G0b_roe_check -> suspended_wait]] -> m1_finish (build_m1_graph).

Notice: this module NEVER imports `langgraph`; it imports exclusively from `.lgapi`.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import os
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Literal

from ..audit.countersign import AnchorCountersigner, AnchorRejected, sha256_text
from ..audit.verify import verify_audit_log
from ..audit.writer import AnchorInFlight, AuditConflict, AuditUnavailable, AuditWriter, PendingEvent
from ..errors import IntegrityError, PolicyDenied, SignatureInvalid, Z3Unavailable
from ..gates.writer import Approver, G0bEnding, decide_g0b, decide_g1, end_run_after_g0b, open_gate, verify_g0a
from ..keys import crypto, yamlstrict
from ..keys.canonical import content_hash, signing_payload
from ..keys.registry import (
    REQUIRED_AUTOMATION,
    by_fingerprint,
    parse_dt,
    registry_problems,
    signature_ok,
    test_only_keys,
    test_only_private_name,
)
from ..models import RecordInvalid, validate_record
from ..runs.claim import claim_run
from ..runs.manifest import CONFIG_DIR, config_path, init_run, start_audit_log
from ..runs.resume import resume_suspended_run
from ..store.cas import FilesystemContentStore, KekProvider, LocalKekProvider
from .lgapi import (
    END,
    START,
    Checkpointer,
    Command,
    SqliteCheckpointer,
    StateGraph,
    generate_checkpoint_key,
    interrupt,
)
from .state import (
    STATUS_EXIT_CODES,
    TERMINAL_STATUSES,
    RunState,
    new_run_state,
    run_record_content_hash,
    run_state_to_run_record,
)


ENGAGEMENT_ID_RE = re.compile(r"eng-[a-z0-9-]+")  # common.schema.json engagement_id


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _at_problem(at: str | None) -> str | None:
    """Why `at`, the time a command was given (--at), cannot be the time of a run's lines; None: it can. The gates are
    decided at `at`, and what the graph writes at the machine's clock follows them (the end of the run, run_aborted, the
    anchors, a resume): an `at` later than the clock put those lines before the decisions (E-AUDIT-TS, #270). `--at`
    is for offline verification (docs/08 section 4.1)."""
    if at is None:
        return None
    given = parse_dt(at)
    if given is None:
        return "not an RFC 3339 time with an offset"
    now = parse_dt(_now_iso())
    if now is not None and given > now:
        return f"later than the machine's clock ({_now_iso()})"
    return None


def _refused_at(run_id: str, at: str | None) -> RunOperationResult | None:
    """The result of a command whose `at` cannot be used (exit 3; nothing is written), or None."""
    why = _at_problem(at)
    return None if why is None else RunOperationResult(ok=False, run_id=run_id, status=None, exit_code=3,
                                                      message=f"--at {at!r}: {why}")


def _is_automation_person(entry: dict[str, Any]) -> bool:
    """Return True if a key-registry person entry represents an automation/bot account (D7 / N-24)."""
    pid = str(entry.get("person_id", "")).strip().lower()
    if pid in REQUIRED_AUTOMATION:
        return True
    for field in ("entity_type", "account_type", "kind", "type"):
        val = str(entry.get(field, "")).strip().lower()
        if val in {"automation", "bot", "service", "ci", "machine"}:
            return True
    if entry.get("automation") is True or entry.get("is_human") is False:
        return True
    roles = {str(r).strip().lower() for r in entry.get("roles", []) if isinstance(r, str)}
    if "automation" in roles or "ci_bot" in roles or "z3_executor" in roles:
        return True
    return False


def _find_person(registry: dict[str, Any], person_id: str) -> dict[str, Any] | None:
    for p in registry.get("entries", []):
        if isinstance(p, dict) and p.get("person_id") == person_id:
            return p
    return None


def _load_yaml_file(path: Path) -> Any:
    return yamlstrict.load(path.read_text(encoding="utf-8"))


def _verify_human_signature(
    *,
    payload: dict[str, Any],
    signer_id: str,
    key_path: Path,
    key_registry_path: Path,
    require_roles: set[str] | None = None,
    allow_test_keys: bool = False,
    at: str | None = None,
) -> dict[str, Any]:
    """Sign `payload` with signer's Ed25519 key and verify against key-registry (D7 / N-24)."""
    registry = _load_yaml_file(key_registry_path)
    if not isinstance(registry, dict):
        raise SignatureInvalid("key-registry must be a YAML mapping")
    person = _find_person(registry, signer_id)
    if person is None:
        raise PolicyDenied(f"signer {signer_id!r} not found in key-registry (D7)")
    if _is_automation_person(person):
        raise PolicyDenied(f"automation account {signer_id!r} cannot sign human run initiation (N-24 / D7)")
    if require_roles is not None:
        roles = {str(r) for r in person.get("roles", []) if isinstance(r, str)}
        if not (roles & require_roles):
            raise PolicyDenied(f"signer {signer_id!r} lacks required role {sorted(require_roles)}")

    try:
        priv = crypto.load_private_pem(key_path)
    except Exception as exc:
        raise SignatureInvalid(f"failed to load signing key {key_path}: {exc}") from exc
    if not allow_test_keys and test_only_private_name(priv) is not None:
        raise SignatureInvalid("test_only key rejected without --allow-test-keys")
    pub_raw = crypto.raw_public(priv)
    fp = crypto.fingerprint(pub_raw)
    key_entry = by_fingerprint(registry).get(fp)
    if key_entry is None:
        raise SignatureInvalid(f"signing key {fp} is not registered in key-registry")
    if key_entry.get("person_id") != signer_id:
        raise SignatureInvalid(f"signing key {fp} belongs to {key_entry.get('person_id')!r}, not {signer_id!r}")
    if key_entry.get("revoked_at") is not None:
        raise SignatureInvalid(f"signing key {fp} is revoked")

    at_str = at or _now_iso()
    at_dt = parse_dt(at_str) or dt.datetime.now(dt.timezone.utc)
    raw_payload = signing_payload(payload)
    sig_b64 = crypto.sign_bytes(priv, raw_payload)
    sig_obj = {
        "alg": "ed25519",
        "signer": signer_id,
        "key_fingerprint": fp,
        "value": sig_b64,
        "signed_at": at_str,
    }
    if not signature_ok(registry, raw_payload, sig_obj, at_dt):
        raise SignatureInvalid("signature self-verification failed")
    return {
        **payload,
        "signer": signer_id,
        "key_fingerprint": fp,
        "signed_at": at_str,
        "signature": sig_obj,
    }


_AUDIT_EVENT_MAP: dict[str, tuple[str, str]] = {
    "run_created": ("run_created", "START"),
    "engagement_verify_failed": ("engagement_verify_failed", "G0a"),
    "signature_invalid": ("signature_invalid", "G0a"),
    "g0a_verified": ("engagement_verified", "G0a"),
    "run_completed": ("run_status_changed", "END"),
    "anchor_rejected": ("anchor_rejected", "END"),
    "run_aborted": ("kill_switch", "abort_handler"),
}


class RunLedger:
    """External authoritative per-run ledger backed by AuditWriter hash chain + AnchorCountersigner (03 §13, 08 §7.4; #158)."""

    def __init__(
        self,
        state_dir: Path,
        run_id: str,
        *,
        engagement_id: str,
        data_class: str = "C",
        countersigner: AnchorCountersigner | None = None,
    ) -> None:
        self.run_dir = Path(state_dir) / "runs" / run_id
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id
        self.engagement_id = engagement_id
        self.data_class = data_class
        self._countersigner = countersigner
        self._audit_writer = AuditWriter(
            self.audit_path,
            run_id=run_id,
            engagement_id=engagement_id,
            data_class=data_class,
        )

    @property
    def writer(self) -> AuditWriter:
        """The writer of the run's audit log, for what writes its own lines and anchors (gates.writer, runs.resume)."""
        return self._audit_writer

    @property
    def audit_path(self) -> Path:
        return self.run_dir / "audit.jsonl"

    @property
    def side_effects_path(self) -> Path:
        return self.run_dir / "side_effects.json"

    @property
    def snapshot_path(self) -> Path:
        return self.run_dir / "run.json"

    @property
    def kill_switch_path(self) -> Path:
        return self.run_dir / "kill_switch.json"

    @property
    def gates_dir(self) -> Path:
        d = self.run_dir / "gates"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def read_audit_events(self) -> list[dict[str, Any]]:
        if not self.audit_path.exists():
            return []
        out: list[dict[str, Any]] = []
        for ln in self.audit_path.read_text(encoding="utf-8").splitlines():
            if ln.strip():
                out.append(json.loads(ln))
        return out

    def _normalize_audit_key(self, raw_key: str, node: str) -> str:
        parts = raw_key.split(":")
        if len(parts) >= 3 and parts[0] == self.run_id and parts[1] == node:
            return raw_key
        suffix = parts[-1] if parts else raw_key
        return f"{self.run_id}:{node}:{suffix}"

    @staticmethod
    def _sanitize_audit_payload(schema_event: str, detail: dict[str, Any] | None) -> dict[str, Any]:
        raw = dict(detail or {})
        payload: dict[str, Any] = {}
        if schema_event == "run_created":
            commit = str(raw.get("repo_commit") or "").strip().lower()
            if len(commit) != 40 or any(c not in "0123456789abcdef" for c in commit):
                raise PolicyDenied(f"run_created requires a 40-hex repo_commit, got {raw.get('repo_commit')!r}")
            payload["repo_commit"] = commit
            payload["baseline_run_id"] = raw.get("baseline_run_id")
            if raw.get("run_kind"):
                payload["run_kind"] = str(raw["run_kind"])
            return payload
        if schema_event == "run_status_changed":
            # E-RUN-STATUS: every change names the status it leaves, the `to` of the previous change (RUNNING at first)
            if raw.get("from") is not None:
                payload["from"] = str(raw["from"])
            payload["to"] = str(raw.get("to") or "COMPLETED")
            if raw.get("final_artifact_hash"):
                payload["artifact_sha256"] = str(raw["final_artifact_hash"])
            return payload
        if raw.get("reason") is not None:
            payload["reason"] = str(raw["reason"])
        if raw.get("detail") is not None:
            payload["detail"] = str(raw["detail"])
        if raw.get("engagement_hash") is not None:
            payload["sha256"] = str(raw["engagement_hash"])
        if raw.get("gate_record_id") is not None:
            payload["gate_record_id"] = str(raw["gate_record_id"])
        if raw.get("signer") is not None:
            payload["person_id"] = str(raw["signer"])
        if raw.get("problems") is not None:
            payload["detail"] = "; ".join(str(p) for p in raw["problems"])
        return payload

    def append_audit(
        self,
        event_type: str,
        idempotency_key: str,
        detail: dict[str, Any] | None = None,
        *,
        node: str | None = None,
        ts: str | None = None,
    ) -> bool:
        """Append a schema-validated, hash-chained audit-event via AuditWriter, deduplicated by idempotency_key (#158).
        `ts`: when it happened (default: now)."""
        schema_event, default_node = _AUDIT_EVENT_MAP.get(event_type, (event_type, "START"))
        resolved_node = node or default_node
        idempotency_key = self._normalize_audit_key(idempotency_key, resolved_node)
        payload = self._sanitize_audit_payload(schema_event, detail)
        prior_by_key = {str(e.get("idempotency_key")): e for e in self.read_audit_events()}
        existing = set(prior_by_key)
        prior = prior_by_key.get(idempotency_key)
        if prior is not None and (prior.get("event_type") != schema_event or prior.get("payload") != payload):
            raise AuditConflict(
                f"{self.audit_path}: idempotency_key {idempotency_key!r} already exists with different content"
            )
        if idempotency_key in existing:
            return False
        self._audit_writer.append(
            schema_event,
            ts=ts or _now_iso(),
            actor={"kind": "system", "id": "run-controller"},
            node=resolved_node,
            zone="Z1",
            idempotency_key=idempotency_key,
            payload=payload,
        )
        return True

    def anchor_audit(
        self,
        *,
        node: str,
        reason: str,
        countersigner: AnchorCountersigner | None = None,
        anchor_id: str | None = None,
    ) -> dict[str, Any]:
        """Write a Z3-countersigned audit_anchor entry onto the hash chain (03 §13, 08 §7.4; #158)."""
        cs = countersigner or self._countersigner
        if cs is None:
            raise PolicyDenied("anchor_audit requires an AnchorCountersigner (LocalCountersigner or SubprocessCountersigner)")
        return self._audit_writer.anchor(
            ts=_now_iso(),
            node=node,
            zone="Z1",
            reason=reason,
            countersigner=cs,
            anchor_id=anchor_id,
        )

    def audit_status(self) -> str:
        """The run's status as its audit log has it: the `to` of the last run_status_changed that names one, RUNNING
        before the first (the validator's E-RUN-STATUS reads the log the same way)."""
        status = "RUNNING"
        for event in self.read_audit_events():
            to = (event.get("payload") or {}).get("to")
            if event.get("event_type") == "run_status_changed" and isinstance(to, str):
                status = to
        return status

    def status_change(self, to: str, *, ts: str, name: str, source: str | None = None,
                      artifact_sha256: str | None = None, node: str = "END") -> PendingEvent:
        """A run_status_changed to `to`, from `source` (default: where the log stands), not yet written."""
        payload: dict[str, Any] = {"from": source or self.audit_status(), "to": to}
        if artifact_sha256:
            payload["artifact_sha256"] = artifact_sha256
        return PendingEvent("run_status_changed", ts, {"kind": "system", "id": "run-controller"}, node, "Z1",
                            f"{self.run_id}:{node}:{name}", payload)

    def close_audit(self, events: list[PendingEvent], *, ts: str, countersigner: AnchorCountersigner,
                    verified_tail: str | None = None) -> dict[str, Any]:
        """The run's last lines: `events`, then the run_end anchor over them, written together or not at all; the log
        still ends at `verified_tail`, the hash it ended with when it was verified (#277)."""
        return self._audit_writer.anchor_after(
            events, ts=ts, node="END", zone="Z1", reason="run_end", countersigner=countersigner,
            verified_tail=verified_tail)

    def write_events(self, events: list[PendingEvent]) -> None:
        for event in events:
            self._audit_writer.append(event.event_type, ts=event.ts, actor=event.actor, node=event.node, zone=event.zone,
                                      idempotency_key=event.idempotency_key, payload=event.payload,
                                      signer_key=event.signer_key)

    def read_side_effects(self) -> dict[str, Any]:
        if not self.side_effects_path.exists():
            return {}
        return dict(json.loads(self.side_effects_path.read_text(encoding="utf-8")))

    def record_side_effect(self, effect_key: str, payload: dict[str, Any]) -> bool:
        """Record a side effect idempotently (returns True if newly executed, False if already done)."""
        effects = self.read_side_effects()
        if effect_key in effects:
            return False
        effects[effect_key] = {"recorded_at": _now_iso(), "payload": payload}
        tmp = self.side_effects_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(effects, ensure_ascii=False, sort_keys=True, indent=2), encoding="utf-8")
        tmp.replace(self.side_effects_path)
        return True

    def write_snapshot(self, state: RunState) -> None:
        """Write run.json: the run record of `state` (run.schema.json), never its runtime fields (#214). A record that
        is not valid is not written."""
        record = run_state_to_run_record(state)
        validate_record("run", record)
        tmp = self.snapshot_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(record, ensure_ascii=False, sort_keys=True, indent=2), encoding="utf-8")
        tmp.replace(self.snapshot_path)

    def read_record(self) -> dict[str, Any] | None:
        """The run record in run.json. It says what the run is; the state a run continues from is its last checkpoint."""
        if not self.snapshot_path.exists():
            return None
        return dict(json.loads(self.snapshot_path.read_text(encoding="utf-8")))

    def audit_anchor_entries(self) -> list[dict[str, Any]]:
        """The run record's audit_anchors: one {seq, line_sha256} for each audit_anchor event of the log, in order."""
        if not self.audit_path.exists():
            return []
        entries: list[dict[str, Any]] = []
        for line in self.audit_path.read_bytes().decode("utf-8").splitlines():
            if line.strip():
                event = json.loads(line)
                if event.get("event_type") == "audit_anchor":
                    entries.append({"seq": event["seq"], "line_sha256": sha256_text(line)})
        return entries

    def write_kill_switch(self, reason: str, signer: str) -> None:
        tmp = self.kill_switch_path.with_suffix(".json.tmp")
        tmp.write_text(
            json.dumps({"reason": reason, "signer": signer, "at": _now_iso()}, ensure_ascii=False, sort_keys=True),
            encoding="utf-8",
        )
        tmp.replace(self.kill_switch_path)

    def read_kill_switch(self) -> str | None:
        if not self.kill_switch_path.exists():
            return None
        data = json.loads(self.kill_switch_path.read_text(encoding="utf-8"))
        return str(data.get("reason", "aborted"))

    def read_kill_switch_record(self) -> dict[str, Any]:
        """The kill switch as `run abort` wrote it (its reason and signer), or {} when there is none."""
        if not self.kill_switch_path.exists():
            return {}
        data = json.loads(self.kill_switch_path.read_text(encoding="utf-8"))
        return dict(data) if isinstance(data, dict) else {}

    def store_gate_record(self, gate_record_id: str, record: dict[str, Any]) -> Path:
        p = self.gates_dir / f"{gate_record_id}.json"
        p.write_text(json.dumps(record, ensure_ascii=False, sort_keys=True, indent=2), encoding="utf-8")
        return p

    def load_gate_record(self, gate_record_id: str) -> dict[str, Any] | None:
        p = self.gates_dir / f"{gate_record_id}.json"
        if not p.exists():
            return None
        return dict(json.loads(p.read_text(encoding="utf-8")))


def _ledger_of(state_dir: Path, state: RunState, countersigner: AnchorCountersigner | None = None) -> RunLedger:
    """The ledger of a run, under the engagement and data class the run itself carries (#214: every audit event said
    engagement_id "eng-default")."""
    return RunLedger(state_dir, state.run_id, engagement_id=state.engagement_id, data_class=state.data_class,
                     countersigner=countersigner)


def open_run_ledger(state_dir: Path, run_id: str, *, countersigner: AnchorCountersigner | None = None) -> RunLedger | None:
    """The ledger of a run that already has a run record, or None. The engagement comes from that record."""
    path = Path(state_dir) / "runs" / run_id / "run.json"
    if not path.exists():
        return None
    record = json.loads(path.read_text(encoding="utf-8"))
    return RunLedger(state_dir, run_id, engagement_id=str(record["engagement_id"]), data_class=str(record["data_class"]),
                     countersigner=countersigner)


def has_b_stage(record: dict[str, Any]) -> bool:
    """The run's plan has a B stage: its seed manifest is pending (G0b has not pinned it yet) or pinned, not
    `not_applicable` (runs.manifest.init_run)."""
    return bool(record["config_refs"]["seed_manifest"].get("state") != "not_applicable")


def _with_record(state: RunState, record: dict[str, Any]) -> RunState:
    """`state` with `record` as its run record: what a gate writer changed in the record it was given (the gate
    reference, the anchors, the status and its reason, config_refs, roe_ref) is what the next checkpoint keeps."""
    return state.model_copy(update={
        "base_record": record, "gate_refs": record["gate_records"], "audit_anchors": record["audit_anchors"],
        "status": record["status"], "abort_reason": record["status_reason"], "updated_at": _now_iso()})


def _halted(state: RunState) -> bool:
    """A gate ended or suspended the run: the nodes after it do nothing."""
    return state.status in TERMINAL_STATUSES or state.status == "SUSPENDED" or state.pending_close is not None


def _verified_log(ledger: RunLedger, registry: dict[str, Any], toolkit: dict[str, Any], *,
                  allow_test_keys: bool) -> list[dict[str, Any]]:
    """The events of the run's audit log, verified before a gate is taken from them (#262): its hash chain, schema,
    anchor counters, and the signatures and Z3 countersignatures against the key registry, every line of this run and
    engagement. Who can write the state directory can write a line and an anchor with no valid countersignature (N-15 /
    LG-05). The registry is trusted as G0a trusts it (its root pin and signature, version and location against the
    toolkit; no TEST ONLY key unless allowed): a registry nobody verified would let any key countersign. The events are
    those of the bytes that were verified, read once: the file is not read again after it was verified."""
    data = _verified_bytes(ledger, registry, toolkit, allow_test_keys=allow_test_keys)
    return [json.loads(line) for line in data.decode("utf-8").split("\n") if line.strip()]


def _untrusted_registry(run_id: str, registry: dict[str, Any], toolkit: dict[str, Any], *, allow_test_keys: bool) -> None:
    """IntegrityError when the key registry is not trusted as G0a trusts it (#262): its root pin and signature, version
    and location against the toolkit, and no TEST ONLY key unless allowed."""
    untrusted = registry_problems(registry, toolkit) + (
        [] if allow_test_keys else [f"test_only_key:{name}" for name in test_only_keys(registry)])
    if untrusted:
        raise IntegrityError(f"run {run_id}: the key registry cannot be trusted ({', '.join(untrusted)}), and nothing "
                             "is taken from the audit log or sent to Z3")


def _verified_bytes(ledger: RunLedger, registry: dict[str, Any], toolkit: dict[str, Any], *,
                    allow_test_keys: bool) -> bytes:
    """The bytes of the run's audit log, read once and verified (_verified_log, #262)."""
    _untrusted_registry(ledger.run_id, registry, toolkit, allow_test_keys=allow_test_keys)
    try:
        data = ledger.audit_path.read_bytes()
    except OSError as exc:
        raise IntegrityError(f"run {ledger.run_id}: the audit log cannot be read: {exc}") from exc
    result = verify_audit_log(ledger.audit_path, registry=registry, data=data,
                              run_record={"run_id": ledger.run_id, "engagement_id": ledger.engagement_id})
    if not result.ok:
        raise IntegrityError(f"run {ledger.run_id}: the audit log does not verify, and nothing is taken from it or "
                             "sent to Z3: " + "; ".join(result.problems[:3]))
    return data


def _tail_of(run_id: str, data: bytes) -> str:
    """The hash the next line of a log of these bytes chains to, as the audit writer computes it (AuditWriter._tail)."""
    text = data.decode("utf-8")
    return sha256_text(text[:-1].split("\n")[-1].rstrip("\r")) if text else sha256_text(run_id)


def _decided_in_log(events: list[dict[str, Any]], ref: dict[str, Any]) -> bool:
    """The gate reference `ref` (of the run's record) stands for a decision of the run's audit log: its gate_decision,
    with the same gate, gate record id and outcome, followed by the anchor over it (gates.writer). A checkpoint is not
    an authority for a gate (N-15 / LG-05): someone who can write the store can put a reference in it. `events`: those
    _verified_log verified (#262)."""
    for at, event in enumerate(events):
        payload = event.get("payload") or {}
        if event.get("event_type") == "gate_decision" and (payload.get("gate"), payload.get("gate_record_id"),
                                                            payload.get("outcome")) == (
                ref.get("gate"), ref.get("gate_record_id"), ref.get("outcome")):
            after = events[at + 1] if at + 1 < len(events) else {}
            return after.get("event_type") == "audit_anchor" and (after.get("payload") or {}).get("reason") == "gate_decision"
    return False


def _gate_record_id(record: dict[str, Any], gate: str) -> str:
    """The id of the next round of `gate` in the run: the run's and the round's, so a node that runs again opens and
    decides the same gate record."""
    return f"GR-{gate}-{record['run_id']}-{1 + sum(1 for g in record['gate_records'] if g['gate'] == gate)}"


def _hold_gate(ledger: RunLedger, state: RunState, gate: str,
               decide: Callable[[dict[str, Any], str], dict[str, Any]]) -> tuple[RunState, dict[str, Any]]:
    """Hold `gate` with the gate writer the step-by-step commands use (gates.writer): `decide(record, gate_record_id)`
    writes the decision and its anchor into the run's log and changes the record; the signed gate record is stored in
    the ledger. The id is the run's and the round's, so a node that runs again asks for the same decision.

    A decision that is in the log while the state has no reference to it was written by a process that died before its
    checkpoint: the record it changed is gone, so it is not decided a second time (IntegrityError)."""
    record = run_state_to_run_record(state)
    record["status"] = "RUNNING"                            # a gate is decided while the run is RUNNING (E-RUN-STATUS)
    gate_record_id = _gate_record_id(record, gate)
    if any(e.get("event_type") == "gate_decision" and (e.get("payload") or {}).get("gate_record_id") == gate_record_id
           for e in ledger.read_audit_events()):
        raise IntegrityError(f"{gate_record_id} is decided in the audit log of run {state.run_id}, and the run's last "
                             "checkpoint does not know it: the run cannot go on")
    try:
        gate_record = decide(record, gate_record_id)
    except (ValueError, OSError, RecordInvalid) as exc:
        raise PolicyDenied(f"{gate} cannot be held: {exc}") from exc
    ledger.store_gate_record(gate_record_id, gate_record)
    gates = {**state.gate_records, gate: gate_record_id}
    return _with_record(state, record).model_copy(update={"gate_records": gates, "pending_interrupt": None}), gate_record


def _settle_suspended_wait(ledger: RunLedger, cp: Checkpointer, state: RunState) -> RunState:
    """A run that stopped at suspended_wait is SUSPENDED: the interrupt that stops a graph leaves WAITING_GATE in the
    checkpoint, and the audit log (the status change suspended_wait wrote) says SUSPENDED. The run record names the
    anchor over that status change too: it was written after the last state a node returned."""
    waiting = state.pending_interrupt is not None and state.pending_interrupt.kind == "suspended_wait"
    if waiting and state.status != "SUSPENDED":
        return _checkpoint_again(ledger, cp, state.model_copy(update={
            "status": "SUSPENDED", "audit_anchors": ledger.audit_anchor_entries(), "updated_at": _now_iso()}))
    return state


def _b_stage_result(run_id: str, state: RunState, verb: str) -> RunOperationResult | None:
    """What `run start` and `run resume` say of a run a gate ended or suspended; None: nothing of the kind."""
    code = {"ABORTED": 4, "SUSPENDED": 5}.get(state.status)
    if code is None:
        return None
    return RunOperationResult(ok=False, run_id=run_id, status=state.status, exit_code=code,
                              message=f"run {run_id} {verb} -> {state.status}: {state.abort_reason}",
                              state=state.model_dump(mode="json"))


@dataclass(frozen=True)
class _Resumer:
    """The person whose signature lets a SUSPENDED run go on (03 section 5.6), and the key that signs the run_resume."""

    signer_id: str
    key: Any


def _pending_close(ledger: RunLedger, status: str, reason: str | None,
                   artifact_sha256: str | None = None, ts: str | None = None) -> dict[str, Any]:
    """RunState.pending_close: the terminal status a run gets with its run_end anchor. `ts` is fixed here, before the
    countersigner is asked, so that a request that is sent again is the same request (08 section 11.19: Z3 answers a
    repeated request with the number it gave; another request at that seq is a counter_regression). It is not earlier
    than the log's last line (E-AUDIT-TS): G0b is a second after G1 when both fall within the same second (#267, #273).
    `ts`: the time of a run_end request sent already, which is taken as it is (#260)."""
    return {"status": status, "reason": reason, "artifact_sha256": artifact_sha256,
            "ts": ts or _not_before_the_log(ledger, _now_iso())}


def _on_kill(ledger: RunLedger) -> Callable[[RunState, str], RunState]:
    """The state of a run the kill switch stopped at a node boundary (graph.lgapi), checkpointed there (#260): its end,
    ABORTED with the kill switch's reason, is pending as a gate's end is, with its time fixed before Z3 is asked, and
    the run keeps its status until the status change is written with the run_end anchor (_close_run). A process that
    dies before is resumed to that end. The kill_switch line is written once: with the key of `run abort`, which wrote
    it already when the kill switch is its own (append_audit dedups the same line). An anchor Z3 was sent that is not
    in the log is held before the graph runs (#266), and the writer writes nothing before it (AnchorInFlight)."""
    def killed(state: RunState, reason: str) -> RunState:
        if not any(event.get("event_type") == "kill_switch" for event in ledger.read_audit_events()):
            # a kill_switch line in the log records the abort already, whatever reason kill_switch.json has now: it
            # is not written again, which would be another line at its key (AuditConflict)
            signer = ledger.read_kill_switch_record().get("signer")
            ledger.append_audit("run_aborted", f"{ledger.run_id}:aborted", {"reason": reason, "signer": signer},
                                ts=_not_before_the_log(ledger, _now_iso()))
        return state.model_copy(update={"pending_close": _pending_close(ledger, "ABORTED", reason), "current_node": None,
                                        "updated_at": _now_iso()})
    return killed


@dataclass(frozen=True)
class _LogTrust:
    """What the audit log is verified against before Z3 is asked to countersign its run_end (#277): the key registry
    and the toolkit that pins it (_verified_log), read when the log is verified."""

    key_registry_path: Path
    toolkit_path: Path
    allow_test_keys: bool

    def _loaded(self, run_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
        try:
            return _load_yaml_file(self.key_registry_path), _load_yaml_file(self.toolkit_path)
        except Exception as exc:  # noqa: BLE001 - a registry or toolkit that cannot be read verifies nothing
            raise IntegrityError(f"run {run_id}: the key registry or the toolkit cannot be read ({exc}): the "
                                 "audit log is not verified, and its run_end is not sent to Z3") from exc

    def check(self, run_id: str) -> None:
        """IntegrityError unless the registry and the toolkit can be read and the registry is trusted: what `run abort`
        knows before it writes its kill switch."""
        registry, toolkit = self._loaded(run_id)
        _untrusted_registry(run_id, registry, toolkit, allow_test_keys=self.allow_test_keys)

    def verify(self, ledger: RunLedger) -> str:
        """Verify the log (_verified_log), and return the hash it ends with: the anchor is written only over that log."""
        registry, toolkit = self._loaded(ledger.run_id)
        return _tail_of(ledger.run_id, _verified_bytes(ledger, registry, toolkit, allow_test_keys=self.allow_test_keys))


def _close_run(
    ledger: RunLedger, cp: Checkpointer, state: RunState, countersigner: AnchorCountersigner | None,
    resumer: _Resumer | None = None, trust: _LogTrust | None = None,
) -> tuple[RunState, AuditUnavailable | AnchorRejected | Z3Unavailable | None]:
    """End a run: the status change to its terminal status and the `run_end` anchor over it, written together once the
    countersigner has signed (03 section 13: the anchor is the last line; 08 section 11.19: what must be anchored is
    not written before its anchor). Without a countersigner nothing is written: the caller decides whether one is
    configured, and a run that ends without one has ended as its nodes left it.

    The countersigner refuses, or cannot be reached (08 section 6.1): the terminal status is not in the log and the
    run is SUSPENDED, by a status change the log does hold, with `pending_close` kept in its checkpoint; `run resume`
    comes back here. Leaving SUSPENDED takes a person's signed run_resume (03 section 5.6): `resumer`. The lines of a
    resume are written with the anchor too, so a resume that fails again leaves the log as it was.

    Before Z3 is asked, the whole log is verified against `trust` (#277: _verified_log, as G1 is, #262): Z3 countersigns
    every line since the last anchor, and who can write the state directory can put lines there. A log that does not
    verify, or no `trust`, is IntegrityError (exit 8): nothing is sent, nothing is written, and the run is where its
    last checkpoint left it. An unsigned system line in the log cannot be told from one the run wrote: the signatures,
    the anchors, the schema and the run and engagement of every line are what is verified."""
    pending = state.pending_close
    if pending is None and state.status in TERMINAL_STATUSES and ledger.audit_status() == state.status:
        return state, None      # the end of the run is in its log already: there is nothing to write
    if pending is None and state.status in TERMINAL_STATUSES:
        # a terminal status a node or the kill switch gave the run inside the graph: its status change is not written yet
        pending = _pending_close(ledger, state.status, state.abort_reason)
    if countersigner is None or pending is None:
        return state, None
    if trust is None:
        raise IntegrityError(f"run {state.run_id}: its audit log cannot be verified (no key registry and toolkit), "
                             "and its run_end is not sent to Z3 unverified (#277)")
    verified_tail = trust.verify(ledger)
    events: list[PendingEvent] = []
    logged = ledger.audit_status()
    closed_at = pending["ts"]
    if logged in ("SUSPENDED", "STOPPED"):
        if resumer is None:
            raise PolicyDenied(f"run {state.run_id} is {logged}: ending it takes a signed run_resume")
        turn = sum(1 for e in ledger.read_audit_events() if e.get("event_type") == "run_resume") + 1
        resume = pending.get("resume") if isinstance(pending.get("resume"), dict) else None
        if resume is None or resume.get("signer") != resumer.signer_id or resume.get("turn") != turn:
            resume = {"signer": resumer.signer_id, "ts": _not_before_the_log(ledger, _now_iso()), "turn": turn}
            pending = {**pending, "resume": resume}
            state = _checkpoint_again(ledger, cp, state.model_copy(update={"pending_close": pending}))
        events.append(PendingEvent("run_resume", resume["ts"], {"kind": "human", "id": resumer.signer_id}, "END", "Z1",
                                   f"{state.run_id}:END:run_resume:{turn}", {"from_status": logged}, resumer.key))
        events.append(ledger.status_change("RUNNING", ts=resume["ts"], name=f"resumed:{turn}", source=logged))
        logged = "RUNNING"
        # the end follows the resume (E-AUDIT-TS): both times are in the checkpoint, so a request sent again is the same
        if (parse_dt(resume["ts"]) or dt.datetime.min.replace(tzinfo=dt.timezone.utc)) > (
                parse_dt(closed_at) or dt.datetime.min.replace(tzinfo=dt.timezone.utc)):
            closed_at = resume["ts"]
    events.append(ledger.status_change(pending["status"], ts=closed_at, name=f"close:{pending['status']}",
                                       source=logged, artifact_sha256=pending.get("artifact_sha256")))
    try:
        ledger.close_audit(events, ts=closed_at, countersigner=countersigner, verified_tail=verified_tail)
    except (AnchorRejected, Z3Unavailable) as exc:
        return _suspend_unclosed(ledger, cp, state, pending, exc), exc
    except AuditUnavailable as exc:
        return state, exc       # nothing is written; a run_end Z3 signed is in flight and written when resumed (#266)
    # the run record names every anchor of its log (run.schema.json audit_anchors) and now has its terminal status:
    # one more checkpoint, so that run.json is still what the last state_sha256 was computed from
    return _checkpoint_again(ledger, cp, state.model_copy(update={
        "status": pending["status"], "abort_reason": pending.get("reason"), "pending_close": None, "current_node": None,
        "audit_anchors": ledger.audit_anchor_entries(), "updated_at": _now_iso()})), None


def _resumer_of(state: RunState, signer_id: str | None, key_path: Path | None) -> _Resumer | None:
    """The signer as the one who may resume this run when it is SUSPENDED: its run_owner or one of its initiators (03
    section 5.6; the validator's E-AUDIT-ACTOR), with a key that can be read. None: not such a person, or no key. The
    caller has verified the signer's signature against the key registry."""
    record = state.base_record
    if not signer_id or key_path is None or signer_id not in {record.get("run_owner"), *(record.get("initiators") or [])}:
        return None
    try:
        return _Resumer(signer_id, crypto.load_private_pem(key_path))
    except Exception:  # noqa: BLE001 - a key that cannot be read signs nothing
        return None


def _suspend_unclosed(ledger: RunLedger, cp: Checkpointer, state: RunState, pending: dict[str, Any],
                      exc: AnchorRejected | Z3Unavailable) -> RunState:
    """The run could not be ended: SUSPENDED (08 section 6.1), in the log, the checkpoint and the record. A run that is
    SUSPENDED in the log already (a resume that failed again) gets no second line."""
    if ledger.writer.in_flight() is not None:
        return state        # an anchor Z3 may have signed is not in the log, and nothing is written before it (#266)
    why = f"run_end anchor: {type(exc).__name__}: {exc}"
    kept = {key: value for key, value in pending.items() if key != "resume"}      # the next resume is another request
    suspended = _checkpoint_again(ledger, cp, state.model_copy(update={
        "status": "SUSPENDED", "pending_close": kept, "updated_at": _now_iso(),
        "abort_reason": f"{pending['reason']}; {why}" if pending.get("reason") else why}))
    _log_suspension(ledger, exc, _not_before_the_log(ledger, _now_iso()))       # after the line before them (E-AUDIT-TS)
    return suspended


def _checkpoint_again(ledger: RunLedger, cp: Checkpointer, state: RunState) -> RunState:
    """One more checkpoint of the node the run is at, with `state`, and the run record of it. A run that has ended is
    at no node (current_node None): the checkpoint keeps the node of the one before it."""
    with cp.run_lock(state.run_id):
        latest = cp.get_latest(state.run_id)
        cp.put(
            thread_id=state.run_id,
            node=state.current_node or (latest.node if latest else END),
            next_node=latest.next_node if latest else END,
            state=state,
            parent_checkpoint_id=latest.checkpoint_id if latest else None,
        )
        ledger.write_snapshot(state)
    return state


def _controller_node(ledger: RunLedger) -> str | None:
    """The node of the run controller's lines (a suspension, a refusal of Z3, a resume) before the run's first VERIFIED
    G0a: G0a, the node the run goes on at. Nothing but run_created, the claim and G0a happens before G0a verified the
    engagement (the validator's E-GATE-ORDER). None: after it, each line has its own node."""
    verified = any(e.get("event_type") == "gate_decision" and (e.get("payload") or {}).get("gate") == "G0a"
                   and (e.get("payload") or {}).get("outcome") == "VERIFIED" for e in ledger.read_audit_events())
    return None if verified else "G0a"


def _log_refusal(ledger: RunLedger, exc: AnchorRejected | Z3Unavailable, at: str | None = None) -> None:
    """A refusal of Z3 is a line of the log, every one of them (03 section 13); nothing was signed when Z3 could not be
    reached, and there is nothing to write."""
    if isinstance(exc, AnchorRejected):
        refusals = sum(1 for e in ledger.read_audit_events() if e.get("event_type") == "anchor_rejected")
        ledger.append_audit("anchor_rejected", f"{ledger.run_id}:anchor_rejected:{exc.reason}:{refusals + 1}",
                            {"reason": exc.reason, "detail": exc.detail}, ts=at,
                            node=_controller_node(ledger))


def _logged_suspended(ledger: RunLedger, at: str | None = None) -> None:
    """The run is SUSPENDED in its log: a status change, unless the log says so already (a resume that failed again)."""
    if ledger.audit_status() != "SUSPENDED":
        turn = sum(1 for e in ledger.read_audit_events()
                   if e.get("event_type") == "run_status_changed" and (e.get("payload") or {}).get("to") == "SUSPENDED") + 1
        ledger.write_events([ledger.status_change("SUSPENDED", ts=at or _now_iso(), name=f"suspended:{turn}",
                                                  node=_controller_node(ledger) or "END")])


def _log_suspension(ledger: RunLedger, exc: AnchorRejected | Z3Unavailable, at: str | None = None) -> None:
    """The lines of a run Z3 suspended: the refusal (when Z3 refused), then the status change, the log's last line. After
    a failed verification (a G0a or G0b VERIFY_FAILED, whose end Z3 did not anchor) the status change comes first: it
    is the line after that decision (E-GATE-ORDER; #267)."""
    after = [e for e in ledger.read_audit_events() if e.get("event_type") != "audit_anchor"]
    last = (after[-1].get("payload") or {}) if after and after[-1].get("event_type") == "gate_decision" else {}
    if last.get("gate") in ("G0a", "G0b") and last.get("outcome") == "VERIFY_FAILED":
        _logged_suspended(ledger, at)
        _log_refusal(ledger, exc, at)
    else:
        _log_refusal(ledger, exc, at)
        _logged_suspended(ledger, at)


def _not_before_the_log(ledger: RunLedger, at: str) -> str:
    """`at`, or the time of the log's last line when that is later: the lines of a suspension follow the line before
    them (E-AUDIT-TS). A gate a node held later than the command's time (G0b one second after G1, when both fall within
    the same second) wrote its decision after `at`, and the status change G0b decided failed after it (#267)."""
    events = ledger.read_audit_events()
    last = events[-1].get("ts") if events else None
    last_dt, at_dt = parse_dt(last) if isinstance(last, str) else None, parse_dt(at)
    return last if last_dt is not None and at_dt is not None and last_dt > at_dt else at  # type: ignore[return-value]


def _suspend_on_rejected_anchor(ledger: RunLedger, cp: Checkpointer, state: RunState,
                                exc: AnchorRejected | Z3Unavailable, at: str | None = None) -> RunState:
    """Z3 refused an anchor a node asked for (03 section 13), or could not be reached (08 section 6.1), after the run's
    first checkpoint: the run is SUSPENDED, in the checkpoint, the run record and the log alike (E-RUN-STATUS; #264).
    The node wrote nothing: its events are written with their anchor or not at all. A signed `run resume` lets the run
    go on, from G0a (resume_run)."""
    if ledger.writer.in_flight() is not None:
        return state        # an anchor Z3 may have signed is not in the log, and nothing is written before it (#266)
    why = f"anchor: {type(exc).__name__}: {exc}"
    suspended = _checkpoint_again(ledger, cp, state.model_copy(update={
        "status": "SUSPENDED", "abort_reason": why, "pending_interrupt": None, "updated_at": _now_iso()}))
    at = _not_before_the_log(ledger, at or _now_iso())
    _log_suspension(ledger, exc, at)
    return suspended


def _log_not_written(run_id: str, ledger: RunLedger, cp: Checkpointer, exc: AuditUnavailable) -> RunOperationResult:
    """The log could not be written (AuditUnavailable), or an anchor Z3 was sent is not in it and comes first
    (AnchorInFlight, exit 3; #266): nothing is written, and the run is where its last checkpoint left it. Held again, the
    step is held at the time its anchor was sent, and Z3 answers with the anchor it signed."""
    try:
        latest = _state_of_run(ledger, cp, write=False) if cp.get_latest(run_id) is not None else None
    except IntegrityError as error:     # the checkpoint is another run's now (#279): nothing more is read or written
        return RunOperationResult(ok=False, run_id=run_id, status="FAILED", exit_code=8,
                                  message=f"run {run_id}: the audit log was not written: {exc}; {error}")
    how = "`run resume` it" if latest is not None else "`run start` it again, with the same run id"
    return RunOperationResult(ok=False, run_id=run_id, status=latest.status if latest is not None else None,
                              exit_code=3 if isinstance(exc, AnchorInFlight) else 9,
                              message=f"run {run_id}: the audit log was not written: {exc}; {how}")


def _run_init_problem(events: list[dict[str, Any]], record: dict[str, Any], claimant: Approver | None) -> str | None:
    """Why the audit log `events` is not one that run_init can go on with, or None: it is empty, or holds only what
    run_init writes, each with its anchor (its run_created, for this commit and baseline, and the claim of `claimant`),
    because Z3 failed on the next of them or the process died before the run's first checkpoint (#264)."""
    created = {key: record[key] for key in ("run_kind", "trigger", "repo_commit", "baseline_run_id")}
    for event in events:
        kind, payload = event.get("event_type"), event.get("payload") or {}
        if kind == "audit_anchor" and payload.get("reason") in ("run_created", "initiator_claim"):
            continue
        if kind == "run_created" and payload == created:
            continue
        if kind == "initiator_claim" and claimant is not None and (event.get("actor") or {}).get("id") == claimant.person_id:
            continue
        return f"its audit log has {kind} (seq {event.get('seq')}), which is not this run_init's"
    return None


def _state_of_run(ledger: RunLedger, cp: Checkpointer | None, *, write: bool = True) -> RunState | None:
    """The state of a run: that of its last checkpoint, which is the only place its runtime fields are (#214). A
    process killed between a checkpoint's commit and the write of run.json leaves the record one checkpoint behind
    (and, after the last node, a finished run that still reads RUNNING): `write` brings run.json up to date. Before the
    first checkpoint a run is its run record, as start_run wrote it, with no runtime state; None: there is no run."""
    record = ledger.read_record()
    latest = cp.get_latest(ledger.run_id) if cp is not None else None
    if latest is None:
        return new_run_state(record, repo_path="", at=_now_iso()) if record is not None else None
    state = RunState.model_validate(latest.state)
    if state.run_id != ledger.run_id:
        # the checkpoint is read by the run id of the command; one of another run would read that run's log (#262)
        raise IntegrityError(f"run {ledger.run_id}: its last checkpoint is of run {state.run_id!r}")
    if write and (record is None or run_record_content_hash(record) != latest.state_sha256):
        ledger.write_snapshot(state)
    return state


def _key_file(state_dir: Path) -> Path:
    return Path(state_dir) / ".checkpoint.key"


def load_or_create_checkpoint_key(state_dir: Path) -> bytes:
    """Persist a 32-byte C-class checkpoint encryption key outside the checkpoint DB."""
    Path(state_dir).mkdir(parents=True, exist_ok=True)
    kf = _key_file(state_dir)
    if kf.exists():
        raw = bytes.fromhex(kf.read_text(encoding="ascii").strip())
        if len(raw) == 32:
            return raw
    key = generate_checkpoint_key()
    kf.write_text(key.hex(), encoding="ascii")
    if sys.platform != "win32":
        os.chmod(kf, 0o600)
    return key


def default_sqlite_checkpointer(state_dir: Path, *, encrypted: bool = True) -> SqliteCheckpointer:
    db_path = Path(state_dir) / "checkpoints.sqlite"
    key = load_or_create_checkpoint_key(state_dir) if encrypted else None
    return SqliteCheckpointer(db_path, encryption_key=key, durability="sync")


def build_m1_graph(
    *,
    state_dir: Path,
    engagement_path: Path,
    key_registry_path: Path,
    toolkit_path: Path,
    checkpointer: Checkpointer,
    allow_test_keys: bool = False,
    at: str | None = None,
    on_m1_finish: Callable[[RunState], None] | None = None,
    cas_root: Path | None = None,
    kek_provider: KekProvider | None = None,
    defer_close: bool = False,
    b_stage: bool = False,
    lane_a: bool = False,
    root: Path | None = None,
    countersigner: AnchorCountersigner | None = None,
    claimant: Approver | None = None,
) -> Any:
    """Assemble the M1 StateGraph of a run. Its gates are held by gates.writer, as the step-by-step commands hold them
    (docs/08 section 3), each with its anchor, so `root` and `countersigner` are required (#258):

    - white_box: START -> run_init -> G0a_engagement_check -> G1_invariant_gate -> m1_finish -> END;
    - `b_stage` (the plan has a B stage): ... -> G1_invariant_gate -> G0b_roe_check -> suspended_wait -> m1_finish. There
      is no B node yet: a run whose G0b verified ends at m1_finish with its seed manifest pinned;
    - `lane_a`: START -> run_init -> G0a_engagement_check -> m1_finish -> END: a Lane A run has no G1 (docs/02 section
      1.5) and nobody claims it.

    `claimant` (every run but a Lane A one) is the person who started the run, in a role the key registry gives them:
    run_init writes their signed, anchored initiator_claim (runs.claim.claim_run; no G1 is decided before one,
    E-RUN-CLAIM).

    `defer_close`: the run's log is anchored, so m1_finish does not write the status change that ends the run and
    leaves the run RUNNING with `pending_close`; `_close_run` writes that line with the run_end anchor."""

    if root is None or countersigner is None:
        raise ValueError("the graph of a run needs the root and the countersigner: its gates are anchored")
    if lane_a and b_stage:
        raise ValueError("a Lane A run has no B stage")
    b_root, b_z3 = Path(root or "."), countersigner

    def when(ledger: RunLedger) -> str:
        """The time of a step: `at`, or the machine's clock. A step whose anchor Z3 was sent and the log does not hold
        (the write failed, the process ended) is held again at the time it was sent: the same request, which Z3 answers
        with the anchor it signed (#266). An `at` that is not that time is refused (AnchorInFlight)."""
        flight = ledger.writer.in_flight()
        if flight is None:
            return at or _now_iso()
        if at is not None and at != flight["ts"]:
            raise AnchorInFlight(f"--at {at!r}: the anchor {flight['key']!r} was sent to Z3 at {flight['ts']} and is not "
                                 f"in the log; its step is held again at {flight['ts']} (with that --at, or with none)")
        return at or str(ledger.writer.in_flight_time())

    def node_b_run_init(state: RunState, _resume: Any) -> RunState:
        """run_created with its anchor, as `run init` writes it (runs.manifest.start_audit_log), and the claim with its
        anchor: the gates' anchors follow. The node runs again when it did not reach the run's first checkpoint (Z3
        failed, or the process died): what it wrote with an anchor is not written again (#264)."""
        ledger = _ledger_of(state_dir, state)
        record = run_state_to_run_record(state)
        problem = _run_init_problem(ledger.read_audit_events(), record, claimant)
        if problem is not None or (claimant is None) is not lane_a:
            # a log that holds more than run_init's own lines is another run's. Every run but a Lane A one is claimed by
            # the person who started it; nobody claims a Lane A run
            raise IntegrityError(f"run {state.run_id}: {problem or 'it is claimed by ' + (claimant.person_id if claimant else 'nobody')}"
                                 ": start a new run")
        try:
            start_audit_log(ledger.writer, record, at=when(ledger), countersigner=b_z3, allow_test_keys=allow_test_keys)
            if claimant is not None:
                claim_run(ledger.writer, record, person_id=claimant.person_id, role=claimant.role, key=claimant.key,
                          at=when(ledger), countersigner=b_z3, allow_test_keys=allow_test_keys)
        except ValueError as exc:
            raise PolicyDenied(str(exc)) from exc
        return _with_record(state, record)

    def node_b_g0a(state: RunState, _resume: Any) -> RunState:
        ledger = _ledger_of(state_dir, state)
        state, gate_record = _hold_gate(ledger, state, "G0a", lambda record, gid: verify_g0a(
            b_root, ledger.writer, record, gate_record_id=gid, opened_at=when(ledger), at=when(ledger), countersigner=b_z3,
            allow_test_keys=allow_test_keys))
        if gate_record["outcome"] != "VERIFIED":
            # 02 section 1.4: the run is ABORTED; the status change and the run_end anchor are _close_run's
            why = "; ".join(str(r["reason"]) for r in gate_record["verification"]["signer_results"] if r.get("reason"))
            return state.model_copy(update={"pending_close": _pending_close(ledger, "ABORTED", f"G0a VERIFY_FAILED: {why}")})
        return state.model_copy(update={"engagement_hash": gate_record["artifact"]["sha256"]})

    def node_b_g1(state: RunState, resume_val: Any) -> RunState:
        if _halted(state):
            return state
        held = [g for g in state.gate_refs if g["gate"] == "G1"]
        ledger = _ledger_of(state_dir, state)
        if held and held[-1]["outcome"] == "APPROVED":
            events = _verified_log(ledger, _load_yaml_file(key_registry_path), _load_yaml_file(toolkit_path),
                                   allow_test_keys=allow_test_keys)
            if not _decided_in_log(events, held[-1]):
                raise IntegrityError(f"run {state.run_id}: the checkpoint says G1 {held[-1].get('gate_record_id')} is "
                                     "APPROVED, and the audit log has no anchored decision of it: the run cannot go on")
            return state        # a run that was SUSPENDED and resumed verifies G0a and G0b again; its G1 stands
        approval = resume_val if isinstance(resume_val, dict) else {}
        if not approval.get("approvers") or not approval.get("invariants"):
            # G1 opens when the run stops at it: its timeout is measured from this gate_opened (gates.writer.open_gate),
            # which is after the G0a decision (E-GATE-ORDER), also when both fall within the same second
            record, opened = run_state_to_run_record(state), when(ledger)
            g0a = [parse_dt(g["decided_at"]) for g in state.gate_refs if g["gate"] == "G0a"]
            if g0a and g0a[-1] is not None and (parse_dt(opened) or g0a[-1]) <= g0a[-1]:
                opened = (g0a[-1] + dt.timedelta(seconds=1)).isoformat(timespec="seconds")
            try:
                open_gate(ledger.writer, record, gate="G1", gate_record_id=_gate_record_id(record, "G1"), at=opened)
            except ValueError as exc:
                raise PolicyDenied(f"G1 cannot be opened: {exc}") from exc
            interrupt({"kind": "gate", "gate": "G1", "subject_hash": None, "deadline": None})
        decided = opened = when(ledger)           # decide_g1 measures from the time G1 was opened, which is in the log
        state, gate_record = _hold_gate(ledger, state, "G1", lambda record, gid: decide_g1(
            b_root, ledger.writer, record, invariants=str(approval["invariants"]), approvers=list(approval["approvers"]),
            gate_record_id=gid, opened_at=opened, at=decided, countersigner=b_z3, allow_test_keys=allow_test_keys))
        if gate_record["outcome"] != "APPROVED":
            return state.model_copy(update={"pending_close": _pending_close(ledger, "ABORTED", f"G1 {gate_record['outcome']}")})
        return state

    def node_b_g0b(state: RunState, _resume: Any) -> RunState:
        if _halted(state):
            return state
        ledger = _ledger_of(state_dir, state)
        # the first G0b is decided after the first G1 (E-GATE-ORDER), also when both are decided within the same second
        held = when(ledger)
        g1 = [parse_dt(g["decided_at"]) for g in state.gate_refs if g["gate"] == "G1"]
        if g1 and g1[-1] is not None and (parse_dt(held) or g1[-1]) <= g1[-1]:
            held = (g1[-1] + dt.timedelta(seconds=1)).isoformat(timespec="seconds")
        endings: list[G0bEnding] = []

        def decide(record: dict[str, Any], gid: str) -> dict[str, Any]:
            gate_record, ending = decide_g0b(b_root, ledger.writer, record, gate_record_id=gid, opened_at=held, at=held,
                                             countersigner=b_z3, allow_test_keys=allow_test_keys)
            endings.extend([ending] if ending is not None else [])
            return gate_record

        state, _gate_record = _hold_gate(ledger, state, "G0b", decide)
        # The node writes the decision only: the end G0b gives the run is written after this node's checkpoint, which
        # knows the decision (#267). Written here, a Z3 that failed at it left a decision the checkpoint did not know,
        # and the resume ran G0b again into "decided in the audit log" (exit 8).
        if not endings:
            return state                                    # RUNNING: the run goes on
        if endings[0].status == "ABORTED":                  # 02 section 1.4: as for G0a, the run is closed by _close_run
            pending = _pending_close(ledger, "ABORTED", f"G0b VERIFY_FAILED: {endings[0].reason}")
            return state.model_copy(update={"pending_close": pending})
        return state.model_copy(update={"status": "SUSPENDED", "abort_reason": endings[0].reason})

    def node_suspended_wait(state: RunState, _resume: Any) -> RunState:
        if state.status == "SUSPENDED" and state.pending_close is None:
            ledger = _ledger_of(state_dir, state)
            # the status change G0b decided (gates.writer.end_run_after_g0b), now that the checkpoint knows the decision;
            # when Z3 fails at it, the run is SUSPENDED all the same (_suspend_on_rejected_anchor). A run SUSPENDED in its
            # log does not come here: resume_run sends a SUSPENDED run to G0a
            g0b = [g for g in state.gate_refs if g["gate"] == "G0b"]
            ending = G0bEnding("SUSPENDED", state.abort_reason or "", len(g0b), g0b[-1]["decided_at"])
            record = {**run_state_to_run_record(state), "status": ledger.audit_status()}  # the change starts from the log's
            end_run_after_g0b(ledger.writer, record, ending, countersigner=b_z3)
            interrupt({"kind": "suspended_wait", "gate": "G0b", "subject_hash": None, "deadline": None})
        return state

    def node_m1_finish(state: RunState, _resume: Any) -> RunState:
        if _halted(state):
            return state        # a gate ended or suspended the run: there is nothing to finish
        ledger = _ledger_of(state_dir, state)
        artifact_payload = {
            "run_id": state.run_id,
            "engagement_id": state.engagement_id,
            "run_kind": state.run_kind,
            "repo_commit": state.repo_commit,
            "engagement_hash": state.engagement_hash,
            "initiator": state.initiator_claim.get("signer") if isinstance(state.initiator_claim, dict) else None,
        }
        artifact_hash = content_hash(artifact_payload)
        effect_key = f"{state.run_id}:m1_finish:emit_artifact"
        executed = ledger.record_side_effect(effect_key, {"artifact_hash": artifact_hash})
        if executed and cas_root is not None:
            kp = kek_provider or LocalKekProvider(
                load_or_create_checkpoint_key(state_dir),
                tombstone_dir=Path(cas_root) / ".kek-tombstones",
            )
            store = FilesystemContentStore(
                cas_root,
                engagement_id=state.engagement_id,
                kek_provider=kp,
                authorized_run_id=state.run_id,
            )
            store.put(
                json.dumps(artifact_payload, ensure_ascii=False, sort_keys=True).encode("utf-8"),
                media_type="application/json",
                data_class=state.data_class,
                retention_days=30,
                run_id=state.run_id,
                producer_node="m1_finish",
                now=at,
            )
        if executed and on_m1_finish is not None:
            on_m1_finish(state)
        effects = list(state.executed_side_effects)
        if effect_key not in effects:
            effects.append(effect_key)

        audit_ids = list(state.audit_event_ids)
        if defer_close:
            return state.model_copy(update={
                "pending_close": state.pending_close or _pending_close(ledger, "COMPLETED", None, artifact_hash),
                "executed_side_effects": effects, "final_artifact_hash": artifact_hash, "updated_at": _now_iso()})
        ev_key = f"{state.run_id}:m1_finish"
        ledger.append_audit("run_completed", ev_key, {"from": ledger.audit_status(), "final_artifact_hash": artifact_hash})
        if ev_key not in audit_ids:
            audit_ids.append(ev_key)

        updated = state.model_copy(
            update={
                "status": "COMPLETED",
                "executed_side_effects": effects,
                "audit_event_ids": audit_ids,
                "final_artifact_hash": artifact_hash,
                "updated_at": _now_iso(),
            }
        )
        return updated

    order: list[tuple[str, Any]] = [("run_init", node_b_run_init), ("G0a_engagement_check", node_b_g0a)]
    if not lane_a:
        order.append(("G1_invariant_gate", node_b_g1))
    if b_stage:
        order += [("G0b_roe_check", node_b_g0b), ("suspended_wait", node_suspended_wait)]
    order.append(("m1_finish", node_m1_finish))
    graph = StateGraph(RunState)
    for name, node in order:
        graph.add_node(name, node)
    for before, after in zip([START, *(name for name, _ in order)], [*(name for name, _ in order), END]):
        graph.add_edge(before, after)
    return graph.compile(checkpointer=checkpointer)


@dataclass(frozen=True)
class RunOperationResult:
    ok: bool
    run_id: str
    status: str | None
    exit_code: int
    message: str
    state: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def start_run(
    *,
    state_dir: Path,
    run_id: str,
    engagement_path: Path,
    key_registry_path: Path,
    toolkit_path: Path,
    repo_path: Path,
    repo_commit: str,
    root: Path,
    config_dir: str = CONFIG_DIR,
    trigger: Literal["manual", "schedule", "merge", "pull_request"] = "manual",
    pr_origin: Literal["same_repo", "fork"] | None = None,
    run_kind: Literal["initial", "followup", "regression", "lane_a"] = "initial",
    signer_id: str | None = None,
    signer_key_path: Path | None = None,
    allow_test_keys: bool = False,
    at: str | None = None,
    checkpointer: Checkpointer | None = None,
    stop_after_node: str | None = None,
    on_m1_finish: Callable[[RunState], None] | None = None,
    cas_root: Path | None = None,
    kek_provider: KekProvider | None = None,
    countersigner: AnchorCountersigner | None = None,
    plan: str = "white_box",
) -> RunOperationResult:
    """Create and run an M1 orchestrated run (enforcing N-24 / D7 and G0a).

    `plan` "black_box": the run has a B stage, its gates G0a, G1 and G0b are held by gates.writer, each with its
    anchor, so the countersigner is required; the run stops at G1 (WAITING_GATE) until `resume_run` brings the
    approvers.

    The run record is the one `run init` writes (runs.manifest.init_run, #214): the configuration is the directory
    `config_dir` under `root`, and `engagement_path`, `toolkit_path` and `key_registry_path` are the files of that
    directory, so that what G0a verifies is what the record pins by hash."""
    if (at_refused := _refused_at(run_id, at)) is not None:
        return at_refused                                  # #270: before anything is written
    # N-24 / D7: non-lane_a runs MUST be signed by a registered human.
    initiator_claim: dict[str, Any] | None = None
    if run_kind != "lane_a":
        if not signer_id or signer_key_path is None:
            return RunOperationResult(
                ok=False,
                run_id=run_id,
                status=None,
                exit_code=5,
                message="PolicyDenied (N-24/D7): non-lane_a run start requires --sign with a human signer",
            )
        try:
            initiator_claim = _verify_human_signature(
                payload={
                    "kind": "initiator_claim",
                    "run_id": run_id,
                    "run_kind": run_kind,
                    "repo_commit": repo_commit,
                },
                signer_id=signer_id,
                key_path=signer_key_path,
                key_registry_path=key_registry_path,
                allow_test_keys=allow_test_keys,
                at=at,
            )
        except PolicyDenied as exc:
            return RunOperationResult(ok=False, run_id=run_id, status=None, exit_code=5, message=str(exc))
        except SignatureInvalid as exc:
            return RunOperationResult(ok=False, run_id=run_id, status=None, exit_code=4, message=str(exc))

    def refused(message: str) -> RunOperationResult:
        return RunOperationResult(ok=False, run_id=run_id, status=None, exit_code=3, message=message)

    b_stage = plan != "white_box"           # a plan init_run does not know is refused there
    lane_a = run_kind == "lane_a"
    if countersigner is None:
        # every run ends with its Z3-countersigned run_end anchor (E-AUDIT-TAIL, E-AUDIT-ANCHOR-SIG; #258), and every gate
        # decision of a run with a B stage is anchored (gates.writer): without Z3 the run could never be verified
        return refused(f"a run (plan {plan!r}) needs the anchor countersigner (--z3-key, --anchor-state): "
                       "it ends with its countersigned run_end anchor")
    eng_doc = _load_yaml_file(engagement_path)
    if not isinstance(eng_doc, dict):
        return refused("engagement must be a YAML mapping")
    engagement_id = str(eng_doc.get("engagement_id", "eng-unknown"))
    if ENGAGEMENT_ID_RE.fullmatch(engagement_id) is None:
        # the run's audit events carry this id (#214), and an event with a malformed one cannot be written
        return refused(f"engagement_id {engagement_id!r} is malformed")
    try:
        directory = config_path(Path(root), config_dir)
        for given, name in ((engagement_path, "engagement.yaml"), (toolkit_path, "toolkit.yaml"),
                            (key_registry_path, "key-registry.yaml")):
            if Path(given).resolve() != (directory / name).resolve():
                return refused(f"{given} is not {name} of the configuration directory {config_dir!r} under {root}")
        record = init_run(Path(root), run_id=run_id, repo_commit=repo_commit, trigger=trigger, plan=plan,
                          config_dir=config_dir, run_kind=run_kind, pr_origin=pr_origin)
        claimant: Approver | None = None
        if not lane_a:
            # the same person, by the signed and anchored initiator_claim that run_init writes (E-RUN-CLAIM; #258: every
            # run but a Lane A one, whose initiators stay empty)
            person = _find_person(_load_yaml_file(key_registry_path), str(signer_id)) or {}
            roles = [str(r) for r in person.get("roles") or [] if isinstance(r, str)]
            if not roles or signer_key_path is None:
                return refused(f"{signer_id} has no role in the key registry: they cannot claim run {run_id}")
            claimant = Approver(str(signer_id), roles[0], crypto.load_private_pem(signer_key_path))
    except (ValueError, KeyError, OSError, RecordInvalid) as exc:
        return refused(f"the run record cannot be made: {exc}")
    data_class: Literal["P", "C"] = "P" if record["data_class"] == "P" else "C"

    cp = checkpointer or default_sqlite_checkpointer(state_dir, encrypted=(data_class == "C"))
    if (Path(state_dir) / "runs" / run_id).exists():
        # a run is started once (`run resume` goes on with it), unless it did not reach its first checkpoint: then its
        # log holds no more than what run_init writes with its anchors, and run_init runs again (#264)
        existing = open_run_ledger(state_dir, run_id)
        problem = ("it has a checkpoint" if cp.get_latest(run_id) is not None or existing is None
                   else _run_init_problem(existing.read_audit_events(), record, claimant))
        if problem is not None:
            return refused(f"run {run_id} exists ({problem}): a run is started once (`run resume` goes on with it)")
    graph = build_m1_graph(
        state_dir=state_dir,
        engagement_path=engagement_path,
        key_registry_path=key_registry_path,
        toolkit_path=toolkit_path,
        checkpointer=cp,
        allow_test_keys=allow_test_keys,
        at=at,
        on_m1_finish=on_m1_finish,
        cas_root=cas_root,
        kek_provider=kek_provider,
        b_stage=b_stage,
        lane_a=lane_a,
        root=Path(root),
        countersigner=countersigner,
        claimant=claimant,
        defer_close=countersigner is not None,
    )
    initial = new_run_state(record, repo_path=str(repo_path), at=_now_iso(), initiator_claim=initiator_claim)
    ledger = _ledger_of(state_dir, initial, countersigner)
    ledger.write_snapshot(initial)  # the run exists from here on, whatever happens before its first checkpoint
    try:
        final_state: RunState = graph.invoke(
            initial,
            thread_id=run_id,
            durability="sync",
            stop_after_node=stop_after_node,
            kill_check=ledger.read_kill_switch,
            on_checkpoint=ledger.write_snapshot,
            on_kill=_on_kill(ledger) if countersigner is not None else None,
        )
    except AuditUnavailable as exc:
        return _log_not_written(run_id, ledger, cp, exc)
    except (AnchorRejected, Z3Unavailable) as exc:
        if cp.get_latest(run_id) is None:
            # run_init's anchor: the run has not started, and its log holds what was anchored, no more (#264)
            return RunOperationResult(ok=False, run_id=run_id, status=None, exit_code=9, message=(
                f"run {run_id} did not start: {type(exc).__name__}: {exc}; `run start` it again, with the same run id, "
                "once the countersigner signs"))
        # from the last checkpoint, not from the initial state: the record keeps what the run had reached (#214)
        try:
            reached = _state_of_run(ledger, cp)
        except IntegrityError as error:     # another run's checkpoint is not suspended, nor its log written (#279)
            return RunOperationResult(ok=False, run_id=run_id, status="FAILED", exit_code=8, message=str(error))
        suspended = _suspend_on_rejected_anchor(ledger, cp, reached or initial, exc, at)
        return RunOperationResult(ok=False, run_id=run_id, status=suspended.status, exit_code=9, message=str(exc), state=suspended.model_dump(mode="json"))
    except SignatureInvalid as exc:
        return RunOperationResult(ok=False, run_id=run_id, status="ABORTED", exit_code=4, message=str(exc))
    except PolicyDenied as exc:
        return RunOperationResult(ok=False, run_id=run_id, status="FAILED", exit_code=5, message=str(exc))
    except IntegrityError as exc:
        return RunOperationResult(ok=False, run_id=run_id, status="FAILED", exit_code=8, message=str(exc))

    final_state = _settle_suspended_wait(ledger, cp, final_state)
    try:
        final_state, rejected = _close_run(ledger, cp, final_state, countersigner,
                                           trust=_LogTrust(key_registry_path, toolkit_path, allow_test_keys))
    except IntegrityError as exc:     # the log does not verify: its run_end is not sent (#277)
        return RunOperationResult(ok=False, run_id=run_id, status="FAILED", exit_code=8, message=str(exc))
    if rejected is not None:
        return RunOperationResult(ok=False, run_id=run_id, status=final_state.status, exit_code=9, message=str(rejected),
                                  state=final_state.model_dump(mode="json"))
    stopped = _b_stage_result(run_id, final_state, "started")
    if stopped is not None:
        return stopped
    return RunOperationResult(
        ok=True,
        run_id=run_id,
        status=final_state.status,
        exit_code=0,
        message=f"run {run_id} is {final_state.status}",
        state=final_state.model_dump(mode="json"),
    )


def get_run_status(
    *,
    state_dir: Path,
    run_id: str,
    use_status_exit_code: bool = False,
    checkpointer: Checkpointer | None = None,
) -> RunOperationResult:
    """Inspect run status without mutating checkpoints (LG-03)."""
    ledger = open_run_ledger(state_dir, run_id)
    snap: RunState | None = None
    if ledger is not None:
        reader = checkpointer
        if reader is None and (Path(state_dir) / "checkpoints.sqlite").exists():
            reader = default_sqlite_checkpointer(state_dir, encrypted=(ledger.data_class == "C"))
        try:
            snap = _state_of_run(ledger, reader, write=False)  # status changes nothing (LG-03)
        except IntegrityError as exc:
            return RunOperationResult(ok=False, run_id=run_id, status="FAILED", exit_code=8, message=str(exc))
    elif checkpointer is not None:
        cp = checkpointer.get_latest(run_id)
        if cp is not None:
            snap = RunState.model_validate(cp.state)
    if snap is None:
        return RunOperationResult(ok=False, run_id=run_id, status=None, exit_code=6, message=f"run {run_id!r} not found")
    code = STATUS_EXIT_CODES.get(snap.status, 15) if use_status_exit_code else 0
    return RunOperationResult(
        ok=True,
        run_id=run_id,
        status=snap.status,
        exit_code=code,
        message=f"run {run_id}: {snap.status} (node={snap.current_node})",
        state=snap.model_dump(mode="json"),
    )


def abort_run(
    *,
    state_dir: Path,
    run_id: str,
    reason: str,
    signer_id: str,
    signer_key_path: Path,
    key_registry_path: Path,
    allow_test_keys: bool = False,
    at: str | None = None,
    checkpointer: Checkpointer | None = None,
    countersigner: AnchorCountersigner | None = None,
    toolkit_path: Path | None = None,
) -> RunOperationResult:
    """Set external kill switch and transition run to ABORTED (docs/08 §4.2). With the countersigner it takes
    `toolkit_path` too: the audit log is verified against the key registry and the toolkit before its run_end is sent
    to Z3 (#277), and without it nothing is written (exit 3)."""
    if (at_refused := _refused_at(run_id, at)) is not None:
        return at_refused                                  # #270: before the kill switch and anything else is written
    ledger = open_run_ledger(state_dir, run_id, countersigner=countersigner)
    if ledger is None:
        return RunOperationResult(ok=False, run_id=run_id, status=None, exit_code=6, message=f"run {run_id!r} not found")
    cp = checkpointer or default_sqlite_checkpointer(state_dir, encrypted=(ledger.data_class == "C"))
    try:
        snap = _state_of_run(ledger, cp)
    except IntegrityError as exc:
        return RunOperationResult(ok=False, run_id=run_id, status="FAILED", exit_code=8, message=str(exc))
    if snap is None:
        return RunOperationResult(ok=False, run_id=run_id, status=None, exit_code=6, message=f"run {run_id!r} not found")
    if snap.status in TERMINAL_STATUSES:
        unended = "" if ledger.audit_status() in TERMINAL_STATUSES else (
            f"; its log is still {ledger.audit_status()}: `run resume` with the countersigner writes its end (#260)")
        return RunOperationResult(
            ok=False,
            run_id=run_id,
            status=snap.status,
            exit_code=7,
            message=f"cannot abort run {run_id!r} in terminal status {snap.status}{unended}",
        )
    if snap.pending_close is not None:
        # every node has run and the end of the run is decided (its status and time are fixed in pending_close): what
        # is left is its run_end anchor, which `run resume` writes. An abort would rewrite that end (#258)
        return RunOperationResult(ok=False, run_id=run_id, status=snap.status, exit_code=7, message=(
            f"cannot abort run {run_id!r}: it ends {snap.pending_close.get('status')} and waits for its run_end anchor "
            "(`run resume` with the countersigner writes it)"))
    try:
        _verify_human_signature(
            payload={"kind": "run_abort", "run_id": run_id, "reason": reason},
            signer_id=signer_id,
            key_path=signer_key_path,
            key_registry_path=key_registry_path,
            allow_test_keys=allow_test_keys,
            at=at,
        )
    except SignatureInvalid as exc:
        return RunOperationResult(ok=False, run_id=run_id, status=snap.status, exit_code=4, message=str(exc))
    except PolicyDenied as exc:
        return RunOperationResult(ok=False, run_id=run_id, status=snap.status, exit_code=5, message=str(exc))
    trust: _LogTrust | None = None
    if countersigner is not None:
        if toolkit_path is None:
            # the log is verified before Z3 countersigns its run_end (#277), against the registry the toolkit pins
            return RunOperationResult(ok=False, run_id=run_id, status=snap.status, exit_code=3, message=(
                f"aborting run {run_id} with the countersigner needs --toolkit: its audit log is verified before its "
                "run_end is sent to Z3; nothing is written"))
        trust = _LogTrust(key_registry_path, toolkit_path, allow_test_keys)
        try:
            trust.check(run_id)     # a toolkit that cannot be read, or a registry it does not trust: before anything is written
        except IntegrityError as exc:
            return RunOperationResult(ok=False, run_id=run_id, status=snap.status, exit_code=8,
                                      message=f"{exc}; nothing is written")

    try:
        flight = ledger.writer.in_flight()
    except AuditUnavailable as exc:
        return _log_not_written(run_id, ledger, cp, exc)
    if flight is not None:
        # an anchor Z3 signed is not in the log, and nothing is written before it (#266): `run resume` writes it
        return _log_not_written(run_id, ledger, cp, AnchorInFlight(
            f"the anchor {flight['key']!r} was sent to Z3 at {flight['ts']} and is not in the log: `run resume` holds "
            "its step again before the run is aborted"))
    # Write kill switch BEFORE acquiring checkpoint lock so long-running nodes see it immediately (LG-06).
    ledger.write_kill_switch(reason, signer_id)
    if countersigner is not None:
        # the kill switch and its event are written at once, whatever Z3 does; the status change to ABORTED is written
        # with the run_end anchor (_close_run). Until then the run keeps its status, with ABORTED pending
        with cp.run_lock(run_id):
            ledger.append_audit("run_aborted", f"{run_id}:aborted", {"reason": reason, "signer": signer_id},
                                ts=_not_before_the_log(ledger, _now_iso()))     # after the line before it (#273)
        waiting = _checkpoint_again(ledger, cp, snap.model_copy(
            update={"pending_close": _pending_close(ledger, "ABORTED", reason), "updated_at": _now_iso()}))
        try:
            updated, rejected = _close_run(ledger, cp, waiting, countersigner, _resumer_of(waiting, signer_id, signer_key_path),
                                           trust=trust)
        except PolicyDenied as exc:
            return RunOperationResult(ok=False, run_id=run_id, status=waiting.status, exit_code=5, message=str(exc),
                                      state=waiting.model_dump(mode="json"))
        except IntegrityError as exc:     # the log does not verify: its run_end is not sent (#277)
            return RunOperationResult(ok=False, run_id=run_id, status="FAILED", exit_code=8, message=str(exc),
                                      state=waiting.model_dump(mode="json"))
        if rejected is not None:
            return RunOperationResult(ok=False, run_id=run_id, status=updated.status, exit_code=9, message=str(rejected),
                                      state=updated.model_dump(mode="json"))
        return RunOperationResult(ok=True, run_id=run_id, status="ABORTED", exit_code=0,
                                  message=f"run {run_id} aborted: {reason}", state=updated.model_dump(mode="json"))
    with cp.run_lock(run_id):
        updated = snap.model_copy(update={"status": "ABORTED", "abort_reason": reason, "pending_close": None,
                                          "current_node": None, "updated_at": _now_iso()})
        latest = cp.get_latest(run_id)
        cp.put(
            thread_id=run_id,
            node=snap.current_node or (latest.node if latest else END),
            next_node=END,
            state=updated,
            parent_checkpoint_id=latest.checkpoint_id if latest else None,
        )
        ledger.write_snapshot(updated)
        ledger.append_audit("run_aborted", f"{run_id}:aborted", {"reason": reason, "signer": signer_id})
    return RunOperationResult(
        ok=True,
        run_id=run_id,
        status="ABORTED",
        exit_code=0,
        message=f"run {run_id} aborted: {reason}",
        state=updated.model_dump(mode="json"),
    )


def resume_run(
    *,
    state_dir: Path,
    run_id: str,
    engagement_path: Path,
    key_registry_path: Path,
    toolkit_path: Path,
    signer_id: str | None = None,
    signer_key_path: Path | None = None,
    allow_test_keys: bool = False,
    at: str | None = None,
    checkpointer: Checkpointer | None = None,
    stop_after_node: str | None = None,
    on_m1_finish: Callable[[RunState], None] | None = None,
    countersigner: AnchorCountersigner | None = None,
    root: Path | None = None,
    invariants: str | None = None,
    approvers: list[Approver] | None = None,
) -> RunOperationResult:
    """Resume an interrupted/crashed/suspended/stopped run from its last synced checkpoint.

    A run with a B stage needs `root` (what its configuration paths are relative to) and the countersigner. Waiting at
    G1, it goes on with `invariants` (a path under `root`) and the `approvers`. SUSPENDED by G0b, or by an anchor Z3 did
    not give a node (#264), it goes on with the signature of its run_owner or an initiator
    (runs.resume.resume_suspended_run), and G0a (and G0b) are verified again."""
    if (at_refused := _refused_at(run_id, at)) is not None:
        return at_refused                                  # #270: before anything is written
    ledger = open_run_ledger(state_dir, run_id, countersigner=countersigner)
    if ledger is None:
        return RunOperationResult(ok=False, run_id=run_id, status=None, exit_code=6, message=f"run {run_id!r} not found")
    cp = checkpointer or default_sqlite_checkpointer(state_dir, encrypted=(ledger.data_class == "C"))
    try:
        snap = _state_of_run(ledger, cp)
    except IntegrityError as exc:
        return RunOperationResult(ok=False, run_id=run_id, status="FAILED", exit_code=8, message=str(exc))
    if snap is None:
        return RunOperationResult(ok=False, run_id=run_id, status=None, exit_code=6, message=f"run {run_id!r} not found")
    if snap.status in TERMINAL_STATUSES and (countersigner is None or ledger.audit_status() in TERMINAL_STATUSES):
        # a run ended without a countersigner has ended as its nodes left it (_close_run); with one, a run whose log has
        # not ended is ended below (#260)
        unended = "" if ledger.audit_status() in TERMINAL_STATUSES else (
            f"; its log is still {ledger.audit_status()}: `run resume` with the countersigner writes its end (#260)")
        return RunOperationResult(
            ok=False,
            run_id=run_id,
            status=snap.status,
            exit_code=7,
            message=f"cannot resume run {run_id!r} in terminal status {snap.status}{unended}",
        )
    if snap.status in TERMINAL_STATUSES:
        # the checkpoint has ended the run and its log has not (#260: the graph checkpointed the kill switch as ABORTED
        # with no pending_close, and the process died before Z3 was asked): only its end is written, no node runs
        if snap.pending_close is None:
            # its end is checkpointed before Z3 is asked: a request sent again is the same request. The graph before
            # #260 took the end's time when it asked Z3: a run_end Z3 was sent then is in flight at that time (#266),
            # and is the request sent again
            try:
                noted = ledger.writer.in_flight()
                sent = ledger.writer.in_flight_time() if noted is not None and str(noted["key"]).endswith(
                    ":END:audit_anchor:run_end") else None
            except AuditUnavailable as exc:
                return _log_not_written(run_id, ledger, cp, exc)
            snap = _checkpoint_again(ledger, cp, snap.model_copy(update={
                "pending_close": _pending_close(ledger, snap.status, snap.abort_reason, ts=sent),
                "updated_at": _now_iso()}))
    if snap.status == "STOPPED":
        if not signer_id or signer_key_path is None:
            return RunOperationResult(
                ok=False,
                run_id=run_id,
                status=snap.status,
                exit_code=5,
                message="resuming a STOPPED run requires test_lead signature",
            )
        try:
            _verify_human_signature(
                payload={"kind": "run_resume", "run_id": run_id},
                signer_id=signer_id,
                key_path=signer_key_path,
                key_registry_path=key_registry_path,
                require_roles={"test_lead"},
                allow_test_keys=allow_test_keys,
                at=at,
            )
        except PolicyDenied as exc:
            return RunOperationResult(ok=False, run_id=run_id, status=snap.status, exit_code=5, message=str(exc))
        except SignatureInvalid as exc:
            return RunOperationResult(ok=False, run_id=run_id, status=snap.status, exit_code=4, message=str(exc))
    elif signer_id and signer_key_path is not None:
        try:
            _verify_human_signature(
                payload={"kind": "run_resume", "run_id": run_id},
                signer_id=signer_id,
                key_path=signer_key_path,
                key_registry_path=key_registry_path,
                allow_test_keys=allow_test_keys,
                at=at,
            )
        except PolicyDenied as exc:
            return RunOperationResult(ok=False, run_id=run_id, status=snap.status, exit_code=5, message=str(exc))
        except SignatureInvalid as exc:
            return RunOperationResult(ok=False, run_id=run_id, status=snap.status, exit_code=4, message=str(exc))

    if snap.pending_close is not None:
        # every node has run; what is left is the status change that ends the run and its run_end anchor (_close_run)
        if countersigner is None:
            return RunOperationResult(ok=False, run_id=run_id, status=snap.status, exit_code=5, message=(
                f"run {run_id} waits for its run_end anchor ({snap.pending_close.get('status')} pending): "
                "resume it with the countersigner (--z3-key, --anchor-state)"))
        resumer = _resumer_of(snap, signer_id, signer_key_path)
        if snap.status == "SUSPENDED" and resumer is None:
            return RunOperationResult(ok=False, run_id=run_id, status=snap.status, exit_code=5, message=(
                f"resuming SUSPENDED run {run_id} requires the signature of its run_owner or an initiator (03 section 5.6)"))
        try:
            closed, rejected = _close_run(ledger, cp, snap, countersigner, resumer,
                                          trust=_LogTrust(key_registry_path, toolkit_path, allow_test_keys))
        except PolicyDenied as exc:
            return RunOperationResult(ok=False, run_id=run_id, status=snap.status, exit_code=5, message=str(exc))
        except IntegrityError as exc:     # the log does not verify: its run_end is not sent (#277)
            return RunOperationResult(ok=False, run_id=run_id, status="FAILED", exit_code=8, message=str(exc))
        if rejected is not None:
            return RunOperationResult(ok=False, run_id=run_id, status=closed.status, exit_code=9, message=str(rejected),
                                      state=closed.model_dump(mode="json"))
        return RunOperationResult(ok=True, run_id=run_id, status=closed.status, exit_code=0,
                                  message=f"run {run_id} resumed -> {closed.status}", state=closed.model_dump(mode="json"))

    if countersigner is None:
        # the run would go on to its end, and that end is written with its countersigned run_end anchor (#258)
        return RunOperationResult(ok=False, run_id=run_id, status=snap.status, exit_code=3, message=(
            f"resuming run {run_id} needs the anchor countersigner (--z3-key, --anchor-state): "
            "it ends with its countersigned run_end anchor"))
    if root is None:            # the countersigner is checked above, for every run
        return RunOperationResult(ok=False, run_id=run_id, status=snap.status, exit_code=3, message=(
            f"resuming run {run_id} needs --root (what its configuration paths are relative to): its gates are held "
            "by gates.writer"))
    events = ledger.read_audit_events()
    if "run_init" in snap.completed_nodes and not any(
            e.get("event_type") == "audit_anchor" and (e.get("payload") or {}).get("reason") == "run_created" for e in events):
        # started on the graph before #258 (run_init wrote run_created with no anchor, nobody claimed the run, G0a had
        # no gate record): that graph is gone and the run's log can never be verified. `run abort` ends it. (A run whose
        # run_init did not reach its first checkpoint has no checkpoint to resume from: `run start` runs it again, #264)
        return RunOperationResult(ok=False, run_id=run_id, status=snap.status, exit_code=3, message=(
            f"run {run_id} was started on the graph before #258 (its run_created has no anchor): it is not resumed; "
            "`run abort` ends it, and a new run starts on the gate path"))
    b_stage = has_b_stage(snap.base_record)
    command = Command(resume={"invariants": invariants, "approvers": list(approvers or [])})
    if snap.status == "SUSPENDED" or (snap.pending_interrupt is not None and snap.pending_interrupt.kind == "suspended_wait"):
        # SUSPENDED by G0b, or by an anchor Z3 did not give a node (#264): leaving SUSPENDED takes a signed run_resume
        resumer = _resumer_of(snap, signer_id, signer_key_path)
        if resumer is None:
            return RunOperationResult(ok=False, run_id=run_id, status="SUSPENDED", exit_code=5, message=(
                f"resuming SUSPENDED run {run_id} requires the signature of its run_owner or an initiator (03 section 5.6)"))
        record = run_state_to_run_record(snap)
        record["status"] = "SUSPENDED"          # what the log says; a process that died at the wait left WAITING_GATE
        try:
            _logged_suspended(ledger, at)   # a process that died between the checkpoint and the log line of its suspension
            flight = None if at is not None else ledger.writer.in_flight_time()   # a resume Z3 signed, not written (#266)
            resume_suspended_run(Path(root), ledger.writer, record, person_id=resumer.signer_id, key=resumer.key,
                                 at=at or flight or _now_iso(),
                                 countersigner=countersigner,
                                 allow_test_keys=allow_test_keys, node=_controller_node(ledger) or "resume")
        except AuditUnavailable as exc:
            return _log_not_written(run_id, ledger, cp, exc)
        except ValueError as exc:
            return RunOperationResult(ok=False, run_id=run_id, status="SUSPENDED", exit_code=5, message=str(exc))
        except (AnchorRejected, Z3Unavailable) as exc:
            # nothing of the resume is written (its lines go with their anchor): the run is SUSPENDED as it was
            if ledger.writer.in_flight() is None:       # nothing is written before an anchor in flight (#266)
                _log_refusal(ledger, exc, at)
            return RunOperationResult(ok=False, run_id=run_id, status="SUSPENDED", exit_code=9, message=str(exc),
                                      state=snap.model_dump(mode="json"))
        snap = _checkpoint_again(ledger, cp, _with_record(snap, record).model_copy(update={"pending_interrupt": None}))
        command = Command(goto="G0a_engagement_check")       # every resume verifies the engagement (and the ROE) again
    graph = build_m1_graph(
        state_dir=state_dir,
        engagement_path=engagement_path,
        key_registry_path=key_registry_path,
        toolkit_path=toolkit_path,
        checkpointer=cp,
        allow_test_keys=allow_test_keys,
        at=at,
        on_m1_finish=on_m1_finish,
        defer_close=countersigner is not None,
        b_stage=b_stage,
        lane_a=snap.run_kind == "lane_a",
        root=root,
        countersigner=countersigner,
    )
    try:
        final_state: RunState = graph.invoke(
            command,
            thread_id=run_id,
            durability="sync",
            stop_after_node=stop_after_node,
            kill_check=ledger.read_kill_switch,
            on_checkpoint=ledger.write_snapshot,
            on_kill=_on_kill(ledger) if countersigner is not None else None,
        )
    except AuditUnavailable as exc:
        return _log_not_written(run_id, ledger, cp, exc)
    except (AnchorRejected, Z3Unavailable) as exc:
        # a node's anchor (G0a and G1 of every run, #258): as in start_run, from the last checkpoint
        try:
            reached = _state_of_run(ledger, cp)
        except IntegrityError as error:     # another run's checkpoint is not suspended, nor its log written (#279)
            return RunOperationResult(ok=False, run_id=run_id, status="FAILED", exit_code=8, message=str(error))
        suspended = _suspend_on_rejected_anchor(ledger, cp, reached or snap, exc, at)
        return RunOperationResult(ok=False, run_id=run_id, status=suspended.status, exit_code=9, message=str(exc),
                                  state=suspended.model_dump(mode="json"))
    except SignatureInvalid as exc:
        return RunOperationResult(ok=False, run_id=run_id, status=snap.status, exit_code=4, message=str(exc))
    except PolicyDenied as exc:
        return RunOperationResult(ok=False, run_id=run_id, status=snap.status, exit_code=5, message=str(exc))
    except IntegrityError as exc:
        return RunOperationResult(ok=False, run_id=run_id, status="FAILED", exit_code=8, message=str(exc))

    final_state = _settle_suspended_wait(ledger, cp, final_state)
    try:
        final_state, rejected = _close_run(ledger, cp, final_state, countersigner,
                                           trust=_LogTrust(key_registry_path, toolkit_path, allow_test_keys))
    except IntegrityError as exc:     # the log does not verify: its run_end is not sent (#277)
        return RunOperationResult(ok=False, run_id=run_id, status="FAILED", exit_code=8, message=str(exc))
    if rejected is not None:
        return RunOperationResult(ok=False, run_id=run_id, status=final_state.status, exit_code=9, message=str(rejected),
                                  state=final_state.model_dump(mode="json"))
    stopped = _b_stage_result(run_id, final_state, "resumed")
    if stopped is not None:
        return stopped
    return RunOperationResult(
        ok=True,
        run_id=run_id,
        status=final_state.status,
        exit_code=0,
        message=f"run {run_id} resumed -> {final_state.status}",
        state=final_state.model_dump(mode="json"),
    )
