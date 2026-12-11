# SPDX-License-Identifier: Apache-2.0
"""Full M2 GateService: G1/G2/GB lifecycle, timeouts, separation of duties, and ASI09 spot checks (M2-X5/M2-X7; #160)."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from ..errors import PolicyDenied
from ..keys import crypto, yamlstrict
from ..keys.canonical import content_hash, signing_payload
from ..keys.registry import (
    REQUIRED_AUTOMATION,
    by_fingerprint,
    parse_dt,
    signature_ok,
    test_only_private_name,
)

# docs/03 §6.2: default gate timeouts in hours
DEFAULT_GATE_TIMEOUT_HOURS: dict[str, int] = {
    "claim_run": 7 * 24,
    "G1": 7 * 24,
    "G2": 7 * 24,
    "G3": 7 * 24,
    "G4": 3 * 24,
    "G5": 24,
    "GB": 24,
}

_SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_iso(ts: str) -> dt.datetime:
    parsed = parse_dt(ts)
    if parsed is None:
        raise ValueError(f"invalid RFC 3339 timestamp: {ts!r}")
    return parsed


def _format_iso(ts: dt.datetime) -> str:
    return ts.astimezone(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def add_business_days(start: dt.datetime, days: int) -> dt.datetime:
    """Advance `start` by `days` business days (Mon–Fri) for ASI09 5-business-day SLA (M2-X7)."""
    cur = start
    added = 0
    while added < days:
        cur = cur + dt.timedelta(days=1)
        if cur.weekday() < 5:
            added += 1
    return cur


def compute_approval_hash(
    *,
    gate: str,
    subject_hash: str,
    outcome: str,
    decisions: list[dict[str, Any]],
) -> str:
    """Canonical approval hash for idempotent submission vs conflicting resubmission (docs/08 §4.2)."""
    return content_hash({
        "gate": gate,
        "subject_hash": subject_hash,
        "outcome": outcome,
        "decisions": decisions,
    })


def sort_presentation_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort gate presentation items deterministically by severity then item_id."""
    return sorted(
        items,
        key=lambda it: (
            _SEVERITY_RANK.get(str(it.get("severity", "info")).lower(), 99),
            str(it.get("item_id", "")),
        ),
    )


@dataclass(frozen=True)
class GateOpResult:
    ok: bool
    gate_id: str
    exit_code: int
    status: str | None
    message: str
    idempotent: bool = False
    next_run_status: str | None = None
    record: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SpotCheckSelection:
    run_id: str
    confirmed_sampled: tuple[str, ...]
    g2_sampled: tuple[str, ...]
    reviewer_id: str
    created_at: str
    deadline: str
    completed_at: str | None = None
    overdue: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _deterministic_sample(run_id: str, pool: list[str], min_count: int, ratio: float = 0.10) -> tuple[str, ...]:
    if not pool:
        return ()
    target = min(len(pool), max(min_count, math.ceil(len(pool) * ratio)))
    ranked = sorted(
        pool,
        key=lambda item: hashlib.sha256(f"{run_id}:{item}".encode("utf-8")).hexdigest(),
    )
    return tuple(sorted(ranked[:target]))


def select_asi09_spot_checks(
    *,
    run_id: str,
    confirmed_cluster_ids: list[str],
    g2_decision_item_ids: list[str],
    reviewer_id: str,
    original_approvers: set[str],
    initiators: set[str],
    created_at: str,
    completed_at: str | None = None,
) -> SpotCheckSelection:
    """Create and validate an ASI09 spot-check assignment (docs/06 §1.1, M2-X7).

    Rules:
    - Samples >=10% (min 3) of CONFIRMED_* verdicts and >=10% (min 2) of G2 decisions.
    - Reviewer MUST NOT be an original approver, initiator, or automation account.
    - Must be completed within 5 business days (otherwise overdue=True).
    """
    if reviewer_id.strip().lower() in REQUIRED_AUTOMATION:
        raise PolicyDenied(f"automation account {reviewer_id!r} cannot be an ASI09 spot-check reviewer")
    if reviewer_id in original_approvers:
        raise PolicyDenied(f"ASI09 reviewer {reviewer_id!r} cannot be an original gate approver")
    if reviewer_id in initiators:
        raise PolicyDenied(f"ASI09 reviewer {reviewer_id!r} cannot be a run initiator")

    start_dt = _parse_iso(created_at)
    deadline_dt = add_business_days(start_dt, 5)
    overdue = False
    if completed_at is not None:
        comp_dt = _parse_iso(completed_at)
        overdue = comp_dt > deadline_dt

    return SpotCheckSelection(
        run_id=run_id,
        confirmed_sampled=_deterministic_sample(run_id, confirmed_cluster_ids, min_count=3, ratio=0.10),
        g2_sampled=_deterministic_sample(run_id, g2_decision_item_ids, min_count=2, ratio=0.10),
        reviewer_id=reviewer_id,
        created_at=_format_iso(start_dt),
        deadline=_format_iso(deadline_dt),
        completed_at=completed_at,
        overdue=overdue,
    )


class GateService:
    """File-backed M2 Gate Service managing gate lifecycle, timeouts, idempotency, SoD, and presentation packages."""

    def __init__(self, state_dir: Path) -> None:
        self._gates_dir = Path(state_dir) / "gates"
        self._gates_dir.mkdir(parents=True, exist_ok=True)

    def _gate_path(self, gate_id: str) -> Path:
        return self._gates_dir / f"{gate_id}.json"

    def _load(self, gate_id: str) -> dict[str, Any] | None:
        p = self._gate_path(gate_id)
        if not p.is_file():
            return None
        return dict(json.loads(p.read_text(encoding="utf-8")))

    def _save(self, gate_id: str, data: dict[str, Any]) -> None:
        p = self._gate_path(gate_id)
        tmp = p.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        tmp.replace(p)

    def open_gate(
        self,
        *,
        gate_id: str,
        run_id: str,
        gate: str,
        subject_hash: str,
        items: list[dict[str, Any]],
        initiators: list[str],
        opened_at: str | None = None,
        timeout_hours: int | None = None,
        engagement_not_after: str | None = None,
        roe_not_after: str | None = None,
        require_separation_of_duties: bool = False,
    ) -> dict[str, Any]:
        """Open a pending gate with computed deadline and sorted presentation package."""
        opened_str = opened_at or _now_iso()
        opened_dt = _parse_iso(opened_str)
        default_h = DEFAULT_GATE_TIMEOUT_HOURS.get(gate, 7 * 24)
        hours = min(default_h, timeout_hours) if timeout_hours is not None and timeout_hours > 0 else default_h
        deadline_dt = opened_dt + dt.timedelta(hours=hours)

        if engagement_not_after is not None:
            eng_na = _parse_iso(engagement_not_after)
            if eng_na < deadline_dt:
                deadline_dt = eng_na
        if gate in {"G0b", "G3", "G4", "G5"} and roe_not_after is not None:
            roe_na = _parse_iso(roe_not_after)
            if roe_na < deadline_dt:
                deadline_dt = roe_na

        state: dict[str, Any] = {
            "gate_id": gate_id,
            "run_id": run_id,
            "gate": gate,
            "status": "open",
            "subject_hash": subject_hash,
            "opened_at": _format_iso(opened_dt),
            "deadline": _format_iso(deadline_dt),
            "initiators": list(initiators),
            "require_separation_of_duties": bool(require_separation_of_duties or gate == "G5"),
            "items": sort_presentation_items(items),
            "approval_hash": None,
            "record": None,
        }
        self._save(gate_id, state)
        return state

    def show_gate(self, gate_id: str, *, out_dir: Path | None = None) -> GateOpResult:
        """Return the sorted presentation package for `gate_id` (optionally writing to `out_dir`)."""
        state = self._load(gate_id)
        if state is None:
            return GateOpResult(ok=False, gate_id=gate_id, exit_code=6, status=None, message=f"gate {gate_id!r} not found")
        pkg = {
            "gate_id": state["gate_id"],
            "run_id": state["run_id"],
            "gate": state["gate"],
            "status": state["status"],
            "opened_at": state["opened_at"],
            "deadline": state["deadline"],
            "subject_hash": state["subject_hash"],
            "items": sort_presentation_items(list(state.get("items", []))),
        }
        if out_dir is not None:
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / f"{gate_id}-package.json").write_text(
                json.dumps(pkg, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
                encoding="utf-8",
            )
        return GateOpResult(
            ok=True,
            gate_id=gate_id,
            exit_code=0,
            status=str(state["status"]),
            message=f"gate {gate_id} ({state['gate']}): {state['status']}, {len(pkg['items'])} item(s)",
            record=pkg,
        )

    def submit_decision(
        self,
        *,
        gate_id: str,
        outcome: str,
        decisions: list[dict[str, Any]],
        signatures: list[dict[str, Any]],
        key_registry_path: Path,
        at: str | None = None,
        reason: str | None = None,
    ) -> GateOpResult:
        """Validate and record a signed human GateRecord with idempotency, timeout, SoD, and G2 rules (M2-X5)."""
        state = self._load(gate_id)
        if state is None:
            return GateOpResult(ok=False, gate_id=gate_id, exit_code=6, status=None, message=f"gate {gate_id!r} not found")

        gate_name = str(state["gate"])
        if gate_name == "G2" and outcome == "REJECTED":
            return GateOpResult(
                ok=False,
                gate_id=gate_id,
                exit_code=5,
                status=str(state["status"]),
                message="PolicyDenied: G2 cannot be whole-gate REJECTED; use gate approve with per-item decisions",
            )

        # Normalize G2 undecided items to NEEDS_INFO (M2-X5)
        normalized_decisions = list(decisions)
        if gate_name == "G2":
            decided_ids = {str(d.get("item_id")) for d in normalized_decisions if isinstance(d, dict)}
            for it in state.get("items", []):
                iid = str(it.get("item_id", ""))
                if iid and iid not in decided_ids:
                    normalized_decisions.append({"item_id": iid, "decision": "needs_info", "note": "undecided at G2"})

        app_hash = compute_approval_hash(
            gate=gate_name,
            subject_hash=str(state["subject_hash"]),
            outcome=outcome,
            decisions=normalized_decisions,
        )

        # Idempotent replay vs conflict (docs/08 §4.2)
        if state["status"] != "open":
            if state.get("approval_hash") == app_hash:
                return GateOpResult(
                    ok=True,
                    gate_id=gate_id,
                    exit_code=0,
                    status=str(state["status"]),
                    message=f"gate {gate_id} already decided with identical approval_hash (idempotent)",
                    idempotent=True,
                    record=state.get("record"),
                )
            return GateOpResult(
                ok=False,
                gate_id=gate_id,
                exit_code=7,
                status=str(state["status"]),
                message=f"state conflict: gate {gate_id!r} already decided with a different approval_hash",
            )

        # Timeout check (docs/03 §6.2)
        at_str = at or _now_iso()
        at_dt = _parse_iso(at_str)
        deadline_dt = _parse_iso(str(state["deadline"]))
        if at_dt > deadline_dt:
            return GateOpResult(
                ok=False,
                gate_id=gate_id,
                exit_code=7,
                status="open",
                message=f"gate {gate_id!r} timed out at {state['deadline']}; cannot accept late human decision",
            )

        # Verify signatures against key-registry (M2-X5: reject forged / unsigned / revoked)
        if not signatures:
            return GateOpResult(
                ok=False,
                gate_id=gate_id,
                exit_code=4,
                status="open",
                message="signature_invalid: GateRecord has no signatures",
            )
        registry = yamlstrict.load(key_registry_path.read_text(encoding="utf-8"))
        if not isinstance(registry, dict):
            return GateOpResult(ok=False, gate_id=gate_id, exit_code=4, status="open", message="signature_invalid: invalid key-registry")

        body: dict[str, Any] = {
            "gate_id": gate_id,
            "run_id": state["run_id"],
            "gate": gate_name,
            "subject_hash": state["subject_hash"],
            "outcome": outcome,
            "decisions": decisions,
        }
        if reason is not None:
            body["reason"] = reason
        payload_bytes = signing_payload(body)

        initiators = set(state.get("initiators", []))
        require_sod = bool(state.get("require_separation_of_duties", False))
        approvers: list[str] = []
        for sig in signatures:
            if not isinstance(sig, dict) or not signature_ok(registry, payload_bytes, sig, at_dt):
                return GateOpResult(
                    ok=False,
                    gate_id=gate_id,
                    exit_code=4,
                    status="open",
                    message=f"signature_invalid: Ed25519 verification failed for {sig.get('signer') if isinstance(sig, dict) else None!r}",
                )
            signer = str(sig.get("signer", ""))
            if signer.lower() in REQUIRED_AUTOMATION:
                return GateOpResult(
                    ok=False,
                    gate_id=gate_id,
                    exit_code=5,
                    status="open",
                    message=f"PolicyDenied: automation account {signer!r} cannot approve gate {gate_name}",
                )
            if require_sod and signer in initiators:
                return GateOpResult(
                    ok=False,
                    gate_id=gate_id,
                    exit_code=5,
                    status="open",
                    message=f"PolicyDenied: separation of duties violation — initiator {signer!r} cannot approve {gate_name}",
                )
            approvers.append(signer)

        record = {
            **body,
            "decisions": normalized_decisions,
            "approvers": approvers,
            "decided_at": _format_iso(at_dt),
            "approval_hash": app_hash,
            "signatures": signatures,
        }
        state["status"] = "decided"
        state["approval_hash"] = app_hash
        state["record"] = record
        self._save(gate_id, state)
        return GateOpResult(
            ok=True,
            gate_id=gate_id,
            exit_code=0,
            status="decided",
            message=f"gate {gate_id} ({gate_name}) recorded as {outcome}",
            record=record,
        )

    def expire_gate(self, gate_id: str, *, at: str | None = None) -> GateOpResult:
        """Write an unsigned EXPIRED record after the gate deadline has passed (docs/03 §6.2)."""
        state = self._load(gate_id)
        if state is None:
            return GateOpResult(ok=False, gate_id=gate_id, exit_code=6, status=None, message=f"gate {gate_id!r} not found")
        if state["status"] != "open":
            return GateOpResult(ok=False, gate_id=gate_id, exit_code=7, status=str(state["status"]), message=f"gate {gate_id!r} is not open")

        at_str = at or _now_iso()
        at_dt = _parse_iso(at_str)
        deadline_dt = _parse_iso(str(state["deadline"]))
        if at_dt < deadline_dt:
            return GateOpResult(
                ok=False,
                gate_id=gate_id,
                exit_code=7,
                status="open",
                message=f"cannot expire gate {gate_id!r} before deadline {state['deadline']}",
            )

        gate_name = str(state["gate"])
        decisions: list[dict[str, Any]] = []
        if gate_name == "G2":
            decisions = [{"item_id": str(it.get("item_id", "")), "decision": "needs_info", "note": "G2 expired"} for it in state.get("items", [])]
            next_status = "RUNNING"
        elif gate_name == "G5":
            next_status = "SKIPPED"
        else:
            next_status = "SUSPENDED"

        record = {
            "gate_id": gate_id,
            "run_id": state["run_id"],
            "gate": gate_name,
            "subject_hash": state["subject_hash"],
            "outcome": "EXPIRED",
            "decisions": decisions,
            "expired_at": _format_iso(at_dt),
            "signatures": [],
        }
        state["status"] = "expired"
        state["approval_hash"] = compute_approval_hash(
            gate=gate_name,
            subject_hash=str(state["subject_hash"]),
            outcome="EXPIRED",
            decisions=decisions,
        )
        state["record"] = record
        self._save(gate_id, state)
        return GateOpResult(
            ok=True,
            gate_id=gate_id,
            exit_code=0,
            status="expired",
            message=f"gate {gate_id} ({gate_name}) expired -> next run status {next_status}",
            next_run_status=next_status,
            record=record,
        )

    def reject_gate(
        self,
        *,
        gate_id: str,
        reason: str,
        signer_id: str,
        signer_key_path: Path,
        key_registry_path: Path,
        at: str | None = None,
        allow_test_keys: bool = False,
    ) -> GateOpResult:
        """Whole-gate reject (docs/08 §4.2): forbidden for G2 (exit 5), signed Ed25519 for all other gates."""
        if not reason or not reason.strip():
            return GateOpResult(ok=False, gate_id=gate_id, exit_code=2, status=None, message="--reason is required for gate reject")
        state = self._load(gate_id)
        if state is None:
            return GateOpResult(ok=False, gate_id=gate_id, exit_code=6, status=None, message=f"gate {gate_id!r} not found")

        try:
            priv = crypto.load_private_pem(signer_key_path)
        except Exception as exc:
            return GateOpResult(ok=False, gate_id=gate_id, exit_code=4, status=str(state["status"]), message=f"signature_invalid: {exc}")
        if not allow_test_keys and test_only_private_name(priv) is not None:
            return GateOpResult(ok=False, gate_id=gate_id, exit_code=4, status=str(state["status"]), message="signature_invalid: TEST ONLY key refused")

        registry = yamlstrict.load(key_registry_path.read_text(encoding="utf-8"))
        if not isinstance(registry, dict):
            return GateOpResult(ok=False, gate_id=gate_id, exit_code=4, status=str(state["status"]), message="signature_invalid: invalid key-registry")
        fp = crypto.fingerprint(crypto.raw_public(priv))
        if by_fingerprint(registry).get(fp) is None:
            return GateOpResult(ok=False, gate_id=gate_id, exit_code=4, status=str(state["status"]), message=f"signature_invalid: key {fp} not in registry")

        decisions = [{"item_id": str(it.get("item_id", "")), "decision": "reject", "note": reason} for it in state.get("items", [])]
        body: dict[str, Any] = {
            "gate_id": gate_id,
            "run_id": state["run_id"],
            "gate": state["gate"],
            "subject_hash": state["subject_hash"],
            "outcome": "REJECTED",
            "decisions": decisions,
            "reason": reason,
        }
        sig_b64 = crypto.sign_bytes(priv, signing_payload(body))
        at_str = at or _now_iso()
        sig = {
            "alg": "ed25519",
            "signer": signer_id,
            "key_fingerprint": fp,
            "value": sig_b64,
            "signed_at": at_str,
        }
        return self.submit_decision(
            gate_id=gate_id,
            outcome="REJECTED",
            decisions=decisions,
            signatures=[sig],
            key_registry_path=key_registry_path,
            at=at_str,
            reason=reason,
        )
