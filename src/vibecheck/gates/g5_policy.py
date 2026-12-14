# SPDX-License-Identifier: Apache-2.0
"""M4 G5_gate policy, S2 no-rerun / EXECUTING->INTERRUPTED guard, and 100% ASI09 spot check (M4-X2, M4-X8; #177)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any

from ..errors import PolicyDenied
from ..executor import JobLedgerEntry
from ..keys.canonical import signing_payload
from ..keys.registry import REQUIRED_AUTOMATION, parse_dt, signature_ok
from ..snapshot import RESTORE_DRILL_MAX_DAYS, SnapshotService
from .service import add_business_days

G5_SPOT_CHECK_RATIO: float = 1.0
G5_SPOT_CHECK_SLA_DAYS: int = 2


@dataclass(frozen=True)
class S2ResumeDisposition:
    """Disposition of an S2 job upon run resume or retry (M4-X2: S2 NEVER auto-reruns)."""

    job_id: str
    status: str  # "READY_WITH_G5" | "COMPLETED_CACHED" | "INTERRUPTED"
    needs_new_g5: bool
    auto_rerun_allowed: bool
    result_ref: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class G5SpotCheckAssignment:
    """ASI09 spot-check assignment for G5: 100% of G5 jobs within 2 business days (M4-X8)."""

    run_id: str
    gate: str
    sampled_job_ids: tuple[str, ...]
    reviewer_id: str
    created_at: str
    deadline: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def reconcile_s2_on_resume(
    *,
    job_id: str,
    ledger_entry: JobLedgerEntry | None,
) -> S2ResumeDisposition:
    """Reconcile an S2 job on resume/retry (M4-X2).

    - Completed entry -> return cached result_ref, never rerun.
    - EXECUTING entry (finished_at is None) -> mark INTERRUPTED, require a new G5, auto_rerun_allowed=False.
    - No prior entry -> READY_WITH_G5 (still requires G5 + fresh restore drill).
    """
    if ledger_entry is None:
        return S2ResumeDisposition(
            job_id=job_id,
            status="READY_WITH_G5",
            needs_new_g5=False,
            auto_rerun_allowed=False,
        )
    if ledger_entry.finished_at is not None:
        return S2ResumeDisposition(
            job_id=job_id,
            status="COMPLETED_CACHED",
            needs_new_g5=False,
            auto_rerun_allowed=False,
            result_ref=ledger_entry.result_ref,
        )
    return S2ResumeDisposition(
        job_id=job_id,
        status="INTERRUPTED",
        needs_new_g5=True,
        auto_rerun_allowed=False,
    )


def verify_g5_gate_record(
    gate_record: Mapping[str, Any],
    *,
    registry: dict[str, Any],
    expected_gate_record_id: str | None = None,
    expected_run_id: str | None = None,
    at: str | None = None,
    require_dual_approval: bool = False,
) -> tuple[str, ...]:
    """Verify G5 GateRecord outcome, binding, Ed25519 signature(s), and optional dual-approval SoD (C-5 hardening)."""
    if gate_record.get("gate") != "G5":
        raise PolicyDenied(f"S2 blocked: expected gate='G5', got {gate_record.get('gate')!r}")
    outcome = gate_record.get("outcome")
    if outcome not in ("APPROVED", "PARTIALLY_APPROVED"):
        raise PolicyDenied(f"S2 blocked: G5 gate outcome must be APPROVED/PARTIALLY_APPROVED, got {outcome!r}")
    if expected_gate_record_id is not None and gate_record.get("gate_record_id") != expected_gate_record_id:
        raise PolicyDenied(
            f"S2 blocked: G5 gate_record_id mismatch ({gate_record.get('gate_record_id')!r} != {expected_gate_record_id!r})"
        )
    if expected_run_id is not None and gate_record.get("run_id") != expected_run_id:
        raise PolicyDenied(f"S2 blocked: G5 gate run_id mismatch ({gate_record.get('run_id')!r} != {expected_run_id!r})")

    sigs = gate_record.get("signatures")
    if not isinstance(sigs, list) or not sigs:
        raise PolicyDenied("S2 blocked: G5 GateRecord has no Ed25519 signatures")

    at_dt = parse_dt(at or gate_record.get("decided_at"))
    payload = signing_payload(dict(gate_record))
    verified_signers: list[str] = []
    for sig in sigs:
        if not isinstance(sig, dict):
            raise PolicyDenied("S2 blocked: malformed signature entry on G5 GateRecord")
        signer = str(sig.get("signer") or "")
        if signer.strip().lower() in REQUIRED_AUTOMATION:
            raise PolicyDenied(f"S2 blocked: automation account {signer!r} cannot approve G5")
        if not signature_ok(registry, payload, sig, at_dt):
            raise PolicyDenied(f"S2 blocked: invalid Ed25519 signature by {signer!r} on G5 GateRecord")
        if signer not in verified_signers:
            verified_signers.append(signer)

    required_count = 2 if require_dual_approval else 1
    if len(verified_signers) < required_count:
        raise PolicyDenied(
            f"S2 blocked: G5 requires {required_count} distinct human approver signature(s), got {len(verified_signers)}"
        )
    return tuple(verified_signers)


def assert_s2_can_execute(
    *,
    job_id: str,
    g5_gate_record_id: str | None,
    gate_record: Mapping[str, Any] | None,
    registry: dict[str, Any] | None,
    expected_run_id: str,
    snapshots: SnapshotService,
    target_id: str,
    now: str,
    ledger_entry: JobLedgerEntry | None = None,
    max_drill_days: int = RESTORE_DRILL_MAX_DAYS,
    require_dual_approval: bool = False,
) -> None:
    """Enforce M4-X2 pre-conditions for S2 execution: a G5 GateRecord of this run whose signatures verify (#212: always,
    there is no path that takes the id on trust), a successful restore drill of `target_id` recorded by `snapshots`
    within `max_drill_days`, and no unresumed EXECUTING job."""
    if not g5_gate_record_id or not g5_gate_record_id.strip():
        raise PolicyDenied(f"S2 job {job_id!r} cannot execute without a G5 gate_record_id (M4-X2)")
    if gate_record is None or registry is None:
        raise PolicyDenied(f"S2 job {job_id!r} requires both gate_record and key registry for G5 verification")
    if not expected_run_id or not expected_run_id.strip():
        raise PolicyDenied(f"S2 job {job_id!r} requires the run_id its G5 GateRecord must name")
    verify_g5_gate_record(
        gate_record,
        registry=registry,
        expected_gate_record_id=g5_gate_record_id,
        expected_run_id=expected_run_id,
        at=now,
        require_dual_approval=require_dual_approval,
    )
    snapshots.assert_restore_drill_fresh(target_id, now=now, max_days=max_drill_days)
    disp = reconcile_s2_on_resume(job_id=job_id, ledger_entry=ledger_entry)
    if disp.status == "INTERRUPTED":
        raise PolicyDenied(
            f"S2 job {job_id!r} was EXECUTING without a result and is marked INTERRUPTED; "
            "it cannot auto-rerun and requires a new G5 approval (M4-X2)"
        )
    if disp.status == "COMPLETED_CACHED":
        raise PolicyDenied(
            f"S2 job {job_id!r} already completed (result_ref={disp.result_ref}); S2 must never rerun (M4-X2)"
        )


def select_g5_spot_checks(
    *,
    run_id: str,
    g5_job_ids: Sequence[str],
    reviewer_id: str,
    original_approvers: set[str],
    initiators: set[str],
    created_at: str,
) -> G5SpotCheckAssignment:
    """Select 100% of G5 jobs for independent ASI09 review within 2 business days (M4-X8)."""
    if reviewer_id.strip().lower() in REQUIRED_AUTOMATION:
        raise PolicyDenied(f"automation account {reviewer_id!r} cannot be a G5 ASI09 reviewer")
    if reviewer_id in original_approvers:
        raise PolicyDenied(f"ASI09 reviewer {reviewer_id!r} cannot be an original G5 approver")
    if reviewer_id in initiators:
        raise PolicyDenied(f"ASI09 reviewer {reviewer_id!r} cannot be a run initiator")

    created_dt = parse_dt(created_at)
    if created_dt is None:
        raise ValueError(f"invalid RFC 3339 created_at: {created_at!r}")
    deadline_dt = add_business_days(created_dt, G5_SPOT_CHECK_SLA_DAYS)

    all_jobs = tuple(sorted({str(j) for j in g5_job_ids}))
    return G5SpotCheckAssignment(
        run_id=run_id,
        gate="G5",
        sampled_job_ids=all_jobs,
        reviewer_id=reviewer_id,
        created_at=created_at,
        deadline=deadline_dt.isoformat().replace("+00:00", "Z"),
    )
