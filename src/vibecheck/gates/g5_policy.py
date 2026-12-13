# SPDX-License-Identifier: Apache-2.0
"""M4 G5_gate policy, S2 no-rerun / EXECUTING->INTERRUPTED guard, and 100% ASI09 spot check (M4-X2, M4-X8; #177)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import asdict, dataclass
from typing import Any

from ..errors import PolicyDenied
from ..executor import JobLedgerEntry
from ..keys.registry import REQUIRED_AUTOMATION, parse_dt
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


def assert_s2_can_execute(
    *,
    job_id: str,
    g5_gate_record_id: str | None,
    last_restore_drill_at: str | None,
    now: str,
    ledger_entry: JobLedgerEntry | None = None,
    max_drill_days: int = RESTORE_DRILL_MAX_DAYS,
) -> None:
    """Enforce M4-X2 pre-conditions for S2 execution: G5 present, restore drill <= 7d, no unresumed EXECUTING job."""
    if not g5_gate_record_id or not g5_gate_record_id.strip():
        raise PolicyDenied(f"S2 job {job_id!r} cannot execute without a G5 gate_record_id (M4-X2)")
    SnapshotService.assert_restore_drill_fresh(last_restore_drill_at, now=now, max_days=max_drill_days)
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
