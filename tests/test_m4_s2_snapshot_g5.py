# SPDX-License-Identifier: Apache-2.0
"""M4 S2 SnapshotService, 7-day restore drill freshness, G5_gate EXECUTING->INTERRUPTED, and 100% ASI09 spot check (#177)."""

from __future__ import annotations

from pathlib import Path

import pytest

from vibecheck.errors import PolicyDenied, RestoreFailed
from vibecheck.executor import SqliteJobLedger
from vibecheck.gates import (
    G5_SPOT_CHECK_RATIO,
    G5_SPOT_CHECK_SLA_DAYS,
    assert_s2_can_execute,
    reconcile_s2_on_resume,
    select_g5_spot_checks,
)
from vibecheck.snapshot import RESTORE_DRILL_MAX_DAYS, SnapshotService


def test_snapshot_restore_drill_freshness_enforces_7_day_limit() -> None:
    now = "2026-04-10T12:00:00Z"
    assert RESTORE_DRILL_MAX_DAYS == 7

    # Fresh (0 days and exactly 7 days)
    assert SnapshotService.assert_restore_drill_fresh("2026-04-10T12:00:00Z", now=now) == 0.0
    assert SnapshotService.assert_restore_drill_fresh("2026-04-03T12:00:00Z", now=now) == 7.0

    # Stale (> 7 days) blocked
    with pytest.raises(PolicyDenied, match="exceeds maximum 7 days"):
        SnapshotService.assert_restore_drill_fresh("2026-04-03T11:59:59Z", now=now)

    # Missing, invalid, or future timestamp blocked
    with pytest.raises(PolicyDenied, match="no restore drill"):
        SnapshotService.assert_restore_drill_fresh(None, now=now)
    with pytest.raises(PolicyDenied, match="invalid RFC 3339"):
        SnapshotService.assert_restore_drill_fresh("not-a-timestamp", now=now)
    with pytest.raises(PolicyDenied, match="in the future"):
        SnapshotService.assert_restore_drill_fresh("2026-04-11T00:00:00Z", now=now)


def test_snapshot_create_restore_and_failure_escalation() -> None:
    svc = SnapshotService()
    rec = svc.create_snapshot("staging-db", at="2026-04-10T10:00:00Z")
    assert rec.status == "CREATED"
    assert rec.to_dict()["snapshot_id"] == rec.snapshot_id

    restored_ids: list[str] = []
    restored = svc.restore_snapshot(
        rec.snapshot_id,
        restore_fn=lambda sid: restored_ids.append(sid),
        notify_contacts=lambda _sid, _err: ["oncall@example.com"],
        at="2026-04-10T10:05:00Z",
    )
    assert restored_ids == [rec.snapshot_id]
    assert restored.status == "RESTORED"
    assert restored.restored_at == "2026-04-10T10:05:00Z"

    # Failure notifies contacts, records RESTORE_FAILED, and raises RestoreFailed (run -> FAILED)
    rec2 = svc.create_snapshot("staging-db", at="2026-04-10T11:00:00Z")
    notified_calls: list[tuple[str, str]] = []

    def _boom(sid: str) -> None:
        raise RuntimeError(f"disk checksum mismatch on {sid}")

    def _notify(sid: str, reason: str) -> list[str]:
        notified_calls.append((sid, reason))
        return ["sec-oncall@example.com", "dba@example.com"]

    with pytest.raises(RestoreFailed, match="restore failed"):
        svc.restore_snapshot(rec2.snapshot_id, restore_fn=_boom, notify_contacts=_notify, at="2026-04-10T11:05:00Z")

    assert len(notified_calls) == 1
    assert notified_calls[0][0] == rec2.snapshot_id
    failed_rec = svc.get(rec2.snapshot_id)
    assert failed_rec is not None
    assert failed_rec.status == "RESTORE_FAILED"
    assert failed_rec.notified_contacts == ("sec-oncall@example.com", "dba@example.com")

    with pytest.raises(RestoreFailed, match="unknown snapshot_id"):
        svc.restore_snapshot("snap-missing", restore_fn=lambda _sid: None, notify_contacts=_notify)


def test_g5_gate_and_s2_resume_executing_interrupted_and_cached(tmp_path: Path) -> None:
    now = "2026-04-10T12:00:00Z"
    fresh_drill = "2026-04-08T12:00:00Z"
    stale_drill = "2026-04-01T12:00:00Z"

    # S2 without G5 or with stale drill is blocked
    with pytest.raises(PolicyDenied, match="without a G5"):
        assert_s2_can_execute(
            job_id="job-s2-1",
            g5_gate_record_id=None,
            last_restore_drill_at=fresh_drill,
            now=now,
        )
    with pytest.raises(PolicyDenied, match="without a G5"):
        assert_s2_can_execute(
            job_id="job-s2-1",
            g5_gate_record_id="   ",
            last_restore_drill_at=fresh_drill,
            now=now,
        )
    with pytest.raises(PolicyDenied, match="exceeds maximum 7 days"):
        assert_s2_can_execute(
            job_id="job-s2-1",
            g5_gate_record_id="g5-rec-001",
            last_restore_drill_at=stale_drill,
            now=now,
        )

    # Fresh S2 job with valid G5 + fresh restore drill is allowed
    assert_s2_can_execute(
        job_id="job-s2-1",
        g5_gate_record_id="g5-rec-001",
        last_restore_drill_at=fresh_drill,
        now=now,
        ledger_entry=None,
    )
    ready_disp = reconcile_s2_on_resume(job_id="job-s2-1", ledger_entry=None)
    assert ready_disp.status == "READY_WITH_G5"
    assert ready_disp.needs_new_g5 is False
    assert ready_disp.auto_rerun_allowed is False

    # Integrate with real SqliteJobLedger: claimed (EXECUTING) -> INTERRUPTED, requires new G5
    ledger = SqliteJobLedger(tmp_path / "ledger.sqlite", lease_seconds=60)
    lease = ledger.claim("run-s2-1", "job-s2-1", holder="worker-1", g5_gate_record_id="g5-rec-001")
    executing_entry = ledger.lookup("run-s2-1", "job-s2-1")
    assert executing_entry is not None
    assert executing_entry.finished_at is None

    interrupted = reconcile_s2_on_resume(job_id="job-s2-1", ledger_entry=executing_entry)
    assert interrupted.status == "INTERRUPTED"
    assert interrupted.needs_new_g5 is True
    assert interrupted.auto_rerun_allowed is False
    assert interrupted.to_dict()["status"] == "INTERRUPTED"

    with pytest.raises(PolicyDenied, match="marked INTERRUPTED"):
        assert_s2_can_execute(
            job_id="job-s2-1",
            g5_gate_record_id="g5-rec-001",
            last_restore_drill_at=fresh_drill,
            now=now,
            ledger_entry=executing_entry,
        )

    # Completed entry -> COMPLETED_CACHED with result_ref, S2 never reruns
    completed_entry = ledger.complete(lease, result_ref="sha256:abc123")
    cached = reconcile_s2_on_resume(job_id="job-s2-1", ledger_entry=completed_entry)
    assert cached.status == "COMPLETED_CACHED"
    assert cached.needs_new_g5 is False
    assert cached.auto_rerun_allowed is False
    assert cached.result_ref == "sha256:abc123"

    with pytest.raises(PolicyDenied, match="must never rerun"):
        assert_s2_can_execute(
            job_id="job-s2-1",
            g5_gate_record_id="g5-rec-001",
            last_restore_drill_at=fresh_drill,
            now=now,
            ledger_entry=completed_entry,
        )


def test_g5_asi09_spot_checks_100_percent_within_2_business_days_and_sod() -> None:
    assert G5_SPOT_CHECK_RATIO == 1.0
    assert G5_SPOT_CHECK_SLA_DAYS == 2

    # Friday 2026-04-10 + 2 business days -> Tuesday 2026-04-14
    assignment = select_g5_spot_checks(
        run_id="run-g5-1",
        g5_job_ids=["job-b", "job-a", "job-b"],
        reviewer_id="independent-auditor",
        original_approvers={"approver-alice"},
        initiators={"dev-bob"},
        created_at="2026-04-10T09:00:00Z",
    )
    assert assignment.gate == "G5"
    assert assignment.sampled_job_ids == ("job-a", "job-b")
    assert assignment.deadline == "2026-04-14T09:00:00Z"
    assert assignment.to_dict()["reviewer_id"] == "independent-auditor"

    # SoD: original G5 approver blocked
    with pytest.raises(PolicyDenied, match="original G5 approver"):
        select_g5_spot_checks(
            run_id="run-g5-1",
            g5_job_ids=["job-a"],
            reviewer_id="approver-alice",
            original_approvers={"approver-alice"},
            initiators={"dev-bob"},
            created_at="2026-04-10T09:00:00Z",
        )

    # SoD: run initiator blocked
    with pytest.raises(PolicyDenied, match="run initiator"):
        select_g5_spot_checks(
            run_id="run-g5-1",
            g5_job_ids=["job-a"],
            reviewer_id="dev-bob",
            original_approvers={"approver-alice"},
            initiators={"dev-bob"},
            created_at="2026-04-10T09:00:00Z",
        )

    # SoD: automation account blocked
    with pytest.raises(PolicyDenied, match="automation account"):
        select_g5_spot_checks(
            run_id="run-g5-1",
            g5_job_ids=["job-a"],
            reviewer_id="run-controller",
            original_approvers={"approver-alice"},
            initiators={"dev-bob"},
            created_at="2026-04-10T09:00:00Z",
        )

    with pytest.raises(ValueError, match="invalid RFC 3339"):
        select_g5_spot_checks(
            run_id="run-g5-1",
            g5_job_ids=["job-a"],
            reviewer_id="independent-auditor",
            original_approvers={"approver-alice"},
            initiators={"dev-bob"},
            created_at="bad-date",
        )
