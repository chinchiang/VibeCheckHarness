# SPDX-License-Identifier: Apache-2.0
"""#212: what has to hold before an S2 job runs, and what a stopped run becomes.

1. G5: assert_s2_can_execute always verifies a signed G5 GateRecord of this run; an id alone opens nothing.
2. Restore drill: the SnapshotService runs and records the drill; freshness is read from that record, per target.
   restore() answers True/False (docs/03 section 15); restore_snapshot() retries twice, then raises RestoreFailed.
3. Stop conditions: the target metrics are those of one target over a 60 second sliding window (docs/03 section 7.3).
4. abort_handler: a stop condition, the kill switch or lost ownership leaves the run STOPPED (resumable), a failed
   ROE check, a GB abort or a policy violation ABORTED, a failed restore FAILED (docs/03 section 5.6).
"""

from __future__ import annotations

import inspect
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vibecheck.errors import PolicyDenied, RestoreFailed
from vibecheck.executor import StopConditionConfig, StopConditionMonitor
from vibecheck.gates import assert_s2_can_execute
from vibecheck.keys import crypto
from vibecheck.nodes import run_abort_handler
from vibecheck.snapshot import RESTORE_RETRIES, SnapshotService

RUN_ID, GATE_ID, TARGET = "run-s2-1", "GR-G5-001", "tgt-db"
NOW = "2026-12-13T00:00:00Z"


def key_entry(person_id: str, role: str) -> tuple[Ed25519PrivateKey, dict[str, Any]]:
    key = Ed25519PrivateKey.generate()
    raw_pub = crypto.raw_public(key.public_key())
    return key, {"person_id": person_id, "roles": [role], "fingerprint": crypto.fingerprint(raw_pub),
                 "public_key": crypto.b64(raw_pub), "not_before": "2020-01-01T00:00:00Z", "not_after": "2035-01-01T00:00:00Z",
                 "revoked_at": None, "revocation_reason": None}


def signed_g5(*signers: str, run_id: str = RUN_ID, gate_record_id: str = GATE_ID, outcome: str = "APPROVED",
              decided_at: str = NOW) -> tuple[dict[str, Any], dict[str, Any]]:
    """(G5 GateRecord signed by `signers`, key registry holding their keys)."""
    record: dict[str, Any] = {"gate_record_id": gate_record_id, "run_id": run_id, "gate": "G5", "outcome": outcome,
                              "decided_at": decided_at, "signatures": []}
    entries, signatures = [], []
    for person in signers:
        key, entry = key_entry(person, "test_lead")
        entries.append(entry)
        signatures.append(crypto.sign_document(record, person, key))
    return dict(record, signatures=signatures), {"entries": entries}


class Database:
    """A stand-in for the staging database of a restore drill: one seed row, snapshots by value."""

    def __init__(self, *, restore_works: bool = True, change_is_visible: bool = True) -> None:
        self.row, self.snapshots, self.restore_works, self.change_is_visible = "seed-v1", {}, restore_works, change_is_visible

    def snapshot(self) -> str:
        self.snapshots["snap-1"] = self.row
        return "snap-1"

    def mutate(self) -> None:
        if self.change_is_visible:
            self.row = "changed-by-the-drill"

    def restore(self, ref: str) -> None:
        if self.restore_works:
            self.row = self.snapshots[ref]

    def checksum(self) -> str:
        return f"sum:{self.row}"


def drilled(target_id: str = TARGET, *, at: str = "2026-12-12T00:00:00Z", db: Database | None = None,
            service: SnapshotService | None = None) -> SnapshotService:
    """A SnapshotService that ran a restore drill of `target_id` at `at` (successful unless `db` says otherwise)."""
    service, db = service or SnapshotService(), db or Database()
    service.restore_drill(target_id, snapshot_fn=db.snapshot, mutate_fn=db.mutate, restore_fn=db.restore,
                          checksum_fn=db.checksum, at=at)
    return service


def s2(**over: Any) -> None:
    record, registry = signed_g5("alice")
    kwargs: dict[str, Any] = dict(job_id="job-s2", g5_gate_record_id=GATE_ID, gate_record=record, registry=registry,
                                  expected_run_id=RUN_ID, snapshots=drilled(), target_id=TARGET, now=NOW)
    assert_s2_can_execute(**{**kwargs, **over})


# ---------------------------------------------------------------- 1. G5

def test_the_reproduction_of_the_issue_is_refused():
    """`assert_s2_can_execute(job_id="J", g5_gate_record_id="anything", ...)` used to return None."""
    with pytest.raises(PolicyDenied, match="requires both gate_record and key registry"):
        s2(g5_gate_record_id="anything", gate_record=None, registry=None)


def test_nothing_about_the_g5_record_is_optional():
    params = inspect.signature(assert_s2_can_execute).parameters
    required = {name for name, p in params.items() if p.default is inspect.Parameter.empty}
    assert {"gate_record", "registry", "expected_run_id", "snapshots", "target_id", "now"} <= required
    assert "last_restore_drill_at" not in params
    s2()                                                                   # the control: a signed record of this run passes


@pytest.mark.parametrize("over, message", [
    (dict(g5_gate_record_id=None), "without a G5"),
    (dict(g5_gate_record_id="GR-G5-999"), "gate_record_id mismatch"),
    (dict(expected_run_id="run-other"), "run_id mismatch"),
    (dict(expected_run_id=" "), "requires the run_id"),
    (dict(registry={"entries": []}), "invalid Ed25519 signature"),
    (dict(require_dual_approval=True), "2 distinct human approver"),
])
def test_a_g5_record_that_does_not_verify_opens_nothing(over, message):
    with pytest.raises(PolicyDenied, match=message):
        s2(**over)


def test_an_unsigned_a_rejected_or_an_altered_g5_record_opens_nothing():
    record, registry = signed_g5("alice")
    with pytest.raises(PolicyDenied, match="no Ed25519 signatures"):
        s2(gate_record=dict(record, signatures=[]), registry=registry)
    rejected, rejected_registry = signed_g5("alice", outcome="REJECTED")
    with pytest.raises(PolicyDenied, match="APPROVED"):
        s2(gate_record=rejected, registry=rejected_registry)
    with pytest.raises(PolicyDenied, match="invalid Ed25519 signature"):
        s2(gate_record=dict(record, decided_at="2026-12-12T23:59:59Z"), registry=registry)   # changed after signing


# ---------------------------------------------------------------- 2. restore drill and restore

def test_freshness_is_what_the_service_recorded_not_what_the_caller_says():
    params = inspect.signature(SnapshotService.assert_restore_drill_fresh).parameters
    assert list(params)[:2] == ["self", "target_id"] and "last_drill_at" not in params
    with pytest.raises(PolicyDenied, match="no restore drill recorded for target 'tgt-db'"):
        s2(snapshots=SnapshotService())
    assert drilled(at="2026-12-06T00:00:00Z").assert_restore_drill_fresh(TARGET, now=NOW) == 7.0
    with pytest.raises(PolicyDenied, match="exceeds maximum 7 days"):
        s2(snapshots=drilled(at="2026-12-05T23:59:59Z"))
    with pytest.raises(PolicyDenied, match="in the future"):
        s2(snapshots=drilled(at="2026-12-13T00:00:01Z"))


def test_another_targets_drill_does_not_count():
    with pytest.raises(PolicyDenied, match="no restore drill recorded for target 'tgt-db'"):
        s2(snapshots=drilled("tgt-other"))


@pytest.mark.parametrize("db, detail", [
    (Database(restore_works=False), "checksum after the restore differs"),
    (Database(change_is_visible=False), "did not alter the checksum"),
])
def test_a_drill_that_did_not_restore_or_tested_nothing_is_a_failed_drill(db, detail):
    service = drilled(db=db)
    last = service.last_restore_drill(TARGET)
    assert last is not None and last.ok is False and detail in last.detail
    with pytest.raises(PolicyDenied, match="last restore drill of target 'tgt-db' failed"):
        s2(snapshots=service)


def test_a_drill_step_that_raises_is_a_failed_drill_and_a_later_failure_replaces_an_earlier_success():
    service = drilled(at="2026-12-10T00:00:00Z")
    assert service.assert_restore_drill_fresh(TARGET, now=NOW) == 3.0

    def offline() -> str:
        raise RuntimeError("snapshot API offline")

    db = Database()
    record = service.restore_drill(TARGET, snapshot_fn=offline, mutate_fn=db.mutate, restore_fn=db.restore,
                                   checksum_fn=db.checksum, at="2026-12-12T00:00:00Z")
    assert record.ok is False and "snapshot API offline" in record.detail
    with pytest.raises(PolicyDenied, match="failed"):
        service.assert_restore_drill_fresh(TARGET, now=NOW)
    with pytest.raises(ValueError, match="invalid RFC 3339"):
        service.restore_drill(TARGET, snapshot_fn=db.snapshot, mutate_fn=db.mutate, restore_fn=db.restore,
                              checksum_fn=db.checksum, at="yesterday")


def test_restore_answers_false_and_restore_snapshot_retries_twice_before_it_raises():
    service, calls, notified = SnapshotService(), [], []
    snap = service.create_snapshot(TARGET, at=NOW)

    def broken(sid: str) -> None:
        calls.append(sid)
        raise RuntimeError("disk offline")

    assert service.restore(snap.snapshot_id, restore_fn=broken) is False
    assert service.get(snap.snapshot_id).status == "RESTORE_FAILED" and len(calls) == 1
    assert service.restore(snap.snapshot_id, restore_fn=lambda sid: None, verify_fn=lambda sid: False) is False
    assert service.restore(snap.snapshot_id, restore_fn=lambda sid: None, verify_fn=lambda sid: True) is True
    assert service.get(snap.snapshot_id).status == "RESTORED"

    calls.clear()
    with pytest.raises(RestoreFailed, match="after 3 attempts.*disk offline"):
        service.restore_snapshot(snap.snapshot_id, restore_fn=broken, notify_contacts=lambda sid, why: notified.append(why) or ["dba@example.com"])
    assert RESTORE_RETRIES == 2 and len(calls) == 3 and notified == ["disk offline"]
    assert service.get(snap.snapshot_id).notified_contacts == ("dba@example.com",)

    flaky = iter([RuntimeError("busy"), RuntimeError("busy"), None])

    def third_time(sid: str) -> None:
        outcome = next(flaky)
        if outcome is not None:
            raise outcome

    restored = service.restore_snapshot(snap.snapshot_id, restore_fn=third_time, notify_contacts=lambda sid, why: notified.append(why) or [])
    assert restored.status == "RESTORED" and notified == ["disk offline"]          # nobody is notified of a retry that worked


# ---------------------------------------------------------------- 3. stop conditions

def feed(monitor: StopConditionMonitor, statuses, *, target: str = "tgt-a", start: float = 0.0, step: float = 0.01):
    return [monitor.record_http_response(job_id="J", target_id=target, status_code=code, latency_ms=10, now_s=start + i * step)
            for i, code in enumerate(statuses)]


def test_a_long_healthy_start_does_not_hide_a_target_that_starts_failing():
    """The issue's reproduction: 2000 responses 200, then half of 100 requests 5xx. The totals of the run never passed
    5%; the last 60 seconds do."""
    monitor = StopConditionMonitor()
    assert not any(d.triggered for d in feed(monitor, [200] * 2000, step=1.0))
    later = feed(monitor, [500 if i % 2 == 0 else 200 for i in range(100)], start=2000.0, step=1.0)
    triggered = [d for d in later if d.triggered]
    assert triggered, "half of the last 100 requests are 5xx and nothing stopped the run"
    first = triggered[0]
    assert (first.condition, first.action, first.target_id) == ("5xx_ratio", "abort_handler", "tgt-a")


def test_samples_older_than_the_window_are_not_counted():
    assert StopConditionConfig().window_seconds == 60.0
    inside = StopConditionMonitor()
    feed(inside, [500] * 5, start=0.0, step=1.0)                                       # five 5xx ...
    assert any(d.condition == "5xx_ratio" for d in feed(inside, [200] * 25, start=30.0, step=1.0))   # ... 30 s ago: 5/20
    outside = StopConditionMonitor()
    feed(outside, [500] * 5, start=0.0, step=1.0)
    assert not any(d.triggered for d in feed(outside, [200] * 25, start=100.0, step=1.0))            # ... 100 s ago
    wide = StopConditionMonitor(StopConditionConfig(window_seconds=600.0))             # the window is the configured one
    feed(wide, [500] * 5, start=0.0, step=1.0)
    assert any(d.condition == "5xx_ratio" for d in feed(wide, [200] * 25, start=100.0, step=1.0))


def test_one_targets_errors_do_not_count_against_another():
    monitor = StopConditionMonitor()
    feed(monitor, [200] * 19, target="tgt-a")
    feed(monitor, [503] * 9, target="tgt-b")                                # nine in a row on b: not ten
    assert not any(d.triggered for d in feed(monitor, [503] * 9, target="tgt-c"))
    a = feed(monitor, [200], target="tgt-a")[0]
    assert a.triggered is False                                             # a has 20 clean requests whatever b and c do
    b = feed(monitor, [503], target="tgt-b")[0]
    assert (b.condition, b.target_id) == ("consecutive_5xx", "tgt-b")


def test_429_is_sustained_only_while_it_keeps_coming():
    monitor = StopConditionMonitor()

    def hit(now_s: float):
        return monitor.record_http_response(job_id="J", target_id="tgt-a", status_code=429, latency_ms=10, now_s=now_s)

    assert hit(0.0).triggered is False and hit(3600.0).triggered is False and hit(7200.0).triggered is False   # hours apart
    assert monitor.rate_halved is False
    streak = [hit(8000.0 + 30.0 * i) for i in range(11)]                                                        # every 30 s
    assert streak[2].action == "throttle_half" and monitor.rate_halved is True
    assert [d.condition for d in streak].index("rate_429_sustained") == 10                                      # at 300 s


def test_the_time_and_the_target_of_a_response_are_not_optional():
    params = inspect.signature(StopConditionMonitor.record_http_response).parameters
    assert params["target_id"].default is inspect.Parameter.empty and params["now_s"].default is inspect.Parameter.empty


# ---------------------------------------------------------------- 4. abort_handler

def abort(cause: str, *, restore_fails: bool = False):
    def restore() -> None:
        if restore_fails:
            raise RestoreFailed("snapshot disk offline")

    written: list[str] = []
    report = run_abort_handler(run_id="run-1", reason="why", cause=cause, cancel_jobs=lambda: None, restore_snapshot=restore,
                               escalate_contacts=lambda r: ["ops@example.com"], revoke_sessions=lambda: None,
                               write_report=lambda status, reason: written.append(status))
    assert written == [report.final_run_status] and report.cause == cause
    assert len(report.steps_executed) == 5                                  # whatever the cause, the handler finishes
    return report.final_run_status


@pytest.mark.parametrize("cause, status", [
    ("stop_condition", "STOPPED"), ("kill_switch", "STOPPED"), ("ownership_lost", "STOPPED"),
    ("roe_verify_failed", "ABORTED"), ("gb_abort", "ABORTED"), ("policy_violation", "ABORTED"),
])
def test_what_a_run_becomes_after_the_abort_handler(cause, status):
    assert abort(cause) == status
    assert abort(cause, restore_fails=True) == "FAILED"                     # staging state unknown: never resumable


def test_an_unknown_cause_never_makes_a_run_resumable():
    assert abort("stop_condition:5xx_ratio") == "ABORTED" and abort("") == "ABORTED"
    assert inspect.signature(run_abort_handler).parameters["cause"].default is inspect.Parameter.empty
