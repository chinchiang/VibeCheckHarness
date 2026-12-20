# SPDX-License-Identifier: Apache-2.0
"""Issue #214, item 3: the status change that ends a run is written with its `run_end` anchor, or not at all.

Before: the last node wrote `run_status_changed` to COMPLETED and the run was COMPLETED before the countersigner was
asked. When it refused or could not be reached the record became SUSPENDED while the audit log said COMPLETED (a
terminal status has no way out, docs/02 section 1.4), and `run resume` did not ask again: the terminal status the run
was to get was kept nowhere. Now the line is built, sent to the countersigner with the anchor's draft and written only
once it is signed (docs/08 section 11.19); a run that cannot be ended is SUSPENDED by a line the log does hold, and
`run resume`, signed by the run_owner or an initiator (docs/03 section 5.6), ends it without running a node again."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from vchlib.checks_audit import RUN_TRANSITIONS  # noqa: E402

from vibecheck.audit import LocalCountersigner, verify_audit_log  # noqa: E402
from vibecheck.audit.countersign import AnchorRejected  # noqa: E402
from vibecheck.audit import writer as audit_writer  # noqa: E402
from vibecheck.errors import Z3Unavailable  # noqa: E402
from vibecheck.graph import abort_run, default_sqlite_checkpointer, resume_run, start_run  # noqa: E402
from vibecheck.graph.state import run_record_content_hash  # noqa: E402
from vibecheck.keys import crypto, yamlstrict  # noqa: E402
from vibecheck.models import RecordInvalid, validate_record  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "docs" / "examples"
KEYS = ROOT / "tests" / "fixtures" / "TEST_ONLY_private_keys"
ALICE_KEY = KEYS / "alice.TEST_ONLY.pem"
CAROL_KEY = KEYS / "carol.TEST_ONLY.pem"
Z3_KEY = KEYS / "z3_executor.TEST_ONLY.pem"
AT = "2026-10-15T12:00:00Z"
ENGAGEMENT_ID = "eng-acme-invoices-2026q4"
RUN = "run-214-order"
SIGNED = {"signer_id": "alice", "signer_key_path": ALICE_KEY}
# #258, second part: a white_box run waits at G1 for its approvers. The runs of this file end without a gate: they are
# Lane A runs (run_init, G0a, m1_finish; nobody claims them, and alice ends them as the engagement's run_owner).
LANE_A = {"run_kind": "lane_a", "trigger": "pull_request", "pr_origin": "same_repo", "signer_id": None,
          "signer_key_path": None}


def arguments(state_dir: Path) -> dict[str, Any]:
    return {"state_dir": state_dir, "run_id": RUN, "engagement_path": EXAMPLES / "engagement.yaml",
            "key_registry_path": EXAMPLES / "key-registry.yaml", "toolkit_path": EXAMPLES / "toolkit.yaml",
            "allow_test_keys": True, "at": AT}


def crashed(call: Any) -> Any:
    """What `call` returns; an exception is a failed test, not a crash (a mutation that breaks the log is caught by an
    assertion: tools/mutation_check.py)."""
    try:
        return call()
    except Exception as error:  # noqa: BLE001 - which one it is, is the failure message
        pytest.fail(f"the run raised {error!r}")


def start(state_dir: Path, **more: Any) -> Any:
    """With the anchor countersigner unless the test gives another one (#258: every run is started with one)."""
    return crashed(lambda: start_run(**{**arguments(state_dir), "root": ROOT, "repo_path": state_dir, "repo_commit": "a" * 40,
                                        **SIGNED, "countersigner": z3(state_dir), **more}))


def resume(state_dir: Path, **more: Any) -> Any:
    return crashed(lambda: resume_run(**{**arguments(state_dir), "root": ROOT, **more}))


def abort(state_dir: Path, **more: Any) -> Any:
    return abort_run(state_dir=state_dir, run_id=RUN, reason="operator stop", key_registry_path=EXAMPLES / "key-registry.yaml",
                     allow_test_keys=True, at=AT, **{"toolkit_path": EXAMPLES / "toolkit.yaml", **SIGNED, **more})


def z3(state_dir: Path) -> LocalCountersigner:
    return LocalCountersigner(state_dir / "z3-anchors.json", crypto.load_private_pem(Z3_KEY))


class Unavailable:
    def countersign(self, request: Any, timeout_s: float = 10.0) -> Any:
        raise Z3Unavailable("the countersigner cannot be reached (test)")


class Refuses:
    def countersign(self, request: Any, timeout_s: float = 10.0) -> Any:
        raise AnchorRejected("chain_mismatch", "refused by the test")


class Killed(BaseException):
    """The process dies: nothing catches it."""


class DiesBeforeAsking:
    def countersign(self, request: Any, timeout_s: float = 10.0) -> Any:
        raise Killed


class DiesAfterTheSignature:
    """Z3 signs and keeps the number; the answer never reaches the writer."""

    def __init__(self, real: LocalCountersigner) -> None:
        self._real = real

    def countersign(self, request: Any, timeout_s: float = 10.0) -> Any:
        self._real.countersign(request, timeout_s)
        raise Killed


class AtRunEnd:
    """Z3 signs the anchors of the run until its run_end anchor, which `fails` answers. #258, second part: run_init and
    G0a anchor their events too, so a countersigner that fails from the first request ends no run: it starts none."""

    def __init__(self, fails: Any, real: LocalCountersigner) -> None:
        self._fails, self._real = fails, real

    def countersign(self, request: Any, timeout_s: float = 10.0) -> Any:
        if (request.draft_anchor_event.get("payload") or {}).get("reason") == "run_end":
            return self._fails.countersign(request, timeout_s)
        return self._real.countersign(request, timeout_s)


def log_path(state_dir: Path) -> Path:
    return state_dir / "runs" / RUN / "audit.jsonl"


def events(state_dir: Path) -> list[dict[str, Any]]:
    path = log_path(state_dir)
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    return [json.loads(line) for line in lines if line.strip()]


def changes(state_dir: Path) -> list[tuple[Any, Any]]:
    """(from, to) of every run_status_changed of the log, in order."""
    return [(event["payload"].get("from"), event["payload"].get("to")) for event in events(state_dir)
            if event["event_type"] == "run_status_changed"]


def anchor_reasons(state_dir: Path) -> list[Any]:
    return [event["payload"].get("reason") for event in events(state_dir) if event["event_type"] == "audit_anchor"]


def anchor_seqs(state_dir: Path) -> list[Any]:
    return [event["seq"] for event in events(state_dir) if event["event_type"] == "audit_anchor"]


def tail(state_dir: Path, count: int) -> list[str]:
    return [event["event_type"] for event in events(state_dir)][-count:]


def record_of(state_dir: Path) -> dict[str, Any]:
    return dict(json.loads((state_dir / "runs" / RUN / "run.json").read_text(encoding="utf-8")))


def state_of(state_dir: Path) -> dict[str, Any]:
    return dict(default_sqlite_checkpointer(state_dir).get_latest(RUN).state)


def the_record_is_the_one_the_last_checkpoint_hashed(state_dir: Path) -> dict[str, Any]:
    record = record_of(state_dir)
    try:
        validate_record("run", record)
    except RecordInvalid as exc:
        pytest.fail(f"run.json is not a run record: {exc}")
    assert run_record_content_hash(record) == default_sqlite_checkpointer(state_dir).get_latest(RUN).state_sha256
    return record


def the_log_verifies(state_dir: Path) -> None:
    registry = yamlstrict.load((EXAMPLES / "key-registry.yaml").read_text(encoding="utf-8"))
    verified = verify_audit_log(log_path(state_dir), registry=registry)
    assert (verified.ok, list(verified.problems)) == (True, [])


def every_change_is_a_legal_transition(state_dir: Path) -> None:
    """The validator's E-RUN-STATUS: each `from` is the `to` before it (RUNNING at first) along RUN_TRANSITIONS, and
    after a terminal status only the run_end anchor follows."""
    status = "RUNNING"
    for event in events(state_dir):
        if status in ("ABORTED", "FAILED", "COMPLETED", "COMPLETED_WITH_GAPS"):
            assert event["event_type"] == "audit_anchor", f"{event['event_type']} after the run became {status}"
        if event["event_type"] == "run_status_changed":
            source, to = event["payload"].get("from"), event["payload"].get("to")
            assert source == status, f"seq {event['seq']}: from {source!r}, the log stands at {status}"
            assert to in RUN_TRANSITIONS[status], f"seq {event['seq']}: {status} -> {to} is not a transition"
            status = to


# ================================================================ a run that ends
def test_the_terminal_status_and_the_run_end_anchor_are_the_last_two_lines(tmp_path):
    result = start(tmp_path, **LANE_A, countersigner=z3(tmp_path))
    assert (result.ok, result.status, result.exit_code) == (True, "COMPLETED", 0)
    log = events(tmp_path)
    assert tail(tmp_path, 2) == ["run_status_changed", "audit_anchor"]
    assert (log[-2]["payload"].get("from"), log[-2]["payload"].get("to")) == ("RUNNING", "COMPLETED")
    assert log[-2]["payload"].get("artifact_sha256") == state_of(tmp_path)["final_artifact_hash"] is not None
    assert log[-1]["payload"].get("reason") == "run_end"
    assert changes(tmp_path) == [("RUNNING", "COMPLETED")]
    record = the_record_is_the_one_the_last_checkpoint_hashed(tmp_path)
    # the anchors of run_created and of G0a's gate decision, then the run_end anchor (#258, second part)
    assert anchor_reasons(tmp_path) == ["run_created", "gate_decision", "run_end"]
    assert (record["status"], [entry["seq"] for entry in record["audit_anchors"]]) == ("COMPLETED", anchor_seqs(tmp_path))
    assert state_of(tmp_path).get("pending_close") is None
    the_log_verifies(tmp_path)
    every_change_is_a_legal_transition(tmp_path)


def test_an_abort_ends_with_its_status_change_and_the_anchor(tmp_path):
    assert start(tmp_path, plan="black_box").status == "WAITING_GATE"
    aborted = abort(tmp_path, countersigner=z3(tmp_path))
    assert (aborted.ok, aborted.status, aborted.exit_code) == (True, "ABORTED", 0)
    assert tail(tmp_path, 3) == ["kill_switch", "run_status_changed", "audit_anchor"]
    assert changes(tmp_path) == [("RUNNING", "ABORTED")]
    record = the_record_is_the_one_the_last_checkpoint_hashed(tmp_path)
    assert (record["status"], record["status_reason"]) == ("ABORTED", "operator stop")
    the_log_verifies(tmp_path)
    every_change_is_a_legal_transition(tmp_path)


def test_without_a_countersigner_nothing_is_written(tmp_path):
    """#258: without a countersigner the last node wrote its status change (with no `from`) and the run COMPLETED with
    no anchor. Such a run is not started now (tests/test_every_run_is_anchored.py)."""
    result = start(tmp_path, countersigner=None)
    assert (result.ok, result.status, result.exit_code) == (False, None, 3)
    assert not log_path(tmp_path).exists()


# ================================================================ a run that cannot be ended
@pytest.mark.parametrize("broken, refused", [(Unavailable, False), (Refuses, True)])
def test_a_run_that_cannot_be_anchored_never_gets_its_terminal_status_in_the_log(tmp_path, broken, refused):
    result = start(tmp_path, **LANE_A, countersigner=AtRunEnd(broken(), z3(tmp_path)))
    assert (result.ok, result.status, result.exit_code) == (False, "SUSPENDED", 9)
    assert changes(tmp_path) == [("RUNNING", "SUSPENDED")]
    assert tail(tmp_path, 1) == ["run_status_changed"]
    assert ("anchor_rejected" in tail(tmp_path, 2)) is refused
    assert anchor_reasons(tmp_path) == ["run_created", "gate_decision"]       # and no run_end anchor
    record = the_record_is_the_one_the_last_checkpoint_hashed(tmp_path)
    assert (record["status"], [entry["seq"] for entry in record["audit_anchors"]]) == ("SUSPENDED", anchor_seqs(tmp_path))
    assert "pending_close" not in record
    assert (state_of(tmp_path).get("pending_close") or {}).get("status") == "COMPLETED"
    every_change_is_a_legal_transition(tmp_path)


def test_an_abort_that_cannot_be_anchored_keeps_the_kill_switch_and_not_the_terminal_status(tmp_path):
    assert start(tmp_path, plan="black_box").status == "WAITING_GATE"
    aborted = abort(tmp_path, countersigner=Unavailable())
    assert (aborted.ok, aborted.status, aborted.exit_code) == (False, "SUSPENDED", 9)
    assert (tmp_path / "runs" / RUN / "kill_switch.json").exists()
    assert tail(tmp_path, 2) == ["kill_switch", "run_status_changed"]
    assert changes(tmp_path) == [("RUNNING", "SUSPENDED")]
    pending = state_of(tmp_path).get("pending_close") or {}
    assert (pending.get("status"), pending.get("reason")) == ("ABORTED", "operator stop")
    assert (the_record_is_the_one_the_last_checkpoint_hashed(tmp_path)["status_reason"] or "").startswith("operator stop")


# ================================================================ the resume that ends it
def test_a_signed_resume_ends_the_suspended_run_without_running_a_node_again(tmp_path):
    finished: list[str] = []
    start(tmp_path, **LANE_A, countersigner=AtRunEnd(Unavailable(), z3(tmp_path)), on_m1_finish=lambda state: finished.append(state.run_id))
    effects = (tmp_path / "runs" / RUN / "side_effects.json").read_bytes()
    checkpoints = len(default_sqlite_checkpointer(tmp_path).list_checkpoints(RUN))

    resumed = resume(tmp_path, countersigner=z3(tmp_path), on_m1_finish=lambda state: finished.append(state.run_id), **SIGNED)
    assert (resumed.ok, resumed.status, resumed.exit_code) == (True, "COMPLETED", 0)
    assert finished == [RUN]
    assert (tmp_path / "runs" / RUN / "side_effects.json").read_bytes() == effects
    assert state_of(tmp_path)["completed_nodes"] == ["run_init", "G0a_engagement_check", "m1_finish"]
    assert len(default_sqlite_checkpointer(tmp_path).list_checkpoints(RUN)) > checkpoints

    log = events(tmp_path)
    assert tail(tmp_path, 4) == ["run_resume", "run_status_changed", "run_status_changed", "audit_anchor"]
    assert changes(tmp_path) == [("RUNNING", "SUSPENDED"), ("SUSPENDED", "RUNNING"), ("RUNNING", "COMPLETED")]
    resume_event = log[-4]
    assert (resume_event["actor"], resume_event["payload"]) == ({"kind": "human", "id": "alice"}, {"from_status": "SUSPENDED"})
    signature = resume_event.get("signature") or {}
    alice = crypto.raw_public(crypto.load_private_pem(ALICE_KEY))
    assert signature.get("signer") == "alice" and crypto.verify_event(resume_event, crypto.b64(alice))
    record = the_record_is_the_one_the_last_checkpoint_hashed(tmp_path)
    assert (record["status"], record["status_reason"], len(record["audit_anchors"])) == ("COMPLETED", None, 3)
    assert anchor_reasons(tmp_path) == ["run_created", "gate_decision", "run_end"]
    assert state_of(tmp_path).get("pending_close") is None
    the_log_verifies(tmp_path)
    every_change_is_a_legal_transition(tmp_path)


def test_a_suspended_abort_is_ended_as_aborted_with_its_reason(tmp_path):
    start(tmp_path, plan="black_box")
    abort(tmp_path, countersigner=Unavailable())
    resumed = resume(tmp_path, countersigner=z3(tmp_path), **SIGNED)
    assert (resumed.ok, resumed.status) == (True, "ABORTED")
    assert changes(tmp_path) == [("RUNNING", "SUSPENDED"), ("SUSPENDED", "RUNNING"), ("RUNNING", "ABORTED")]
    record = the_record_is_the_one_the_last_checkpoint_hashed(tmp_path)
    assert (record["status"], record["status_reason"]) == ("ABORTED", "operator stop")
    the_log_verifies(tmp_path)
    every_change_is_a_legal_transition(tmp_path)


@pytest.mark.parametrize("signer", [{}, {"signer_id": "carol", "signer_key_path": CAROL_KEY}],
                         ids=["unsigned", "neither run_owner nor initiator"])
def test_a_suspended_run_is_ended_only_by_its_run_owner_or_an_initiator(tmp_path, signer):
    start(tmp_path, **LANE_A, countersigner=AtRunEnd(Unavailable(), z3(tmp_path)))
    before = log_path(tmp_path).read_bytes()
    refused = resume(tmp_path, countersigner=z3(tmp_path), **signer)
    assert (refused.ok, refused.status, refused.exit_code) == (False, "SUSPENDED", 5)
    assert log_path(tmp_path).read_bytes() == before
    assert record_of(tmp_path)["status"] == "SUSPENDED"


def test_a_resume_that_fails_again_writes_nothing(tmp_path):
    start(tmp_path, **LANE_A, countersigner=AtRunEnd(Unavailable(), z3(tmp_path)))
    before = log_path(tmp_path).read_bytes()
    again = resume(tmp_path, countersigner=Unavailable(), **SIGNED)
    assert (again.ok, again.status, again.exit_code) == (False, "SUSPENDED", 9)
    assert log_path(tmp_path).read_bytes() == before
    the_record_is_the_one_the_last_checkpoint_hashed(tmp_path)
    assert resume(tmp_path, countersigner=z3(tmp_path), **SIGNED).status == "COMPLETED"
    assert changes(tmp_path) == [("RUNNING", "SUSPENDED"), ("SUSPENDED", "RUNNING"), ("RUNNING", "COMPLETED")]
    the_log_verifies(tmp_path)


def test_a_resume_that_is_refused_again_adds_the_refusal_and_nothing_else(tmp_path):
    start(tmp_path, **LANE_A, countersigner=AtRunEnd(Refuses(), z3(tmp_path)))
    before = events(tmp_path)
    try:
        again = resume(tmp_path, countersigner=Refuses(), **SIGNED)
    except Exception as exc:  # noqa: BLE001 - whatever it is, the test fails by its own assertion
        pytest.fail(f"the second refusal ended resume_run with {type(exc).__name__}: {exc}")
    assert (again.ok, again.status, again.exit_code) == (False, "SUSPENDED", 9)
    assert [event["event_type"] for event in events(tmp_path)[len(before):]] == ["anchor_rejected"]
    assert changes(tmp_path) == [("RUNNING", "SUSPENDED")]
    assert resume(tmp_path, countersigner=z3(tmp_path), **SIGNED).status == "COMPLETED"
    the_log_verifies(tmp_path)
    every_change_is_a_legal_transition(tmp_path)


def test_a_run_that_waits_for_its_anchor_is_not_resumed_without_a_countersigner(tmp_path):
    start(tmp_path, **LANE_A, countersigner=AtRunEnd(Unavailable(), z3(tmp_path)))
    before = log_path(tmp_path).read_bytes()
    refused = resume(tmp_path, **SIGNED)
    assert (refused.ok, refused.status, refused.exit_code) == (False, "SUSPENDED", 5)
    assert log_path(tmp_path).read_bytes() == before


# ================================================================ a process that dies while the run is ended
def test_a_run_killed_before_its_anchor_is_still_running_and_is_ended_by_a_resume(tmp_path):
    with pytest.raises(Killed):
        start(tmp_path, **LANE_A, countersigner=AtRunEnd(DiesBeforeAsking(), z3(tmp_path)))
    state = state_of(tmp_path)
    assert (state["status"], (state.get("pending_close") or {}).get("status")) == ("RUNNING", "COMPLETED")
    assert changes(tmp_path) == []
    resumed = resume(tmp_path, countersigner=z3(tmp_path))          # RUNNING: no signature is needed
    assert (resumed.ok, resumed.status) == (True, "COMPLETED")
    assert changes(tmp_path) == [("RUNNING", "COMPLETED")]
    the_log_verifies(tmp_path)


def test_a_request_z3_signed_before_the_process_died_is_sent_again_as_the_same_request(tmp_path, monkeypatch):
    """Z3 numbers a repeated request as it did the first time; another request at that seq is a counter_regression
    (docs/08 section 11.19). The line that ends the run carries a time, so the time is fixed before Z3 is asked."""
    ticks = iter(range(10_000))
    monkeypatch.setattr("vibecheck.graph.runner._now_iso", lambda: f"2026-10-15T12:{next(ticks) // 60:02d}:{next(ticks) % 60:02d}Z")
    with pytest.raises(Killed):
        start(tmp_path, **LANE_A, countersigner=AtRunEnd(DiesAfterTheSignature(z3(tmp_path)), z3(tmp_path)))
    assert changes(tmp_path) == []
    resumed = resume(tmp_path, countersigner=z3(tmp_path))
    assert (resumed.ok, resumed.status, resumed.exit_code) == (True, "COMPLETED", 0)
    # Z3's third number: run_created and G0a's gate decision had the first two (#258, second part)
    assert events(tmp_path)[-1]["payload"].get("anchor_counter") == 3
    the_log_verifies(tmp_path)


# ================================================================ the writer
def writer(tmp_path: Path) -> Any:
    return audit_writer.AuditWriter(tmp_path / "audit.jsonl", run_id=RUN, engagement_id=ENGAGEMENT_ID, data_class="C")


def pending(name: str, to: str) -> Any:
    return audit_writer.PendingEvent("run_status_changed", AT, {"kind": "system", "id": "run-controller"}, "END", "Z1",
                        f"{RUN}:END:{name}", {"from": "RUNNING", "to": to})


def anchor_after(log: Any, countersigner: Any, *more: Any) -> dict[str, Any]:
    return log.anchor_after(list(more), ts=AT, node="END", zone="Z1", reason="run_end", countersigner=countersigner)


def test_anchor_after_writes_the_events_and_the_anchor_or_nothing(tmp_path):
    log = writer(tmp_path)
    log.append("run_created", ts=AT, actor={"kind": "system", "id": "run-controller"}, node="START", zone="Z1",
               idempotency_key=f"{RUN}:START:run_init", payload={"repo_commit": "a" * 40, "baseline_run_id": None})
    before = (tmp_path / "audit.jsonl").read_bytes()
    for broken, error in ((Unavailable(), Z3Unavailable), (Refuses(), AnchorRejected)):
        with pytest.raises(error):
            anchor_after(log, broken, pending("close", "COMPLETED"))
        assert (tmp_path / "audit.jsonl").read_bytes() == before

    entry = anchor_after(log, z3(tmp_path), pending("close", "COMPLETED"))
    lines = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    written = [json.loads(line) for line in lines]
    assert [(event["seq"], event["event_type"]) for event in written] == [
        (1, "run_created"), (2, "run_status_changed"), (3, "audit_anchor")]
    assert entry["seq"] == 3
    assert written[2]["prev_hash"] == "sha256:" + __import__("hashlib").sha256(lines[1].encode("utf-8")).hexdigest()
    registry = yamlstrict.load((EXAMPLES / "key-registry.yaml").read_text(encoding="utf-8"))
    assert verify_audit_log(tmp_path / "audit.jsonl", registry=registry).ok

    # the anchor is in the log: asking again writes nothing and gives the same entry
    try:
        assert anchor_after(log, Unavailable(), pending("close", "COMPLETED")) == entry
    except Z3Unavailable:
        pytest.fail("the countersigner was asked for an anchor the log already holds")
    assert len((tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()) == 3
