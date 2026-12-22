# SPDX-License-Identifier: Apache-2.0
"""An anchor Z3 signed and the log did not take is written when the step is held again (#266).

Before: Z3 signed an anchor and the write of its lines failed (AuditUnavailable: a full disk, a lock, the process ended
between the two). The step held again took a new time, and the time of each line is in the prev_hash of the next, so
Z3 saw another request at a seq it had anchored: AnchorRejected('counter_regression'), and the run could go no further.

Now the writer notes the request before it sends it (<log>.anchoring) and forgets it once its lines are written, or Z3
refused it or could not be reached. While a noted request is the next thing to write, the writer writes nothing else
(AnchorInFlight), and the graph and the commands hold the step again at its time: the same request, which Z3 answers
with the anchor it signed. An `--at` that is not that time is refused (exit 3).
"""

from __future__ import annotations

import shutil

import pytest
from test_atomic_anchor import FailsAt, Refuses, Unavailable, a_frozen_clock, failing, in_time, lines
from test_audit_log import z3
from test_g0b_gate_writer import RUN_ID
from test_gate_writer import RUN_ID as RUN_ID_GATES, T0, T1, Run, fresh_engagement, key, semantic_errors
from test_graph_ended_run import abort
from test_graph_g1_g0b import EVENING, EVENING_G1, Graph, outcome

from vibecheck import audit
from vibecheck.audit import AnchorRejected, AuditUnavailable, AuditWriter, Z3Unavailable
from vibecheck.graph import default_sqlite_checkpointer
from vibecheck.runs.claim import claim_run

LATER_STILL = "2026-10-12T21:30:00+08:00"
BEFORE_EVENING = "2026-10-12T20:45:00+08:00"


def the_write_fails_once(monkeypatch, reason: str, node: str | None = None) -> list[int]:
    """The write of the lines of the next anchor of `reason` (of `node`) fails, after Z3 signed it."""
    real, failed = AuditWriter._write_all, []

    def write_all(writer, events):
        last = events[-1]
        if (not failed and last["event_type"] == "audit_anchor" and last["payload"]["reason"] == reason
                and node in (None, last["node"])):
            failed.append(last["seq"])
            raise AuditUnavailable("the disk is full (test)")
        return real(writer, events)

    monkeypatch.setattr(AuditWriter, "_write_all", write_all)
    return failed


def in_flight_error():
    return audit.AnchorInFlight          # looked up when used: the class is #266's


def noted(log):
    return log.with_suffix(".anchoring")


# ------------------------------------------------------------------ the writer

def test_a_claim_z3_signed_and_the_log_did_not_take_is_written_when_it_is_held_again_at_its_time(tmp_path, monkeypatch):
    run = Run(fresh_engagement(tmp_path))
    failed = the_write_fails_once(monkeypatch, "initiator_claim")
    before = run.log.read_bytes()
    failing(run.claim, AuditUnavailable)
    assert failed and run.log.read_bytes() == before and noted(run.log).exists()

    flight = run.writer.in_flight()
    assert flight is not None and flight["ts"] == T0 and flight["seq"] == failed[0]
    later = failing(lambda: claim_run(run.writer, run.record, person_id="alice", role="test_lead", key=key("alice"),
                                      at=T1, countersigner=run.z3(), allow_test_keys=True), AuditUnavailable, AnchorRejected)
    assert isinstance(later, in_flight_error()) and T0 in str(later)      # not sent: Z3 would refuse it
    assert run.log.read_bytes() == before

    claim_run(run.writer, run.record, person_id="alice", role="test_lead", key=key("alice"), at=flight["ts"],
              countersigner=run.z3(), allow_test_keys=True)
    anchors = [e for e in lines(run.log) if e["event_type"] == "audit_anchor"]
    assert anchors[-1]["seq"] == failed[0] and [e["payload"]["anchor_counter"] for e in anchors] == [1, 2]
    assert not noted(run.log).exists() and run.writer.in_flight() is None
    run.g0a()
    run.g1()
    run.save()
    assert semantic_errors(run.root) == []


def test_while_a_signed_anchor_is_not_in_the_log_nothing_else_is_written(tmp_path, monkeypatch):
    run = Run(fresh_engagement(tmp_path))
    the_write_fails_once(monkeypatch, "initiator_claim")
    failing(run.claim, AuditUnavailable)
    before = run.log.read_bytes()
    other = failing(lambda: run.writer.anchor(ts=T1, node="START", zone="Z1", reason="another", countersigner=run.z3()),
                    AuditUnavailable, AnchorRejected)                             # another anchor at that seq
    assert isinstance(other, in_flight_error())
    line = failing(lambda: run.writer.append(
        "run_status_changed", ts=T1, actor={"kind": "system", "id": "run-controller"}, node="START", zone="Z1",
        idempotency_key=f"{RUN_ID}:START:test", payload={"from": "RUNNING", "to": "SUSPENDED"}), AuditUnavailable)
    assert isinstance(line, in_flight_error())
    assert run.log.read_bytes() == before
    start_again = run.writer.anchor_after((), ts=T1, node="START", zone="Z1", reason="run_created", countersigner=run.z3())
    assert start_again["seq"] == 2 and run.log.read_bytes() == before       # what is in the log comes back: no write


@pytest.mark.parametrize("broken", [pytest.param(Unavailable, id="unavailable"), pytest.param(Refuses, id="refuses")])
def test_a_request_z3_did_not_sign_is_not_noted(tmp_path, broken):
    run = Run(fresh_engagement(tmp_path))
    failing(lambda: claim_run(run.writer, run.record, person_id="alice", role="test_lead", key=key("alice"), at=T0,
                              countersigner=FailsAt(run.z3(), broken(), "initiator_claim"), allow_test_keys=True),
            Z3Unavailable, AnchorRejected)
    assert run.writer.in_flight() is None and not noted(run.log).exists()
    run.claim()
    assert [e["event_type"] for e in lines(run.log)][-2:] == ["initiator_claim", "audit_anchor"]


def test_a_noted_request_the_log_has_gone_past_is_not_in_flight(tmp_path, monkeypatch):
    run = Run(fresh_engagement(tmp_path))
    the_write_fails_once(monkeypatch, "initiator_claim")
    failing(run.claim, AuditUnavailable)
    kept = tmp_path / "anchoring.kept"
    shutil.copy(noted(run.log), kept)
    run.claim()
    shutil.copy(kept, noted(run.log))                  # a note left behind (it could not be removed)
    assert run.writer.in_flight() is None
    assert run.g0a()["outcome"] == "VERIFIED"


def a_clock_before(monkeypatch, now: str) -> None:
    """The writer's clock stands at `now`: a step given a later --at (gate verify, run claim take one) is in its future."""
    import datetime as dt
    import types

    from vibecheck.audit import writer
    from vibecheck.keys.registry import parse_dt

    class Clock(dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return parse_dt(now)

    monkeypatch.setattr(writer, "dt", types.SimpleNamespace(datetime=Clock, timezone=dt.timezone))


def test_a_noted_time_later_than_the_clock_is_not_taken_and_the_request_is_still_sent_again_at_it(tmp_path, monkeypatch):
    """The steps held again with no time take the noted one, and a command refuses a time later than the clock (#270):
    not the noted one either. The request with that time given is still the one in flight, and the log is not stuck
    until the clock gets there."""
    run = Run(fresh_engagement(tmp_path))
    a_clock_before(monkeypatch, "2026-10-20T09:00:00+08:00")      # T0 is an hour ahead of it
    the_write_fails_once(monkeypatch, "initiator_claim")
    failing(run.claim, AuditUnavailable)
    before = run.log.read_bytes()

    flight = run.writer.in_flight(run.z3())
    assert flight is not None and flight["ts"] == T0
    later = failing(lambda: run.writer.in_flight_time(run.z3()), AuditUnavailable)
    assert isinstance(later, in_flight_error()) and "machine's clock" in str(later) and "--at" in str(later)
    assert run.log.read_bytes() == before
    run.claim()                                                  # the same request, at the time it was given
    anchors = [e for e in lines(run.log) if e["event_type"] == "audit_anchor"]
    assert [(e["ts"], e["payload"]["anchor_counter"]) for e in anchors] == [(T0, 1), (T0, 2)]
    assert not noted(run.log).exists() and run.writer.in_flight() is None


# ------------------------------------------------------------------ the graph

def test_a_g0a_z3_signed_and_the_log_did_not_take_is_written_on_resume(tmp_path, monkeypatch):
    graph = Graph(tmp_path)
    clock = a_frozen_clock(monkeypatch, EVENING)
    the_write_fails_once(monkeypatch, "gate_decision", "G0a")
    result = graph.start(at=None)
    assert outcome(result) == (False, "RUNNING", 9) and "run resume" in result.message
    assert [e["event_type"] for e in graph.events()] == ["run_created", "audit_anchor", "initiator_claim", "audit_anchor"]

    clock[0] = EVENING_G1                               # the resume comes later; G0a is held again at its time
    assert outcome(graph.resume(None)) == (True, "WAITING_GATE", 0)
    assert graph.record()["gate_records"][0]["decided_at"] == EVENING and graph.gates() == [("G0a", "VERIFIED")]
    clock[0] = LATER_STILL
    assert outcome(graph.approve()) == (True, "COMPLETED", 0)
    in_time(graph)
    assert graph.errors() == []


def test_a_signed_anchor_whose_resend_z3_does_not_answer_is_still_in_flight(tmp_path, monkeypatch):
    """Z3 signed G0a and the log did not take it; the resume that sends it again gets no answer (Z3Unavailable). The
    note stays (Z3 holds the anchor it signed), and nothing is written before it: no suspension at its seq."""
    graph = Graph(tmp_path)
    clock = a_frozen_clock(monkeypatch, EVENING)
    the_write_fails_once(monkeypatch, "gate_decision", "G0a")
    assert outcome(graph.start(at=None))[2] == 9
    before, note = graph.events(), noted(graph.run_dir / "audit.jsonl")
    assert note.exists()

    clock[0] = EVENING_G1
    result = graph.resume(None, countersigner=FailsAt(z3(graph.root), Unavailable(), "gate_decision", "G0a"))
    assert outcome(result)[2] == 9 and outcome(result)[1] != "SUSPENDED"
    assert graph.events() == before and note.exists()

    clock[0] = LATER_STILL                              # Z3 answers again: the anchor it signed
    assert outcome(graph.resume(None)) == (True, "WAITING_GATE", 0)
    assert graph.record()["gate_records"][0]["decided_at"] == EVENING and not note.exists()
    clock[0] = "2026-10-12T21:40:00+08:00"
    assert outcome(graph.approve("2026-10-12T21:35:00+08:00")) == (True, "COMPLETED", 0)
    in_time(graph)
    assert graph.errors() == []


def test_a_g1_z3_signed_and_the_log_did_not_take_is_written_on_resume(tmp_path, monkeypatch):
    graph = Graph(tmp_path)
    clock = a_frozen_clock(monkeypatch, EVENING)
    graph.start(at=None, plan="white_box")
    clock[0] = EVENING_G1
    the_write_fails_once(monkeypatch, "gate_decision", "G1")
    result = graph.approve(at=None)
    assert outcome(result)[2] == 9 and graph.count("gate_decision", gate="G1") == 0

    clock[0] = LATER_STILL
    assert outcome(graph.approve(at=None)) == (True, "COMPLETED", 0)
    assert [g["decided_at"] for g in graph.record()["gate_records"] if g["gate"] == "G1"] == [EVENING_G1]
    in_time(graph)
    assert graph.errors() == []


def test_a_claim_z3_signed_and_the_log_did_not_take_is_written_when_the_run_is_started_again(tmp_path, monkeypatch):
    graph = Graph(tmp_path)
    clock = a_frozen_clock(monkeypatch, BEFORE_EVENING)
    the_write_fails_once(monkeypatch, "initiator_claim")
    result = graph.start(at=None)
    assert outcome(result) == (False, None, 9) and "run start" in result.message
    assert [e["event_type"] for e in graph.events()] == ["run_created", "audit_anchor"]

    clock[0] = EVENING                                  # started again later; the claim is written at its time
    assert outcome(graph.start(at=None)) == (True, "WAITING_GATE", 0)
    assert [e["ts"] for e in graph.events() if e["event_type"] == "initiator_claim"] == [BEFORE_EVENING]
    clock[0] = LATER_STILL
    assert outcome(graph.approve()) == (True, "COMPLETED", 0)
    in_time(graph)
    assert graph.errors() == []


def test_a_signed_resume_z3_signed_and_the_log_did_not_take_is_written_when_resumed_again(tmp_path, monkeypatch):
    graph = Graph(tmp_path)
    clock = a_frozen_clock(monkeypatch, EVENING)
    graph.start(at=None, plan="white_box", countersigner=FailsAt(z3(graph.root), Unavailable(), "gate_decision", "G0a"))
    assert graph.record()["status"] == "SUSPENDED"
    clock[0] = EVENING_G1
    the_write_fails_once(monkeypatch, "run_resume")
    assert outcome(graph.signed(None))[2] == 9 and graph.count("run_resume") == 0

    clock[0] = LATER_STILL
    assert outcome(graph.signed(None)) == (True, "WAITING_GATE", 0)
    assert [e["ts"] for e in graph.events() if e["event_type"] == "run_resume"] == [EVENING_G1]
    clock[0] = "2026-10-12T21:40:00+08:00"
    assert outcome(graph.approve(at=None)) == (True, "COMPLETED", 0)
    in_time(graph)
    assert graph.errors() == []


def test_a_signed_resume_whose_resend_z3_refuses_writes_no_refusal_before_it(tmp_path, monkeypatch):
    """The refusal of a resend is a line of the log (03 section 13), and nothing is written before the anchor Z3
    signed: the resume ends with exit 9, the log as it was and the request still in flight."""
    graph = Graph(tmp_path)
    clock = a_frozen_clock(monkeypatch, EVENING)
    graph.start(at=None, plan="white_box", countersigner=FailsAt(z3(graph.root), Unavailable(), "gate_decision", "G0a"))
    clock[0] = EVENING_G1
    the_write_fails_once(monkeypatch, "run_resume")
    assert outcome(graph.signed(None))[2] == 9
    before, note = graph.events(), noted(graph.run_dir / "audit.jsonl")

    clock[0] = LATER_STILL
    assert outcome(graph.signed(None, countersigner=FailsAt(z3(graph.root), Refuses(), "run_resume")))[2] == 9
    assert graph.events() == before and note.exists()
    assert outcome(graph.signed(None)) == (True, "WAITING_GATE", 0)
    assert [e["ts"] for e in graph.events() if e["event_type"] == "run_resume"] == [EVENING_G1]


def test_a_run_end_z3_signed_and_the_log_did_not_take_is_written_on_resume(tmp_path, monkeypatch):
    """The run_end anchor Z3 signed and the log did not take (the write failed): exit 9, nothing written, and a resend
    Z3 does not answer suspends nothing before it. The resume writes it, at its time."""
    graph = Graph(tmp_path)
    clock = a_frozen_clock(monkeypatch, LATER_STILL)
    assert outcome(graph.start(at=EVENING)) == (True, "WAITING_GATE", 0)
    the_write_fails_once(monkeypatch, "run_end")
    ended = graph.approve()
    assert outcome(ended)[2] == 9 and outcome(ended)[1] != "SUSPENDED"
    before, note = graph.events(), noted(graph.run_dir / "audit.jsonl")
    assert note.exists() and graph.count("run_status_changed", to="COMPLETED") == 0

    clock[0] = "2026-10-12T21:40:00+08:00"
    resent = graph.resume(None, countersigner=FailsAt(z3(graph.root), Unavailable(), "run_end"))
    assert outcome(resent)[2] == 9 and outcome(resent)[1] != "SUSPENDED"
    assert graph.events() == before and note.exists()
    assert outcome(graph.resume(None)) == (True, "COMPLETED", 0)
    assert not note.exists()
    in_time(graph)
    assert graph.errors() == []


def test_an_at_that_is_not_the_time_of_the_signed_anchor_is_refused(tmp_path, monkeypatch):
    graph = Graph(tmp_path)
    clock = a_frozen_clock(monkeypatch, LATER_STILL)
    the_write_fails_once(monkeypatch, "gate_decision", "G0a")
    assert outcome(graph.start(at=EVENING))[2] == 9
    before = graph.events()

    refused = graph.resume(EVENING_G1)
    assert outcome(refused)[2] == 3 and EVENING in refused.message
    assert graph.events() == before
    clock[0] = LATER_STILL
    assert outcome(graph.resume(EVENING)) == (True, "WAITING_GATE", 0)            # its own time
    assert graph.record()["gate_records"][0]["decided_at"] == EVENING


def test_a_run_whose_signed_anchor_is_not_in_the_log_is_not_aborted(tmp_path, monkeypatch):
    graph = Graph(tmp_path)
    a_frozen_clock(monkeypatch, LATER_STILL)
    the_write_fails_once(monkeypatch, "gate_decision", "G0a")
    assert outcome(graph.start(at=EVENING))[2] == 9
    before = graph.events()
    latest = default_sqlite_checkpointer(graph.state_dir).get_latest(RUN_ID)

    try:
        result = abort(graph, countersigner=z3(graph.root))
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"run abort raised {error!r}")
    assert outcome(result)[2] == 3 and "run resume" in result.message
    assert graph.events() == before and not (graph.run_dir / "kill_switch.json").exists()
    assert default_sqlite_checkpointer(graph.state_dir).get_latest(RUN_ID).checkpoint_id == latest.checkpoint_id


# ------------------------------------------------------------------ the step-by-step commands

def test_a_claim_command_z3_signed_and_the_log_did_not_take_is_written_when_run_again_without_at(tmp_path, monkeypatch):
    from test_gate_cli_and_decisions import COMMIT, KEYS_DIR

    from vibecheck import __main__ as cli

    root = fresh_engagement(tmp_path)
    examples = root / "docs" / "schemas" / "examples"
    run_path, audit_path = examples / "run.gates.example.json", examples / f"audit-event.{RUN_ID_GATES}.example.jsonl"
    z3_args = ["--z3-key", str(KEYS_DIR / "z3_executor.TEST_ONLY.pem"), "--anchor-state", str(tmp_path / "z3-state.json")]
    assert cli.main(["run", "init", "--root", str(root), "--run-id", RUN_ID_GATES, "--repo-commit", COMMIT, "--trigger",
                     "manual", "--out", str(run_path), "--audit-log", str(audit_path), *z3_args, "--at", T0,
                     "--allow-test-keys"]) == 0
    claim = ["run", "claim", "--run", str(run_path), "--audit-log", str(audit_path), *z3_args,
             "--claimant", f"alice:test_lead:{KEYS_DIR / 'alice.TEST_ONLY.pem'}", "--allow-test-keys"]
    the_write_fails_once(monkeypatch, "initiator_claim")
    assert cli.main([*claim, "--at", T0]) != 0
    before = audit_path.read_bytes()

    assert cli.main([*claim, "--at", T1]) != 0                       # not its time: refused, nothing written
    assert audit_path.read_bytes() == before
    assert cli.main(claim) == 0                                      # no --at: the time it was sent at
    events = lines(audit_path)
    assert [(e["event_type"], e["ts"]) for e in events[-2:]] == [("initiator_claim", T0), ("audit_anchor", T0)]
    assert [e["payload"]["anchor_counter"] for e in events if e["event_type"] == "audit_anchor"] == [1, 2]


def test_a_claim_command_given_a_time_later_than_the_clock_is_written_when_run_again_with_it(tmp_path, monkeypatch):
    """`run claim --at` later than the clock, and the write fails after Z3 signed: the same command again is written,
    and the command with no --at is refused (exit 3) rather than take the noted time, nothing written."""
    from test_gate_cli_and_decisions import COMMIT, KEYS_DIR

    from vibecheck import __main__ as cli

    root = fresh_engagement(tmp_path)
    examples = root / "docs" / "schemas" / "examples"
    run_path, audit_path = examples / "run.gates.example.json", examples / f"audit-event.{RUN_ID_GATES}.example.jsonl"
    z3_args = ["--z3-key", str(KEYS_DIR / "z3_executor.TEST_ONLY.pem"), "--anchor-state", str(tmp_path / "z3-state.json")]
    assert cli.main(["run", "init", "--root", str(root), "--run-id", RUN_ID_GATES, "--repo-commit", COMMIT, "--trigger",
                     "manual", "--out", str(run_path), "--audit-log", str(audit_path), *z3_args, "--at", T0,
                     "--allow-test-keys"]) == 0
    a_clock_before(monkeypatch, "2026-10-20T09:00:00+08:00")      # T1 is ahead of it
    claim = ["run", "claim", "--run", str(run_path), "--audit-log", str(audit_path), *z3_args,
             "--claimant", f"alice:test_lead:{KEYS_DIR / 'alice.TEST_ONLY.pem'}", "--allow-test-keys"]
    the_write_fails_once(monkeypatch, "initiator_claim")
    assert cli.main([*claim, "--at", T1]) != 0
    before = audit_path.read_bytes()

    assert cli.main(claim) != 0                                      # the noted time is ahead of the clock: not taken
    assert audit_path.read_bytes() == before and noted(audit_path).exists()
    assert cli.main([*claim, "--at", T1]) == 0                       # the same command
    events = lines(audit_path)
    assert [(e["event_type"], e["ts"]) for e in events[-2:]] == [("initiator_claim", T1), ("audit_anchor", T1)]
    assert [e["payload"]["anchor_counter"] for e in events if e["event_type"] == "audit_anchor"] == [1, 2]
