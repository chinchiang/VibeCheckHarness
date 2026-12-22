# SPDX-License-Identifier: Apache-2.0
"""A note of an anchor request in flight is believed only when Z3 signed that request (#290).

Before: `<log>.anchoring` (#266) is not signed, and a step held again with no time took the time it holds. Whoever can
write the state directory could write one (the request key does not cover the time) and have the next step, with no
--at, taken at a time of their choosing between the log's last line and now (#287 refused earlier ones).

Now the writer asks the countersigner whether it signed the noted request (`signed_time`, read from its signed state):
only then is the note in flight, at the time Z3 signed it. A note of a request Z3 did not sign (made up, or the process
ended before it was sent) is removed, and the step takes the machine's clock or its --at.
"""

from __future__ import annotations

import json

import pytest
from test_atomic_anchor import lines
from test_gate_writer import RUN_ID as RUN_ID_GATES, T0, T1, Run, fresh_engagement, key
from test_issue_266_in_flight_anchor import noted

from vibecheck.audit import AnchorInFlight, LocalCountersigner, SubprocessCountersigner, Z3Unavailable
from vibecheck.audit.countersign import request_key
from vibecheck.keys.registry import parse_dt
from vibecheck.runs.claim import claim_run

TEST_Z3_KEY = __import__("pathlib").Path(__file__).resolve().parent / "fixtures" / "TEST_ONLY_private_keys" / \
    "z3_executor.TEST_ONLY.pem"


class Died(BaseException):
    """The process ends after the request was noted and before Z3 had it."""


class DiesBeforeSending:
    def __init__(self, real):
        self.real = real

    def countersign(self, request, timeout_s=10.0):
        raise Died()

    def signed_time(self, engagement_id, run_id, request, timeout_s=10.0):
        return self.real.signed_time(engagement_id, run_id, request, timeout_s)


def an_unsigned_note(run: Run, at: str) -> None:
    """A note of the claim at `at` that Z3 never had: what the state directory's writer can put there."""
    with pytest.raises(Died):
        claim_run(run.writer, run.record, person_id="alice", role="test_lead", key=key("alice"), at=at,
                  countersigner=DiesBeforeSending(run.z3()), allow_test_keys=True)
    assert noted(run.log).exists()


# ------------------------------------------------------------------ the writer

def test_a_note_z3_did_not_sign_is_not_in_flight_and_is_removed(tmp_path):
    run = Run(fresh_engagement(tmp_path))
    an_unsigned_note(run, T1)
    assert run.writer.in_flight(run.z3()) is None
    assert not noted(run.log).exists()


def test_a_note_z3_did_not_sign_gives_no_time(tmp_path):
    run = Run(fresh_engagement(tmp_path))
    an_unsigned_note(run, T1)
    assert run.writer.in_flight_time(run.z3()) is None


def test_with_no_countersigner_to_ask_a_note_gives_no_time(tmp_path):
    run = Run(fresh_engagement(tmp_path))
    an_unsigned_note(run, T1)
    assert run.writer.in_flight_time() is None
    assert noted(run.log).exists()                  # nobody asked Z3: the note is not removed


def test_a_note_z3_did_not_sign_does_not_hold_back_another_anchor(tmp_path):
    """Before, a note at the log's tail refused every other anchor (AnchorInFlight) until a step was held at its time."""
    run = Run(fresh_engagement(tmp_path))
    an_unsigned_note(run, T1)
    before = len(lines(run.log))
    try:
        run.writer.anchor(ts=T1, node="START", zone="Z1", reason="another", countersigner=run.z3())
    except AnchorInFlight as exc:
        pytest.fail(f"held back by a note Z3 did not sign: {exc}")
    assert len(lines(run.log)) == before + 1 and not noted(run.log).exists()


def test_a_note_of_another_run_z3_signed_is_not_this_runs(tmp_path):
    """Z3 answers for the run and engagement asked about: the same request key signed for another run is not this one's."""
    run = Run(fresh_engagement(tmp_path))
    an_unsigned_note(run, T1)
    request = json.loads(noted(run.log).read_text(encoding="utf-8"))["request"]
    z3 = run.z3()
    assert z3.signed_time(run.record["engagement_id"], run.record["run_id"], request) is None
    assert z3.signed_time("another-engagement", run.record["run_id"], request) is None


def test_the_request_z3_signed_is_answered_with_its_time_and_only_for_its_run(tmp_path):
    run = Run(fresh_engagement(tmp_path))
    run.claim()
    anchor = lines(run.log)[-1]
    request = request_key({**anchor, "payload": {**anchor["payload"], "anchor_counter": None, "z3_countersignature": None}})
    z3 = run.z3()
    eid, rid = run.record["engagement_id"], run.record["run_id"]
    assert z3.signed_time(eid, rid, request) == T0
    assert z3.signed_time("another-engagement", rid, request) is None
    assert z3.signed_time(eid, rid, request.split(":")[0] + ":" + "0" * 64) is None


# ------------------------------------------------------------------ the Z3 child process

def test_the_child_process_answers_signed_time_as_the_state_holds_it(tmp_path):
    run = Run(fresh_engagement(tmp_path))
    run.claim()
    anchor = lines(run.log)[-1]
    request = request_key({**anchor, "payload": {**anchor["payload"], "anchor_counter": None, "z3_countersignature": None}})
    local = run.z3()
    child = SubprocessCountersigner(local._path, TEST_Z3_KEY, allow_test_keys=True)
    eid, rid = run.record["engagement_id"], run.record["run_id"]
    try:
        answers = [child.signed_time(eid, rid, request), child.signed_time(eid, rid, request.split(":")[0] + ":" + "0" * 64)]
    except Z3Unavailable as exc:
        pytest.fail(f"the child did not answer the query: {exc}")
    assert answers == [T0, None] and isinstance(local, LocalCountersigner)


def test_a_malformed_signed_time_query_is_refused_by_the_child(tmp_path):
    from vibecheck.audit.subprocess_z3 import handle_stdio_request

    state = tmp_path / "z3-state.json"
    answer = handle_stdio_request(json.dumps({"op": "signed_time", "run_id": 1}), state_path=state, key_path=TEST_Z3_KEY,
                                  allow_test_keys=True)
    assert answer["ok"] is False and answer["error"] == "rejected" and answer["reason"] == "malformed_request"
    answer = handle_stdio_request(json.dumps({"op": "sign_everything", "engagement_id": "e", "run_id": "r",
                                              "request": "1:x"}), state_path=state, key_path=TEST_Z3_KEY,
                                  allow_test_keys=True)
    assert answer["ok"] is False and answer["reason"] == "malformed_request"


# ------------------------------------------------------------------ the command

def test_a_claim_command_with_no_at_does_not_take_the_time_of_a_note_z3_did_not_sign(tmp_path, monkeypatch):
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

    def dies(self, request, timeout_s=10.0):
        raise Died()

    with monkeypatch.context() as patched:
        patched.setattr(LocalCountersigner, "countersign", dies)
        with pytest.raises(Died):
            cli.main([*claim, "--at", T1])                           # the note the state directory's writer chose
    assert noted(audit_path).exists()

    assert cli.main(claim) == 0                                      # no --at: the clock, not the note's time
    claimed = [e for e in lines(audit_path) if e["event_type"] == "initiator_claim"]
    assert len(claimed) == 1 and claimed[0]["ts"] != T1 and parse_dt(claimed[0]["ts"]) > parse_dt(T1), claimed[0]["ts"]
    assert not noted(audit_path).exists()
