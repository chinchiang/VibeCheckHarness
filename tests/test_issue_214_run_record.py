# SPDX-License-Identifier: Apache-2.0
"""Issue #214, item 3 (the parts that need no new input): the run record on disk is the one the last checkpoint hashed,
the audit events name the run's engagement, and a run that ends is closed with a `run_end` anchor.

Before: the nodes wrote run.json and the graph then changed the state and checkpointed it, so state_sha256 never matched
the record; every ledger was opened with the default engagement_id "eng-default"; RunLedger.anchor_audit had no caller."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from test_issue_214_run_end_order import LANE_A, AtRunEnd, DiesBeforeAsking, Killed

from vibecheck.audit import LocalCountersigner
from vibecheck.audit.countersign import AnchorRejected
from vibecheck.graph import (
    abort_run,
    default_sqlite_checkpointer,
    get_run_status,
    open_run_ledger,
    resume_run,
    start_run,
)
from vibecheck.graph.state import run_record_content_hash
from vibecheck.keys import crypto

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "docs" / "examples"
KEYS = ROOT / "tests" / "fixtures" / "TEST_ONLY_private_keys"
ENGAGEMENT = EXAMPLES / "engagement.yaml"
ALICE_KEY = KEYS / "alice.TEST_ONLY.pem"
Z3_KEY = KEYS / "z3_executor.TEST_ONLY.pem"
AT = "2026-10-15T12:00:00Z"
ENGAGEMENT_ID = "eng-acme-invoices-2026q4"
RUN = "run-214-0001"


def start(state_dir, **more):
    """Every run is started with the anchor countersigner (#258): it ends with its countersigned run_end anchor."""
    return start_run(**{
        "countersigner": countersigner(state_dir), "state_dir": state_dir, "run_id": RUN, "engagement_path": ENGAGEMENT,
        "key_registry_path": EXAMPLES / "key-registry.yaml", "toolkit_path": EXAMPLES / "toolkit.yaml",
        "root": ROOT, "repo_path": state_dir, "repo_commit": "a" * 40, "signer_id": "alice", "signer_key_path": ALICE_KEY,
        "allow_test_keys": True, "at": AT, **more,
    })


def resume(state_dir, **more):
    return resume_run(**{
        "countersigner": countersigner(state_dir), "state_dir": state_dir, "run_id": RUN, "engagement_path": ENGAGEMENT,
        "key_registry_path": EXAMPLES / "key-registry.yaml", "toolkit_path": EXAMPLES / "toolkit.yaml",
        "allow_test_keys": True, "at": AT, "root": ROOT, **more,
    })


def abort(state_dir, **more):
    return abort_run(state_dir=state_dir, run_id=RUN, reason="operator stop", signer_id="alice",
                     signer_key_path=ALICE_KEY, key_registry_path=EXAMPLES / "key-registry.yaml",
                     toolkit_path=EXAMPLES / "toolkit.yaml", allow_test_keys=True, at=AT, **more)


def events(state_dir):
    path = state_dir / "runs" / RUN / "audit.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def record_and_last_checkpoint(state_dir):
    """(content hash of run.json, state_sha256 of the last checkpoint, number of checkpoints)"""
    path = state_dir / "runs" / RUN / "run.json"
    record = json.loads(path.read_text(encoding="utf-8")) if path.exists() else None
    checkpoints = default_sqlite_checkpointer(state_dir).list_checkpoints(RUN)
    last = default_sqlite_checkpointer(state_dir).get_latest(RUN)
    return run_record_content_hash(record) if record is not None else None, last.state_sha256 if last else None, len(checkpoints)


def last_state(state_dir):
    """The state of the last checkpoint: what the run has done is there, not in the run record (run.schema.json has no
    field for it)."""
    return default_sqlite_checkpointer(state_dir).get_latest(RUN).state


def countersigner(tmp_path):
    return LocalCountersigner(tmp_path / "z3-anchors.json", crypto.load_private_pem(Z3_KEY))


class Refuses:
    def countersign(self, request, timeout_s=10.0):
        raise AnchorRejected("chain_mismatch", "refused by the test")


# ================================================================ the record and the last checkpoint
def test_the_run_record_is_the_one_the_last_checkpoint_hashed(tmp_path):
    """The reproduction in the issue: state_sha256 of the last checkpoint was not the hash of run.json. Four checkpoints:
    one per node, and the closed run that _close_run writes with its run_end anchor (#258: every run has it)."""
    result = start(tmp_path, **LANE_A)
    assert (result.ok, result.status) == (True, "COMPLETED")
    record_hash, checkpoint_hash, count = record_and_last_checkpoint(tmp_path)
    assert count == 4
    assert record_hash == checkpoint_hash
    # the close writes the record again: a process that dies before it leaves the record of the last node's checkpoint
    killed = tmp_path / "killed"
    killed.mkdir()
    with pytest.raises(Killed):
        start(killed, **LANE_A, countersigner=AtRunEnd(DiesBeforeAsking(), countersigner(killed)))
    record_hash, checkpoint_hash, count = record_and_last_checkpoint(killed)
    assert (record_hash == checkpoint_hash, count) == (True, 3)


@pytest.mark.parametrize("node", ["run_init", "G0a_engagement_check"])
def test_a_run_killed_after_any_checkpoint_leaves_the_record_of_that_checkpoint(tmp_path, node):
    start(tmp_path, **LANE_A, stop_after_node=node)
    record_hash, checkpoint_hash, _ = record_and_last_checkpoint(tmp_path)
    assert record_hash == checkpoint_hash
    record = json.loads((tmp_path / "runs" / RUN / "run.json").read_text(encoding="utf-8"))
    assert (record["current_node"], last_state(tmp_path)["completed_nodes"][-1]) == (node, node)


def test_the_record_follows_the_checkpoint_through_a_gate_an_abort_and_a_resume(tmp_path):
    waiting = start(tmp_path, plan="black_box")
    assert waiting.status == "WAITING_GATE"
    record_hash, checkpoint_hash, _ = record_and_last_checkpoint(tmp_path)
    assert record_hash == checkpoint_hash

    aborted = abort(tmp_path)
    assert (aborted.ok, aborted.status) == (True, "ABORTED")
    record_hash, checkpoint_hash, _ = record_and_last_checkpoint(tmp_path)
    assert record_hash == checkpoint_hash

    other = tmp_path / "resumed"
    other.mkdir()
    start(other, **LANE_A, stop_after_node="run_init")
    with pytest.raises(Killed):         # the record of the resume's last checkpoint, before the close writes it again
        resume(other, countersigner=AtRunEnd(DiesBeforeAsking(), countersigner(other)))
    record_hash, checkpoint_hash, count = record_and_last_checkpoint(other)
    assert (record_hash == checkpoint_hash, count) == (True, 3)
    resumed = resume(other)
    assert (resumed.ok, resumed.status) == (True, "COMPLETED")
    record_hash, checkpoint_hash, count = record_and_last_checkpoint(other)
    assert (record_hash == checkpoint_hash, count) == (True, 4)      # and the closed run (_close_run)


def test_a_kill_switch_seen_by_the_graph_leaves_the_record_of_its_checkpoint(tmp_path):
    start(tmp_path, **LANE_A, stop_after_node="run_init")
    open_run_ledger(tmp_path, RUN).write_kill_switch("operator stop", "alice")
    killed = resume(tmp_path)
    assert killed.status == "ABORTED"
    record_hash, checkpoint_hash, count = record_and_last_checkpoint(tmp_path)
    assert (record_hash == checkpoint_hash, count) == (True, 3)      # run_init, the kill, the closed run (_close_run)
    # the record of the kill's own checkpoint, before the close writes it again
    other = tmp_path / "killed"
    other.mkdir()
    start(other, **LANE_A, stop_after_node="run_init")
    open_run_ledger(other, RUN).write_kill_switch("operator stop", "alice")
    with pytest.raises(Killed):
        resume(other, countersigner=AtRunEnd(DiesBeforeAsking(), countersigner(other)))
    record_hash, checkpoint_hash, count = record_and_last_checkpoint(other)
    assert (record_hash == checkpoint_hash, count) == (True, 2)


# ================================================================ the engagement in the audit log
def test_every_audit_event_names_the_engagement_of_the_run(tmp_path):
    start(tmp_path, plan="black_box")
    abort(tmp_path, countersigner=countersigner(tmp_path))
    get_run_status(state_dir=tmp_path, run_id=RUN)
    log = events(tmp_path)
    assert [event["event_type"] for event in log] == [
        "run_created", "audit_anchor", "initiator_claim", "audit_anchor", "config_loaded", "key_registry_loaded",
        "engagement_verified", "gate_decision", "audit_anchor", "gate_opened", "kill_switch", "run_status_changed",
        "audit_anchor"]
    assert {event["engagement_id"] for event in log} == {ENGAGEMENT_ID}


def test_a_resumed_run_keeps_writing_under_its_engagement(tmp_path):
    start(tmp_path, **LANE_A, stop_after_node="run_init")
    before = len(events(tmp_path))
    resume(tmp_path)
    log = events(tmp_path)
    assert len(log) > before
    assert {event["engagement_id"] for event in log} == {ENGAGEMENT_ID}


def test_a_malformed_engagement_id_stops_the_run_before_anything_is_written(tmp_path):
    # a configuration directory of its own, so that the id is the only thing wrong with the run (the engagement has
    # to be the one of the directory the run record is made from)
    config = tmp_path / "config"
    config.mkdir()
    for source in EXAMPLES.glob("*.yaml"):
        (config / source.name).write_bytes(source.read_bytes())
    bad = config / "engagement.yaml"
    text = ENGAGEMENT.read_text(encoding="utf-8")
    assert text.count("engagement_id: " + ENGAGEMENT_ID) == 1
    bad.write_text(text.replace("engagement_id: " + ENGAGEMENT_ID, "engagement_id: ENG_Acme"), encoding="utf-8")
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    try:
        result = start(state_dir, root=tmp_path, config_dir="config", engagement_path=bad,
                       key_registry_path=config / "key-registry.yaml", toolkit_path=config / "toolkit.yaml")
    except Exception as exc:  # an audit event with this id cannot be written: the run must not get that far
        pytest.fail(f"start_run raised {type(exc).__name__}")
    assert (result.ok, result.exit_code) == (False, 3)
    assert "engagement_id 'ENG_Acme' is malformed" in result.message
    assert events(state_dir) == []


def test_asking_for_a_run_that_does_not_exist_creates_nothing(tmp_path):
    result = get_run_status(state_dir=tmp_path, run_id="run-214-none")
    assert (result.ok, result.exit_code) == (False, 6)
    assert not (tmp_path / "runs" / "run-214-none").exists()


# ================================================================ the run_end anchor
def test_a_run_that_ends_is_closed_with_a_run_end_anchor(tmp_path):
    result = start(tmp_path, **LANE_A, countersigner=countersigner(tmp_path))
    assert (result.ok, result.status) == (True, "COMPLETED")
    last = events(tmp_path)[-1]
    assert (last["event_type"], last["payload"].get("reason")) == ("audit_anchor", "run_end")
    assert last["payload"]["z3_countersignature"]
    record_hash, checkpoint_hash, _ = record_and_last_checkpoint(tmp_path)
    assert record_hash == checkpoint_hash


def test_a_run_that_has_not_ended_gets_no_run_end_anchor(tmp_path):
    result = start(tmp_path, plan="black_box", countersigner=countersigner(tmp_path))
    assert result.status == "WAITING_GATE"
    # the anchors of its claim and of G0a (#258: a run stopped at a gate is a black_box run at G1), none of its end
    assert [event["payload"].get("reason") for event in events(tmp_path) if event["event_type"] == "audit_anchor"] == [
        "run_created", "initiator_claim", "gate_decision"]


def test_an_aborted_and_a_resumed_run_are_closed_too(tmp_path):
    start(tmp_path, plan="black_box")
    aborted = abort(tmp_path, countersigner=countersigner(tmp_path))
    assert aborted.status == "ABORTED"
    types = [event["event_type"] for event in events(tmp_path)]
    # the status change to ABORTED is written with the anchor that closes the run (tests/test_issue_214_run_end_order.py)
    assert (types[-3:], events(tmp_path)[-1]["payload"].get("reason")) == (
        ["kill_switch", "run_status_changed", "audit_anchor"], "run_end")
    assert events(tmp_path)[-2]["payload"].get("to") == "ABORTED"

    other = tmp_path / "resumed"
    other.mkdir()
    start(other, **LANE_A, stop_after_node="run_init")
    resumed = resume(other, countersigner=countersigner(other))
    assert resumed.status == "COMPLETED"
    last = events(other)[-1]
    assert (last["event_type"], last["payload"].get("reason")) == ("audit_anchor", "run_end")


def test_without_a_countersigner_the_run_is_not_started(tmp_path):
    """#258: a run without the countersigner could never be closed with its run_end anchor; it was COMPLETED with no
    anchor at all, a log the validator refuses (E-AUDIT-TAIL)."""
    result = start(tmp_path, countersigner=None)
    assert (result.ok, result.status, result.exit_code) == (False, None, 3)
    assert not (tmp_path / "runs" / RUN).exists()


def test_a_refused_run_end_anchor_suspends_the_run_in_the_checkpoint_and_in_the_record(tmp_path):
    result = start(tmp_path, **LANE_A, countersigner=AtRunEnd(Refuses(), countersigner(tmp_path)))
    assert (result.ok, result.status, result.exit_code) == (False, "SUSPENDED", 9)
    record = json.loads((tmp_path / "runs" / RUN / "run.json").read_text(encoding="utf-8"))
    assert (record["status"], last_state(tmp_path)["completed_nodes"]) == (
        "SUSPENDED", ["run_init", "G0a_engagement_check", "m1_finish"])
    record_hash, checkpoint_hash, count = record_and_last_checkpoint(tmp_path)
    assert (record_hash == checkpoint_hash, count) == (True, 4)
    # the refusal, then the status change the run did get; the one to COMPLETED is not in the log
    assert [event["event_type"] for event in events(tmp_path)][-2:] == ["anchor_rejected", "run_status_changed"]
    assert [event["payload"].get("to") for event in events(tmp_path) if event["event_type"] == "run_status_changed"] == ["SUSPENDED"]


def test_an_anchor_refused_inside_a_node_keeps_what_the_run_had_reached(tmp_path):
    def refuse(_state):
        raise AnchorRejected("chain_mismatch", "refused by the test")

    result = start(tmp_path, **LANE_A, on_m1_finish=refuse)
    assert (result.status, result.exit_code) == ("SUSPENDED", 9)
    record = json.loads((tmp_path / "runs" / RUN / "run.json").read_text(encoding="utf-8"))
    assert (record["status"], last_state(tmp_path)["completed_nodes"], last_state(tmp_path)["engagement_hash"] is not None) == (
        "SUSPENDED", ["run_init", "G0a_engagement_check"], True)
    record_hash, checkpoint_hash, _ = record_and_last_checkpoint(tmp_path)
    assert record_hash == checkpoint_hash
