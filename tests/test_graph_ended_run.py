# SPDX-License-Identifier: Apache-2.0
"""A run the graph has ended is at no node: its run record has current_node None (E-RUN-STATUS, #251).

Before: every run the graph ended kept the name of its last node in run.json (`current_node: m1_finish`), and the
reference validator, which wants a run in a terminal status to name no node and have no pending gate, reported each of
them (E-RUN-STATUS): COMPLETED with G0b, white_box, ABORTED by G0a or G0b, by `run abort` or by the kill switch. Now
the graph's loop (lgapi), the end of a run (runner._close_run) and `run abort` leave a terminal run at no node; the
checkpoint keeps the node the run ended at, and run.json is still the record the last checkpoint hashed (#214).
"""

from test_graph_g1_g0b import AFTER_ENGAGEMENT, EVENING_G1, Graph, outcome, suspended
from test_issue_214_run_record import RUN, last_state, open_run_ledger, record_and_last_checkpoint
from test_issue_214_run_record import resume as resume_214
from test_issue_214_run_record import start as start_214

from vibecheck.graph import abort_run, default_sqlite_checkpointer

from test_audit_log import z3
from test_g0b_gate_writer import KEYS, RUN_ID

STATUS_OF_THE_RECORD = "docs/schemas/examples/run.graph.example.json"       # where Graph.errors() puts run.json


def run_status_errors(graph, *, record_only=False):
    """The validator's E-RUN-STATUS on this run: all of them, or only those on its run record (run.json)."""
    return [(where, message) for code, where, message in graph.errors()
            if code == "E-RUN-STATUS" and (not record_only or where == STATUS_OF_THE_RECORD)]


def ended_at_no_node(graph, node="m1_finish"):
    """The run record names no node; the last checkpoint keeps the node the run ended at (`node`)."""
    record = graph.record()
    assert record["current_node"] is None, record["current_node"]
    latest = default_sqlite_checkpointer(graph.state_dir).get_latest(RUN_ID)
    assert latest is not None and latest.node == node, latest
    assert latest.state["current_node"] is None


def abort(graph, **more):
    return abort_run(state_dir=graph.state_dir, run_id=RUN_ID, reason="operator stop", signer_id="alice",
                     signer_key_path=KEYS / "alice.TEST_ONLY.pem", key_registry_path=graph.common["key_registry_path"],
                     allow_test_keys=True, at=EVENING_G1, **more)


# ------------------------------------------------------------------ the runs the graph ends

def test_a_completed_black_box_run_is_at_no_node(tmp_path):
    graph = Graph(tmp_path)
    assert outcome(graph.start()) == (True, "WAITING_GATE", 0)
    assert outcome(graph.approve()) == (True, "COMPLETED", 0)
    ended_at_no_node(graph)
    assert run_status_errors(graph) == []


def test_a_completed_white_box_run_is_at_no_node(tmp_path):
    graph = Graph(tmp_path)
    assert outcome(graph.start(plan="white_box")) == (True, "COMPLETED", 0)
    ended_at_no_node(graph)
    assert run_status_errors(graph) == []


def test_a_white_box_run_without_a_countersigner_is_at_no_node(tmp_path):
    graph = Graph(tmp_path)
    assert outcome(graph.start(plan="white_box", countersigner=None)) == (True, "COMPLETED", 0)
    ended_at_no_node(graph)
    # its log has an E-RUN-STATUS of its own (a status change with no `from`): not this change's; its record has none
    assert run_status_errors(graph, record_only=True) == []


def test_a_run_g0a_ends_is_at_no_node(tmp_path):
    graph = Graph(tmp_path)
    assert outcome(graph.start(at=AFTER_ENGAGEMENT)) == (False, "ABORTED", 4)
    ended_at_no_node(graph)
    assert run_status_errors(graph) == []


def test_a_run_g0b_ends_is_at_no_node(tmp_path):
    graph = Graph(tmp_path)
    graph.start()
    (graph.root / "docs" / "examples" / "licenses.yaml").unlink()
    assert outcome(graph.approve()) == (False, "ABORTED", 4)
    ended_at_no_node(graph)
    assert run_status_errors(graph) == []


def test_a_run_aborted_with_its_run_end_anchor_is_at_no_node(tmp_path):
    graph = Graph(tmp_path)
    assert outcome(graph.start()) == (True, "WAITING_GATE", 0)
    assert outcome(abort(graph, countersigner=z3(graph.root))) == (True, "ABORTED", 0)
    ended_at_no_node(graph, "G1_invariant_gate")
    assert run_status_errors(graph) == []


def test_a_run_aborted_without_a_countersigner_is_at_no_node(tmp_path):
    graph = Graph(tmp_path)
    assert outcome(graph.start()) == (True, "WAITING_GATE", 0)
    assert outcome(abort(graph)) == (True, "ABORTED", 0)
    ended_at_no_node(graph, "G1_invariant_gate")


def test_a_run_the_kill_switch_ends_is_at_no_node(tmp_path):
    start_214(tmp_path, stop_after_node="run_init")
    open_run_ledger(tmp_path, RUN).write_kill_switch("operator stop", "alice")
    assert resume_214(tmp_path).status == "ABORTED"
    assert last_state(tmp_path)["current_node"] is None
    record_hash, checkpoint_hash, count = record_and_last_checkpoint(tmp_path)
    assert (record_hash == checkpoint_hash, count) == (True, 2)


def test_the_record_of_an_ended_run_is_the_one_its_last_checkpoint_hashed(tmp_path):
    assert start_214(tmp_path).status == "COMPLETED"
    assert last_state(tmp_path)["current_node"] is None
    record_hash, checkpoint_hash, count = record_and_last_checkpoint(tmp_path)
    assert (record_hash == checkpoint_hash, count) == (True, 3)       # no checkpoint more than before


# ------------------------------------------------------------------ a run that has not ended keeps its node

def test_a_run_waiting_at_g1_or_suspended_keeps_its_node(tmp_path):
    graph = Graph(tmp_path)
    assert outcome(graph.start()) == (True, "WAITING_GATE", 0)
    assert graph.record()["current_node"] == "G1_invariant_gate"
    assert suspended(tmp_path / "suspended").record()["current_node"] == "suspended_wait"


def test_a_run_stopped_after_a_node_keeps_that_node(tmp_path):
    start_214(tmp_path, stop_after_node="G0a_engagement_check")
    assert last_state(tmp_path)["current_node"] == "G0a_engagement_check"
