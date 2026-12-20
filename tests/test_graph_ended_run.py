# SPDX-License-Identifier: Apache-2.0
"""A run the graph has ended is at no node: its run record has current_node None (E-RUN-STATUS, #251).

Before: every run the graph ended kept the name of its last node in run.json (`current_node: m1_finish`), and the
reference validator, which wants a run in a terminal status to name no node and have no pending gate, reported each of
them (E-RUN-STATUS): COMPLETED with G0b, white_box, ABORTED by G0a or G0b, by `run abort` or by the kill switch. Now
the graph's loop (lgapi), the end of a run (runner._close_run) and `run abort` leave a terminal run at no node; the
checkpoint keeps the node the run ended at, and run.json is still the record the last checkpoint hashed (#214).
"""

import pytest

from test_graph_g1_g0b import AFTER_ENGAGEMENT, EVENING_G1, Graph, outcome, suspended
from test_issue_214_run_record import RUN, countersigner, last_state, open_run_ledger, record_and_last_checkpoint
from test_issue_214_run_record import resume as resume_214
from test_issue_214_run_record import start as start_214

from vibecheck.graph import abort_run, build_m1_graph, default_sqlite_checkpointer, new_run_state
from vibecheck.runs.manifest import init_run

from test_audit_log import z3
from test_issue_214_run_end_order import LANE_A, AtRunEnd, DiesBeforeAsking, Killed
from test_g0b_gate_writer import KEYS, RUN_ID
from test_every_run_is_anchored import AT, COMMIT, EXAMPLES, ROOT
from test_every_run_is_anchored import RUN as LANE_A_RUN

def run_status_errors(graph):
    """The validator's E-RUN-STATUS on this run."""
    return [(where, message) for code, where, message in graph.errors() if code == "E-RUN-STATUS"]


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
                     toolkit_path=graph.common["toolkit_path"], allow_test_keys=True, at=EVENING_G1, **more)


# ------------------------------------------------------------------ the runs the graph ends

def test_a_completed_black_box_run_is_at_no_node(tmp_path):
    graph = Graph(tmp_path)
    assert outcome(graph.start()) == (True, "WAITING_GATE", 0)
    assert outcome(graph.approve()) == (True, "COMPLETED", 0)
    ended_at_no_node(graph)
    assert run_status_errors(graph) == []


def test_a_completed_white_box_run_is_at_no_node(tmp_path):
    graph = Graph(tmp_path)
    assert outcome(graph.start(plan="white_box")) == (True, "WAITING_GATE", 0)        # at G1 (#258, second part)
    assert outcome(graph.approve()) == (True, "COMPLETED", 0)
    ended_at_no_node(graph)
    assert run_status_errors(graph) == []


def test_a_white_box_run_without_a_countersigner_is_not_started(tmp_path):
    """#258: such a run ended COMPLETED with a status change that had no `from` (E-RUN-STATUS) and no run_end anchor."""
    graph = Graph(tmp_path)
    assert outcome(graph.start(plan="white_box", countersigner=None)) == (False, None, 3)
    assert not (graph.state_dir / "runs" / RUN_ID).exists()


def test_a_run_its_last_node_ends_without_a_deferred_close_is_at_no_node(tmp_path):
    """The graph's loop (lgapi) leaves a run a node ended at no node: the last node of a graph called without
    `defer_close` gives the run its terminal status itself (#267: the gates leave the end to _close_run)."""
    record = init_run(ROOT, run_id=LANE_A_RUN, repo_commit=COMMIT, trigger="pull_request", plan="white_box",
                      run_kind="lane_a", pr_origin="same_repo")
    graph = build_m1_graph(state_dir=tmp_path, engagement_path=EXAMPLES / "engagement.yaml",
                           key_registry_path=EXAMPLES / "key-registry.yaml", toolkit_path=EXAMPLES / "toolkit.yaml",
                           checkpointer=default_sqlite_checkpointer(tmp_path), allow_test_keys=True, at=AT,
                           lane_a=True, root=ROOT, countersigner=z3(tmp_path))
    final = graph.invoke(new_run_state(record, repo_path=str(tmp_path), at=AT), thread_id=LANE_A_RUN,
                         durability="sync")
    assert (final.status, final.current_node) == ("COMPLETED", None)
    latest = default_sqlite_checkpointer(tmp_path).get_latest(LANE_A_RUN)
    assert latest is not None and latest.node == "m1_finish" and latest.state["current_node"] is None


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
    start_214(tmp_path, **LANE_A, stop_after_node="run_init")
    open_run_ledger(tmp_path, RUN).write_kill_switch("operator stop", "alice")
    assert resume_214(tmp_path).status == "ABORTED"
    assert last_state(tmp_path)["current_node"] is None
    record_hash, checkpoint_hash, count = record_and_last_checkpoint(tmp_path)
    # run_init, the kill, and the closed run that _close_run writes with the run_end anchor (#258: every run has it)
    assert (record_hash == checkpoint_hash, count) == (True, 3)
    # the kill's own checkpoint is at no node already, before the close (lgapi); its end is pending, with the run still
    # RUNNING until the status change is written with the run_end anchor (#260)
    other = tmp_path / "killed"
    other.mkdir()
    start_214(other, **LANE_A, stop_after_node="run_init")
    open_run_ledger(other, RUN).write_kill_switch("operator stop", "alice")
    with pytest.raises(Killed):
        resume_214(other, countersigner=AtRunEnd(DiesBeforeAsking(), countersigner(other)))
    assert (last_state(other)["status"], last_state(other)["current_node"]) == ("RUNNING", None)
    assert (last_state(other)["pending_close"] or {}).get("status") == "ABORTED"


def test_lgapi_without_on_kill_the_kill_switch_ends_a_run_at_no_node(tmp_path):
    """The graph's loop on its own (no on_kill, #260): the kill switch ends the run ABORTED, at no node, in the state
    it returns and in its last checkpoint, which keeps the node the run was stopped at."""
    from test_lgapi_1121_compat import _sample_state

    from vibecheck.graph import END, START, RunState, SqliteCheckpointer, StateGraph

    store = SqliteCheckpointer(tmp_path / "cp.sqlite")
    graph = StateGraph(RunState)
    graph.add_node("A", lambda state, _resume: state.model_copy(update={"current_node": "A"}))
    graph.add_edge(START, "A")
    graph.add_edge("A", END)
    state = _sample_state()
    ended = graph.compile(checkpointer=store).invoke(state, thread_id=state.run_id, kill_check=lambda: "operator stop")
    assert (ended.status, ended.abort_reason, ended.current_node) == ("ABORTED", "operator stop", None)
    latest = store.get_latest(state.run_id)
    assert latest is not None and latest.node == "A" and latest.state["current_node"] is None


def test_the_record_of_an_ended_run_is_the_one_its_last_checkpoint_hashed(tmp_path):
    assert start_214(tmp_path, **LANE_A).status == "COMPLETED"
    assert last_state(tmp_path)["current_node"] is None
    record_hash, checkpoint_hash, count = record_and_last_checkpoint(tmp_path)
    # one per node and the closed run (_close_run, #258): leaving the run at no node adds no checkpoint of its own
    assert (record_hash == checkpoint_hash, count) == (True, 4)


# ------------------------------------------------------------------ a run that has not ended keeps its node

def test_a_run_waiting_at_g1_or_suspended_keeps_its_node(tmp_path):
    graph = Graph(tmp_path)
    assert outcome(graph.start()) == (True, "WAITING_GATE", 0)
    assert graph.record()["current_node"] == "G1_invariant_gate"
    assert suspended(tmp_path / "suspended").record()["current_node"] == "suspended_wait"


def test_a_run_stopped_after_a_node_keeps_that_node(tmp_path):
    start_214(tmp_path, stop_after_node="G0a_engagement_check")
    assert last_state(tmp_path)["current_node"] == "G0a_engagement_check"
