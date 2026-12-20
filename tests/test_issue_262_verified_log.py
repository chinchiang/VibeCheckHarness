# SPDX-License-Identifier: Apache-2.0
"""A G1 approval is taken from the run's own audit log once the log is verified (#262; N-15 / LG-05).

Before: node_b_g1 took a G1 APPROVED the checkpoint names when the run's audit log had an anchored gate_decision of
that gate record (#261), reading the log line by line with no check of its hash chain or of the anchor's Z3
countersignature. Someone who can write the state directory (the checkpoint and audit.jsonl alike) appended a decision
and an anchor with no valid countersignature, or pointed the checkpoint at another run whose G1 was approved, and
`run resume` went past G1 with no invariants and no approver.

Now the log is verified first (vibecheck.audit.verify_audit_log: hash chain, schema, anchor counters, signatures and
countersignatures against the key registry, the run and engagement of every line), and a checkpoint is the run's
only when its run id is the run's: anything else stops the run (IntegrityError, exit 8) and writes nothing.
"""

from __future__ import annotations

import json

from test_g1_checkpoint_forgery import approved_g1, forge_last_checkpoint, g1_decisions, logged_g1, plain_store, stopped_at_g1
from test_graph_g1_g0b import EVENING_G1, Graph, outcome

OTHER_RUN = "run-262-other"


def countersignature_forged(graph: Graph) -> None:
    """The last line, an anchor, with a countersignature Z3 did not give: the chain still holds (nothing follows it)."""
    log = graph.run_dir / "audit.jsonl"
    lines = log.read_text(encoding="utf-8").splitlines()
    anchor = json.loads(lines[-1])
    assert anchor["event_type"] == "audit_anchor"
    signature = anchor["payload"]["z3_countersignature"]
    value = signature["value"]
    signature["value"] = ("A" if value[0] != "A" else "B") + value[1:]
    lines[-1] = json.dumps(anchor, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_a_g1_approval_whose_anchor_z3_did_not_countersign_does_not_pass_the_gate(tmp_path):
    graph = stopped_at_g1(tmp_path)
    logged_g1(graph, "GR-G1-forged", "APPROVED", anchored=True)
    countersignature_forged(graph)
    forge_last_checkpoint(graph, lambda state: approved_g1(state, "GR-G1-forged"))
    lines = graph.events()

    result = graph.resume(EVENING_G1, checkpointer=plain_store(graph))
    assert outcome(result)[2] == 8 and "audit log" in result.message
    assert graph.events() == lines                                  # no G0b, no status change
    assert "G0b" not in [gate for gate, _ in graph.gates()]


def test_a_checkpoint_of_another_run_does_not_pass_the_gate(tmp_path):
    """The checkpoint names another run (its directory put in this state directory), whose G1 was approved and
    anchored: its log is not this run's."""
    import shutil

    approved = Graph(tmp_path / "approved")
    assert outcome(approved.start()) == (True, "WAITING_GATE", 0)
    assert outcome(approved.approve()) == (True, "COMPLETED", 0)
    theirs = [g["gate_record_id"] for g in approved.record()["gate_records"] if g["gate"] == "G1"][-1]
    graph = stopped_at_g1(tmp_path / "this")
    shutil.copytree(approved.run_dir, graph.state_dir / "runs" / OTHER_RUN)
    def theirs_named(state):
        forged = approved_g1(state, theirs)
        return forged.model_copy(update={"run_id": OTHER_RUN, "thread_id": OTHER_RUN,
                                          "base_record": {**forged.base_record, "run_id": OTHER_RUN}})

    forge_last_checkpoint(graph, theirs_named)
    lines = graph.events()

    result = graph.resume(EVENING_G1, checkpointer=plain_store(graph))
    assert outcome(result)[2] == 8 and OTHER_RUN in result.message
    assert graph.events() == lines and g1_decisions(graph) == []


def test_a_run_whose_log_verifies_goes_past_its_approved_g1(tmp_path):
    """The control: a run whose G1 the log approved, SUSPENDED by G0b and resumed, goes on past G1 (#261)."""
    from test_graph_g1_g0b import suspended

    graph = suspended(tmp_path)
    assert outcome(graph.signed(EVENING_G1)) == (True, "COMPLETED", 0)
    assert len(g1_decisions(graph)) == 1


def test_a_checkpoint_of_another_run_writes_nothing_into_its_log(tmp_path):
    """A checkpoint pointed at another run, held at G1 by its approvers: the decision would be written into that run's
    log, as that run's. The checkpoint is read by the run id of the command, and is that run's or none."""
    import shutil

    other = Graph(tmp_path / "other")
    assert outcome(other.start()) == (True, "WAITING_GATE", 0)
    graph = stopped_at_g1(tmp_path / "this")
    shutil.copytree(other.run_dir, graph.state_dir / "runs" / OTHER_RUN)
    theirs_log = graph.state_dir / "runs" / OTHER_RUN / "audit.jsonl"
    before = theirs_log.read_bytes()

    def pointed_at_theirs(state):
        return state.model_copy(update={"run_id": OTHER_RUN, "thread_id": OTHER_RUN,
                                        "base_record": {**state.base_record, "run_id": OTHER_RUN}})

    forge_last_checkpoint(graph, pointed_at_theirs)
    lines = graph.events()
    result = graph.approve(checkpointer=plain_store(graph))
    assert outcome(result)[2] == 8 and OTHER_RUN in result.message
    assert theirs_log.read_bytes() == before and graph.events() == lines


# ------------------------------------------------------------------ the kill switch (LG-06) on such a run

def aborted(graph: Graph, **more):
    from test_audit_log import z3
    from test_g0b_gate_writer import KEYS

    from vibecheck.graph.runner import abort_run

    import pytest

    try:
        return abort_run(state_dir=graph.state_dir, run_id=graph.common["run_id"], reason="operator stop",
                         signer_id="alice", signer_key_path=KEYS / "alice.TEST_ONLY.pem",
                         key_registry_path=graph.common["key_registry_path"], allow_test_keys=True,
                         countersigner=z3(graph.root), at=EVENING_G1, **more)
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"abort_run raised {error!r}")


def test_a_run_whose_log_does_not_verify_is_stopped_by_its_kill_switch(tmp_path):
    """The kill switch takes no gate from the log: it is written, and the run, whose log Z3 will not countersign on,
    stops where it is (SUSPENDED, exit 9). Resumed with a signature, it does not go past G1 either."""
    graph = stopped_at_g1(tmp_path)
    logged_g1(graph, "GR-G1-forged", "APPROVED", anchored=True)
    countersignature_forged(graph)
    forge_last_checkpoint(graph, lambda state: approved_g1(state, "GR-G1-forged"))
    lines = len(graph.events())

    result = aborted(graph, checkpointer=plain_store(graph))
    assert outcome(result) == (False, "SUSPENDED", 9)
    assert (graph.run_dir / "kill_switch.json").exists()
    assert graph.count("kill_switch") == 1 and graph.events()[lines]["event_type"] == "kill_switch"

    again = graph.signed(EVENING_G1, checkpointer=plain_store(graph))
    assert not again.ok and again.status != "COMPLETED"
    assert "G0b" not in [gate for gate, _ in graph.gates()] and g1_decisions(graph) == ["GR-G1-forged"]


def test_a_checkpoint_of_another_run_is_not_aborted_into_that_run(tmp_path):
    """The kill switch of a run whose checkpoint names another run: refused (exit 8), and neither run's directory is
    written, the other run's kill switch least of all."""
    import shutil

    other = Graph(tmp_path / "other")
    assert outcome(other.start()) == (True, "WAITING_GATE", 0)
    graph = stopped_at_g1(tmp_path / "this")
    theirs = graph.state_dir / "runs" / OTHER_RUN
    shutil.copytree(other.run_dir, theirs)
    before = (theirs / "audit.jsonl").read_bytes()

    def pointed_at_theirs(state):
        return state.model_copy(update={"run_id": OTHER_RUN, "thread_id": OTHER_RUN,
                                        "base_record": {**state.base_record, "run_id": OTHER_RUN}})

    forge_last_checkpoint(graph, pointed_at_theirs)
    lines = graph.events()
    result = aborted(graph, checkpointer=plain_store(graph))
    assert outcome(result)[2] == 8 and OTHER_RUN in result.message
    assert (theirs / "audit.jsonl").read_bytes() == before and not (theirs / "kill_switch.json").exists()
    assert graph.events() == lines


def test_a_run_whose_log_verifies_is_aborted(tmp_path, monkeypatch):
    """The control: a run past its approved G1 (SUSPENDED by G0b) is aborted, and the validator finds nothing."""
    from test_atomic_anchor import a_frozen_clock
    from test_graph_g1_g0b import suspended

    graph = suspended(tmp_path)
    a_frozen_clock(monkeypatch, "2026-10-12T21:30:00+08:00")        # in the engagement: run_resume and run_end
    assert outcome(aborted(graph)) == (True, "ABORTED", 0)
    assert graph.count("kill_switch") == 1 and graph.record()["status"] == "ABORTED"
    assert graph.errors() == []
