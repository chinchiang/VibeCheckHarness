# SPDX-License-Identifier: Apache-2.0
"""A G1 approval is the one in the run's audit log, not the one its checkpoint says (N-15 / LG-05 on the gate path).

Before: node_b_g1 passed G1 when the last checkpoint's gate references held a G1 APPROVED. Someone who can write the
checkpoint store (an unencrypted one, or one whose key they have) put one there with a matching state_sha256, and
`run resume` went on to G0b with no invariants, no approver and no G1 decision in the log. Now G1 is passed only on
the anchored gate_decision of that gate record; anything else stops the run (IntegrityError, exit 8) and writes nothing.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from test_audit_log import z3
from test_graph_g1_g0b import EVENING_G1, Graph, outcome, suspended

from vibecheck.graph import RunState, SqliteCheckpointer
from vibecheck.graph.runner import open_run_ledger
from vibecheck.graph.state import checkpoint_payload, state_content_hash


def plain_store(graph: Graph) -> SqliteCheckpointer:
    """An unencrypted checkpoint store: nothing but the state_sha256 stands between its rows and the graph."""
    return SqliteCheckpointer(graph.state_dir / "plain.sqlite")


def forge_last_checkpoint(graph: Graph, change: Any) -> None:
    store = plain_store(graph)
    latest = store.get_latest(graph.common["run_id"])
    assert latest is not None
    forged = change(RunState.model_validate(latest.state))
    with sqlite3.connect(graph.state_dir / "plain.sqlite") as connection:
        connection.execute("UPDATE checkpoints SET payload_blob = ?, state_sha256 = ? WHERE checkpoint_id = ?",
                           (json.dumps(checkpoint_payload(forged), sort_keys=True).encode("utf-8"),
                            state_content_hash(forged), latest.checkpoint_id))
    loaded = RunState.model_validate(plain_store(graph).get_latest(graph.common["run_id"]).state)
    assert loaded.gate_refs == forged.gate_refs                     # the forgery does load


def approved_g1(state: RunState, gate_record_id: str) -> RunState:
    """The state with a G1 APPROVED reference that no decision in the log stands behind."""
    g0a = [ref for ref in state.gate_refs if ref["gate"] == "G0a"][-1]
    fake = {**g0a, "gate": "G1", "gate_record_id": gate_record_id, "outcome": "APPROVED"}
    refs = [*state.gate_refs, fake]
    return state.model_copy(update={"status": "RUNNING", "pending_interrupt": None, "gate_refs": refs,
                                    "base_record": {**state.base_record, "gate_records": refs}})


def stopped_at_g1(tmp_path) -> Graph:
    graph = Graph(tmp_path)
    assert outcome(graph.start(checkpointer=plain_store(graph))) == (True, "WAITING_GATE", 0)
    return graph


def g1_decisions(graph: Graph) -> list[Any]:
    return [e["payload"]["gate_record_id"] for e in graph.events()
            if e["event_type"] == "gate_decision" and e["payload"]["gate"] == "G1"]


def test_a_g1_approval_only_the_checkpoint_has_does_not_pass_the_gate(tmp_path):
    """The reproduction: no invariants and no approver, and the run went on to G0b."""
    graph = stopped_at_g1(tmp_path)
    forge_last_checkpoint(graph, lambda state: approved_g1(state, "GR-G1-forged"))
    lines = graph.events()
    result = graph.resume(EVENING_G1, checkpointer=plain_store(graph))
    assert outcome(result)[2] == 8 and "G1" in result.message
    assert graph.events() == lines                                  # nothing was written: no G0b, no status change
    assert "G0b" not in [gate for gate, _ in graph.gates()]


def test_the_name_of_a_real_round_does_not_pass_the_gate_either(tmp_path):
    """The id G1 would get is not decided in the log: it is not enough that the reference names it."""
    graph = stopped_at_g1(tmp_path)
    run_id = graph.common["run_id"]
    forge_last_checkpoint(graph, lambda state: approved_g1(state, f"GR-G1-{run_id}-1"))
    lines = graph.events()
    result = graph.resume(EVENING_G1, checkpointer=plain_store(graph))
    assert outcome(result)[2] == 8
    assert (graph.events(), g1_decisions(graph)) == (lines, [])


def test_a_g1_the_log_has_decided_is_passed_and_not_decided_again(tmp_path):
    """The control: G1 approved for real, the run SUSPENDED by G0b (outside the ROE window) and resumed in it: it goes
    on past G1 without a second G1 decision (a resumed run verifies G0a and G0b again; its G1 stands)."""
    graph = suspended(tmp_path)
    before = g1_decisions(graph)
    assert len(before) == 1
    resumed = graph.signed(EVENING_G1)
    assert outcome(resumed) == (True, "COMPLETED", 0)
    assert g1_decisions(graph) == before


def logged_g1(graph: Graph, gate_record_id: str, outcome_in_log: str, *, anchored: bool) -> None:
    """A G1 gate_decision line in the run's log, written as the gate writer would, with or without its anchor."""
    writer = open_run_ledger(graph.state_dir, graph.common["run_id"]).writer
    writer.append("gate_decision", ts=EVENING_G1, actor={"kind": "system", "id": "gate-service"}, node="G1", zone="Z1",
                  idempotency_key=f"{graph.common['run_id']}:G1:{gate_record_id}",
                  payload={"gate": "G1", "gate_record_id": gate_record_id, "outcome": outcome_in_log,
                           "gate_record_sha256": "sha256:" + "0" * 64})
    if anchored:
        writer.anchor(ts=EVENING_G1, node="G1", zone="Z1", reason="gate_decision", countersigner=z3(graph.root))


def test_a_g1_decision_without_its_anchor_does_not_pass_the_gate(tmp_path):
    """Someone who can append to the log but has no countersignature: the decision is not anchored."""
    graph = stopped_at_g1(tmp_path)
    logged_g1(graph, "GR-G1-unanchored", "APPROVED", anchored=False)
    forge_last_checkpoint(graph, lambda state: approved_g1(state, "GR-G1-unanchored"))
    lines = graph.events()
    assert outcome(graph.resume(EVENING_G1, checkpointer=plain_store(graph)))[2] == 8
    assert graph.events() == lines


def test_a_g1_the_log_did_not_approve_does_not_pass_the_gate(tmp_path):
    """The log has the gate record, anchored, but not APPROVED: the checkpoint's outcome is not the log's."""
    graph = stopped_at_g1(tmp_path)
    logged_g1(graph, "GR-G1-rejected", "REJECTED", anchored=True)
    forge_last_checkpoint(graph, lambda state: approved_g1(state, "GR-G1-rejected"))
    lines = graph.events()
    assert outcome(graph.resume(EVENING_G1, checkpointer=plain_store(graph)))[2] == 8
    assert graph.events() == lines
