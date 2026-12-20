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



def test_the_g1_decision_is_taken_from_the_bytes_that_were_verified(tmp_path, monkeypatch):
    """The log is read once: one that verifies, swapped for one with a forged approval right after it was verified, does
    not pass the gate (a time of check / time of use window between the verification and the decision)."""
    from vibecheck.audit import trust     # where the log is verified (#281: shared with run expire and W5)

    graph = stopped_at_g1(tmp_path)
    log = graph.run_dir / "audit.jsonl"
    clean = log.read_bytes()
    logged_g1(graph, "GR-G1-forged", "APPROVED", anchored=True)
    countersignature_forged(graph)
    forged = log.read_bytes()
    log.write_bytes(clean)
    forge_last_checkpoint(graph, lambda state: approved_g1(state, "GR-G1-forged"))
    verify = trust.verify_audit_log

    def swapped_after(path, **arguments):
        result = verify(path, **arguments)
        log.write_bytes(forged)                                     # the log a decision would be read from now
        return result

    monkeypatch.setattr(trust, "verify_audit_log", swapped_after)
    result = graph.resume(EVENING_G1, checkpointer=plain_store(graph))
    assert outcome(result)[2] == 8 and "GR-G1-forged" in result.message
    assert "G0b" not in [gate for gate, _ in graph.gates()]


def test_a_g1_approval_countersigned_by_a_key_the_registry_was_given_does_not_pass_the_gate(tmp_path):
    """A Z3 key of one's own, put in the key registry (whose org_root signature then does not hold), countersigning a
    forged approval: the registry is trusted as G0a trusts it, or no gate is taken from the log."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from vibecheck.keys import crypto

    graph = stopped_at_g1(tmp_path)
    logged_g1(graph, "GR-G1-forged", "APPROVED", anchored=True)
    mine = Ed25519PrivateKey.generate()
    raw = mine.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    log = graph.run_dir / "audit.jsonl"
    lines = log.read_text(encoding="utf-8").splitlines()
    anchor = json.loads(lines[-1])
    signature = anchor["payload"]["z3_countersignature"]
    signature.update(key_fingerprint=crypto.fingerprint(raw), value=crypto.sign_bytes(mine, crypto.anchor_payload(anchor)))
    lines[-1] = json.dumps(anchor, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    registry = graph.common["key_registry_path"]
    text = registry.read_text(encoding="utf-8")
    assert "\nsignatures:" in text
    registry.write_text(text.replace("\nsignatures:", f"""
  - person_id: {signature["signer"]}
    display_name: "mine"
    roles: [z3_executor]
    public_key: "{crypto.b64(raw)}"
    alg: ed25519
    fingerprint: "{crypto.fingerprint(raw)}"
    not_before: "2026-01-01T00:00:00+08:00"
    not_after: "2026-12-31T23:59:59+08:00"
    revoked_at: null
    revocation_reason: null

signatures:""", 1), encoding="utf-8")
    forge_last_checkpoint(graph, lambda state: approved_g1(state, "GR-G1-forged"))
    before = graph.events()

    result = graph.resume(EVENING_G1, checkpointer=plain_store(graph))
    assert outcome(result)[2] == 8 and "key registry" in result.message
    assert graph.events() == before and "G0b" not in [gate for gate, _ in graph.gates()]



def test_a_registry_of_test_only_keys_is_not_trusted_unless_they_are_allowed(tmp_path):
    """The same as G0a: without allow_test_keys, a registry with a TEST ONLY key is not trusted, and no gate is taken
    from a log its keys signed (here one that verifies, with an anchored G1 approval)."""
    graph = stopped_at_g1(tmp_path)
    logged_g1(graph, "GR-G1-logged", "APPROVED", anchored=True)
    forge_last_checkpoint(graph, lambda state: approved_g1(state, "GR-G1-logged"))
    before = graph.events()

    result = graph.resume(EVENING_G1, checkpointer=plain_store(graph), allow_test_keys=False)
    assert outcome(result)[2] == 8 and "test_only_key" in result.message
    assert graph.events() == before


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
                         countersigner=z3(graph.root), toolkit_path=graph.common["toolkit_path"], at=EVENING_G1,
                         **more)
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"abort_run raised {error!r}")


def test_a_run_whose_log_does_not_verify_is_stopped_by_its_kill_switch(tmp_path):
    """The kill switch takes no gate from the log: it is written, and the run stops where it is. Its log does not
    verify, so its run_end is not sent to Z3 (#277: exit 8; before, Z3 refused it and the run was SUSPENDED, exit 9).
    Resumed with a signature, it does not go past G1 either."""
    graph = stopped_at_g1(tmp_path)
    logged_g1(graph, "GR-G1-forged", "APPROVED", anchored=True)
    countersignature_forged(graph)
    forge_last_checkpoint(graph, lambda state: approved_g1(state, "GR-G1-forged"))
    lines = len(graph.events())

    result = aborted(graph, checkpointer=plain_store(graph))
    assert outcome(result) == (False, "FAILED", 8) and "audit log" in result.message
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
