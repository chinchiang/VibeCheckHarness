# SPDX-License-Identifier: Apache-2.0
"""`run start` takes every run along its gates (#258, second part): the reference validator accepts what it leaves.

Before: a white_box or lane_a run went START -> run_init -> G0a_engagement_check -> m1_finish (the M1 skeleton). Its
run_created had no anchor, nobody had claimed it, its G0a had no gate record of gates.writer and it never reached G1, so
the validator refused every such run (E-GATE-ORDER, E-RUN-CLAIM, E-RUN-COMMIT, E-DERIVED, E-RUN-CONFIG). Now:

- white_box: run_init (run_created and the initiator's claim, each anchored) -> G0a -> G1 (the run waits there for
  `run resume --invariants --approver`, as a black_box run does) -> m1_finish;
- lane_a: run_init (run_created, anchored; nobody claims a Lane A run) -> G0a (its gate record has no initiator, as the
  example of the bundle) -> m1_finish: a Lane A run has no G1 (docs/02 section 1.5).

A run started on the graph before this change is not resumed (exit 3): its log can never be verified.
"""

from __future__ import annotations

import json

import pytest
from test_audit_log import z3
from test_g0b_gate_writer import COMMIT, KEYS, RUN_ID
from test_gate_writer import INVARIANTS, key
from test_graph_g1_g0b import EVENING, EVENING_G1, Graph, outcome

from vibecheck.errors import IntegrityError, Z3Unavailable
from vibecheck.gates import Approver
from vibecheck.graph import build_m1_graph, default_sqlite_checkpointer, new_run_state
from vibecheck.runs.manifest import init_run

LANE_A = {"plan": "white_box", "run_kind": "lane_a", "trigger": "pull_request", "pr_origin": "same_repo",
          "signer_id": None, "signer_key_path": None}


LANE_A_RUN = "run-2026-12-19-pr-42"


def lane_a_graph(tmp_path) -> Graph:
    """A Lane A run of its own id: the bundle's invariants are drafted for RUN_ID, and the validator derives the
    invariants_ref of the run they name (a Lane A run has none)."""
    graph = Graph(tmp_path)
    graph.common["run_id"], graph.run_dir = LANE_A_RUN, graph.state_dir / "runs" / LANE_A_RUN
    return graph


def anchors(graph: Graph) -> list[str]:
    return [e["payload"].get("reason") for e in graph.events() if e["event_type"] == "audit_anchor"]


# ------------------------------------------------------------------ white_box

def test_a_white_box_run_is_claimed_verifies_g0a_and_waits_at_g1(tmp_path):
    graph = Graph(tmp_path)
    assert outcome(graph.start(plan="white_box")) == (True, "WAITING_GATE", 0)
    record = graph.record()
    assert graph.gates() == [("G0a", "VERIFIED")] and record["current_node"] == "G1_invariant_gate"
    assert record["initiators"] == ["alice"]
    assert record["config_refs"]["seed_manifest"]["state"] == "not_applicable"
    assert [e["event_type"] for e in graph.events()][:4] == ["run_created", "audit_anchor", "initiator_claim", "audit_anchor"]
    assert anchors(graph) == ["run_created", "initiator_claim", "gate_decision"]
    assert graph.count("gate_opened", gate="G1") == 1


def test_a_white_box_run_approved_at_g1_completes_and_the_validator_accepts_it(tmp_path):
    graph = Graph(tmp_path)
    finished: list[str] = []
    graph.start(plan="white_box")
    done = graph.approve(on_m1_finish=lambda state: finished.append(state.run_id))
    assert outcome(done) == (True, "COMPLETED", 0) and finished == [RUN_ID]
    assert graph.gates() == [("G0a", "VERIFIED"), ("G1", "APPROVED")]           # no G0b: a white_box run has no B stage
    record = graph.record()
    assert record["config_refs"]["invariants"]["path"] == INVARIANTS                # pinned at G1
    assert record["invariants_ref"] == record["config_refs"]["invariants"]["sha256"]
    assert anchors(graph) == ["run_created", "initiator_claim", "gate_decision", "gate_decision", "run_end"]
    assert graph.errors() == []


def test_a_white_box_run_without_approvers_waits_on_and_a_forged_one_is_refused(tmp_path):
    graph = Graph(tmp_path)
    graph.start(plan="white_box")
    lines = graph.events()
    assert outcome(graph.resume(EVENING_G1)) == (True, "WAITING_GATE", 0)
    refused = graph.resume(EVENING_G1, invariants=INVARIANTS, approvers=[Approver("frank", "app_owner", key("alice"))])
    assert outcome(refused) == (False, "WAITING_GATE", 5)
    assert graph.events() == lines
    assert outcome(graph.approve()) == (True, "COMPLETED", 0)                    # the control


def test_a_white_box_run_needs_a_person_who_claims_it(tmp_path):
    graph = Graph(tmp_path)
    result = graph.start(plan="white_box", signer_id=None, signer_key_path=None)
    assert outcome(result) == (False, None, 5)
    assert not graph.run_dir.exists()


def test_a_white_box_run_is_started_once(tmp_path):
    graph = Graph(tmp_path)
    graph.start(plan="white_box")
    before = (graph.record(), graph.events())
    assert outcome(graph.start(plan="white_box")) == (False, None, 3)
    assert (graph.record(), graph.events()) == before


def test_resuming_a_white_box_run_needs_the_root(tmp_path):
    graph = Graph(tmp_path)
    graph.start(plan="white_box")
    lines = graph.events()
    result = graph.resume(EVENING_G1, root=None, invariants=INVARIANTS,
                          approvers=[Approver("frank", "app_owner", key("frank"))])
    assert outcome(result) == (False, "WAITING_GATE", 3) and "--root" in result.message
    assert graph.events() == lines


# ------------------------------------------------------------------ lane_a

def test_a_lane_a_run_verifies_g0a_and_completes_without_a_claim_or_g1(tmp_path):
    graph = lane_a_graph(tmp_path)
    assert outcome(graph.start(**LANE_A)) == (True, "COMPLETED", 0)
    record = graph.record()
    assert graph.gates() == [("G0a", "VERIFIED")] and record["initiators"] == []
    assert record["config_refs"]["invariants"]["state"] == "not_applicable"
    types = [e["event_type"] for e in graph.events()]
    assert "initiator_claim" not in types and graph.count("gate_opened") == 0
    assert anchors(graph) == ["run_created", "gate_decision", "run_end"]
    stored = json.loads((graph.run_dir / "gates" / f"GR-G0a-{LANE_A_RUN}-1.json").read_text(encoding="utf-8"))
    assert (stored["gate"], stored["outcome"], stored["initiator"]) == ("G0a", "VERIFIED", None)
    assert graph.errors() == []


# ------------------------------------------------------------------ a run started on the graph before

def test_a_run_started_on_the_graph_before_is_not_resumed(tmp_path):
    """Its log begins with a run_created no anchor covers: the run can never be verified, and the graph it was started
    on is gone. It is refused (exit 3) and nothing is written; `run abort` ends it."""
    graph = lane_a_graph(tmp_path)
    assert outcome(graph.start(**LANE_A, stop_after_node="run_init")) == (True, "RUNNING", 0)
    log = graph.run_dir / "audit.jsonl"
    first = graph.events()[0]
    assert first["event_type"] == "run_created"
    log.write_text(json.dumps(first, ensure_ascii=False) + "\n", encoding="utf-8")     # as the old run_init left it
    before = log.read_bytes()
    result = graph.resume(EVENING_G1)
    assert outcome(result) == (False, "RUNNING", 3) and "was started on the graph before #258" in result.message
    assert log.read_bytes() == before


def test_the_commit_of_a_run_is_pinned_by_its_anchored_run_created(tmp_path):
    graph = lane_a_graph(tmp_path)
    graph.start(**LANE_A)
    created = graph.events()[0]
    assert (created["event_type"], created["payload"]["repo_commit"]) == ("run_created", COMMIT)
    assert graph.events()[1]["payload"].get("reason") == "run_created"


# ------------------------------------------------------------------ who claims the run, in the graph itself

def graph_of(graph: Graph, **more):
    return build_m1_graph(**{key: graph.common[key] for key in ("state_dir", "engagement_path", "key_registry_path",
                                                                 "toolkit_path", "allow_test_keys")},
                          checkpointer=default_sqlite_checkpointer(graph.state_dir), at=EVENING, root=graph.root,
                          countersigner=z3(graph.root), **more)


def refusal(call) -> Exception:
    """What the graph raised; a graph that runs is a failed assertion, not a crash."""
    try:
        call()
    except Exception as exc:  # noqa: BLE001 - which one it is, is the assertion
        return exc
    pytest.fail("the graph ran")


def test_the_graph_refuses_a_white_box_run_nobody_claims_and_a_claimed_lane_a_run(tmp_path):
    """start_run refuses both before the graph (N-24); run_init refuses them too, before it writes a line: a white_box
    run is claimed by the person who started it, and nobody claims a Lane A run (E-RUN-CLAIM)."""
    white = Graph(tmp_path / "white")
    record = init_run(white.root, run_id=RUN_ID, repo_commit=COMMIT, trigger="manual", plan="white_box")
    refused = refusal(lambda: graph_of(white, claimant=None).invoke(
        new_run_state(record, repo_path=str(white.state_dir), at=EVENING), thread_id=RUN_ID, durability="sync"))
    assert isinstance(refused, IntegrityError) and "claimed by nobody" in str(refused), repr(refused)
    assert not (white.run_dir / "audit.jsonl").exists()

    lane = lane_a_graph(tmp_path / "lane")
    record = init_run(lane.root, run_id=LANE_A_RUN, repo_commit=COMMIT, trigger="pull_request", plan="white_box",
                      run_kind="lane_a", pr_origin="same_repo")
    refused = refusal(lambda: graph_of(lane, lane_a=True, claimant=Approver("alice", "app_owner", key("alice"))).invoke(
        new_run_state(record, repo_path=str(lane.state_dir), at=EVENING), thread_id=LANE_A_RUN, durability="sync"))
    assert isinstance(refused, IntegrityError) and "claimed by alice" in str(refused), repr(refused)
    assert not (lane.run_dir / "audit.jsonl").exists()


# ------------------------------------------------------------------ Z3 cannot anchor run_created

class NoRunCreatedAnchor:
    """Z3 cannot be reached when run_init asks for the anchor of run_created."""

    def countersign(self, request, timeout_s=10.0):
        raise Z3Unavailable("the countersigner cannot be reached (test)")


def test_a_run_whose_run_created_z3_did_not_anchor_did_not_start_and_is_started_again(tmp_path):
    """Before #258's second part: Z3Unavailable in run_init left start_run with the exception. #258: the run was
    SUSPENDED with an unanchored run_created in its log, and could only be aborted. #264: run_created is written with
    its anchor or not at all, so the run did not start (exit 9, nothing in the log), and `run start` with the same run
    id starts it once Z3 signs; a resume has no checkpoint to go on from (exit 8) and writes nothing."""
    graph = lane_a_graph(tmp_path)
    try:
        result = graph.start(**LANE_A, countersigner=NoRunCreatedAnchor())
    except Z3Unavailable:
        pytest.fail("start_run raised Z3Unavailable")
    assert outcome(result) == (False, None, 9)
    assert graph.events() == []
    resumed = graph.resume(EVENING_G1, signer_id="alice", signer_key_path=KEYS / "alice.TEST_ONLY.pem")
    assert outcome(resumed)[2] == 8 and graph.events() == []
    assert outcome(graph.start(**LANE_A)) == (True, "COMPLETED", 0)
    assert graph.errors() == []
