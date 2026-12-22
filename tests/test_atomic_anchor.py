# SPDX-License-Identifier: Apache-2.0
"""An event and the Z3 anchor over it are written together, or not at all (#264; docs/08 section 11.19).

Before: run_created, the initiator_claim, every gate decision (with the events of its verification), the end of G0b,
W0, W1, W3, W5 and `run expire` each appended their events first and asked Z3 for the anchor after. When Z3 refused or
could not be reached, the events stood in the log with no anchor over them, the run record did not name them, and the
run could not go on: run_init is not run twice (resume exit 3), and a decision that is in the log while the checkpoint
does not know it is not decided again (resume exit 8). `run abort` was the only way out.

Now every one of them goes through AuditWriter.anchor_after: when Z3 fails, the log and the run record are as they
were (a G1 keeps its gate_opened, which needs no anchor of its own: the decision's anchor covers it), and holding the
step again once Z3 signs gives the run the same lines as a run where Z3 never failed. In the graph, a run whose run_init
did not reach its first checkpoint is started again with the same run id; a run that is past it is SUSPENDED, in its log
too, and a signed `run resume` lets it go on, verifying G0a again.
"""

from __future__ import annotations

import copy
import json
import os
import shutil
from pathlib import Path
from typing import Any

import pytest
from test_audit_log import z3
from test_g0b_gate_writer import EVENING_G0B, LATER, MORNING, Run as G0bRun, new_bundle, rewrite
from test_gate_approver_check import SUBJECT, Gates, people
from test_gate_writer import INVARIANTS, RUN_ID as GATES_RUN, T0, T1, T2, T3, Run, fresh_engagement, key, semantic_errors
from test_graph_g1_g0b import EVENING, EVENING_G1, MORNING_G1, Graph, outcome
from test_issue_232_roe_rules import set_in
from test_phase2_packaging_cli import AT as WB_AT, COMMIT as WB_COMMIT, HMAC_KEY, KEYS_DIR
from test_white_box_gate_path import LANE_A, anchors, lane_a_graph

from vibecheck import __main__ as cli
from vibecheck import audit
from vibecheck.audit import AnchorRejected, AuditWriter, LocalCountersigner, Z3Unavailable
from vibecheck.gates import Approver, decide_g1, decide_gate, verify_g0a, verify_g0b
from vibecheck.graph import default_sqlite_checkpointer
from vibecheck.keys import crypto
from vibecheck.ops import expire_resumable_run
from vibecheck.runs.claim import claim_run
from vibecheck.runs.manifest import init_run, start_audit_log


class Unavailable:
    def countersign(self, request: Any, timeout_s: float = 10.0) -> Any:
        raise Z3Unavailable("the countersigner cannot be reached (test)")

    def signed_time(self, engagement_id: str, run_id: str, request: str, timeout_s: float = 10.0) -> str | None:
        raise Z3Unavailable("the countersigner cannot be reached (test)")


class Refuses:
    def countersign(self, request: Any, timeout_s: float = 10.0) -> Any:
        raise AnchorRejected("chain_mismatch", "refused by the test")

    def signed_time(self, engagement_id: str, run_id: str, request: str, timeout_s: float = 10.0) -> str | None:
        return None             # it signs nothing


BROKEN = [pytest.param(Unavailable, id="unavailable"), pytest.param(Refuses, id="refuses")]
FAILED = (Z3Unavailable, AnchorRejected)


class FailsAt:
    """Z3 fails (`broken`) at the anchors of `reason` (of `node`, when given) and signs every other one with `real`."""

    def __init__(self, real: Any, broken: Any, reason: str, node: str | None = None) -> None:
        self.real, self.broken, self.reason, self.node = real, broken, reason, node

    def countersign(self, request: Any, timeout_s: float = 10.0) -> Any:
        draft = request.draft_anchor_event
        if (draft.get("payload") or {}).get("reason") == self.reason and self.node in (None, draft.get("node")):
            return self.broken.countersign(request, timeout_s)
        return self.real.countersign(request, timeout_s)

    def signed_time(self, engagement_id: str, run_id: str, request: str, timeout_s: float = 10.0) -> str | None:
        """What Z3 signed is in its state, whichever anchor this one fails at (#290)."""
        return self.real.signed_time(engagement_id, run_id, request, timeout_s)


def lines(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []


def unanchored(events: list[dict[str, Any]]) -> list[str]:
    """The events no anchor covers: those after the last audit_anchor."""
    last = max((at for at, e in enumerate(events) if e["event_type"] == "audit_anchor"), default=-1)
    return [e["event_type"] for e in events[last + 1:]]


def failing(call, *exceptions: type[BaseException]) -> BaseException:
    """What `call` raised: a call that returns is a failed assertion, not a crash."""
    try:
        call()
    except exceptions as exc:
        return exc
    pytest.fail(f"no {exceptions} was raised")


# ------------------------------------------------------------------ the writers, one by one

@pytest.mark.parametrize("broken", BROKEN)
def test_run_created_is_written_with_its_anchor_or_not_at_all(tmp_path, broken):
    root = fresh_engagement(tmp_path)
    record = init_run(root, run_id=GATES_RUN, repo_commit="0123456789abcdef0123456789abcdef01234567", trigger="manual",
                      plan="white_box")
    log = tmp_path / "audit.jsonl"
    writer = AuditWriter(log, run_id=GATES_RUN, engagement_id=record["engagement_id"], data_class=record["data_class"])
    failing(lambda: start_audit_log(writer, record, at=T0, countersigner=FailsAt(z3(root), broken(), "run_created"),
                                    allow_test_keys=True), *FAILED)
    assert lines(log) == [] and record["audit_anchors"] == []

    start_audit_log(writer, record, at=T0, countersigner=z3(root), allow_test_keys=True)
    assert [e["event_type"] for e in lines(log)] == ["run_created", "audit_anchor"] and len(record["audit_anchors"]) == 1
    before = log.read_bytes()
    start_audit_log(writer, record, at=T1, countersigner=z3(root), allow_test_keys=True)       # run_init run again
    assert log.read_bytes() == before and len(record["audit_anchors"]) == 1


@pytest.mark.parametrize("broken", BROKEN)
def test_a_claim_is_written_with_its_anchor_or_not_at_all(tmp_path, broken):
    run = Run(fresh_engagement(tmp_path))
    before, record = run.log.read_bytes(), copy.deepcopy(run.record)
    failing(lambda: claim_run(run.writer, run.record, person_id="alice", role="test_lead", key=key("alice"), at=T0,
                              countersigner=FailsAt(run.z3(), broken(), "initiator_claim"), allow_test_keys=True), *FAILED)
    assert run.log.read_bytes() == before and run.record == record and run.record["initiators"] == []

    run.claim()
    run.claim()                                                                                 # run again: nothing new
    assert [e["event_type"] for e in lines(run.log)] == ["run_created", "audit_anchor", "initiator_claim", "audit_anchor"]
    assert run.record["initiators"] == ["alice"] and len(run.record["audit_anchors"]) == 2


@pytest.mark.parametrize("broken", BROKEN)
def test_g0a_is_written_with_its_anchor_or_not_at_all_and_is_decided_again(tmp_path, broken):
    run = Run(fresh_engagement(tmp_path))
    run.claim()
    before, record = run.log.read_bytes(), copy.deepcopy(run.record)
    failing(lambda: verify_g0a(run.root, run.writer, run.record, gate_record_id="GR-G0a-gates", opened_at=T0, at=T1,
                               countersigner=FailsAt(run.z3(), broken(), "gate_decision"), allow_test_keys=True), *FAILED)
    assert run.log.read_bytes() == before and run.record == record                  # no config_loaded, no decision

    assert run.g0a()["outcome"] == "VERIFIED"
    assert [e["event_type"] for e in lines(run.log)][4:] == ["config_loaded", "key_registry_loaded", "engagement_verified",
                                                            "gate_decision", "audit_anchor"]
    run.g1()
    run.save()
    assert semantic_errors(run.root) == []


@pytest.mark.parametrize("broken", BROKEN)
def test_g1_keeps_only_its_opening_when_z3_fails_and_is_decided_again(tmp_path, broken):
    run = Run(fresh_engagement(tmp_path))
    run.claim()
    run.g0a()
    record = copy.deepcopy(run.record)
    frank = Approver("frank", "app_owner", key("frank"))
    failing(lambda: decide_g1(run.root, run.writer, run.record, invariants=INVARIANTS, approvers=[frank],
                              gate_record_id="GR-G1-gates", opened_at=T2, at=T3,
                              countersigner=FailsAt(run.z3(), broken(), "gate_decision"), allow_test_keys=True), *FAILED)
    # gate_opened needs no anchor of its own (the decision's covers it); the decision is not in the log
    assert unanchored(lines(run.log)) == ["gate_opened"] and run.record == record

    assert run.g1()["outcome"] == "APPROVED"
    assert unanchored(lines(run.log)) == []
    run.save()
    assert semantic_errors(run.root) == []


@pytest.mark.parametrize("broken", BROKEN)
def test_g2_keeps_only_its_opening_when_z3_fails_and_is_decided_again(tmp_path, broken):
    run = Gates(tmp_path)
    run.decide("G1", ("frank", "app_owner"))
    record = copy.deepcopy(run.record)
    common = {"gate": "G2", "subject": SUBJECT, "approvers": people(("erin", "security_reviewer")),
              "gate_record_id": "GR-G2-gates", "opened_at": T3, "at": "2026-10-21T12:00:00+08:00", "allow_test_keys": True}
    failing(lambda: decide_gate(run.root, run.writer, run.record, countersigner=FailsAt(run.z3(), broken(), "gate_decision"),
                                **common), *FAILED)
    assert unanchored(lines(run.log)) == ["gate_opened"] and run.record == record

    assert decide_gate(run.root, run.writer, run.record, countersigner=run.z3(), **common)["outcome"] == "APPROVED"
    assert unanchored(lines(run.log)) == [] and [g["gate"] for g in run.record["gate_records"]] == ["G0a", "G1", "G2"]


@pytest.mark.parametrize("broken", BROKEN)
def test_g0b_is_written_with_its_anchor_or_not_at_all_and_is_decided_again(tmp_path, broken):
    run = G0bRun(new_bundle(tmp_path))
    before, record = run.log.read_bytes(), copy.deepcopy(run.record)
    failing(lambda: verify_g0b(run.root, run.writer, run.record, gate_record_id="GR-G0b-newg0b", opened_at=EVENING_G0B,
                               at=EVENING_G0B, countersigner=FailsAt(z3(run.root), broken(), "gate_decision"),
                               allow_test_keys=True), *FAILED)
    assert run.log.read_bytes() == before and run.record == record                  # no key_registry_loaded, no roe_verified

    assert run.g0b()["outcome"] == "VERIFIED"
    assert run.errors() == []


@pytest.mark.parametrize("broken", BROKEN)
def test_the_end_g0b_gives_a_run_is_written_with_its_anchor_or_not_at_all(tmp_path, broken):
    """The decision and the status change after it are two writes: when Z3 fails at the second, the decision stands,
    anchored, and the status change is not in the log (docs/08 section 3 names what is left)."""
    root = new_bundle(tmp_path)
    rewrite(root / "docs" / "examples" / "roe.yaml", set_in("stop_conditions", "max_5xx_ratio", value=0.06),
            ("alice", "carol", "dave", "grace"))
    run = G0bRun(root)
    failing(lambda: verify_g0b(run.root, run.writer, run.record, gate_record_id="GR-G0b-newg0b", opened_at=EVENING_G0B,
                               at=EVENING_G0B, countersigner=FailsAt(z3(run.root), broken(), "run_end"),
                               allow_test_keys=True), *FAILED)
    events = lines(run.log)
    assert unanchored(events) == [] and "run_status_changed" not in [e["event_type"] for e in events]
    assert run.record["status"] == "RUNNING"


# ------------------------------------------------------------------ W0, W1, W3, W5 of `run whitebox`

def whitebox(tmp_path: Path, monkeypatch, *, reason: str, broken: Any, findings: bool = True) -> tuple[int, Path]:
    """`run whitebox` on a sample repository, its countersigner failing at the anchors of `reason`."""
    repo = tmp_path / "sample_repo"
    repo.mkdir()
    (repo / "schema.sql").write_text("CREATE TABLE notes (id uuid primary key, body text);\n" + (
        "" if findings else "ALTER TABLE notes ENABLE ROW LEVEL SECURITY;\n"), encoding="utf-8")
    if findings:
        (repo / "config.py").write_text('API_KEY = "sk-1234567890abcdef123456"\n', encoding="utf-8")
    root = fresh_engagement(tmp_path)
    out_dir = root / "docs" / "schemas" / "examples"
    (tmp_path / "w0.hmac").write_bytes(HMAC_KEY)
    real = LocalCountersigner
    monkeypatch.setattr(audit, "LocalCountersigner",
                        lambda state, signing_key: FailsAt(real(state, signing_key), broken(), reason))
    code = cli.main(["run", "whitebox", "--root", str(root), "--target", str(repo), "--run-id", GATES_RUN,
                     "--repo-commit", WB_COMMIT, "--trigger", "manual", "--invariants", INVARIANTS,
                     "--out-dir", str(out_dir), "--z3-key", str(KEYS_DIR / "z3_executor.TEST_ONLY.pem"),
                     "--anchor-state", str(tmp_path / "z3-state.json"),
                     "--claimant", f"alice:test_lead:{KEYS_DIR / 'alice.TEST_ONLY.pem'}",
                     "--approver", f"frank:app_owner:{KEYS_DIR / 'frank.TEST_ONLY.pem'}",
                     "--hmac-key-file", str(tmp_path / "w0.hmac"), "--at", WB_AT, "--allow-test-keys"])
    return code, out_dir / f"audit-event.{GATES_RUN}.example.jsonl"


# W0 reads the project through POSIX descriptors (os.fwalk) and refuses to run without them, as on Windows; the tests
# that run a whole white_box run (and so W0) are left out there, as tests/test_mvp0_whitebox_e2e.py is.
needs_posix_w0 = pytest.mark.skipif(not hasattr(os, "fwalk"), reason="W0 snapshot reader requires POSIX descriptors")


@needs_posix_w0
@pytest.mark.parametrize("broken", BROKEN)
@pytest.mark.parametrize(("reason", "findings", "absent"), [
    ("w0_artifacts", True, {"redaction_map_created", "artifact_stored"}),
    ("w1_tool_results", True, {"tool_invocation_start", "tool_invocation_end"}),
    ("w1_tool_results", False, {"tool_invocation_start", "tool_invocation_end"}),       # W1 with no result
    ("run_end", True, {"report_published", "run_status_changed"}),
])
def test_a_whitebox_step_is_written_with_its_anchor_or_not_at_all(tmp_path, monkeypatch, broken, reason, findings, absent):
    code, log = whitebox(tmp_path, monkeypatch, reason=reason, broken=broken, findings=findings)
    events = lines(log)
    assert code == 9 and events, (code, len(events))
    assert unanchored(events) in ([], ["gate_opened"])
    assert not absent & {e["event_type"] for e in events}, [e["event_type"] for e in events]


@needs_posix_w0
def test_a_whitebox_run_whose_z3_signs_has_every_step(tmp_path, monkeypatch):
    """The control of the test above: with no anchor failing, every one of those events is in the log."""
    code, log = whitebox(tmp_path, monkeypatch, reason="no such reason", broken=Unavailable)
    types = {e["event_type"] for e in lines(log)}
    assert code == 0 and {"redaction_map_created", "artifact_stored", "tool_invocation_end", "report_published",
                          "run_status_changed"} <= types
    assert unanchored(lines(log)) == []


@needs_posix_w0
def test_w3_is_written_with_its_anchor_or_not_at_all_and_is_adjudicated_again(tmp_path, monkeypatch):
    """W3 of the run test_w3_tool_only builds (its sample has tool_only clusters): Z3 fails at the anchor of the
    verdicts once, then signs."""
    w3 = pytest.importorskip("test_w3_tool_only")
    real, seen = w3.adjudicate_w3_tool_only, {}

    def twice(root, writer, record, clusters, *, at, countersigner):
        before, kept = writer.events(), copy.deepcopy(record)
        failing(lambda: real(root, writer, record, clusters, at=at,
                             countersigner=FailsAt(countersigner, Unavailable(), "w3_verdicts")), *FAILED)
        seen["unchanged"] = (writer.events() == before, record == kept)
        return real(root, writer, record, clusters, at=at, countersigner=countersigner)

    monkeypatch.setattr(w3, "adjudicate_w3_tool_only", twice)
    run, events, clusters, verdicts = w3.w3_run(tmp_path)
    assert seen["unchanged"] == (True, True)
    assert len(verdicts) == len(clusters) == 2 and run.record["verdicts"] == [v["verdict_id"] for v in verdicts]
    assert [e["event_type"] for e in events].count("verdict_changed") == 2 and unanchored(events) == []
    assert semantic_errors(run.root) == []


# ------------------------------------------------------------------ run expire

@pytest.mark.parametrize("broken", BROKEN)
def test_run_expire_is_written_with_its_anchor_or_not_at_all(tmp_path, broken):
    root = fresh_engagement(tmp_path)
    real = LocalCountersigner(tmp_path / "anchor.state", crypto.load_private_pem(KEYS_DIR / "z3_executor.TEST_ONLY.pem"))
    record = init_run(root, run_id=GATES_RUN, repo_commit=WB_COMMIT, trigger="manual", plan="white_box")
    log = tmp_path / "audit.jsonl"
    writer = AuditWriter(log, run_id=GATES_RUN, engagement_id=record["engagement_id"], data_class=record["data_class"])
    start_audit_log(writer, record, at="2026-10-20T10:00:00+08:00", countersigner=real, allow_test_keys=True)
    writer.append("run_status_changed", ts="2026-10-21T10:00:00+08:00", actor={"kind": "system", "id": "run-controller"},
                  node="START", zone="Z1", idempotency_key=f"{GATES_RUN}:START:suspend:1",
                  payload={"from": "RUNNING", "to": "SUSPENDED", "reason": "awaiting operator"})
    record["audit_anchors"].append(writer.anchor(ts="2026-10-21T10:00:00+08:00", node="START", zone="Z1",
                                                 reason="checkpoint", countersigner=real))
    record["status"] = "SUSPENDED"
    before, kept = log.read_bytes(), copy.deepcopy(record)
    at = "2026-11-01T00:30:00+08:00"
    failing(lambda: expire_resumable_run(root, writer, record, at=at, countersigner=FailsAt(real, broken(), "run_end"),
                                         allow_test_keys=True), *FAILED)
    assert log.read_bytes() == before and record == kept

    done = expire_resumable_run(root, writer, record, at=at, countersigner=real, allow_test_keys=True)
    assert done["status"] == "COMPLETED_WITH_GAPS"
    assert [e["event_type"] for e in lines(log)][-3:] == ["resume_expired", "run_status_changed", "audit_anchor"]


# ------------------------------------------------------------------ the graph: run_init before the first checkpoint

def checkpoint_of(graph: Graph):
    return default_sqlite_checkpointer(graph.state_dir).get_latest(graph.common["run_id"])


@pytest.mark.parametrize("broken", BROKEN)
def test_a_run_whose_run_created_z3_did_not_anchor_did_not_start_and_is_started_again(tmp_path, broken):
    graph = Graph(tmp_path)
    result = graph.start(plan="white_box", countersigner=FailsAt(z3(graph.root), broken(), "run_created"))
    assert outcome(result) == (False, None, 9) and "with the same run id" in result.message
    assert graph.events() == [] and checkpoint_of(graph) is None

    assert outcome(graph.start(plan="white_box")) == (True, "WAITING_GATE", 0)
    assert anchors(graph) == ["run_created", "initiator_claim", "gate_decision"]
    assert outcome(graph.approve()) == (True, "COMPLETED", 0)
    assert graph.errors() == []


@pytest.mark.parametrize("broken", BROKEN)
def test_a_run_whose_claim_z3_did_not_anchor_is_started_again_from_its_anchored_run_created(tmp_path, broken):
    graph = Graph(tmp_path)
    result = graph.start(plan="white_box", countersigner=FailsAt(z3(graph.root), broken(), "initiator_claim"))
    assert outcome(result) == (False, None, 9)
    assert [e["event_type"] for e in graph.events()] == ["run_created", "audit_anchor"]

    assert outcome(graph.start(plan="white_box")) == (True, "WAITING_GATE", 0)
    assert [e["event_type"] for e in graph.events()][:4] == ["run_created", "audit_anchor", "initiator_claim", "audit_anchor"]
    assert outcome(graph.approve()) == (True, "COMPLETED", 0)
    assert graph.errors() == []


def test_a_lane_a_run_whose_run_created_z3_did_not_anchor_is_started_again(tmp_path):
    graph = lane_a_graph(tmp_path)
    result = graph.start(**LANE_A, countersigner=FailsAt(z3(graph.root), Unavailable(), "run_created"))
    assert outcome(result) == (False, None, 9) and graph.events() == []
    assert outcome(graph.start(**LANE_A)) == (True, "COMPLETED", 0)
    assert graph.errors() == []


def forget_the_checkpoints(graph: Graph) -> None:
    """The process died after run_init wrote its lines and before the run's first checkpoint."""
    for path in graph.state_dir.glob("checkpoints*"):
        path.unlink() if path.is_file() else shutil.rmtree(path)
    assert checkpoint_of(graph) is None


def test_run_init_goes_on_only_with_its_own_lines_and_the_claim_of_the_same_person(tmp_path):
    graph = Graph(tmp_path)
    assert outcome(graph.start(plan="white_box", stop_after_node="run_init")) == (True, "RUNNING", 0)
    forget_the_checkpoints(graph)
    lines_before = graph.events()

    carol = graph.start(plan="white_box", signer_id="carol", signer_key_path=KEYS_DIR / "carol.TEST_ONLY.pem")
    assert outcome(carol) == (False, None, 3) and "initiator_claim" in carol.message, carol.message
    assert graph.events() == lines_before

    assert outcome(graph.start(plan="white_box")) == (True, "WAITING_GATE", 0)                 # alice, who claimed it
    assert [e["event_type"] for e in graph.events()][:5] == ["run_created", "audit_anchor", "initiator_claim",
                                                            "audit_anchor", "config_loaded"]
    assert outcome(graph.approve()) == (True, "COMPLETED", 0)
    assert graph.errors() == []


def test_a_run_past_its_first_checkpoint_is_not_started_again(tmp_path):
    graph = Graph(tmp_path)
    assert outcome(graph.start(plan="white_box", stop_after_node="run_init")) == (True, "RUNNING", 0)
    lines_before = graph.events()
    refused = graph.start(plan="white_box")
    assert outcome(refused) == (False, None, 3) and "checkpoint" in refused.message
    assert graph.events() == lines_before


def test_a_run_whose_log_has_more_than_run_init_wrote_is_not_started_again(tmp_path):
    graph = Graph(tmp_path)
    graph.start(plan="white_box")
    forget_the_checkpoints(graph)
    lines_before = graph.events()
    refused = graph.start(plan="white_box")
    assert outcome(refused) == (False, None, 3) and "config_loaded" in refused.message
    assert graph.events() == lines_before


# ------------------------------------------------------------------ the graph: a node's anchor after the first checkpoint

def suspended_in_the_log(graph: Graph) -> None:
    events = graph.events()
    assert events[-1]["event_type"] == "run_status_changed" and events[-1]["payload"] == {"from": "RUNNING", "to": "SUSPENDED"}
    assert graph.record()["status"] == "SUSPENDED"


@pytest.mark.parametrize("broken", BROKEN)
def test_a_run_whose_g0a_z3_did_not_anchor_is_suspended_and_goes_on_with_a_signed_resume(tmp_path, broken):
    graph = Graph(tmp_path)
    result = graph.start(plan="white_box", countersigner=FailsAt(z3(graph.root), broken(), "gate_decision", "G0a"))
    assert outcome(result) == (False, "SUSPENDED", 9)
    suspended_in_the_log(graph)
    types = [e["event_type"] for e in graph.events()]
    assert "config_loaded" not in types and "gate_decision" not in types
    assert ("anchor_rejected" in types) is (broken is Refuses)

    lines_before = graph.events()
    assert outcome(graph.resume(EVENING)) == (False, "SUSPENDED", 5)                          # nobody signed
    assert outcome(graph.signed(EVENING, who="carol")) == (False, "SUSPENDED", 5)             # neither owner nor initiator
    assert graph.events() == lines_before

    assert outcome(graph.signed(EVENING)) == (True, "WAITING_GATE", 0)
    assert graph.gates() == [("G0a", "VERIFIED")] and graph.count("run_resume") == 1
    assert outcome(graph.approve()) == (True, "COMPLETED", 0)
    assert graph.errors() == []


def test_a_resume_z3_does_not_anchor_leaves_the_run_suspended_as_it_was(tmp_path):
    graph = Graph(tmp_path)
    graph.start(plan="white_box", countersigner=FailsAt(z3(graph.root), Unavailable(), "gate_decision", "G0a"))
    lines_before = graph.events()
    again = graph.signed(EVENING, countersigner=FailsAt(z3(graph.root), Unavailable(), "run_resume"))
    assert outcome(again) == (False, "SUSPENDED", 9)
    assert graph.events() == lines_before and graph.record()["status"] == "SUSPENDED"
    assert outcome(graph.signed(EVENING)) == (True, "WAITING_GATE", 0)


def test_a_run_whose_g1_z3_did_not_anchor_is_suspended_and_goes_on_with_a_signed_resume(tmp_path):
    graph = Graph(tmp_path)
    graph.start(plan="white_box")
    result = graph.approve(countersigner=FailsAt(z3(graph.root), Unavailable(), "gate_decision", "G1"))
    assert outcome(result) == (False, "SUSPENDED", 9)
    suspended_in_the_log(graph)
    assert graph.count("gate_decision", gate="G1") == 0

    assert outcome(graph.signed(EVENING_G1)) == (True, "WAITING_GATE", 0)                     # G0a again, then G1 waits
    assert outcome(graph.approve()) == (True, "COMPLETED", 0)
    # in the order they were opened (E-RUN-GATES): G1 was opened before the run was SUSPENDED
    assert graph.gates() == [("G0a", "VERIFIED"), ("G1", "APPROVED"), ("G0a", "VERIFIED")]
    assert graph.errors() == []


def test_a_black_box_run_whose_g0b_z3_did_not_anchor_is_suspended_and_goes_on_with_a_signed_resume(tmp_path):
    graph = Graph(tmp_path)
    graph.start()
    result = graph.approve(countersigner=FailsAt(z3(graph.root), Unavailable(), "gate_decision", "G0b"))
    assert outcome(result) == (False, "SUSPENDED", 9)
    suspended_in_the_log(graph)
    assert graph.gates() == [("G0a", "VERIFIED"), ("G1", "APPROVED")]

    done = graph.signed(EVENING_G1)
    assert outcome(done) == (True, "COMPLETED", 0)                     # G0a again; the approved G1 stands; G0b verified
    assert graph.gates() == [("G0a", "VERIFIED"), ("G1", "APPROVED"), ("G0a", "VERIFIED"), ("G0b", "VERIFIED")]
    assert graph.errors() == []


# ------------------------------------------------------------------ #267: the end G0b gives a run, after its decision
#
# G0b decides to end the run (ABORTED, or SUSPENDED outside its windows) and the status change after the decision is a
# write of its own. Before: verify_g0b wrote both inside the node, so when Z3 failed at the second, the decision stood in
# the log while the checkpoint did not know it, and the signed resume ran G0b again into "decided in the audit log, and
# the run's last checkpoint does not know it" (exit 8): `run abort` was the only way out. Now the graph's G0b writes the
# decision only; the end of the run is written after the checkpoint (ABORTED by _close_run, as for G0a; SUSPENDED by
# suspended_wait), and the resume finds the decision in the checkpoint.

def a_clock(monkeypatch, start: str = LATER) -> None:
    """The graph's own clock (the end it fixes, the resume that writes it) goes on a minute at each call, from `start`:
    the sample engagement is valid then, and two times the graph takes are never within the same second. It is not
    earlier than the times the test gives the commands (up to LATER): a command refuses an `--at` later than the
    clock (#270)."""
    import datetime as dt

    from vibecheck.graph import runner

    ticks = iter(range(10_000))
    monkeypatch.setattr(runner, "_now_iso", lambda: (dt.datetime.fromisoformat(start) + dt.timedelta(
        minutes=next(ticks))).isoformat(timespec="seconds"))


@pytest.mark.parametrize("broken", BROKEN)
def test_a_g0b_that_ends_the_run_whose_end_z3_did_not_anchor_ends_it_on_a_signed_resume(tmp_path, monkeypatch, broken):
    a_clock(monkeypatch)
    graph = Graph(tmp_path)
    graph.start()
    # a signed ROE whose stop condition is looser than the toolkit's: G0b VERIFY_FAILED (E-ROE-STOP), the run ABORTED
    rewrite(graph.root / "docs" / "examples" / "roe.yaml", set_in("stop_conditions", "max_5xx_ratio", value=0.06),
            ("alice", "carol", "dave", "grace"))
    result = graph.approve(countersigner=FailsAt(z3(graph.root), broken(), "run_end"))
    assert outcome(result) == (False, "SUSPENDED", 9)
    # the line after the failed G0b (and its anchor) is the status change (E-GATE-ORDER), then the refusal, if any
    decided = max(e["seq"] for e in graph.events() if e["event_type"] == "gate_decision")
    after = [(e["event_type"], e["payload"].get("to")) for e in graph.events() if e["seq"] > decided + 1]
    assert after == [("run_status_changed", "SUSPENDED"), *([("anchor_rejected", None)] if broken is Refuses else [])]
    assert graph.record()["status"] == "SUSPENDED"
    assert graph.gates()[-1] == ("G0b", "VERIFY_FAILED")                  # the checkpoint knows the decision

    done = graph.signed(LATER)                         # the resume writes the end that was decided: the run is ended
    assert outcome(done) == (True, "ABORTED", 0), done.message
    assert graph.count("gate_decision", gate="G0b") == 1                   # decided once, not again
    assert graph.count("run_status_changed", to="ABORTED") == 1 and graph.events()[-1]["payload"].get("reason") == "run_end"
    # the ROE is loose on purpose (E-ROE-STOP), and nothing else: in particular not E-GATE-ORDER (a refusal of Z3 is
    # not the line after the failed G0b) or E-AUDIT-TS (the end, fixed before the resume, is written after it)
    assert [code for code, *_ in graph.errors()] == ["E-ROE-STOP"]


def a_frozen_clock(monkeypatch, now: str = EVENING_G1) -> list[str]:
    """The graph's own clock stands at `now` (the time `approve` gives G1, as `run approve` does with no --at) until the
    test moves it: G1 and G0b are within the same second, and G0b is recorded one second after G1."""
    from vibecheck.graph import runner

    clock = [now]
    monkeypatch.setattr(runner, "_now_iso", lambda: clock[0])
    return clock


def loose_roe(graph) -> None:
    """A signed ROE whose stop condition is looser than the toolkit's: G0b VERIFY_FAILED (E-ROE-STOP), the run ABORTED."""
    rewrite(graph.root / "docs" / "examples" / "roe.yaml", set_in("stop_conditions", "max_5xx_ratio", value=0.06),
            ("alice", "carol", "dave", "grace"))


def in_time(graph) -> None:
    """No line of the log is earlier than the line before it (E-AUDIT-TS)."""
    from vibecheck.graph.runner import parse_dt

    times = [(e["seq"], e["ts"], e["event_type"]) for e in graph.events()]
    back = [(a, b) for a, b in zip(times, times[1:]) if parse_dt(b[1]) < parse_dt(a[1])]
    assert back == []


def test_a_g0b_that_ends_the_run_within_the_second_of_g1_ends_it_after_its_decision(tmp_path, monkeypatch):
    """Review of #267: the end of the run G0b aborted was fixed at the time of the graph's clock, and G0b, recorded a
    second after G1 when both fall within the same second, was later than it: run_status_changed and run_end went back
    in time (E-AUDIT-TS, E-AUDIT-ANCHOR-GAP). The end is not before the log's last line."""
    graph = Graph(tmp_path)
    graph.start()
    loose_roe(graph)
    a_frozen_clock(monkeypatch)
    assert outcome(graph.approve()) == (False, "ABORTED", 4)
    in_time(graph)
    assert [code for code, *_ in graph.errors()] == ["E-ROE-STOP"]


@pytest.mark.parametrize("broken", BROKEN)
def test_a_g0b_that_ends_the_run_within_the_second_of_g1_whose_end_z3_did_not_anchor_is_suspended_after_it(
        tmp_path, monkeypatch, broken):
    """Review of #267: the lines of the suspension (_suspend_unclosed) took the graph's clock too, a second before the
    G0b decision they follow (E-AUDIT-TS)."""
    graph = Graph(tmp_path)
    graph.start()
    loose_roe(graph)
    clock = a_frozen_clock(monkeypatch)
    assert outcome(graph.approve(countersigner=FailsAt(z3(graph.root), broken(), "run_end"))) == (False, "SUSPENDED", 9)
    in_time(graph)
    clock[0] = LATER                                   # the resume comes later
    done = graph.signed(LATER)
    assert outcome(done) == (True, "ABORTED", 0), done.message
    in_time(graph)
    assert [code for code, *_ in graph.errors()] == ["E-ROE-STOP"]


def test_a_g0b_that_suspends_the_run_with_z3_signing_has_its_status_change_after_the_checkpoint(tmp_path):
    """The control of the test below: suspended_wait writes the status change G0b decided, anchored, from the log's
    RUNNING, right after the decision, and the run record names that anchor."""
    graph = Graph(tmp_path)
    graph.start(at=MORNING)
    assert outcome(graph.approve(at=MORNING_G1)) == (False, "SUSPENDED", 5)
    events = graph.events()
    assert [(e["event_type"], e["payload"].get("reason") or e["payload"].get("to")) for e in events[-4:]] == [
        ("gate_decision", None), ("audit_anchor", "gate_decision"), ("run_status_changed", "SUSPENDED"),
        ("audit_anchor", "run_suspended")]
    assert events[-2]["payload"]["from"] == "RUNNING"
    assert [a["seq"] for a in graph.record()["audit_anchors"]] == [e["seq"] for e in events if e["event_type"] == "audit_anchor"]
    assert graph.errors() == []


@pytest.mark.parametrize("broken", BROKEN)
def test_a_g0b_that_suspends_the_run_whose_status_change_z3_did_not_anchor_goes_on_with_a_signed_resume(tmp_path, broken):
    graph = Graph(tmp_path)
    graph.start(at=MORNING)
    result = graph.approve(at=MORNING_G1, countersigner=FailsAt(z3(graph.root), broken(), "run_suspended"))
    assert outcome(result) == (False, "SUSPENDED", 9)
    suspended_in_the_log(graph)
    assert graph.gates()[-1] == ("G0b", "VERIFIED")

    done = graph.signed(EVENING)
    assert outcome(done) == (True, "COMPLETED", 0), done.message
    assert graph.gates() == [("G0a", "VERIFIED"), ("G1", "APPROVED"), ("G0b", "VERIFIED"), ("G0a", "VERIFIED"),
                             ("G0b", "VERIFIED")]                          # G0b verified again, in its second round
    assert graph.errors() == []


def test_a_lane_a_run_whose_g0a_z3_did_not_anchor_is_resumed_by_its_run_owner(tmp_path):
    graph = lane_a_graph(tmp_path)
    result = graph.start(**LANE_A, countersigner=FailsAt(z3(graph.root), Unavailable(), "gate_decision", "G0a"))
    assert outcome(result) == (False, "SUSPENDED", 9)
    suspended_in_the_log(graph)
    assert outcome(graph.signed(EVENING)) == (True, "COMPLETED", 0)                           # alice is its run_owner
    assert graph.errors() == []
