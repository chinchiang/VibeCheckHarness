# SPDX-License-Identifier: Apache-2.0
"""`run start --plan black_box`: the graph holds G0a, G1 and G0b (docs/02 sections 1.3 and 1.4, docs/08 section 3; #238).

Before: the graph of `run start` was run_init -> G0a_engagement_check -> m1_finish for every run, with the plan fixed to
white_box; a run started that way never reached the entry of the B stage. Now a run whose plan has a B stage holds its
gates with gates.writer, as the step-by-step commands do: it stops at G1 until `run resume` brings the approvers, G0b
verifies the ROE and pins the seed manifest, and a run G0b SUSPENDED goes on with the signed run_resume of its
run_owner or an initiator, G0a and G0b verified again. The oracle is the reference validator on the bundle the run
leaves (as tests/test_g0b_gate_writer.py). A white_box run is what it was.
"""

import json
import shutil

import pytest
from test_audit_log import z3
from test_g0b_gate_writer import COMMIT, EVENING, KEYS, LATER, MORNING, RUN_ID, SEED, new_bundle
from test_gate_writer import INVARIANTS, key, semantic_errors

from vibecheck import __main__ as cli
from vibecheck.gates import Approver, verify_g0a
from vibecheck.graph import default_sqlite_checkpointer, resume_run, runner, start_run
from vibecheck.graph.runner import open_run_ledger
from vibecheck.graph.state import RunState, run_state_to_run_record
from vibecheck.runs.artifacts import load_pinned_seed_manifest

EVENING_G1, MORNING_G1 = "2026-10-12T20:55:00+08:00", "2026-10-12T09:55:00+08:00"
AFTER_ENGAGEMENT = "2026-11-02T20:50:00+08:00"        # the engagement ended on 2026-10-31; the keys are valid still


class Graph:
    """A bundle copy and the state directory of one run of the graph on it."""

    def __init__(self, tmp_path):
        self.root, self.state_dir = new_bundle(tmp_path), tmp_path / "state"
        self.run_dir = self.state_dir / "runs" / RUN_ID
        examples = self.root / "docs" / "examples"
        self.common = {"state_dir": self.state_dir, "run_id": RUN_ID, "engagement_path": examples / "engagement.yaml",
                       "key_registry_path": examples / "key-registry.yaml", "toolkit_path": examples / "toolkit.yaml",
                       "allow_test_keys": True}

    def call(self, function, **arguments):
        try:
            return function(**{**self.common, **arguments})
        except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
            pytest.fail(f"{function.__name__} raised {error!r}")

    def start(self, at=EVENING, **more):
        arguments = {"root": self.root, "repo_path": self.state_dir, "repo_commit": COMMIT, "signer_id": "alice",
                     "signer_key_path": KEYS / "alice.TEST_ONLY.pem", "at": at, "plan": "black_box",
                     "countersigner": z3(self.root), **more}
        return self.call(start_run, **arguments)

    def resume(self, at, **more):
        return self.call(resume_run, **{"root": self.root, "at": at, "countersigner": z3(self.root), **more})

    def approve(self, at=EVENING_G1, who="frank", **more):
        return self.resume(at, invariants=INVARIANTS, approvers=[Approver(who, "app_owner", key(who))], **more)

    def signed(self, at, who="alice", **more):
        return self.resume(at, signer_id=who, signer_key_path=KEYS / f"{who}.TEST_ONLY.pem", **more)

    def record(self):
        return json.loads((self.run_dir / "run.json").read_text(encoding="utf-8"))

    def events(self):
        path = self.run_dir / "audit.jsonl"
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []

    def gates(self):
        return [(g["gate"], g["outcome"]) for g in self.record()["gate_records"]]

    def count(self, event_type, **payload):
        return sum(1 for e in self.events() if e["event_type"] == event_type
                   and all(e["payload"].get(k) == v for k, v in payload.items()))

    def errors(self):
        """What the validator says about the bundle with this run's record, log and gate records in it."""
        examples = self.root / "docs" / "schemas" / "examples"
        shutil.copy(self.run_dir / "run.json", examples / "run.graph.example.json")
        shutil.copy(self.run_dir / "audit.jsonl", examples / f"audit-event.{RUN_ID}.example.jsonl")
        for path in (self.run_dir / "gates").glob("*.json"):
            shutil.copy(path, examples / f"gate-record.{path.stem.lower()}.example.json")
        return semantic_errors(self.root)


def outcome(result):
    return result.ok, result.status, result.exit_code


# ------------------------------------------------------------------ what is refused before anything is written

def test_a_run_with_a_b_stage_needs_the_countersigner(tmp_path):
    graph = Graph(tmp_path)
    result = graph.start(countersigner=None)
    assert outcome(result) == (False, None, 3) and "countersigner" in result.message
    assert not graph.run_dir.exists()


def test_an_unknown_plan_is_refused(tmp_path):
    graph = Graph(tmp_path)
    assert outcome(graph.start(plan="full")) == (False, None, 3)
    assert not graph.run_dir.exists()


# ------------------------------------------------------------------ G0a, then the wait at G1

def test_the_run_claims_itself_verifies_g0a_and_waits_at_g1(tmp_path):
    graph = Graph(tmp_path)
    assert outcome(graph.start()) == (True, "WAITING_GATE", 0)

    record = graph.record()
    assert graph.gates() == [("G0a", "VERIFIED")] and record["current_node"] == "G1_invariant_gate"
    assert record["initiators"] == ["alice"]
    assert record["config_refs"]["seed_manifest"] == {"state": "pending", "expected_node": "G0b"}
    claims = [e for e in graph.events() if e["event_type"] == "initiator_claim"]
    assert [(c["actor"]["id"], c["payload"]["role"], (c.get("signature") or {}).get("signer")) for c in claims] == [
        ("alice", "test_lead", "alice")]                             # her role is the key registry's
    types = [e["event_type"] for e in graph.events()]
    assert types[:4] == ["run_created", "audit_anchor", "initiator_claim", "audit_anchor"]
    assert graph.count("gate_decision") == 1 and len(record["audit_anchors"]) == graph.count("audit_anchor") == 3
    assert [p.name for p in (graph.run_dir / "gates").glob("*.json")] == [f"GR-G0a-{RUN_ID}-1.json"]
    stored = json.loads((graph.run_dir / "gates" / f"GR-G0a-{RUN_ID}-1.json").read_text(encoding="utf-8"))
    assert (stored["gate"], stored["outcome"], stored["initiator"]) == ("G0a", "VERIFIED", "alice")


def test_a_resume_without_approvers_waits_on(tmp_path):
    graph = Graph(tmp_path)
    graph.start()
    lines = len(graph.events())
    assert outcome(graph.resume(EVENING_G1)) == (True, "WAITING_GATE", 0)
    assert outcome(graph.resume(EVENING_G1, invariants=INVARIANTS)) == (True, "WAITING_GATE", 0)
    assert outcome(graph.resume(EVENING_G1, approvers=[Approver("frank", "app_owner", key("frank"))])) == (True, "WAITING_GATE", 0)
    assert len(graph.events()) == lines and graph.gates() == [("G0a", "VERIFIED")]


def test_a_g0a_that_does_not_verify_ends_the_run(tmp_path):
    graph = Graph(tmp_path)
    result = graph.start(at=AFTER_ENGAGEMENT)
    assert outcome(result) == (False, "ABORTED", 4) and "engagement_outside_validity" in result.message
    assert graph.gates() == [("G0a", "VERIFY_FAILED")]
    assert graph.record()["current_node"] is None                     # ended: at no node, nor at G1 (#251)
    assert graph.count("run_status_changed", to="ABORTED") == 1 and graph.events()[-1]["payload"].get("reason") == "run_end"
    assert outcome(graph.approve()) == (False, "ABORTED", 7)          # ended is ended


# ------------------------------------------------------------------ G1 approved, G0b inside the testing window

def test_approved_at_g1_the_run_verifies_the_roe_and_pins_the_seed_manifest(tmp_path):
    graph = Graph(tmp_path)
    graph.start()
    seen = []

    def at_the_end(state):
        record = run_state_to_run_record(state)
        seen.append((record["status"], load_pinned_seed_manifest(graph.root, record, consumer="B3").path))

    assert outcome(graph.approve(on_m1_finish=at_the_end)) == (True, "COMPLETED", 0)
    assert graph.gates() == [("G0a", "VERIFIED"), ("G1", "APPROVED"), ("G0b", "VERIFIED")]
    record = graph.record()
    assert record["config_refs"]["seed_manifest"]["path"] == SEED and record["roe_ref"] is not None
    assert record["config_refs"]["invariants"]["path"] == INVARIANTS
    assert seen == [("RUNNING", SEED)]                                # what a B node would be handed (docs/08 11.13)
    by_gate = {g["gate"]: g for g in record["gate_records"]}
    assert by_gate["G1"]["decided_at"] == EVENING_G1 < by_gate["G0b"]["decided_at"]      # E-GATE-ORDER, same second
    assert sorted(p.name for p in (graph.run_dir / "gates").glob("*.json")) == [
        f"GR-G0a-{RUN_ID}-1.json", f"GR-G0b-{RUN_ID}-1.json", f"GR-G1-{RUN_ID}-1.json"]
    assert len(record["audit_anchors"]) == graph.count("audit_anchor")
    assert graph.errors() == []


# ------------------------------------------------------------------ G0b outside the window: SUSPENDED, and the way on

def suspended(tmp_path):
    graph = Graph(tmp_path)
    assert outcome(graph.start(at=MORNING)) == (True, "WAITING_GATE", 0)
    result = graph.approve(at=MORNING_G1)
    assert outcome(result) == (False, "SUSPENDED", 5) and "OutsideWindow" in result.message
    return graph


def test_outside_the_testing_window_the_run_is_suspended(tmp_path):
    graph = suspended(tmp_path)
    record = graph.record()
    assert (record["status"], record["current_node"]) == ("SUSPENDED", "suspended_wait")
    assert graph.gates()[-1] == ("G0b", "VERIFIED") and record["config_refs"]["seed_manifest"]["path"] == SEED
    assert graph.count("run_status_changed", to="SUSPENDED") == 1 and graph.count("run_status_changed") == 1


def test_a_suspended_run_goes_on_with_a_signature_only(tmp_path):
    graph = suspended(tmp_path)
    lines = len(graph.events())
    for refused in (graph.resume(EVENING), graph.signed(EVENING, who="frank"), graph.approve(at=EVENING)):
        assert outcome(refused) == (False, "SUSPENDED", 5) and "run_owner or an initiator" in refused.message
    assert len(graph.events()) == lines and graph.record()["status"] == "SUSPENDED"


def test_resumed_the_run_verifies_g0a_and_g0b_again(tmp_path):
    graph = suspended(tmp_path)
    assert outcome(graph.signed(EVENING)) == (True, "COMPLETED", 0)
    assert graph.gates() == [("G0a", "VERIFIED"), ("G1", "APPROVED"), ("G0b", "VERIFIED"), ("G0a", "VERIFIED"),
                             ("G0b", "VERIFIED")]                     # G1 stands: it is not asked again
    resumes = [e for e in graph.events() if e["event_type"] == "run_resume"]
    assert [(r["actor"]["id"], r["payload"], (r.get("signature") or {}).get("signer")) for r in resumes] == [
        ("alice", {"from_status": "SUSPENDED"}, "alice")]
    after = [e["event_type"] for e in graph.events() if e["seq"] > resumes[0]["seq"]]
    assert after.index("engagement_verified") < after.index("roe_verified")
    assert graph.errors() == []


def test_resumed_outside_the_window_the_run_is_suspended_again(tmp_path):
    graph = suspended(tmp_path)
    assert outcome(graph.signed("2026-10-12T11:00:00+08:00")) == (False, "SUSPENDED", 5)
    assert graph.count("run_resume") == 1 and graph.count("run_status_changed", to="SUSPENDED") == 2
    assert outcome(graph.signed(LATER)) == (True, "COMPLETED", 0)
    assert graph.count("run_resume") == 2 and graph.errors() == []


def test_a_run_is_not_resumed_after_the_engagement_ended(tmp_path):
    graph = suspended(tmp_path)
    lines = len(graph.events())
    result = graph.signed(AFTER_ENGAGEMENT)
    assert outcome(result) == (False, "SUSPENDED", 5) and "validity ended" in result.message
    assert len(graph.events()) == lines


def test_a_run_that_died_at_the_wait_is_suspended_all_the_same(tmp_path, monkeypatch):
    # the interrupt leaves WAITING_GATE in the checkpoint; the status is put right after it. A process that dies in
    # between is resumed as the SUSPENDED run its audit log says it is
    graph = Graph(tmp_path)
    graph.start(at=MORNING)
    with monkeypatch.context() as dying:
        dying.setattr(runner, "_settle_suspended_wait", lambda ledger, cp, state: state)
        graph.approve(at=MORNING_G1)
    assert graph.record()["status"] == "WAITING_GATE" and graph.count("run_status_changed", to="SUSPENDED") == 1
    assert outcome(graph.resume(EVENING))[1:] == ("SUSPENDED", 5)
    assert outcome(graph.signed(EVENING)) == (True, "COMPLETED", 0)


# ------------------------------------------------------------------ G0b that does not verify: ABORTED, closed once

def test_a_g0b_that_does_not_verify_ends_the_run_with_one_run_end_anchor(tmp_path, monkeypatch):
    graph = Graph(tmp_path)
    graph.start()
    (graph.root / "docs" / "examples" / "licenses.yaml").unlink()
    result = graph.approve()
    assert outcome(result) == (False, "ABORTED", 4)
    record = graph.record()
    assert graph.gates()[-1] == ("G0b", "VERIFY_FAILED") and record["status"] == "ABORTED"
    assert record["config_refs"]["seed_manifest"] == {"state": "pending", "expected_node": "G0b"}
    ends = [e for e in graph.events() if e["event_type"] == "audit_anchor" and e["payload"].get("reason") == "run_end"]
    assert len(ends) == 1 and graph.events()[-1] == ends[0] and graph.count("run_status_changed", to="ABORTED") == 1
    assert len(record["audit_anchors"]) == graph.count("audit_anchor")
    # #267: G0b leaves the end to _close_run (pending_close), as G0a does: m1_finish, after it, does nothing
    latest = default_sqlite_checkpointer(graph.state_dir).get_latest(RUN_ID)
    assert latest is not None and latest.state["pending_close"] is None and latest.state["final_artifact_hash"] is None
    assert not any(key.endswith(":m1_finish:emit_artifact") for key in latest.state["executed_side_effects"])
    # and _close_run of a run whose end is in its log already writes nothing: a second run_end would be a second end
    # (later: in the same second the writer would take the same lines for the ones it has, and write none)
    lines = graph.events()
    monkeypatch.setattr(runner, "_now_iso", lambda: LATER)
    state = RunState.model_validate(latest.state)
    closed = runner._close_run(open_run_ledger(graph.state_dir, RUN_ID), default_sqlite_checkpointer(graph.state_dir),
                               state, z3(graph.root),
                               trust=runner._LogTrust(graph.common["key_registry_path"], graph.common["toolkit_path"], True))
    assert closed == (state, None) and graph.events() == lines
    assert outcome(graph.signed(LATER)) == (False, "ABORTED", 7)


# ------------------------------------------------------------------ what a resume of such a run needs

def test_resuming_a_run_with_a_b_stage_needs_the_root_and_the_countersigner(tmp_path):
    graph = Graph(tmp_path)
    graph.start()
    lines = len(graph.events())
    for missing, why in (({"root": None}, "--root"), ({"countersigner": None}, "countersigner")):
        result = graph.approve(**missing)
        assert outcome(result) == (False, "WAITING_GATE", 3) and why in result.message
    assert len(graph.events()) == lines


def test_a_decision_the_checkpoint_does_not_know_is_not_made_twice(tmp_path):
    # the process died after the gate writer wrote G0a and before the node's checkpoint: the record it changed is gone
    graph = Graph(tmp_path)
    assert outcome(graph.start(stop_after_node="run_init")) == (True, "RUNNING", 0)
    ledger = open_run_ledger(graph.state_dir, RUN_ID)
    verify_g0a(graph.root, ledger.writer, graph.record(), gate_record_id=f"GR-G0a-{RUN_ID}-1", opened_at=EVENING, at=EVENING,
               countersigner=z3(graph.root), allow_test_keys=True)
    lines = len(graph.events())
    result = graph.resume(EVENING)
    assert outcome(result) == (False, "FAILED", 8) and "last checkpoint does not know it" in result.message
    assert len(graph.events()) == lines


def test_a_run_with_a_b_stage_is_started_once(tmp_path):
    graph = Graph(tmp_path)
    graph.start()
    before = (graph.record(), graph.events())
    result = graph.start()
    assert outcome(result) == (False, None, 3) and "started once" in result.message
    assert (graph.record(), graph.events()) == before


# ------------------------------------------------------------------ a white_box run

def test_a_white_box_run_goes_through_g0a_and_g1_and_has_no_b_stage(tmp_path):
    """#258 (second part): a white_box run is no longer the M1 skeleton (run_created with no anchor, an unclaimed run,
    no gate record): it is claimed, G0a and G1 are held as in a black_box run, and it has no G0b
    (tests/test_white_box_gate_path.py)."""
    graph = Graph(tmp_path)
    assert outcome(graph.start(plan="white_box")) == (True, "WAITING_GATE", 0)
    assert outcome(graph.approve()) == (True, "COMPLETED", 0)
    record = graph.record()
    assert record["config_refs"]["seed_manifest"]["state"] == "not_applicable"
    assert graph.gates() == [("G0a", "VERIFIED"), ("G1", "APPROVED")]
    assert record["current_node"] is None                             # ended: at no node (#251)
    assert graph.count("gate_decision", gate="G0b") == 0


def test_a_white_box_run_needs_the_countersigner_too(tmp_path):
    """#258: every run ends with its countersigned run_end anchor (E-AUDIT-TAIL); a white-box run had none."""
    graph = Graph(tmp_path)
    for run_id in (RUN_ID, "run-2026-12-18-default"):
        result = graph.start(plan="white_box", countersigner=None, run_id=run_id)
        assert outcome(result) == (False, None, 3) and "countersigner" in result.message
        assert not (graph.state_dir / "runs" / run_id).exists()
    assert outcome(graph.start(plan="white_box")) == (True, "WAITING_GATE", 0)       # the control: it starts


# ------------------------------------------------------------------ the commands

def run_cli(capsys, *arguments):
    try:
        code = cli.main([str(a) for a in arguments])
    except SystemExit as stop:
        code = stop.code
    return code, capsys.readouterr()


def test_the_commands_take_a_run_from_start_to_the_pinned_seed_manifest(tmp_path, capsys):
    graph = Graph(tmp_path)
    examples = graph.root / "docs" / "examples"
    files = ["--engagement", examples / "engagement.yaml", "--key-registry", examples / "key-registry.yaml", "--toolkit",
             examples / "toolkit.yaml", "--state-dir", graph.state_dir, "--allow-test-keys", "--json"]
    z3_arguments = ["--z3-key", KEYS / "z3_executor.TEST_ONLY.pem", "--anchor-state", graph.root / "z3-anchors.json"]
    start = ["run", "start", "--run-id", RUN_ID, "--root", graph.root, "--repo", graph.state_dir, "--commit", COMMIT,
             "--sign", "--signer", "alice", "--key", KEYS / "alice.TEST_ONLY.pem", "--plan", "black_box", *files]

    code, out = run_cli(capsys, *start, "--at", MORNING)
    assert code == 3 and not graph.run_dir.exists()                   # no countersigner

    code, out = run_cli(capsys, *start, "--at", MORNING, *z3_arguments)
    assert (code, json.loads(out.out)["status"]) == (0, "WAITING_GATE")
    resume = ["run", "resume", RUN_ID, "--root", graph.root, *files, *z3_arguments]
    code, out = run_cli(capsys, *resume, "--at", MORNING_G1, "--invariants", INVARIANTS, "--approver",
                        f"frank:app_owner:{KEYS / 'frank.TEST_ONLY.pem'}")
    assert (code, json.loads(out.out)["status"]) == (5, "SUSPENDED")
    code, out = run_cli(capsys, *resume, "--at", EVENING, "--sign", "--signer", "alice", "--key", KEYS / "alice.TEST_ONLY.pem")
    assert (code, json.loads(out.out)["status"]) == (0, "COMPLETED")
    assert graph.record()["config_refs"]["seed_manifest"]["path"] == SEED and graph.errors() == []


def test_an_approver_is_given_as_person_role_and_key(tmp_path, capsys):
    graph = Graph(tmp_path)
    examples = graph.root / "docs" / "examples"
    resume = ["run", "resume", RUN_ID, "--root", graph.root, "--engagement", examples / "engagement.yaml", "--key-registry",
              examples / "key-registry.yaml", "--toolkit", examples / "toolkit.yaml", "--state-dir", graph.state_dir]
    assert run_cli(capsys, *resume, "--approver", "frank:app_owner")[0] == 2
    assert run_cli(capsys, *resume, "--approver", f"frank:app_owner:{tmp_path / 'no-such-key.pem'}")[0] == 6
