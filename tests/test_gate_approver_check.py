# SPDX-License-Identifier: Apache-2.0
"""Who may decide G1 and G2 is checked when the gate is decided, not only by the validator afterwards (docs/03 section 5).

Before: decide_g1 and decide_gate asked only that there be an approver whose key is not a published TEST ONLY key. Anyone
holding any key could sign an APPROVED G1 or G2 under any name and role; the run went on, and only the reference
validator said so later (E-GATE-APPROVER, E-GATE-APPROVER-ENG, E-GATE-ROLES, E-GATE-SOD). Now both refuse, before
anything is written: an approver the engagement's gate_approvers does not name, a key the key registry does not hold for
that person or that is not valid at the decision, a role the registry does not give them, a gate without its required
role, and one person in several roles (an acknowledged lite role_consolidation excepted). G3 to G5 are the ROE's gates:
tests/test_roe_gate_approver_check.py.
"""

import json

import pytest
from s2chain import items_of, place
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_audit_log import ROOT, Z3_KEY
from test_gate_writer import INVARIANTS, T2, T3, Run, fresh_engagement, key, semantic_errors
from test_graph_g1_g0b import Graph, outcome

from vibecheck import __main__ as cli
from vibecheck.gates import Approver, decide_g1, decide_gate

KEYS = Z3_KEY.parent
SUBJECT = "docs/schemas/examples/cluster.k-901.example.json"       # what a G2 decides: a cluster of the run (#363)
AFTER_KEYS = "2028-01-05T10:00:00+08:00"                  # every key of the registry ended on 2027-12-31 or before
FRANK, ERIN, HEIDI = ("frank", "app_owner"), ("erin", "security_reviewer"), ("heidi", "security_reviewer")


def people(*specs):
    """Approvers from (person_id, role) or (person_id, role, name of the key they sign with)."""
    return [Approver(person, role, key(rest[0] if rest else person)) for person, role, *rest in specs]


def problems_of(root, record, gate, approvers, at):
    try:
        from vibecheck.gates.writer import approver_problems      # not there before this change: a failure, not an error
        return approver_problems(root, record, gate, approvers, at)
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"approver_problems raised {error!r}")


def rewrite(root, name, old, new):
    path = root / "docs" / "examples" / name
    text = path.read_text(encoding="utf-8")
    assert text.count(old) == 1, f"{old!r} is in {name} {text.count(old)} times"
    path.write_text(text.replace(old, new), encoding="utf-8")


class Gates(Run):
    """A claimed run with G0a verified, on a bundle copy: what decide_g1 and decide_gate meet."""

    def __init__(self, tmp_path):
        super().__init__(fresh_engagement(tmp_path))
        self.claim()
        self.g0a()
        cluster = json.loads((ROOT / "docs/schemas/examples/cluster.k-016.example.json").read_text(encoding="utf-8"))
        (self.root / SUBJECT).parent.mkdir(parents=True, exist_ok=True)
        (self.root / SUBJECT).write_text(json.dumps({**cluster, "cluster_id": "K-901", "run_id": self.record["run_id"]}), encoding="utf-8")
        self.record["cluster_ids"].append("K-901")
        place(self.root)                      # the threat and testcase G3 / G4 decide (#295)

    def problems(self, gate, *specs, at=T3):
        return problems_of(self.root, self.record, gate, people(*specs), at)

    def decide(self, gate, *specs, at=T3, gate_record_id=None, opened_at=T2):
        """The gate record, or the ValueError the writer refused with."""
        common = {"approvers": people(*specs), "gate_record_id": gate_record_id or f"GR-{gate}-gates", "opened_at": opened_at,
                  "at": at, "countersigner": self.z3(), "allow_test_keys": True}
        try:
            if gate == "G1":
                return self.store(decide_g1(self.root, self.writer, self.record, invariants=INVARIANTS, **common))
            what = {"items": [SUBJECT] if gate == "G2" else items_of(gate)}
            return self.store(decide_gate(self.root, self.writer, self.record, gate=gate, **what, **common))
        except ValueError as refused:
            return refused
        except Exception as error:
            pytest.fail(f"deciding {gate} raised {error!r}")

    def written(self):
        """Everything a decision writes: the log, the invariants file and the run record's gates and anchors."""
        return (self.log.read_bytes(), (self.root / INVARIANTS).read_bytes(),
                list(self.record["gate_records"]), list(self.record["audit_anchors"]))


# ------------------------------------------------------------------ the people the engagement names decide

def test_the_named_approvers_have_no_problem(tmp_path):
    run = Gates(tmp_path)
    assert run.problems("G1", FRANK) == []
    assert run.problems("G2", ERIN) == [] and run.problems("G2", HEIDI) == [] and run.problems("G2", ERIN, HEIDI) == []


def test_g1_and_g2_are_decided_by_them_and_the_bundle_is_valid(tmp_path):
    run = Gates(tmp_path)
    # G2 opens after the G1 decision: an opening before the last event of the log is refused (E-AUDIT-TS)
    g1, g2 = run.decide("G1", FRANK), run.decide("G2", ERIN, at="2026-10-21T12:00:00+08:00", opened_at=T3)
    assert not isinstance(g1, ValueError) and not isinstance(g2, ValueError), f"refused: {g1}, {g2}"
    assert (g1["gate"], g1["outcome"], g2["gate"], g2["outcome"]) == ("G1", "APPROVED", "G2", "APPROVED")
    run.save()
    approver_codes = {"E-GATE-APPROVER", "E-GATE-APPROVER-ENG", "E-GATE-ROLES", "E-GATE-SOD", "E-SIG-SIGNER", "E-SIG-ROLE"}
    assert not {code for code, _, _ in semantic_errors(run.root)} & approver_codes


# ------------------------------------------------------------------ each reason, alone

def test_a_person_the_engagement_does_not_name_for_the_gate(tmp_path):
    run = Gates(tmp_path)
    assert run.problems("G2", FRANK, ERIN) == ["G2 approver frank is not in engagement.yaml gate_approvers.G2 ['erin', 'heidi']"]
    rewrite(run.root, "engagement.yaml", "  G1: [frank]\n", "  G1: [carol]\n")
    assert run.problems("G1", FRANK) == ["G1 approver frank is not in engagement.yaml gate_approvers.G1 ['carol']"]


def test_an_engagement_that_names_nobody_for_the_gate(tmp_path):
    run = Gates(tmp_path)
    rewrite(run.root, "engagement.yaml", "  G2: [erin, heidi]\n", "")
    assert run.problems("G2", ERIN) == ["G2 approver erin is not in engagement.yaml gate_approvers.G2 []"]


def test_a_key_that_is_another_persons_or_nobodys(tmp_path):
    run = Gates(tmp_path)
    unknown = "G1 approver frank signs with a key the key registry does not hold for that person"
    assert run.problems("G1", ("frank", "app_owner", "erin")) == [unknown]
    assert problems_of(run.root, run.record, "G1", [Approver("frank", "app_owner", Ed25519PrivateKey.generate())], T3) == [unknown]


def test_a_role_the_registry_does_not_give_the_person(tmp_path):
    run = Gates(tmp_path)
    assert run.problems("G1", FRANK, ("frank", "management")) == [
        "G1 approver frank does not hold the role 'management' in the key registry",
        "frank decides G1 in several roles ['app_owner', 'management']"]


def test_a_key_that_is_not_valid_when_the_gate_is_decided(tmp_path):
    run = Gates(tmp_path)
    # erin's first key was retired on 2026-09-15: hers, in her role, and no longer a key she signs with
    assert run.problems("G2", ("erin", "security_reviewer", "erin_old")) == [
        f"G2 approver erin signs with a key that is not valid at {T3}"]
    assert run.problems("G2", ("erin", "security_reviewer", "erin_old"), at="2026-09-01T10:00:00+08:00") == []
    assert run.problems("G1", FRANK, at=AFTER_KEYS) == [f"G1 approver frank signs with a key that is not valid at {AFTER_KEYS}"]


def test_a_gate_without_the_role_it_needs(tmp_path):
    run = Gates(tmp_path)
    rewrite(run.root, "key-registry.yaml", "    roles: [app_owner]\n", "    roles: [app_owner, management]\n")
    assert run.problems("G1", ("frank", "management")) == ["G1 needs an approver in the role 'app_owner'"]
    rewrite(run.root, "engagement.yaml", "  G2: [erin, heidi]\n", "  G2: [frank]\n")
    assert run.problems("G2", FRANK) == ["G2 needs an approver in the role 'security_reviewer'"]


def test_one_person_in_several_roles_only_in_an_acknowledged_lite_consolidation(tmp_path):
    run = Gates(tmp_path)
    rewrite(run.root, "key-registry.yaml", "    roles: [app_owner]\n", "    roles: [app_owner, security_reviewer]\n")
    rewrite(run.root, "engagement.yaml", "  G2: [erin, heidi]\n", "  G2: [frank]\n")
    both = (FRANK, ("frank", "security_reviewer"))
    several = ["frank decides G2 in several roles ['app_owner', 'security_reviewer']"]
    assert run.problems("G2", *both) == several                                                 # team, no consolidation
    rewrite(run.root, "engagement.yaml", "role_consolidation: null ", "role_consolidation: {person_id: frank, acknowledged: true} ")
    assert run.problems("G2", *both) == several                                                 # team: lite only
    rewrite(run.root, "engagement.yaml", "assurance_profile: team ", "assurance_profile: lite ")
    assert run.problems("G2", *both) == []
    rewrite(run.root, "engagement.yaml", "acknowledged: true}", "acknowledged: false}")
    assert run.problems("G2", *both) == several                                                 # not acknowledged
    rewrite(run.root, "engagement.yaml", "{person_id: frank, acknowledged: false}", "{person_id: erin, acknowledged: true}")
    assert run.problems("G2", *both) == several                                                 # another person's


# ------------------------------------------------------------------ the writers refuse, and write nothing

@pytest.mark.parametrize("gate, specs, reason", [
    ("G1", [HEIDI], "G1 approver heidi is not in engagement.yaml gate_approvers.G1 ['frank']"),
    ("G1", [("frank", "app_owner", "erin")], "a key the key registry does not hold for that person"),
    ("G2", [FRANK], "G2 approver frank is not in engagement.yaml gate_approvers.G2 ['erin', 'heidi']"),
    ("G2", [("erin", "security_reviewer", "erin_old")], "a key that is not valid at"),
])
def test_the_writer_refuses_before_it_writes_anything(tmp_path, gate, specs, reason):
    run = Gates(tmp_path)
    before = run.written()
    refused = run.decide(gate, *specs)
    assert isinstance(refused, ValueError), f"{gate} was decided: {refused}"
    assert str(refused).startswith(f"{gate} cannot be decided by these approvers: ") and reason in str(refused)
    assert run.written() == before
    assert not (run.examples / f"gate-record.gr-{gate.lower()}-gates.example.json").exists()


def test_every_reason_is_in_the_refusal(tmp_path):
    run = Gates(tmp_path)
    refused = run.decide("G1", HEIDI)
    assert str(refused) == ("G1 cannot be decided by these approvers: "
                            "G1 approver heidi is not in engagement.yaml gate_approvers.G1 ['frank']; "
                            "G1 needs an approver in the role 'app_owner'")


def test_the_right_approver_decides_after_a_refusal(tmp_path):
    run = Gates(tmp_path)
    assert isinstance(run.decide("G1", HEIDI), ValueError)
    assert run.decide("G1", FRANK)["outcome"] == "APPROVED"
    assert [g["gate"] for g in run.record["gate_records"]] == ["G0a", "G1"]


def test_the_gates_of_the_roe_are_not_checked_against_the_engagement(tmp_path):
    run = Gates(tmp_path)
    # gate_approvers of engagement.yaml has no G3: the ROE names its approvers, and this white-box run has no ROE
    # (tests/test_roe_gate_approver_check.py checks G3-G5 against it)
    g3 = run.decide("G3", ERIN, FRANK)
    assert str(g3) == ("G3 cannot be decided by these approvers: "
                       f"G3 is the ROE's gate: run {run.record['run_id']} has no ROE its last G0b verified")


# ------------------------------------------------------------------ the step-by-step command and the graph

def test_gate_approve_answers_3_and_leaves_the_run_as_it_was(tmp_path, capsys):
    run = Gates(tmp_path)
    run_path, state_path = run.examples / "run.gates.example.json", run.root.with_name(run.root.name + ".z3-state.json")
    run.save()
    before = (run_path.read_bytes(), run.log.read_bytes(), (run.root / INVARIANTS).read_bytes())
    out = tmp_path / "g1.json"

    def approve(who):
        return cli.main([
            "gate", "approve", "--root", str(run.root), "--run", str(run_path), "--audit-log", str(run.log),
            "--z3-key", str(Z3_KEY), "--anchor-state", str(state_path), "--invariants", INVARIANTS,
            "--gate-record-id", "GR-G1-cli", "--approver", f"{who}:app_owner:{KEYS / f'{who}.TEST_ONLY.pem'}",
            "--out", str(out), "--at", T3, "--allow-test-keys"])

    assert approve("heidi") == 3
    assert "G1 approver heidi is not in engagement.yaml gate_approvers.G1" in capsys.readouterr().err
    assert (run_path.read_bytes(), run.log.read_bytes(), (run.root / INVARIANTS).read_bytes()) == before and not out.exists()
    assert approve("frank") == 0 and out.exists()


def test_the_graph_waits_on_at_g1_when_the_approver_may_not_decide_it(tmp_path):
    graph = Graph(tmp_path)
    assert outcome(graph.start()) == (True, "WAITING_GATE", 0)
    events = len(graph.events())
    refused = graph.approve(who="heidi")
    assert outcome(refused) == (False, "WAITING_GATE", 5), refused.message
    assert "G1 approver heidi is not in engagement.yaml gate_approvers.G1" in refused.message
    assert graph.record()["status"] == "WAITING_GATE" and graph.gates() == [("G0a", "VERIFIED")]
    assert len(graph.events()) == events and graph.count("gate_decision", gate="G1") == 0
    assert outcome(graph.approve(at="2026-10-12T20:57:00+08:00")) == (True, "COMPLETED", 0)
    assert graph.gates() == [("G0a", "VERIFIED"), ("G1", "APPROVED"), ("G0b", "VERIFIED")]

