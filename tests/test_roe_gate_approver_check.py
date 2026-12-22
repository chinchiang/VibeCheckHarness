# SPDX-License-Identifier: Apache-2.0
"""Who may decide G3, G4 and G5 is checked when the gate is decided, against the ROE the run's G0b verified (docs/03
section 5, B8 / H-D2).

Before: decide_gate asked only that there be an approver whose key is not a published TEST ONLY key, and two people for
G5. Anyone holding any key could sign an APPROVED G3, G4 or G5 under any name and role, on a run that had no verified
ROE at all; only the reference validator said so afterwards. Now decide_gate refuses, before anything is written: a run
whose last G0b did not verify the ROE that is there now, an approver the ROE does not name with that key, a key the key
registry does not hold for that person or that is not valid at the decision, a role the registry does not give them, a
gate without its required roles, one person in several roles, a G4 approver who did not start the run, a G5 approver
who did, and, under assurance_profile full, a G5 without two security reviewers. When a gate is decided (the ROE's
validity, the G5 window) is test_gate_timing_check's; the G4 a G5 names is test_issue_250_g5_prewrite's.
"""

import pytest
from s2chain import JOB, TESTCASE, TESTCASE_ID, items_of, place, plan
from test_audit_log import Z3_KEY, z3
from test_g0b_gate_writer import EVENING_G0B, LATER, Run, key, lite_copy, new_bundle, rewrite
from test_issue_232_roe_rules import set_in

from vibecheck import __main__ as cli
from vibecheck.gates import Approver, decide_gate
from vibecheck.runs.claim import claim_run
from vibecheck.runs.manifest import write_run

KEYS = Z3_KEY.parent
SUBJECT = TESTCASE              # what a gate approves, for the tests that name it (#295: G3 / G4 items, G5 its job)
G3_FIRST = "2026-10-12T21:01:00+08:00"          # after G0b (E-GATE-ORDER), before the gates the tests open
ERIN, HEIDI, FRANK = ("erin", "security_reviewer"), ("heidi", "security_reviewer"), ("frank", "app_owner")
ALICE = ("alice", "test_lead")
APPROVER_CODES = {"E-GATE-APPROVER", "E-GATE-ROE-APPROVER", "E-GATE-ROLES", "E-GATE-SOD", "E-G4-INITIATOR",
                  "E-G5-INITIATOR", "E-G5-TWO-PERSON", "E-SIG-SIGNER", "E-SIG-ROLE"}


def people(*specs):
    """Approvers from (person_id, role) or (person_id, role, name of the key they sign with)."""
    return [Approver(person, role, key(rest[0] if rest else person)) for person, role, *rest in specs]


def problems_of(run, gate, *specs, at=LATER):
    try:
        from vibecheck.gates.writer import approver_problems      # extended by this change: a failure, not an error
        return approver_problems(run.root, run.record, gate, people(*specs), at)
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"approver_problems raised {error!r}")


def decide(run, gate, *specs, at=LATER, gate_record_id=None):
    """The stored gate record, or the ValueError decide_gate refused with. G3 / G4 decide the example threat and
    testcase (s2chain); a G5 decides the S2 job on that testcase, planned first once a G4 approved it (#295)."""
    extra = {"job_id": JOB, "g4_gate_record_id": "GR-G4-roe"} if gate == "G5" else {"items": items_of(gate)}
    if gate == "G5" and JOB not in run.record["jobs"] and TESTCASE_ID in run.record["approved_testcase_ids"]:
        plan(run)
    try:
        record = decide_gate(run.root, run.writer, run.record, gate=gate, approvers=people(*specs),
                             gate_record_id=gate_record_id or f"GR-{gate}-roe", opened_at=at, at=at,
                             countersigner=z3(run.root), allow_test_keys=True, **extra)
    except ValueError as refused:
        return refused
    except Exception as error:
        pytest.fail(f"deciding {gate} raised {error!r}")
    return run.store(record)


def g4(run, at="2026-10-12T22:05:00+08:00", gate_record_id="GR-G4-roe"):
    """The G4 erin approves, which the G5 that decide() writes names (E-G5-G4: decided before the G5 opens, #250)."""
    gate_record = decide(run, "G4", ERIN, at=at, gate_record_id=gate_record_id)
    assert not isinstance(gate_record, ValueError), f"G4 refused: {gate_record}"
    return gate_record


def verified(tmp_path, *, root=None, threat_accepted=True):
    """A black-box run, G0a, G1 and G0b passed in the ROE's window; erin claims it as a second initiator, so that it has
    a security reviewer who may decide its G4 (E-G4-INITIATOR)."""
    run = Run(root if root is not None else new_bundle(tmp_path))
    claim_run(run.writer, run.record, person_id="erin", role="security_reviewer", key=key("erin"), at=EVENING_G0B,
              countersigner=z3(run.root), allow_test_keys=True)
    gate_record = run.g0b()
    assert (gate_record["outcome"], run.record["status"]) == ("VERIFIED", "RUNNING")
    place(run.root)
    if threat_accepted:                 # a testcase reaches G4 once this run's G3 accepted its threat (E-RUN-G3, #295)
        g3 = decide(run, "G3", ERIN, FRANK, at=G3_FIRST, gate_record_id="GR-G3-threat")
        assert not isinstance(g3, ValueError), f"G3 refused: {g3}"
    return run


def written(run):
    return run.log.read_bytes(), list(run.record["gate_records"]), list(run.record["audit_anchors"])


# ------------------------------------------------------------------ the people the ROE names decide

def test_the_named_approvers_have_no_problem(tmp_path):
    run = verified(tmp_path)
    assert problems_of(run, "G3", ERIN, FRANK) == [] and problems_of(run, "G3", HEIDI, FRANK) == []
    assert problems_of(run, "G4", ERIN) == []
    assert problems_of(run, "G5", HEIDI, FRANK) == []


def test_g3_g4_and_g5_are_decided_by_them_and_the_validator_finds_no_approver_problem(tmp_path):
    run = verified(tmp_path)
    g3 = decide(run, "G3", ERIN, FRANK, at="2026-10-12T22:00:00+08:00")
    g4 = decide(run, "G4", ERIN, at="2026-10-12T22:05:00+08:00")
    g5 = decide(run, "G5", HEIDI, FRANK, at="2026-10-12T22:10:00+08:00")
    for gate_record in (g3, g4, g5):
        assert not isinstance(gate_record, ValueError), f"refused: {gate_record}"
    assert [(g["gate"], g["outcome"]) for g in (g3, g4, g5)] == [("G3", "APPROVED"), ("G4", "APPROVED"), ("G5", "APPROVED")]
    found = {code for code, _, _ in run.own_errors()}
    assert not found & APPROVER_CODES, sorted(found & APPROVER_CODES)


# ------------------------------------------------------------------ only the ROE the run's G0b verified

NO_ROE = "{gate} is the ROE's gate: run run-2026-12-17-g0b has no ROE its last G0b verified"


def test_a_run_without_g0b_has_no_roe(tmp_path):
    run = Run(new_bundle(tmp_path))
    assert problems_of(run, "G3", ERIN, FRANK) == [NO_ROE.format(gate="G3")]
    assert problems_of(run, "G5", HEIDI, FRANK) == [NO_ROE.format(gate="G5")]


def test_a_g0b_that_did_not_verify_leaves_no_roe(tmp_path):
    root = lite_copy(tmp_path)
    # as tests/test_g0b_gate_writer.py: in lite, naming someone else in role_consolidation fails G0b (L-5); its roe_ref is
    # written all the same
    rewrite(root / "docs" / "examples" / "engagement.yaml", set_in("role_consolidation", "person_id", value="carol"), ("alice",))
    run = Run(root, g1="alice")
    assert run.g0b()["outcome"] == "VERIFY_FAILED" and run.record["roe_ref"]
    assert problems_of(run, "G3", ("alice", "security_reviewer"), ("alice", "app_owner")) == [NO_ROE.format(gate="G3")]


def test_a_roe_changed_after_g0b_is_not_the_roe(tmp_path):
    run = verified(tmp_path)
    rewrite(run.root / "docs" / "examples" / "roe.yaml", lambda doc: doc["gate_approvers"].append(
        {"person_id": "grace", "role": "legal_reviewer", "key_fingerprint": "ed25519:SHA256:x"}))
    assert problems_of(run, "G3", ERIN, FRANK) == [NO_ROE.format(gate="G3")]


def test_the_last_g0b_counts(tmp_path):
    run = verified(tmp_path, threat_accepted=False)                    # the G0b is the run's last gate record
    run.record["gate_records"].append({**run.record["gate_records"][-1], "outcome": "VERIFY_FAILED"})
    assert problems_of(run, "G4", ERIN) == [NO_ROE.format(gate="G4")]


# ------------------------------------------------------------------ each reason, alone

def test_a_person_or_key_the_roe_does_not_name(tmp_path):
    run = verified(tmp_path)
    rewrite(run.root / "docs" / "examples" / "key-registry.yaml",
            lambda doc: next(k for k in doc["entries"] if k["person_id"] == "grace")["roles"].append("app_owner"))
    assert problems_of(run, "G3", ERIN, ("grace", "app_owner")) == [
        "G3 approver grace is not a signatory or gate_approver of roe.yaml with that key"]
    # erin's retired key is hers, in her role; the ROE names her newer one
    assert problems_of(run, "G4", ("erin", "security_reviewer", "erin_old"), at="2026-09-01T10:00:00+08:00") == [
        "G4 approver erin is not a signatory or gate_approver of roe.yaml with that key"]


def test_a_key_that_is_another_persons(tmp_path):
    run = verified(tmp_path)
    assert problems_of(run, "G4", ("erin", "security_reviewer", "heidi")) == [
        "G4 approver erin is not a signatory or gate_approver of roe.yaml with that key",
        "G4 approver erin signs with a key the key registry does not hold for that person"]


def test_a_role_the_registry_does_not_give_and_a_key_out_of_its_validity(tmp_path):
    run = verified(tmp_path)
    assert problems_of(run, "G3", ERIN, ("frank", "security_reviewer")) == [
        "G3 approver frank does not hold the role 'security_reviewer' in the key registry",
        "G3 needs an approver in the role 'app_owner'"]
    assert problems_of(run, "G4", ERIN, at="2028-01-05T10:00:00+08:00") == [
        "G4 approver erin signs with a key that is not valid at 2028-01-05T10:00:00+08:00"]


def test_each_gate_needs_its_roles(tmp_path):
    run = verified(tmp_path)
    assert problems_of(run, "G3", ERIN, HEIDI) == ["G3 needs an approver in the role 'app_owner'"]
    assert problems_of(run, "G3", FRANK) == ["G3 needs an approver in the role 'security_reviewer'"]
    assert problems_of(run, "G4", ALICE) == ["G4 needs an approver in the role 'security_reviewer'"]
    assert problems_of(run, "G5", ("carol", "management"), FRANK) == ["G5 needs an approver in the role 'security_reviewer'"]


def test_one_person_in_several_roles(tmp_path):
    run = verified(tmp_path)
    rewrite(run.root / "docs" / "examples" / "key-registry.yaml",
            lambda doc: next(k for k in doc["entries"] if k["person_id"] == "frank")["roles"].append("security_reviewer"))
    assert problems_of(run, "G3", ("frank", "security_reviewer"), FRANK) == [
        "frank decides G3 in several roles ['app_owner', 'security_reviewer']"]


def test_g4_is_approved_by_an_initiator(tmp_path):
    run = verified(tmp_path)
    assert run.record["initiators"] == ["alice", "erin"]
    assert problems_of(run, "G4", HEIDI) == ["G4 approver heidi is not an initiator of the run ['alice', 'erin']"]


def test_g5_is_approved_by_someone_who_did_not_start_the_run(tmp_path):
    run = verified(tmp_path)
    assert problems_of(run, "G5", ERIN, HEIDI) == [
        "G5 approver erin is an initiator of the run: G5 is approved by someone who did not start it"]


def test_g5_under_assurance_profile_full_needs_two_security_reviewers(tmp_path):
    run = verified(tmp_path)
    two = ["assurance_profile full: G5 needs two distinct security_reviewer approvers, got ['heidi']"]
    assert problems_of(run, "G5", HEIDI, FRANK) == []                                           # team
    rewrite(run.root / "docs" / "examples" / "engagement.yaml", lambda doc: doc.update(assurance_profile="full"))
    assert problems_of(run, "G5", HEIDI, FRANK) == two
    assert problems_of(run, "G5", HEIDI, ("heidi", "security_reviewer")) != []                 # one person twice
    run.record["initiators"] = ["alice"]                                     # erin did not start this run after all
    assert problems_of(run, "G5", HEIDI, ERIN) == []


# ------------------------------------------------------------------ the writer refuses, and writes nothing

@pytest.mark.parametrize("gate, specs, reason", [
    ("G3", [ERIN, ("grace", "legal_reviewer")], "G3 approver grace is not a signatory or gate_approver of roe.yaml"),
    ("G4", [HEIDI], "G4 approver heidi is not an initiator of the run"),
    ("G5", [ERIN, HEIDI], "G5 approver erin is an initiator of the run"),
])
def test_the_writer_refuses_before_it_writes_anything(tmp_path, gate, specs, reason):
    run = verified(tmp_path)
    before = written(run)
    refused = decide(run, gate, *specs)
    assert isinstance(refused, ValueError), f"{gate} was decided: {refused}"
    assert str(refused).startswith(f"{gate} cannot be decided by these approvers: ") and reason in str(refused)
    assert written(run) == before
    assert not (run.examples / f"gate-record.gr-{gate.lower()}-roe.example.json").exists()


def test_gate_approve_answers_3_and_leaves_the_run_as_it_was(tmp_path, capsys):
    run = verified(tmp_path)
    run_path = tmp_path / "run.json"
    write_run(run_path, run.record)
    before = (run_path.read_bytes(), run.log.read_bytes())
    out = tmp_path / "g4.json"

    def approve(who):
        return cli.main([
            "gate", "approve", "--gate", "G4", "--root", str(run.root), "--run", str(run_path), "--audit-log", str(run.log),
            "--z3-key", str(Z3_KEY), "--anchor-state", str(run.root.with_name(run.root.name + ".z3-state.json")),
            "--item", SUBJECT, "--gate-record-id", "GR-G4-cli",
            "--approver", f"{who}:security_reviewer:{KEYS / f'{who}.TEST_ONLY.pem'}",
            "--out", str(out), "--at", LATER, "--allow-test-keys"])

    assert approve("heidi") == 3
    assert "G4 approver heidi is not an initiator of the run" in capsys.readouterr().err
    assert (run_path.read_bytes(), run.log.read_bytes()) == before and not out.exists()
    assert approve("erin") == 0 and out.exists()
