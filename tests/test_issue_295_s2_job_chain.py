# SPDX-License-Identifier: Apache-2.0
"""G3 and G4 decide item by item, an S2 job is planned in the run record, and a G5 decides that job (#295).

Before: decide_gate wrote one decision for any gate, on the subject file's name, so a G4 approved no testcase the
validator knows; the runtime never wrote run.testcase_ids, approved_testcase_ids or run.jobs; and a G5 named a job the
run did not have, falling back on the run's latest APPROVED G4. Every G5 the runtime wrote was E-G5-JOB and E-G5-G4,
and every G4 E-RUN-G4. Now:
- G3 / G4 decide the threat / testcase files they are given (items), one decision each, with their approval hash, and
  the gate's artifact is the set digest of them (derive.gate_artifact, item_hash);
- a G4 keeps the run record's testcase_ids, approved_testcase_ids (latest decision per testcase), artifact_hashes and
  testplan_ref; a G3 its threat_model_ref;
- `run plan-job` (runs.jobs.plan_job) plans a job on a testcase G4 approves now, unchanged since, against one of its
  targets, with the class B3 computes; an S2 job waits for its G5 (AWAITING_G5);
- a G5 is opened and decided for an S2 job AWAITING_G5 only (E-G5-JOB), its G4 is judged on the job's testcase alone
  (the fallback is gone), and the job then carries the G5 (REJECTED: SKIPPED as g5_rejected).
What B4 then does with the job (snapshot, sandbox_job_start, restore) is not in the run's graph yet.
"""

import json

import pytest
from s2chain import INVENTORY, JOB, S0_CASE, TARGET, TESTCASE, TESTCASE_ID, THREAT, items_of, pin_inventory, plan
from test_audit_log import ROOT, Z3_KEY, z3
from test_gate_open_guards import refused
from test_gate_timing_check import MON, t
from test_roe_gate_approver_check import ERIN, FRANK, HEIDI, people, verified, written

from vibecheck import __main__ as cli
from vibecheck.gates import decide_gate, open_gate
from vibecheck.keys.canonical import approval_hash, content_hash, set_digest
from vibecheck.runs.manifest import write_run

KEYS = Z3_KEY.parent
S0_ID = "TC-033-01"                                       # S0_CASE, of threat T-033 (THREAT_S0)
G3_AT, G4_AT, G5_AT = t(MON, "21:10:00"), t(MON, "21:20:00"), t(MON, "22:10:00")
# what the runtime's G3 / G4 / G5 left the validator to say before #295, on this chain
CHAIN_CODES = {"E-G5-JOB", "E-G5-G4", "E-RUN-G4", "E-RUN-G3", "E-RUN-JOB", "E-RUN-S2", "E-TRACE", "E-DERIVED",
               "E-GATE-JOB", "E-GATE-OUTCOME"}


def doc_of(root, rel):
    return json.loads((root / rel).read_text(encoding="utf-8"))


def gate(run, name, *specs, at, gate_record_id=None, **options):
    """The stored gate record, or the ValueError decide_gate refused with."""
    try:
        record = decide_gate(run.root, run.writer, run.record, gate=name, approvers=people(*specs),
                             gate_record_id=gate_record_id or f"GR-{name}-chain", opened_at=at, at=at,
                             countersigner=z3(run.root), allow_test_keys=True, **options)
    except ValueError as refusal:
        return refusal
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"decide_gate raised {error!r}")
    return run.store(record)


def g3(run, items=tuple(items_of("G3")), **options):
    return gate(run, "G3", ERIN, FRANK, at=G3_AT, items=list(items), **options)


def g4(run, items=(TESTCASE,), at=G4_AT, **options):
    return gate(run, "G4", ERIN, at=at, items=list(items), **options)


def g5(run, *, job_id=JOB, outcome="APPROVED", g4_id="GR-G4-chain", gate_record_id="GR-G5-chain", at=G5_AT):
    return gate(run, "G5", HEIDI, FRANK, at=at, gate_record_id=gate_record_id, job_id=job_id, g4_gate_record_id=g4_id,
                outcome=outcome)


def planning(run, job_id=JOB, **options):
    """The planned job, or the ValueError plan_job refused with."""
    try:
        return plan(run, job_id, **options)
    except ValueError as refusal:
        return refusal
    except Exception as error:
        pytest.fail(f"plan_job raised {error!r}")


def chain_errors(run):
    """What the validator says of this run's gate records, run record and audit log, in the codes the chain was
    reported with before #295. The threat's own review (E-TRACE-THREAT-REVIEW) is left out: these runs decide the
    threats at two G3s (verified()'s and the chain's), and a threat file holds the later one's review (#298, tested in
    test_issue_298_g3_threat_review)."""
    return sorted((code, where, message) for code, where, message in run.own_errors() if code in CHAIN_CODES)


def ok(result):
    assert not isinstance(result, ValueError), f"refused: {result}"
    return result


# ------------------------------------------------------------------ the whole chain, as the validator sees it

def test_g3_g4_a_planned_s2_job_and_its_g5_leave_the_validator_nothing_to_say(tmp_path):
    run = verified(tmp_path)
    ok(g3(run))
    ok(g4(run))
    job = ok(planning(run))
    assert job == {"job_id": JOB, "testcase_id": TESTCASE_ID, "safety_class": "S2", "target_id": TARGET,
                   "status": "AWAITING_G5", "g5_record_id": None, "snapshot_ref": None, "restore_verified": False,
                   "result_ref": None, "skip_reason": None}
    gate_record = ok(g5(run))
    assert run.record["jobs"][JOB]["g5_record_id"] == gate_record["gate_record_id"] == "GR-G5-chain"
    assert run.record["jobs"][JOB]["status"] == "AWAITING_G5"            # B4 runs it next
    assert chain_errors(run) == []


def test_a_g5_the_reviewers_reject_skips_its_job(tmp_path):
    run = verified(tmp_path)
    ok(g3(run))
    ok(g4(run))
    ok(planning(run))
    ok(g5(run, outcome="REJECTED"))
    assert {k: run.record["jobs"][JOB][k] for k in ("status", "skip_reason", "g5_record_id")} == {
        "status": "SKIPPED", "skip_reason": "g5_rejected", "g5_record_id": "GR-G5-chain"}
    assert chain_errors(run) == []


# ------------------------------------------------------------------ G3 and G4 decide item by item

def test_g3_decides_each_threat_and_the_run_keeps_its_artifact(tmp_path):
    run = verified(tmp_path, threat_accepted=False)
    gate_record = ok(g3(run, items=(THREAT,)))
    threat = doc_of(run.root, THREAT)
    assert [(x["item_id"], x["item_sha256"], x["decision"]) for x in gate_record["decisions"]] == [
        ("T-027", approval_hash(threat), "accept")]
    assert gate_record["artifact"]["sha256"] == set_digest([{"id": "T-027", "sha256": approval_hash(threat)}])
    assert run.record["threat_model_ref"] == gate_record["artifact"]["sha256"]


def test_g4_decides_each_testcase_and_the_run_keeps_what_it_approved(tmp_path):
    run = verified(tmp_path)
    gate_record = ok(g4(run))
    sha = approval_hash(doc_of(run.root, TESTCASE))
    assert [(x["item_id"], x["item_sha256"], x["decision"]) for x in gate_record["decisions"]] == [(TESTCASE_ID, sha, "accept")]
    assert gate_record["artifact"]["sha256"] == set_digest([{"id": TESTCASE_ID, "sha256": sha}])
    assert (run.record["testcase_ids"], run.record["approved_testcase_ids"]) == ([TESTCASE_ID], [TESTCASE_ID])
    assert run.record["artifact_hashes"] == {TESTCASE_ID: sha}
    assert run.record["testplan_ref"] == gate_record["artifact"]["sha256"]


def decisions(run, gate_record_id, *rows):
    return {"gate": "G4", "run_id": run.record["run_id"], "gate_id": gate_record_id,
            "decisions": [{"item_id": i, "decision": d, "note": None if d == "accept" else "not this one", "risk_override": None,
                           "carried_from": None, "edited_item": None} for i, d in rows], "answers": []}


def test_a_g4_that_approves_some_testcases_approves_those_only(tmp_path):
    run = verified(tmp_path)
    gate_record = ok(g4(run, items=(TESTCASE, S0_CASE),
                        decisions_doc=decisions(run, "GR-G4-chain", (TESTCASE_ID, "accept"), (S0_ID, "reject"))))
    assert gate_record["outcome"] == "PARTIALLY_APPROVED"
    assert [(x["item_id"], x["decision"], x["note"]) for x in gate_record["decisions"]] == [
        (TESTCASE_ID, "accept", None), (S0_ID, "reject", "not this one")]
    assert (run.record["testcase_ids"], run.record["approved_testcase_ids"]) == ([TESTCASE_ID, S0_ID], [TESTCASE_ID])
    # a later G4 that rejects the testcase withdraws it: no job is planned on it then
    ok(g4(run, at=t(MON, "21:25:00"), gate_record_id="GR-G4-again",
          decisions_doc=decisions(run, "GR-G4-again", (TESTCASE_ID, "reject"))))
    assert run.record["approved_testcase_ids"] == []
    assert f"testcase {TESTCASE_ID} is not one the G4" in str(planning(run))


def test_the_decisions_file_decides_the_outcome(tmp_path):
    run = verified(tmp_path)
    before = written(run)
    refused_ = g4(run, outcome="REJECTED", decisions_doc=decisions(run, "GR-G4-chain", (TESTCASE_ID, "accept")))
    assert isinstance(refused_, ValueError) and "makes GR-G4-chain APPROVED, not REJECTED" in str(refused_)
    assert written(run) == before                  # refused before the gate was opened
    # the outcome is the one the validator derives (checks_gates, E-GATE-OUTCOME): anything but all accept or all reject
    # is PARTIALLY_APPROVED, needs_info among them; without a decisions file a G3 / G4 is APPROVED or REJECTED
    for name, outcome in (("NEEDS_INFO", "NEEDS_INFO"), ("PARTIALLY", "PARTIALLY_APPROVED")):
        refused_ = g4(run, outcome=outcome, gate_record_id=f"GR-G4-{name}")
        assert isinstance(refused_, ValueError) and "give the decisions file" in str(refused_), refused_
    assert written(run) == before
    needs = ok(g4(run, items=(TESTCASE, S0_CASE),
                  decisions_doc=decisions(run, "GR-G4-chain", (TESTCASE_ID, "needs_info"), (S0_ID, "accept"))))
    assert needs["outcome"] == "PARTIALLY_APPROVED" and run.record["approved_testcase_ids"] == [S0_ID]
    only = ok(g4(run, at=t(MON, "21:25:00"), gate_record_id="GR-G4-only",
                 decisions_doc=decisions(run, "GR-G4-only", (TESTCASE_ID, "needs_info"))))
    assert only["outcome"] == "PARTIALLY_APPROVED"
    assert [c for c, _, m in run.own_errors() if c == "E-GATE-OUTCOME"] == []


@pytest.mark.parametrize("name, options, says", [
    ("G4", {"items": []}, "G4 decides its testcases one by one"),
    ("G2", {"items": []}, "G2 decides its clusters one by one"),
    ("G3", {"items": [THREAT, THREAT]}, "threat T-027 is named twice"),
    ("G3", {"items": [TESTCASE]}, "threat"),                                   # a testcase is no threat
    ("G4", {"items": ["../outside.json"]}, "is not a path inside"),
    ("G2", {"items": [TESTCASE]}, "cluster"),                                  # a testcase is no cluster
    ("G5", {"items": [TESTCASE], "job_id": "job-x", "g4_gate_record_id": "GR-G4-x"}, "G5 decides no items one by one"),
])
def test_what_a_gate_decides_on_is_checked_before_anything_is_written(tmp_path, name, options, says):
    run = verified(tmp_path)
    before = written(run)
    result = gate(run, name, ERIN, FRANK, at=G3_AT, **options)
    assert isinstance(result, Exception) and says in str(result), result
    assert written(run) == before


def test_a_g4_on_a_testcase_whose_threat_this_runs_g3_did_not_accept_is_refused(tmp_path):
    run = verified(tmp_path, threat_accepted=False)
    before = written(run)
    refused(g4(run), f"testcase {TESTCASE_ID}'s threat T-027 has no accept in a G3", "(E-RUN-G3)")
    assert written(run) == before
    g3_doc = {"gate": "G3", "run_id": run.record["run_id"], "gate_id": "GR-G3-chain", "answers": [],
              "decisions": [{"item_id": "T-027", "decision": "reject", "note": "not this one", "risk_override": None,
                             "carried_from": None, "edited_item": None}]}
    assert ok(g3(run, decisions_doc=g3_doc))["outcome"] == "PARTIALLY_APPROVED"       # T-033 accepted, T-027 not
    before = written(run)
    refused(g4(run), "threat T-027 has no accept in a G3", "(E-RUN-G3)")
    assert written(run) == before
    ok(g4(run, items=(S0_CASE,)))                              # T-033's testcase: its threat was accepted
    assert run.record["testcase_ids"] == [S0_ID]


# ------------------------------------------------------------------ a job is planned on what G4 approved

def test_b3_reads_the_w0_inventory_the_run_pinned_and_no_other(tmp_path):
    run = verified(tmp_path)
    ok(g4(run))
    assert run.record["inventory_ref"] is None
    try:
        from vibecheck.runs.jobs import plan_job
        unpinned = plan_job(run.root, run.record, job_id=JOB, testcase=TESTCASE, target_id=TARGET, inventory=INVENTORY)
    except ValueError as refusal:
        unpinned = refusal
    assert isinstance(unpinned, ValueError) and "is not the W0 inventory run" in str(unpinned), unpinned
    pin_inventory(run)
    forged = json.loads((run.root / INVENTORY).read_text(encoding="utf-8"))
    forged["generated_at"] = "2026-10-12T21:30:00+08:00"          # any other file than the one W0 pinned
    (run.root / "forged-inventory.json").write_text(json.dumps(forged), encoding="utf-8")
    try:
        other = plan_job(run.root, run.record, job_id=JOB, testcase=TESTCASE, target_id=TARGET,
                         inventory="forged-inventory.json")
    except ValueError as refusal:
        other = refusal
    assert isinstance(other, ValueError) and "is not the W0 inventory run" in str(other), other
    assert JOB not in run.record["jobs"]
    ok(planning(run))                                          # the pinned one

def test_a_job_is_planned_on_an_approved_unchanged_testcase_against_one_of_its_targets(tmp_path):
    run = verified(tmp_path)
    assert f"testcase {TESTCASE_ID} is not one the G4" in str(planning(run))            # before G4
    ok(g4(run))
    assert "target tgt-other is not one of testcase" in str(planning(run, target="tgt-other"))
    path = run.root / TESTCASE
    original = path.read_text(encoding="utf-8")
    path.write_text(json.dumps({**json.loads(original), "artifact_sha256": "sha256:" + "0" * 64}), encoding="utf-8")
    assert "changed since" in str(planning(run))                    # not the testcase G4 approved
    path.write_text(original, encoding="utf-8")
    ok(planning(run))
    assert f"job {JOB} is planned already" in str(planning(run))
    assert run.record["jobs"][JOB]["status"] == "AWAITING_G5"


def test_a_job_takes_the_class_b3_computes(tmp_path):
    run = verified(tmp_path)
    ok(g4(run))
    try:
        from vibecheck.runs.jobs import plan_job
        without = plan_job(run.root, run.record, job_id=JOB, testcase=TESTCASE, target_id=TARGET)  # no proven reads
    except ValueError as refusal:
        without = refusal
    assert isinstance(without, ValueError) and "B3 refuses testcase TC-027-01" in str(without)
    assert JOB not in run.record["jobs"]

    run = verified(tmp_path / "claimed")
    claimed = json.loads((ROOT / TESTCASE).read_text(encoding="utf-8"))
    claimed["safety_class_computed"] = "S1"                                    # B3 computes S2 for it
    (run.root / TESTCASE).write_text(json.dumps(claimed), encoding="utf-8")
    ok(g4(run))
    result = planning(run)
    assert isinstance(result, ValueError) and "claims S1, B3 computes S2" in str(result)


def test_an_s0_job_is_pending_and_no_g5_decides_it(tmp_path):
    run = verified(tmp_path)
    ok(g4(run, items=(S0_CASE,)))
    job = ok(planning(run, "job-s0", testcase=S0_CASE))
    assert (job["safety_class"], job["status"]) == ("S0", "PENDING")
    before = written(run)
    refused(g5(run, job_id="job-s0"), "job 'job-s0' is not an S2 job", "(E-G5-JOB)")
    assert written(run) == before


# ------------------------------------------------------------------ a G5 decides a planned S2 job, once

def test_a_g5_without_its_job_is_refused_and_writes_nothing(tmp_path):
    run = verified(tmp_path)
    ok(g4(run))
    before = written(run)
    refused(g5(run), f"job '{JOB}' is not an S2 job of run", "(E-G5-JOB)")
    assert written(run) == before
    try:
        opened = open_gate(run.writer, run.record, gate="G5", gate_record_id="GR-G5-chain", at=t(MON, "21:30:00"),
                           job_id=JOB)
    except ValueError as refusal:
        opened = refusal
    refused(opened, "(E-G5-JOB)")
    assert written(run) == before


def test_a_job_is_decided_by_one_g5(tmp_path):
    run = verified(tmp_path)
    ok(g4(run))
    ok(planning(run))
    ok(g5(run, outcome="REJECTED"))
    before = written(run)
    refused(g5(run, gate_record_id="GR-G5-again", at=t(MON, "22:20:00")), "was decided by the G5 GR-G5-chain")
    assert written(run) == before


def test_the_g5_record_approves_the_job_and_its_testcase_as_g4_approved_it(tmp_path):
    run = verified(tmp_path)
    ok(g4(run))
    ok(planning(run))
    gate_record = ok(g5(run))
    sha = run.record["artifact_hashes"][TESTCASE_ID]
    assert [(x["item_id"], x["item_sha256"], x["decision"]) for x in gate_record["decisions"]] == [(TESTCASE_ID, sha, "accept")]
    assert gate_record["artifact"] == {"kind": "s2_job", "sha256": content_hash({"job_id": JOB, "testcase_sha256": sha})}


# ------------------------------------------------------------------ the step-by-step commands

def test_run_plan_job_and_gate_approve_with_items(tmp_path, capsys):
    run = verified(tmp_path)
    pin_inventory(run)
    run_path = tmp_path / "run.json"
    write_run(run_path, run.record)
    state = run.root.with_name(run.root.name + ".z3-state.json")
    approve = ["gate", "approve", "--gate", "G4", "--root", str(run.root), "--run", str(run_path), "--audit-log",
               str(run.log), "--z3-key", str(Z3_KEY), "--anchor-state", str(state), "--gate-record-id", "GR-G4-cli",
               "--approver", f"erin:security_reviewer:{KEYS / 'erin.TEST_ONLY.pem'}", "--out", str(tmp_path / "g4.json"),
               "--at", G4_AT, "--allow-test-keys"]
    with pytest.raises(SystemExit) as no_items:
        cli.main(approve)
    assert no_items.value.code == 2 and "--item is required" in capsys.readouterr().err
    assert cli.main([*approve, "--item", TESTCASE]) == 0
    plan_ = ["run", "plan-job", "--root", str(run.root), "--run", str(run_path), "--job-id", JOB, "--testcase", TESTCASE,
             "--target", TARGET]
    capsys.readouterr()
    assert cli.main(plan_) == 3 and "B3 refuses testcase" in capsys.readouterr().err          # no proven reads
    assert cli.main([*plan_, "--inventory", INVENTORY]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "AWAITING_G5"
    assert json.loads(run_path.read_text(encoding="utf-8"))["jobs"][JOB]["testcase_id"] == TESTCASE_ID
    assert cli.main([*plan_, "--inventory", INVENTORY]) == 3 and "planned already" in capsys.readouterr().err
