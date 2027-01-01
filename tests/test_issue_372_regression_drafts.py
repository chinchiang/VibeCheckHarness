# SPDX-License-Identifier: Apache-2.0
"""#372, the second part: the report of a run writes the drafts of its regression runs.

Before: a run that proved a defect ended with no draft, so no regression run could be started from it (E-RUN-FOLLOWUP
asks for a draft of the parent run). A fixed rule writes them now, and no Commander: a CMD-5 plan with one draft for
each cluster a test proved, pinned with an anchor of its own before the report."""
import copy
import json

from test_gate_timing_check import MON, t
from test_issue_310_job_proxy import pytestmark  # noqa: F401 -- the mark skips this file without a proxy
from test_issue_314_http_executor import CASE
from test_issue_360_b5_adjudicate import codes, plan, rewritten
from test_issue_362_b6_report import THE_END, THE_PLAN, manifest_of, report, reported, state

from vibecheck.keys.canonical import content_hash
from vibecheck.models import validate_record
from vibecheck.runs import b6

PLAN_ID = "plan-run-2026-12-17-g0b-cmd5"


def plan_file(run):
    return b6.plan_path(run.examples, run.record["run_id"])


def plan_of(run):
    return json.loads(plan_file(run).read_text(encoding="utf-8"))


def stored(run):
    return [e for e in run.writer.events() if e["event_type"] == "artifact_stored" and e["node"] == "CMD-5"]


# ------------------------------------------------------------------ the run that proved a defect

def test_a_defect_a_test_proved_has_a_regression_draft(tmp_path, monkeypatch, capfd):
    run, log = reported(tmp_path, monkeypatch, capfd)
    assert run.record["plan_ids"] == [] and run.record["followup_drafts"] == [] and not plan_file(run).exists()
    assert report(run, log) == 0, capfd.readouterr().err
    assert json.loads(capfd.readouterr().out)["followup_drafts"] == ["FD-001"]
    plan = plan_of(run)
    (cluster,) = run.record["cluster_ids"]
    assert plan_file(run).name == f"commander-plan.{run.record['run_id']}-cmd5.example.json"
    assert (plan["plan_id"], plan["decision_node"], plan["round"], plan["budget_tokens"]) == (PLAN_ID, "CMD-5", 1, 0)
    assert (plan["slices"], plan["extra_dispatch"], plan["taxonomies"]) == ([], [], [])
    (draft,) = plan["followup_drafts"]
    assert {k: draft[k] for k in ("draft_id", "run_kind", "cluster_ids", "testcase_ids")} == {
        "draft_id": "FD-001", "run_kind": "regression", "cluster_ids": [cluster], "testcase_ids": [CASE["testcase_id"]]}
    assert cluster in draft["reason"] and CASE["testcase_id"] in draft["reason"]
    assert plan["testcase_ids"] == [CASE["testcase_id"]] and plan["target_ids"] == ["tgt-staging-app"]
    # the record names the plan and the draft; the log pins the plan; the manifest pins the draft by the plan
    assert (run.record["plan_ids"], run.record["followup_drafts"]) == ([PLAN_ID], ["FD-001"])
    (pin,) = stored(run)
    assert pin["payload"] == {"artifact": "commander-plan", "plan_id": PLAN_ID, "sha256": content_hash(plan)}
    assert [(a["ref"], a["sha256"]) for a in manifest_of(run)["artifacts"] if a["kind"] == "followup_draft"] == [("FD-001", content_hash(plan))]
    assert "regression drafts only" in b6.LIMITATIONS and "It has no feedback drafts" not in b6.LIMITATIONS
    assert codes(run) == []


def test_a_run_that_proved_nothing_has_no_plan(tmp_path, monkeypatch, capfd):
    run, log = reported(tmp_path, monkeypatch, capfd, "fixed")
    before = len(run.writer.events())
    assert report(run, log) == 0, capfd.readouterr().err
    assert json.loads(capfd.readouterr().out)["followup_drafts"] == []
    assert not plan_file(run).exists() and stored(run) == []
    assert (run.record["plan_ids"], run.record["followup_drafts"]) == ([], [])
    assert [e["event_type"] for e in run.writer.events()[before:]] == THE_END
    assert [a for a in manifest_of(run)["artifacts"] if a["kind"] == "followup_draft"] == []
    assert codes(run) == []


# ------------------------------------------------------------------ the rule

def result(rid, testcase, *targets):
    return {"result_id": rid, "testcase_id": testcase, "target_ids": list(targets)}


def head(status, *evidence):
    return {"status": status, "test_evidence": {"results": [{"result_ref": content_hash(r), "class": cls} for r, cls in evidence]}}


def test_one_draft_for_each_cluster_a_test_proved_in_the_order_of_the_clusters():
    r1, r2, r3, r4, r5 = (result("R-1", "TC-020-01", "tgt-b"), result("R-2", "TC-010-02", "tgt-a"), result("R-3", "TC-010-01", "tgt-a"),
                          result("R-4", "TC-030-01", "tgt-c"), result("R-5", "TC-040-01", "tgt-d"))
    heads = {
        "K-020": head("CONFIRMED_EXECUTABLE", (r1, "E_proof")),
        "K-010": head("CONFIRMED_EXECUTABLE", (r2, "E_proof"), (r3, "E_proof"), (r4, "E_pass")),
        "K-030": head("CONFIRMED_CORROBORATED", (r4, "E_proof")),          # confirmed by other means: its draft is not this rule's
        "K-040": head("DISPUTED", (r5, "E_proof")),                        # a proof people have to look at first
        "K-050": head("CONFIRMED_EXECUTABLE"),                             # nothing to run again
    }
    plan = b6.regression_plan("run-x", heads, [r1, r2, r3, r4, r5])
    validate_record("commander-plan", plan)
    assert [(d["draft_id"], d["cluster_ids"], d["testcase_ids"]) for d in plan["followup_drafts"]] == [
        ("FD-001", ["K-010"], ["TC-010-01", "TC-010-02"]), ("FD-002", ["K-020"], ["TC-020-01"])]
    assert {d["run_kind"] for d in plan["followup_drafts"]} == {"regression"}
    assert (plan["plan_id"], plan["testcase_ids"], plan["target_ids"]) == (
        "plan-run-x-cmd5", ["TC-010-01", "TC-010-02", "TC-020-01"], ["tgt-a", "tgt-b"])
    assert b6.regression_plan("run-x", {k: v for k, v in heads.items() if k in ("K-030", "K-040", "K-050")}, [r4, r5]) is None
    # a result that is not of the run proves nothing here
    assert b6.regression_plan("run-x", {"K-020": heads["K-020"]}, []) is None


# ------------------------------------------------------------------ the plan is the one the log pins

def test_a_plan_changed_after_the_report_is_not_the_one_the_log_pins(tmp_path, monkeypatch, capfd):
    run, log = reported(tmp_path, monkeypatch, capfd)
    assert report(run, log) == 0, capfd.readouterr().err
    rewritten(run, f"docs/schemas/examples/{plan_file(run).name}", lambda p: p["followup_drafts"][0].update(testcase_ids=[]))
    assert {code for code, _ in codes(run)} == {"E-AUDIT-ARTIFACT", "E-DERIVED"}     # the log and the manifest pin it
    capfd.readouterr()
    before = state(run)
    assert report(run, log, at=t(MON, "22:10:00")) == 3
    assert "is not the plan it pins" in capfd.readouterr().err and state(run) == before


def test_a_plan_z3_does_not_countersign_is_not_kept(tmp_path, monkeypatch, capfd):
    from vibecheck.audit import AuditWriter, Z3Unavailable

    run, log = reported(tmp_path, monkeypatch, capfd)
    before, record = state(run), copy.deepcopy(run.record)

    def down(self, events, **kw):
        assert [e.event_type for e in events] == THE_PLAN[:1] and (kw["node"], kw["reason"]) == ("CMD-5", "cmd5_plan")
        assert kw["verified_tail"] == self.tail_hash()
        raise Z3Unavailable("Z3 is not there")
    with monkeypatch.context() as m:
        m.setattr(AuditWriter, "anchor_after", down)
        assert report(run, log) == 9
    assert "Z3 is not there" in capfd.readouterr().err
    assert state(run) == before and run.record == record and not plan_file(run).exists() and codes(run) == []
    assert report(run, log) == 0 and run.record["status"] == "COMPLETED" and codes(run) == []


def test_a_plan_the_log_has_is_kept_and_the_report_goes_on_from_it(tmp_path, monkeypatch, capfd):
    """The plan and its anchor are written and the step stops (the disk, a signal) before the record is saved."""
    from vibecheck.audit import AuditWriter

    run, log = reported(tmp_path, monkeypatch, capfd)
    write = AuditWriter.anchor_after

    def cut(self, events, **kw):
        write(self, events, **kw)
        raise OSError("the disk is gone")
    with monkeypatch.context() as m:
        m.setattr(AuditWriter, "anchor_after", cut)
        assert report(run, log) == 9
    assert "the disk is gone" in capfd.readouterr().err
    lines = run.writer.events()
    assert [e["event_type"] for e in lines[-2:]] == THE_PLAN and plan_file(run).is_file()
    assert (run.record["status"], run.record["plan_ids"], run.record["followup_drafts"]) == ("RUNNING", [], [])
    kept = plan_of(run)
    # the proofs give another plan now: the one in the log is not written over
    with monkeypatch.context() as m:
        m.setattr(b6, "regression_plan", lambda *a: {**kept, "rationale": "another"})
        assert report(run, log, at=t(MON, "22:10:00")) == 3
    assert "the proofs of the run now give another" in capfd.readouterr().err and plan_of(run) == kept
    assert report(run, log, at=t(MON, "22:10:00")) == 0, capfd.readouterr().err
    assert [e["event_type"] for e in run.writer.events()[len(lines):]] == THE_END and len(stored(run)) == 1
    assert (run.record["status"], run.record["plan_ids"], run.record["followup_drafts"]) == ("COMPLETED", [PLAN_ID], ["FD-001"])
    assert {a["seq"] for a in run.record["audit_anchors"]} >= {lines[-1]["seq"], run.writer.events()[-1]["seq"]}
    assert codes(run) == []


def test_a_record_that_lost_the_report_gets_its_drafts_back(tmp_path, monkeypatch, capfd):
    run, log = reported(tmp_path, monkeypatch, capfd)
    earlier = copy.deepcopy(run.record)
    assert report(run, log) == 0
    after, events = copy.deepcopy(run.record), len(run.writer.events())
    run.record.clear()
    run.record.update(earlier)
    capfd.readouterr()
    assert report(run, log, at=t(MON, "22:10:00")) == 0
    assert json.loads(capfd.readouterr().out)["followup_drafts"] == ["FD-001"]
    assert run.record == after and len(run.writer.events()) == events
    # and a second time names them, and writes nothing
    assert report(run, log, at=t(MON, "22:20:00")) == 0
    assert json.loads(capfd.readouterr().out)["followup_drafts"] == ["FD-001"] and run.record == after


def test_a_plan_that_is_pinned_is_named_by_the_record_though_the_run_did_not_end(tmp_path, monkeypatch, capfd):
    """Z3 signs the plan and not the end of the run: the log pins a plan, so the record names it (E-AUDIT-ARTIFACT)."""
    from vibecheck.audit import AuditWriter, Z3Unavailable

    run, log = reported(tmp_path, monkeypatch, capfd)
    write = AuditWriter.anchor_after

    def down(self, events, **kw):
        if kw["reason"] == "cmd5_plan":
            return write(self, events, **kw)
        raise Z3Unavailable("Z3 is not there")
    with monkeypatch.context() as m:
        m.setattr(AuditWriter, "anchor_after", down)
        assert report(run, log) == 9
    assert (run.record["status"], run.record["plan_ids"], run.record["followup_drafts"]) == ("RUNNING", [PLAN_ID], ["FD-001"])
    assert run.record["audit_anchors"][-1]["seq"] == run.writer.events()[-1]["seq"] and codes(run) == []


def test_no_job_is_planned_once_the_drafts_are_written(tmp_path, monkeypatch, capfd):
    """Review of PR 374: the plan was pinned and the run did not end; a job after it could prove more, and then every
    report was refused ("the proofs of the run now give another"): the run could never end."""
    from vibecheck.audit import AuditWriter, Z3Unavailable

    run, log = reported(tmp_path, monkeypatch, capfd)
    write = AuditWriter.anchor_after

    def down(self, events, **kw):
        if kw["reason"] == "cmd5_plan":
            return write(self, events, **kw)
        raise Z3Unavailable("Z3 is not there")
    with monkeypatch.context() as m:
        m.setattr(AuditWriter, "anchor_after", down)
        assert report(run, log) == 9
    capfd.readouterr()
    jobs = copy.deepcopy(run.record["jobs"])
    assert plan(run, "job-http-002") == 3
    assert "has its regression drafts ['FD-001']" in capfd.readouterr().err and run.record["jobs"] == jobs
    assert report(run, log) == 0 and run.record["status"] == "COMPLETED" and codes(run) == []
