# SPDX-License-Identifier: Apache-2.0
"""#362: B6 in a run. `run report` writes the report of a black-box run and ends the run, and the validator has nothing
to say of the completed run of #357.

Before: nothing ended a black-box run. With its jobs over and its verdicts written it stayed RUNNING, with no report
manifest, no `report_published` and no `run_end` anchor (MVP1-X3: the control pass rate of the report)."""

import copy
import json

import pytest
from s2chain import EXAMPLES, INVENTORY, THREAT_S0
from test_gate_timing_check import MON, t
from test_issue_310_job_proxy import pytestmark  # noqa: F401 -- the mark skips this file without a proxy
from test_issue_314_http_executor import CASE, CASE_PATH, JOB_ID
from test_issue_357_whole_run import typed
from test_issue_360_b5_adjudicate import RESULT, adjudicate, codes, plan, ran, rewritten

from vibecheck.keys.canonical import content_hash, sha256_ref
from vibecheck.runs import b6
from vibecheck.runs.gaps import expected_gaps, terminal_status, with_expected

B6_AT = t(MON, "21:55:00")
REPORT_ID = "RPT-2026-12-21-001"
SECOND_JOB = "job-http-002"
THE_END = ["report_published", "run_status_changed", "audit_anchor"]
THE_PLAN = ["artifact_stored", "audit_anchor"]          # #372: what a run with a proof writes before its end


def docs_of(run):
    """The cluster and the verdict files `run adjudicate` wrote, as paths under the root."""
    return ([EXAMPLES + f"cluster.{cid.lower()}.example.json" for cid in run.record["cluster_ids"]],
            [EXAMPLES + f"verdict.{vid.lower()}.example.json" for vid in run.record["verdicts"]])


def report(run, log, *, results=(RESULT,), testcases=(CASE_PATH,), threats=(THREAT_S0,), clusters=None, verdicts=None,
           inventory=INVENTORY, at=B6_AT, report_id=REPORT_ID):
    """`vibecheck run report` as a person types it: its exit code."""
    found = docs_of(run)
    argv = ["--root", str(run.root), *log, "--out-dir", str(run.examples), "--report-dir", str(run.root / "reports"),
            "--report-id", report_id, "--allow-test-keys"]
    for flag, paths in (("--result", results), ("--testcase", testcases), ("--threat", threats),
                        ("--cluster", found[0] if clusters is None else clusters), ("--verdict", found[1] if verdicts is None else verdicts)):
        for path in paths:
            argv += [flag, path]
    return typed(run, "report", *argv, *(["--inventory", inventory] if inventory else []), at=at)


def manifest_of(run):
    return json.loads((run.examples / f"report-manifest.{run.record['run_id']}.example.json").read_text(encoding="utf-8"))


def reports(run):
    return run.root / "reports"


def reported(tmp_path, monkeypatch, capfd, mode="vulnerable"):
    """The run of #357 with its job over and its verdict written."""
    run, log = ran(tmp_path, monkeypatch, capfd, mode)
    assert adjudicate(run, log) == 0, capfd.readouterr().err
    capfd.readouterr()
    return run, log


def state(run):
    """What a refused step must leave as it was."""
    files = sorted(p.name for p in run.examples.iterdir() if p.name.startswith("report-manifest.run-2026-12-17"))
    made = sorted(p.name for p in reports(run).iterdir()) if reports(run).is_dir() else []
    return (len(run.writer.events()), run.record["status"], run.record["report_manifest_ref"], copy.deepcopy(run.record["gaps"]),
            run.record["current_node"], len(run.record["audit_anchors"]), files, made)


def refused(run, log, capfd, why, **given):
    before = state(run)
    try:
        code = report(run, log, **given)
    except Exception as exc:        # a crash is not a refusal, and not what a mutation of these tests is noticed by
        pytest.fail(f"{type(exc).__name__}: {exc}")
    assert code == 3
    assert why in capfd.readouterr().err and state(run) == before


# ------------------------------------------------------------------ the run of #357, to its end

@pytest.mark.parametrize("mode, status", [("vulnerable", "CONFIRMED_EXECUTABLE"), ("fixed", None)])
def test_a_black_box_run_ends_with_its_report(tmp_path, monkeypatch, capfd, mode, status):
    """MVP1-X3, the half of the report: the run is COMPLETED, its report has the control pass rate, and the reference
    implementation has nothing to say of the bundle."""
    run, log = reported(tmp_path, monkeypatch, capfd, mode)
    assert run.record["status"] == "RUNNING" and run.record["report_manifest_ref"] is None
    assert report(run, log) == 0, capfd.readouterr().err
    out = json.loads(capfd.readouterr().out)
    manifest = manifest_of(run)
    assert out == {"report_id": REPORT_ID, "status": "COMPLETED", "manifest": str(b6.manifest_path(run.examples, run.record["run_id"])),
                   "gaps_added": [], "already": False, "followup_drafts": ["FD-001"] if status else []}
    assert (run.record["status"], run.record["current_node"], run.record["gaps"]) == ("COMPLETED", None, [])
    assert run.record["report_manifest_ref"] == content_hash(manifest)
    assert manifest["metrics"]["control_pass_rate"] == 1.0 and manifest["metrics"]["results_total"] == 1
    assert sum(manifest["verdict_counts"].values()) == 1
    if status:
        assert manifest["verdict_counts"][status] == 1
    assert codes(run) == []


def test_the_end_of_the_run_is_three_lines_written_together(tmp_path, monkeypatch, capfd):
    run, log = reported(tmp_path, monkeypatch, capfd)
    before = run.writer.events()
    assert report(run, log) == 0
    events = run.writer.events()
    # the run has a proof: the plan of its regression drafts is pinned first, with an anchor of its own (#372)
    *plan, published, changed, anchor = events[len(before):]
    manifest = manifest_of(run)
    assert [e["event_type"] for e in events[len(before):]] == [*THE_PLAN, *THE_END]
    assert [(e["node"], e["payload"].get("reason")) for e in plan] == [("CMD-5", None), ("CMD-5", "cmd5_plan")]
    assert (published["node"], published["payload"]) == ("B6", {"report_id": REPORT_ID, "report_manifest_sha256": content_hash(manifest)})
    assert (changed["node"], changed["payload"]) == ("END", {"from": "RUNNING", "to": "COMPLETED"})
    assert anchor["payload"]["reason"] == "run_end"
    # the manifest names the log as it was before its own report_published
    pinned = next(a for a in manifest["artifacts"] if a["kind"] == "audit_log")
    assert pinned["sha256"] == published["prev_hash"] and run.record["audit_anchors"][-1]["seq"] == anchor["seq"]


def test_the_manifest_pins_every_part_of_the_report(tmp_path, monkeypatch, capfd):
    run, log = reported(tmp_path, monkeypatch, capfd)
    assert report(run, log) == 0
    manifest = manifest_of(run)
    by_kind = {}
    for a in manifest["artifacts"]:
        by_kind.setdefault(a["kind"], []).append(a)
    for kind, name in (("blackbox_report", "blackbox.json"), ("sarif", "blackbox.sarif")):
        (entry,) = by_kind[kind]
        assert entry == {"kind": kind, "ref": f"reports/{name}", "sha256": sha256_ref((reports(run) / name).read_bytes())}
    assert manifest["limitations_ref"] == "reports/limitations.md" and "no narrative" in (reports(run) / "limitations.md").read_text()
    result = json.loads((run.root / RESULT).read_text(encoding="utf-8"))
    assert by_kind.get("testresult") == [{"kind": "testresult", "ref": result["result_id"], "sha256": content_hash(result)}]
    (vid,) = run.record["verdicts"]
    assert [a["ref"] for a in by_kind["verdict"]] == [vid]
    assert sorted(a["ref"] for a in by_kind["gate_record"]) == sorted(g["gate_record_id"] for g in run.record["gate_records"])
    assert [a["ref"] for a in by_kind["threat_model"]] == ["GR-G3-threat"] and [a["ref"] for a in by_kind["test_plan"]] == ["GR-G4-roe"]


def test_the_json_report_follows_the_threat_to_its_verdict(tmp_path, monkeypatch, capfd):
    """docs/02 B6: threat -> requirement -> testcase -> result -> verdict, with no link that leads nowhere."""
    run, log = reported(tmp_path, monkeypatch, capfd)
    assert report(run, log) == 0
    doc = json.loads((reports(run) / "blackbox.json").read_text(encoding="utf-8"))
    result = json.loads((run.root / RESULT).read_text(encoding="utf-8"))
    rows = doc["traceability"]
    assert rows and {(r["threat_id"], r["testcase_id"]) for r in rows} == {("T-033", CASE["testcase_id"])}
    assert [r["requirement_id"] for r in rows] == CASE["requirement_ids"]
    for row in rows:
        assert row["result_ids"] == [result["result_id"]] and row["outcome"] == "FAIL" and row["controls_passed"] == "2/2"
        assert (row["verdict_status"], row["evidence_class"], row["g4_decision"]) == ("CONFIRMED_EXECUTABLE", "E_proof", "accept")
        assert row["gap_kind"] is None and row["build_verified"] is True
    assert doc["metrics"] == manifest_of(run)["metrics"] and doc["untested"] == [] and doc["report_id"] == REPORT_ID
    sarif = json.loads((reports(run) / "blackbox.sarif").read_text(encoding="utf-8"))
    (found,) = sarif["runs"][0]["results"]
    assert (found["kind"], found["properties"]["vc_status"]) == ("fail", "CONFIRMED_EXECUTABLE")


def test_the_validator_recomputes_the_figures_of_this_report(tmp_path, monkeypatch, capfd):
    """That the validator is silent means something: a figure that is not the run's is E-REPORT-METRICS."""
    run, log = reported(tmp_path, monkeypatch, capfd)
    assert report(run, log) == 0
    rewritten(run, EXAMPLES + f"report-manifest.{run.record['run_id']}.example.json", lambda m: m["metrics"].update(control_pass_rate=0.5))
    assert "E-REPORT-METRICS" in {code for code, _ in codes(run)}


# ------------------------------------------------------------------ the untested list

def skipped(run, reason="ownership_failed"):
    assert plan(run, SECOND_JOB) == 0
    run.record["jobs"][SECOND_JOB].update(status="SKIPPED", skip_reason=reason)


def test_a_job_that_did_not_run_ends_the_run_with_gaps(tmp_path, monkeypatch, capfd):
    """Nobody fills the untested list in: the step that ends the run derives it, as the validator does (E-RUN-GAPS)."""
    run, log = ran(tmp_path, monkeypatch, capfd)
    skipped(run)
    assert adjudicate(run, log) == 0 and run.record["gaps"] == []
    capfd.readouterr()
    assert report(run, log) == 0, capfd.readouterr().err
    gap = {"kind": "ownership_failed", "ref": CASE["testcase_id"], "reason": f"job {SECOND_JOB} SKIPPED (ownership_failed)"}
    assert json.loads(capfd.readouterr().out)["gaps_added"] == [gap]
    assert (run.record["status"], run.record["gaps"], manifest_of(run)["gaps"]) == ("COMPLETED_WITH_GAPS", [gap], [gap])
    assert run.writer.events()[-2]["payload"] == {"from": "RUNNING", "to": "COMPLETED_WITH_GAPS"}
    assert codes(run) == []


def test_a_gap_the_run_has_already_is_kept_as_it_is(tmp_path, monkeypatch, capfd):
    run, log = ran(tmp_path, monkeypatch, capfd)
    skipped(run)
    mine = {"kind": "ownership_failed", "ref": CASE["testcase_id"], "reason": "written when the job was skipped"}
    run.record["gaps"].append(mine)
    assert adjudicate(run, log) == 0 and report(run, log) == 0
    assert run.record["gaps"] == [mine] and codes(run) == []


RECORD = {"run_id": "run-1", "testcase_ids": ["TC-1", "TC-2", "TC-3"], "jobs": {}, "ownership_results": [], "w4_manual_requirements": []}
CASES = {"TC-1": {"tool_binding": {"kind": "GENERATED_SCRIPT"}}, "TC-2": {"tool_binding": {"kind": "MANUAL"}},
         "TC-3": {"tool_binding": {"kind": "GENERATED_SCRIPT"}}}


def gaps_of(record=None, results=(), gates=(), events=(), cases=CASES):
    return expected_gaps({**RECORD, **(record or {})}, testcases=cases, results=list(results), gate_records=list(gates), events=list(events))


def g4(*decisions, outcome="APPROVED"):
    return {"gate": "G4", "gate_record_id": "GR-G4", "outcome": outcome, "decisions": [{"item_id": i, "decision": d} for i, d in decisions]}


def test_what_the_records_of_a_run_put_on_its_untested_list():
    """tools/vchlib/checks_roe.py::expected_gaps, rule by rule."""
    assert gaps_of() == {("manual", "TC-2"): "MANUAL testcase"}
    assert ("manual", "INV-9") in gaps_of({"w4_manual_requirements": [{"requirement_id": "INV-9", "reason": "x"}]})
    # G4: the last decision counts; a testcase no decision covers was never approved; an expired record decides nothing
    decided = gaps_of(gates=[g4(("TC-1", "reject"), ("TC-3", "accept")), g4(("TC-1", "accept"), ("TC-3", "needs_info"))])
    assert {k for k in decided if k[0] == "g4_rejected"} == {("g4_rejected", "TC-3")} and decided[("g4_rejected", "TC-3")] == "needs_info at G4"
    assert gaps_of(gates=[g4(("TC-1", "accept"))])[("g4_rejected", "TC-3")] == "no G4 decision covers the testcase"
    assert ("g4_rejected", "TC-2") not in gaps_of(gates=[g4(("TC-1", "accept"))])          # a MANUAL testcase has no job to approve
    assert gaps_of(gates=[g4(("TC-1", "reject"), outcome="EXPIRED")]) == gaps_of()
    # jobs: a skipped one by its reason, one the run stopped as `stopped`; one that ran is no gap
    jobs = {"j1": {"status": "SKIPPED", "skip_reason": "g5_expired", "testcase_id": "TC-1"},
            "j2": {"status": "SKIPPED", "skip_reason": "outside_window", "testcase_id": "TC-1"},
            "j3": {"status": "INTERRUPTED", "testcase_id": "TC-3"}, "j4": {"status": "STOPPED", "testcase_id": "TC-1"},
            "j5": {"status": "EXECUTED", "testcase_id": "TC-3"}}
    assert {k for k in gaps_of({"jobs": jobs}) if k[0] != "manual"} == {("g5_skipped", "TC-1"), ("outside_window", "TC-1"),
                                                                       ("stopped", "TC-3"), ("stopped", "TC-1")}
    owned = gaps_of({"ownership_results": [{"target_id": "tgt-a", "ok": False}, {"target_id": "tgt-b", "ok": True}]})
    assert ("ownership_failed", "tgt-a") in owned and ("ownership_failed", "tgt-b") not in owned
    for outcome, gap in (("ERROR", True), ("SKIPPED", True), ("STOPPED", True), ("INVALID", True), ("PASS", False), ("FAIL", False)):
        got = gaps_of(results=[{"result_id": "R-1", "testcase_id": "TC-1", "outcome": outcome}])
        assert (("error", "TC-1") in got) is gap, outcome
    stop = {"gate": "GB", "gate_record_id": "GR-GB-1", "gb": {"choice": "stop_phase"}}
    assert ("gb_stopped", "GR-GB-1") in gaps_of(gates=[stop]) and ("gb_stopped", "GR-GB-1") not in gaps_of(gates=[{**stop, "gb": {"choice": "extend"}}])
    assert ("expired", "run-1") in gaps_of(events=[{"event_type": "resume_expired"}]) and ("expired", "run-1") not in gaps_of(events=[{"event_type": "run_resume"}])


def test_only_manual_entries_leave_a_run_completed():
    """docs/02 section 1.4 (E-RUN-STATUS)."""
    manual, other = {"kind": "manual", "ref": "TC-2", "reason": "x"}, {"kind": "stopped", "ref": "TC-1", "reason": "y"}
    assert [terminal_status(g) for g in ([], [manual], [other], [manual, other])] == ["COMPLETED", "COMPLETED", "COMPLETED_WITH_GAPS", "COMPLETED_WITH_GAPS"]
    assert with_expected([other], {("stopped", "TC-1"): "again", ("manual", "TC-2"): "MANUAL testcase"}) == [other, {"kind": "manual", "ref": "TC-2", "reason": "MANUAL testcase"}]


def test_the_untested_list_of_the_main_example_is_the_one_the_validator_derives(base_bundle):
    """The two derivations, on a run that has W4 requirements, gate records of every kind and five results."""
    from vchlib.checks_roe import expected_gaps as reference
    from vchlib.context import Ctx

    c = Ctx(base_bundle)
    rid = "run-2026-09-23-001"
    record = c.runs[rid]
    cases = {d.data["testcase_id"]: d.data for d in c.docs("testcase")}
    mine = expected_gaps(record, testcases=cases, results=[d.data for d in c.docs("testresult") if d.data["run_id"] == rid],
                         gate_records=[g.data for g in c.ix.gate_records(rid)], events=c.ix.audit_for(rid).data)
    assert mine == reference(c, rid, record) and mine


# ------------------------------------------------------------------ the figures

def test_the_figures_of_a_report():
    """tools/vchlib/checks.py::report_metrics for a run with no W4 tests and no slices."""
    cell = {"role": "user", "resource": "invoice", "action": "read"}
    cases = [{"testcase_id": "TC-1", "access_cells": [cell], "request_allowlist": [{"method": "GET", "path": "/api/invoices/{id}"}]},
             {"testcase_id": "TC-2", "access_cells": [{**cell, "action": "update"}, {**cell, "resource": "nothing"}],
              "request_allowlist": [{"method": "PUT", "path": "/api/invoices/{invoice_id}"}]}]
    invariants = {"access_matrix": [{"role": "user", "resource": "invoice", "actions": ["read", "update", "delete"]},
                                    {"role": "admin", "resource": "invoice", "actions": ["read"]}]}
    inventory = {"endpoints": [{"method": "GET", "path": "/api/invoices/{invoice_id}"}, {"method": "PUT", "path": "/api/invoices/{id}"},
                               {"method": "GET", "path": "/api/health"}]}
    results = [{"outcome": "FAIL", "controls": [{"outcome": "PASS"}, {"outcome": "FAIL"}]}, {"outcome": "INVALID", "controls": [{"outcome": "ERROR"}]}]
    got = b6.report_metrics(results=results, testcases=cases, executed=["TC-1"], invariants=invariants, inventory=inventory)
    assert got == {"results_total": 2, "results_invalid": 1, "control_pass_rate": 0.3333, "planned_access_matrix_coverage": 0.5,
                   "executed_access_matrix_coverage": 0.25, "endpoint_slice_coverage": 0.0, "planned_endpoint_test_coverage": 0.6667,
                   "executed_endpoint_test_coverage": 0.3333}
    empty = b6.report_metrics(results=[], testcases=[], executed=[], invariants=None, inventory=None)
    assert empty == {"results_total": 0, "results_invalid": 0, **{k: None for k in got if k not in ("results_total", "results_invalid")}}


SHA = "sha256:" + "ab" * 32


@pytest.mark.parametrize("change, pin, counted", [
    ({}, {}, True), ({"outcome": "PASS"}, {"outcome": "PASS"}, True),
    ({"outcome": "INVALID"}, {"outcome": "INVALID"}, False), ({"outcome": "ERROR"}, {"outcome": "ERROR"}, False),
    ({"controls": []}, {}, False), ({"controls": [{"outcome": "PASS"}, {"outcome": "FAIL"}]}, {}, False),
    ({}, {"outcome": "PASS"}, False), ({}, {"artifact_sha256": "sha256:" + "cd" * 32}, False)])
def test_a_result_that_is_no_evidence_covers_nothing(change, pin, counted):
    """The planned figures stay where they are with every result gone: the executed ones count what ran, with every
    control passed, as its sandbox_job_end says it (tools/vchlib/checks.py::execution_backed)."""
    result = {"outcome": "FAIL", "controls": [{"outcome": "PASS"}], "artifact_sha256": SHA, **change}
    assert b6.is_evidence(result, {"outcome": "FAIL", "artifact_sha256": SHA, **pin}) is counted


def test_a_target_whose_build_nothing_identifies_is_named_in_the_report():
    """docs/02 B6: the results are listed, and the report says that nothing shows the reviewed commit was tested."""
    roe = {"targets": [{"id": "a", "build_identity": {"method": "none"}, "environment": "staging"},
                       {"id": "b", "build_identity": {"method": "endpoint"}, "environment": "staging"},
                       {"id": "c", "build_identity": {"method": "none"}, "environment": "tester_controlled"},
                       {"id": "d", "build_identity": {"method": "none"}, "environment": "staging"}]}
    assert b6.unverified_targets([{"target_ids": ["b", "a"]}, {"target_ids": ["c", "a"]}], roe) == ["a"]
    assert b6.unverified_targets([], roe) == []


def test_the_figures_of_the_run_of_the_example(tmp_path, monkeypatch, capfd):
    """One testcase on one of seven cells and one of seven endpoints, executed: the validator agrees on the same bundle."""
    run, log = reported(tmp_path, monkeypatch, capfd)
    assert report(run, log) == 0
    metrics = manifest_of(run)["metrics"]
    assert metrics["executed_access_matrix_coverage"] == metrics["planned_access_matrix_coverage"] == 0.1429
    assert metrics["executed_endpoint_test_coverage"] == metrics["planned_endpoint_test_coverage"] == 0.1429
    assert metrics["endpoint_slice_coverage"] == 0.0 and metrics["results_invalid"] == 0 and manifest_of(run)["build_unverified_targets"] == []
    assert codes(run) == []


# ------------------------------------------------------------------ refused, and nothing written

def test_a_run_with_a_job_that_is_not_over_does_not_end(tmp_path, monkeypatch, capfd):
    run, log = reported(tmp_path, monkeypatch, capfd)
    run.record["jobs"][SECOND_JOB] = {**run.record["jobs"][JOB_ID], "job_id": SECOND_JOB, "status": "PENDING", "result_ref": None}
    refused(run, log, capfd, f"the jobs ['{SECOND_JOB}'] of run")


def test_results_without_a_verdict_are_not_reported(tmp_path, monkeypatch, capfd):
    run, log = ran(tmp_path, monkeypatch, capfd)
    refused(run, log, capfd, "has results and no verdict: `run adjudicate` comes before the report", clusters=(), verdicts=())


@pytest.mark.parametrize("status", ["WAITING_GATE", "STOPPED", "SUSPENDED", "FAILED", "ABORTED"])
def test_only_a_running_run_ends_with_a_report(tmp_path, monkeypatch, capfd, status):
    run, log = reported(tmp_path, monkeypatch, capfd)
    run.record["status"] = status
    refused(run, log, capfd, f"is {status}: the report ends a run that is RUNNING")


def test_a_run_that_waits_at_a_gate_does_not_end(tmp_path, monkeypatch, capfd):
    run, log = reported(tmp_path, monkeypatch, capfd)
    run.record["gate_records"].append({**run.record["gate_records"][-1], "gate": "G5", "gate_record_id": None})
    refused(run, log, capfd, "waits at a gate")


def test_a_result_that_changed_is_not_reported(tmp_path, monkeypatch, capfd):
    run, log = reported(tmp_path, monkeypatch, capfd)
    rewritten(run, RESULT, lambda r: r.update(request_count=r["request_count"] + 1))
    refused(run, log, capfd, f"the result given for job {JOB_ID} is not the one the job left")


def test_every_result_of_the_run_is_reported(tmp_path, monkeypatch, capfd):
    run, log = reported(tmp_path, monkeypatch, capfd)
    refused(run, log, capfd, "the report lists every result", results=())


def test_a_testcase_that_changed_is_not_reported(tmp_path, monkeypatch, capfd):
    run, log = reported(tmp_path, monkeypatch, capfd)
    rewritten(run, CASE_PATH, lambda tc: tc["access_cells"].clear())
    refused(run, log, capfd, f"testcase {CASE['testcase_id']} is not the one job {JOB_ID} ran")


def test_every_testcase_of_the_run_is_reported(tmp_path, monkeypatch, capfd):
    run, log = reported(tmp_path, monkeypatch, capfd)
    refused(run, log, capfd, "the report covers every one", testcases=())


def test_a_threat_that_changed_is_not_reported(tmp_path, monkeypatch, capfd):
    run, log = reported(tmp_path, monkeypatch, capfd)
    rewritten(run, THREAT_S0, lambda th: th.update(title=th["title"] + "!"))
    refused(run, log, capfd, "threat T-033 is not as the G3 of run")


def test_a_verdict_that_changed_is_not_reported(tmp_path, monkeypatch, capfd):
    """The counts of the report are read from the verdicts: one made REJECTED by hand would empty it."""
    run, log = reported(tmp_path, monkeypatch, capfd)
    (vid,) = run.record["verdicts"]
    rewritten(run, docs_of(run)[1][0], lambda v: v.update(status="REJECTED"))
    refused(run, log, capfd, f"verdict {vid} is not the one its verdict_changed pins")


def test_every_verdict_of_the_run_is_reported(tmp_path, monkeypatch, capfd):
    run, log = reported(tmp_path, monkeypatch, capfd)
    refused(run, log, capfd, "the verdicts given are []", verdicts=())


def test_a_cluster_that_changed_is_not_reported(tmp_path, monkeypatch, capfd):
    run, log = reported(tmp_path, monkeypatch, capfd)
    (cid,) = run.record["cluster_ids"]
    rewritten(run, docs_of(run)[0][0], lambda k: k.update(severity="info"))
    refused(run, log, capfd, f"cluster {cid} is not the one B5 makes of its threat")


def test_a_black_box_cluster_is_made_of_results(tmp_path, monkeypatch, capfd):
    """A cluster nobody tested is a white-box one, with the verdict W3 gave it (#363: test_issue_363_b6_white_box)."""
    run, log = reported(tmp_path, monkeypatch, capfd)
    mine = docs_of(run)[0]
    for origin, why in (("black_box", "cluster K-000000000011 has no result of a job of run"),
                        ("tool_only", "cluster K-000000000011 has 0 verdict version(s) that are not one chain from its W3 version")):
        other = {**json.loads((run.root / mine[0]).read_text(encoding="utf-8")), "cluster_id": "K-000000000011", "origin": origin}
        (run.examples / "cluster.k-000000000011.example.json").write_text(json.dumps(other), encoding="utf-8")
        run.record["cluster_ids"].append(other["cluster_id"])
        refused(run, log, capfd, why, clusters=[*mine, EXAMPLES + "cluster.k-000000000011.example.json"])
        run.record["cluster_ids"].pop()


def test_the_inventory_is_the_one_w0_pinned(tmp_path, monkeypatch, capfd):
    run, log = reported(tmp_path, monkeypatch, capfd)
    refused(run, log, capfd, "give that inventory, and no other", inventory=None)


def test_a_gate_record_the_log_does_not_decide_is_not_listed(tmp_path, monkeypatch, capfd):
    run, log = reported(tmp_path, monkeypatch, capfd)
    run.record["gate_records"].append({**run.record["gate_records"][-1], "gate_record_id": "GR-G5-nobody"})
    refused(run, log, capfd, "the log decides")


def test_an_accepted_testcase_without_a_job_does_not_end_the_run(tmp_path, monkeypatch, capfd):
    run, log = reported(tmp_path, monkeypatch, capfd)
    monkeypatch.setattr(b6, "expected_gaps", lambda *a, **k: pytest.fail("the list is not derived for a run that is refused"))
    run.record["jobs"] = {}
    refused(run, log, capfd, "the report lists every result")
    run.record.update(cluster_ids=[], verdicts=[])
    refused(run, log, capfd, "was accepted at G4 and has no job", results=(), clusters=(), verdicts=())


def test_every_accept_at_g4_asks_for_a_job_not_the_last_decision_alone():
    """tools/vchlib/checks_audit.py (E-JOB-AUDIT): a testcase G4 accepted and then rejected, before a job was planned, has
    no job either. A run ended like that is one the validator refuses, and a run that is over is not changed."""
    cases = {"TC-1": {"tool_binding": {"kind": "GENERATED_SCRIPT"}}, "TC-2": {"tool_binding": {"kind": "MANUAL"}},
             "TC-3": {"tool_binding": {"kind": "GENERATED_SCRIPT"}}, "TC-4": {"tool_binding": {"kind": "GENERATED_SCRIPT"}}}
    rounds = [g4(("TC-1", "accept"), ("TC-2", "accept"), ("TC-3", "accept"), ("TC-4", "reject")), g4(("TC-1", "reject"))]
    jobs = {"j3": {"testcase_id": "TC-3"}}
    assert b6.accepted_without_job(rounds, cases, jobs) == ["TC-1"]
    assert b6.accepted_without_job(rounds, cases, {**jobs, "j1": {"testcase_id": "TC-1"}}) == []
    assert b6.accepted_without_job([g4(("TC-1", "accept"), outcome="EXPIRED")], cases, {}) == []
    assert b6.accepted_without_job([{**g4(("TC-1", "accept")), "gate": "G3"}], cases, {}) == []


# ------------------------------------------------------------------ once

def test_a_second_time_writes_nothing(tmp_path, monkeypatch, capfd):
    run, log = reported(tmp_path, monkeypatch, capfd)
    assert report(run, log) == 0
    before = state(run), manifest_of(run)
    capfd.readouterr()
    assert report(run, log, report_id="RPT-another", at=t(MON, "22:10:00")) == 0
    assert json.loads(capfd.readouterr().out) == {"report_id": REPORT_ID, "status": "COMPLETED", "already": True, "gaps_added": [], "followup_drafts": ["FD-001"],
                                                  "manifest": str(b6.manifest_path(run.examples, run.record["run_id"]))}
    assert (state(run), manifest_of(run)) == before and codes(run) == []


def test_a_report_the_log_has_and_the_record_does_not_is_named_again(tmp_path, monkeypatch, capfd):
    """The three lines are in the log before the record is written: a step cut there is finished, not done twice."""
    run, log = reported(tmp_path, monkeypatch, capfd)
    earlier = copy.deepcopy(run.record)
    assert report(run, log) == 0
    after, events = copy.deepcopy(run.record), len(run.writer.events())
    run.record.clear()
    run.record.update(earlier)
    capfd.readouterr()
    assert report(run, log, at=t(MON, "22:10:00")) == 0
    assert json.loads(capfd.readouterr().out)["already"] is False
    assert run.record == after and len(run.writer.events()) == events and codes(run) == []


def test_a_manifest_that_is_not_the_published_one_is_refused(tmp_path, monkeypatch, capfd):
    run, log = reported(tmp_path, monkeypatch, capfd)
    assert report(run, log) == 0
    rewritten(run, EXAMPLES + f"report-manifest.{run.record['run_id']}.example.json", lambda m: m["verdict_counts"].update(REJECTED=5))
    capfd.readouterr()
    before = state(run)
    assert report(run, log) == 3 and "is not the manifest it pins: a run has one report" in capfd.readouterr().err and state(run) == before
    b6.manifest_path(run.examples, run.record["run_id"]).unlink()
    assert report(run, log) == 3 and "a run has one report" in capfd.readouterr().err


def test_a_run_end_z3_does_not_countersign_leaves_no_report(tmp_path, monkeypatch, capfd):
    """docs/08 section 11.19: the end of a run and its anchor, or neither. A manifest nothing published is no report."""
    from vibecheck.audit import AuditWriter, Z3Unavailable

    run, log = reported(tmp_path, monkeypatch, capfd)
    before = state(run)
    write = AuditWriter.anchor_after

    def down(self, events, **kw):
        if kw["reason"] == "cmd5_plan":            # #372: the plan of the drafts is a step of its own, before the end
            return write(self, events, **kw)
        assert [e.event_type for e in events] == THE_END[:2] and kw["reason"] == "run_end" and kw["verified_tail"] == self.tail_hash()
        raise Z3Unavailable("Z3 is not there")
    with monkeypatch.context() as m:
        m.setattr(AuditWriter, "anchor_after", down)
        assert report(run, log) == 9
    assert "Z3 is not there" in capfd.readouterr().err
    now = state(run)
    assert (now[0], now[1:5], now[5], now[6]) == (before[0] + len(THE_PLAN), before[1:5], before[5] + 1, before[6]) and codes(run) == []
    assert report(run, log) == 0 and run.record["status"] == "COMPLETED" and codes(run) == []


def test_a_report_the_log_has_keeps_its_manifest_whatever_stopped_the_step(tmp_path, monkeypatch, capfd):
    """The three lines are written and then the step fails (the disk, a signal): the manifest cannot be made again, so
    it stays, and the next call finishes the step. Before, it was removed and the run could never end."""
    from vibecheck.audit import AuditWriter

    run, log = reported(tmp_path, monkeypatch, capfd)
    write = AuditWriter.anchor_after

    def cut(self, events, **kw):
        done = write(self, events, **kw)
        if kw["reason"] == "cmd5_plan":
            return done
        raise OSError("the disk is gone")
    with monkeypatch.context() as m:
        m.setattr(AuditWriter, "anchor_after", cut)
        assert report(run, log) == 9
    assert "the disk is gone" in capfd.readouterr().err
    assert [e["event_type"] for e in run.writer.events()[-3:]] == THE_END and run.record["status"] == "RUNNING"
    assert b6.manifest_path(run.examples, run.record["run_id"]).is_file()
    assert report(run, log, at=t(MON, "22:10:00")) == 0, capfd.readouterr().err
    assert run.record["status"] == "COMPLETED" and run.record["report_manifest_ref"] == content_hash(manifest_of(run))
    assert codes(run) == []
