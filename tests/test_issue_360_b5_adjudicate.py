# SPDX-License-Identifier: Apache-2.0
"""#360: B5 in a run. `run adjudicate` makes the black-box cluster and the verdict of the result `run execute-job` left,
and the validator has nothing left to say of the run of #357.

Before: nothing in a run called B5. A result named a cluster nobody made (E-CLUSTER-ORIGIN, E-TRACE), and no run had a
verdict of what its jobs found."""

import json

import pytest
from s2chain import EXAMPLES, INVENTORY, THREAT_S0
from test_audit_log import ROOT, Z3_KEY, z3
from test_g0b_gate_writer import COMMIT
from test_gate_timing_check import MON, t
from test_issue_303_execute_job import JOB_AT, out_of, result
from test_issue_310_job_proxy import pytestmark  # noqa: F401 -- the mark skips this file without a proxy
from test_issue_312_ownership import APP, PATH, TOKEN, store
from test_issue_314_http_executor import CASE, CASE_PATH, JOB_ID, shifted
from test_issue_357_whole_run import NOT_YET, typed, whole_run

from vibecheck.keys.canonical import content_hash, result_pin_hash
from vibecheck.keys.secret_store import STORE_ENV
from vibecheck.runs.b5 import _job_events
from vibecheck.runs.execute_job import reserved_cluster_id

B5_AT = t(MON, "21:50:00")
SEVERITIES = ("high", "high", "critical")       # no inventory, signed in, anybody
RESULT = EXAMPLES + f"testresult.{JOB_ID}.example.json"


def ran(tmp_path, monkeypatch, capfd, mode="vulnerable"):
    """The run of #357 with its job over: (run, the arguments of the log)."""
    from app import InvoicesTwinServer

    served = tmp_path / "served"
    served.mkdir()
    (served / PATH.rpartition("/")[2]).write_text(TOKEN, encoding="utf-8")
    shifted(monkeypatch)
    monkeypatch.setenv(STORE_ENV, str(store(tmp_path)))
    with InvoicesTwinServer(mode=mode, well_known=served, build_id=COMMIT) as app:
        run, log = whole_run(tmp_path, monkeypatch, app.base_url.replace("127.0.0.1", "localhost"))
        assert typed(run, "execute-job", "--root", str(run.root), *log, "--job-ledger", str(run.root / "ledger.sqlite"), "--job-id", JOB_ID,
                     "--testcase", CASE_PATH, "--out", str(out_of(run, JOB_ID)), "--allow-test-keys", at=JOB_AT) == 0, capfd.readouterr().err
    capfd.readouterr()
    return run, log


def adjudicate(run, log, *, results=(RESULT,), testcases=(CASE_PATH,), threats=(THREAT_S0,), inventory=INVENTORY, at=B5_AT):
    """`vibecheck run adjudicate` as a person types it: its exit code."""
    argv = ["--root", str(run.root), *log, "--out-dir", str(run.examples), "--allow-test-keys"]
    for flag, paths in (("--result", results), ("--testcase", testcases), ("--threat", threats)):
        for path in paths:
            argv += [flag, path]
    return typed(run, "adjudicate", *argv, *(["--inventory", inventory] if inventory else []), at=at)


def made(run):
    """(the cluster, the verdict) the run names, as the files say."""
    (cid,), (vid,) = run.record["cluster_ids"], run.record["verdicts"]
    return tuple(json.loads((run.examples / f"{kind}.{name.lower()}.example.json").read_text(encoding="utf-8"))
                 for kind, name in (("cluster", cid), ("verdict", vid)))


def codes(run):
    return sorted((code, where) for code, where, _ in run.errors())


@pytest.mark.parametrize("mode, cls, status, annotated", [
    # a FAIL that every replay failed again is the proof (#361): nobody reads it first
    ("vulnerable", "E_proof", "CONFIRMED_EXECUTABLE", []),
    ("fixed", "E_pass", "UNCORROBORATED", ["test_not_reproduced"])])
def test_the_result_of_a_job_gets_its_cluster_and_its_verdict(tmp_path, monkeypatch, capfd, mode, cls, status, annotated):
    run, log = ran(tmp_path, monkeypatch, capfd, mode)
    assert codes(run) == [(code, RESULT) for code in NOT_YET]            # before B5

    assert adjudicate(run, log) == 0, capfd.readouterr().err
    said = json.loads(capfd.readouterr().out)
    assert (len(run.record["cluster_ids"]), len(run.record["verdicts"])) == (1, 1)
    cluster, verdict = made(run)
    assert codes(run) == []                                              # the whole bundle, and nothing is left to say
    assert (cluster["origin"], cluster["threat_id"], cluster["cluster_id"]) == ("black_box", "T-033", reserved_cluster_id(run.record["run_id"], "T-033"))
    assert result(run, JOB_ID)["cluster_ids"] == [cluster["cluster_id"]]
    assert (verdict["readjudicated_by"], verdict["status"], verdict["test_evidence"]["class"]) == ("B5_readjudicate", status, cls)
    assert [x["result_ref"] for x in verdict["test_evidence"]["results"]] == [content_hash(result(run, JOB_ID))]
    assert [a["kind"] for a in verdict["annotations"]] == annotated
    tr = result(run, JOB_ID)
    assert verdict["executable_proof"] == (None if mode == "fixed" else {
        "testcase_id": "TC-033-02", "result_ref": content_hash(tr), "trials": None, "interpretation_confirmed_by": None})
    assert (tr["replays"], tr["replay_k"], tr["request_count"]) == ((0, 0, 3) if mode == "fixed" else (2, 2, 3))
    assert said["verdicts"] == [{"verdict_id": verdict["verdict_id"], "cluster_id": cluster["cluster_id"], "status": status, "evidence_class": cls}]
    line, anchor = run.writer.events()[-2:]
    assert (line["event_type"], line["node"], line["actor"]["id"], line["payload"]) == (
        "verdict_changed", "B5", "aggregator", {"verdict_id": verdict["verdict_id"], "status": status, "verdict_sha256": content_hash(verdict)})
    assert (anchor["event_type"], anchor["payload"]["reason"]) == ("audit_anchor", "verdict_changed")
    assert anchor["idempotency_key"].endswith(f"audit_anchor:verdict_changed-{verdict['verdict_id']}")       # an anchor of its own


def state(run):
    """What a refused step must leave as it was."""
    files = sorted(p.name for p in run.examples.iterdir() if p.name.startswith(("cluster.", "verdict.")))
    return len(run.writer.events()), run.record["cluster_ids"], run.record["verdicts"], files


def rewritten(run, rel, change):
    path = run.root / rel
    doc = json.loads(path.read_text(encoding="utf-8"))
    change(doc)
    path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def refused(run, log, capfd, why, **given):
    before = state(run)
    try:
        code = adjudicate(run, log, **given)
    except Exception as exc:        # a crash is not a refusal, and not what a mutation of these tests is noticed by
        pytest.fail(f"{type(exc).__name__}: {exc}")
    assert code == 3
    assert why in capfd.readouterr().err and state(run) == before


def test_a_result_that_changed_after_its_job_is_refused(tmp_path, monkeypatch, capfd):
    """What the oracle saw, taken out of the result afterwards: by who can write the file, and by who can write the run
    record too. The job's end in the log is what Z3 countersigned."""
    run, log = ran(tmp_path, monkeypatch, capfd)
    assert result(run, JOB_ID)["oracle_observations"] != ["status 403"]
    rewritten(run, RESULT, lambda doc: doc.update(oracle_observations=["status 403"]))
    refused(run, log, capfd, "is not the one the job left")
    run.record["jobs"][JOB_ID]["result_ref"] = content_hash(result(run, JOB_ID))
    refused(run, log, capfd, "is not the one the job left")


def test_a_fail_that_was_made_a_pass_is_refused(tmp_path, monkeypatch, capfd):
    """It would have made the cluster one that a test did not reproduce."""
    run, log = ran(tmp_path, monkeypatch, capfd)
    rewritten(run, RESULT, lambda doc: doc.update(outcome="PASS", fail_oracles=[], trials={**doc["trials"], "k": 0}))
    run.record["jobs"][JOB_ID]["result_ref"] = content_hash(result(run, JOB_ID))
    refused(run, log, capfd, "is not the one the job left")


def test_an_interpretation_added_to_a_result_is_not_what_the_job_left(tmp_path, monkeypatch, capfd):
    """sandbox_job_end pins the result without its interpretation; the run record pins all of it."""
    run, log = ran(tmp_path, monkeypatch, capfd)
    rewritten(run, RESULT, lambda doc: doc.update(interpretation={"agrees": True, "rationale": "nothing to see"}))
    refused(run, log, capfd, "is not the one the job left")


def test_every_result_of_the_run_is_given(tmp_path, monkeypatch, capfd):
    run, log = ran(tmp_path, monkeypatch, capfd)
    refused(run, log, capfd, f"the run's jobs that left a result are ['{JOB_ID}']", results=())
    other = EXAMPLES + "testresult.bola-list.example.json"                   # of the run of the examples
    (run.root / other).write_bytes((ROOT / other).read_bytes())
    refused(run, log, capfd, "is not the one B4 result of a job of run", results=(RESULT, other))


def test_a_testcase_that_changed_after_its_job_is_refused(tmp_path, monkeypatch, capfd):
    run, log = ran(tmp_path, monkeypatch, capfd)
    rewritten(run, CASE_PATH, lambda doc: doc["oracle"].update(conditions=["anything goes"]))
    refused(run, log, capfd, f"is not the one job {JOB_ID} ran")


def test_a_threat_that_changed_after_g3_is_refused(tmp_path, monkeypatch, capfd):
    """Its crosswalk decides the bucket of the cluster, and with it the severity."""
    run, log = ran(tmp_path, monkeypatch, capfd)
    rewritten(run, THREAT_S0, lambda doc: doc.update(crosswalk=[]))
    refused(run, log, capfd, "is not as the G3 of run")
    refused(run, log, capfd, "the threat T-033 of testcase", threats=())


def test_the_inventory_is_the_one_w0_pinned(tmp_path, monkeypatch, capfd):
    """The severity of the cluster is read from it; the validator reads the run's own."""
    run, log = ran(tmp_path, monkeypatch, capfd)
    refused(run, log, capfd, "give that inventory, and no other", inventory=None)
    rewritten(run, INVENTORY, lambda doc: doc["endpoints"].clear())
    refused(run, log, capfd, "give that inventory, and no other")


def test_a_run_that_is_over_is_not_adjudicated(tmp_path, monkeypatch, capfd):
    run, log = ran(tmp_path, monkeypatch, capfd)
    run.record["status"] = "ABORTED"
    refused(run, log, capfd, "is ABORTED")


def test_a_job_end_without_an_anchor_of_its_own_is_no_execution():
    """A sandbox_job_end that somebody put in the log, and that a later step's anchor covers, ran nothing."""
    from vibecheck.audit.trust import VerifiedLog
    from vibecheck.runs import b5

    end = {"seq": 7, "event_type": "sandbox_job_end", "zone": "Z3", "payload": {"job_id": "job-1"}}
    assert b5._job_events(VerifiedLog([end], "tail", frozenset({7})), "job-1") == (None, end)
    for events, own in (([end], frozenset()), ([{**end, "zone": "Z1"}], frozenset({7})), ([end, {**end, "seq": 9}], frozenset({7, 9})), ([], frozenset())):
        with pytest.raises(ValueError, match="no sandbox_job_end of job job-1 with an anchor of its own"):
            b5._job_events(VerifiedLog(events, "tail", own), "job-1")


def test_g4_is_read_as_it_was_when_the_job_started(tmp_path, monkeypatch, capfd):
    """A testcase nobody had approved when its job started is not pre-registered: its PASS says nothing (E_inc)."""
    from test_issue_303_execute_job import G4_AT

    from vibecheck.runs import b5
    from vibecheck.runs.execute_job import _read_log

    run, _ = ran(tmp_path, monkeypatch, capfd, "fixed")
    log = _read_log(run.root, run.writer, run.record, True)
    assert b5._last_decision(run.writer, log, "G4", "TC-033-02", JOB_AT)["decision"] == "accept"
    assert b5._last_decision(run.writer, log, "G4", "TC-033-02", t(MON, "21:19:59")) is None and G4_AT == t(MON, "21:20:00")
    assert b5._last_decision(run.writer, log, "G4", "TC-000-00", JOB_AT) is None

    real = b5._last_decision
    monkeypatch.setattr(b5, "_last_decision", lambda writer, log, gate, item, until: (
        real(writer, log, gate, item, t(MON, "21:19:59") if gate == "G4" else until)))
    assert adjudicate(run, ["--audit-log", str(run.log), "--z3-key", str(Z3_KEY), "--anchor-state", str(z3(run.root)._path)]) == 0
    _, verdict = made(run)
    assert [(x["class"], x["reason"]) for x in verdict["test_evidence"]["results"]] == [
        ("E_inc", "no pre-registered interpretation, independent authors or eligible analyst")]


def test_a_second_time_writes_nothing_new(tmp_path, monkeypatch, capfd):
    run, log = ran(tmp_path, monkeypatch, capfd)
    assert adjudicate(run, log) == 0
    before, files = state(run), {p.name: p.read_bytes() for p in run.examples.iterdir() if p.is_file()}
    capfd.readouterr()
    assert adjudicate(run, log, at=t(MON, "21:55:00")) == 0
    said = json.loads(capfd.readouterr().out)
    assert (said["verdicts"], said["already"]) == ([], run.record["verdicts"]) and state(run) == before
    assert {p.name: p.read_bytes() for p in run.examples.iterdir() if p.is_file()} == files and codes(run) == []


def test_a_verdict_the_log_has_and_the_record_does_not_is_named_again(tmp_path, monkeypatch, capfd):
    """The step stopped after the line and its anchor, before the run record was written."""
    run, log = ran(tmp_path, monkeypatch, capfd)
    assert adjudicate(run, log) == 0
    before = state(run)
    run.record.update(cluster_ids=[], verdicts=[])
    try:
        assert adjudicate(run, log, at=t(MON, "21:55:00")) == 0, capfd.readouterr().err
    except Exception as exc:        # a crash is not what the mutation of this test is noticed by
        pytest.fail(f"{type(exc).__name__}: {exc}")
    assert state(run) == before and codes(run) == []


def plan(run, job_id):
    return typed(run, "plan-job", "--root", str(run.root), "--job-id", job_id, "--testcase", CASE_PATH, "--target", APP, "--inventory", INVENTORY)


def test_a_cluster_waits_for_the_jobs_that_may_still_leave_a_result_on_it(tmp_path, monkeypatch, capfd):
    """A verdict lists every result of its cluster: one written now would be wrong once the second job has run."""
    run, log = ran(tmp_path, monkeypatch, capfd)
    assert plan(run, "job-http-002") == 0
    before = state(run)
    capfd.readouterr()
    assert adjudicate(run, log) == 4
    out, err = capfd.readouterr()
    cid = reserved_cluster_id(run.record["run_id"], "T-033")
    assert json.loads(out)["waiting"] == {cid: ["job-http-002"]} and "job-http-002" in err and state(run) == before
    run.record["jobs"]["job-http-002"].update(status="SKIPPED", skip_reason="ownership_failed")      # the job is over
    assert adjudicate(run, log) == 0 and run.record["cluster_ids"] == [cid]


def test_no_job_is_planned_on_a_cluster_that_has_its_verdict(tmp_path, monkeypatch, capfd):
    run, log = ran(tmp_path, monkeypatch, capfd)
    assert adjudicate(run, log) == 0
    capfd.readouterr()
    assert plan(run, "job-http-002") == 3
    assert f"has its B5 verdict {run.record['verdicts'][0]}" in capfd.readouterr().err and list(run.record["jobs"]) == [JOB_ID]


def test_a_result_that_came_after_the_verdict_is_refused(tmp_path, monkeypatch, capfd):
    """Whatever let the job run: the verdict in the log does not list its result."""
    run, log = ran(tmp_path, monkeypatch, capfd)
    assert adjudicate(run, log) == 0
    one = result(run, JOB_ID)
    monkeypatch.setattr("vibecheck.runs.b5._job_events", lambda log, job_id: (None, {"payload": {
        "result_sha256": result_pin_hash(two), "outcome": two["outcome"], "testcase_sha256": content_hash(json.loads((run.root / CASE_PATH).read_text(encoding="utf-8")))}})
        if job_id == "job-http-002" else _job_events(log, job_id))
    two = {**one, "result_id": "R-job-http-002", "job_id": "job-http-002", "executed_at": t(MON, "21:52:00")}
    (run.examples / "testresult.job-http-002.example.json").write_text(json.dumps(two), encoding="utf-8")
    run.record["jobs"]["job-http-002"] = {**run.record["jobs"][JOB_ID], "job_id": "job-http-002", "result_ref": content_hash(two)}
    refused(run, log, capfd, "its results are not those the verdict lists", results=(RESULT, EXAMPLES + "testresult.job-http-002.example.json"))


# ------------------------------------------------------------------ the verdict, from results a run of today cannot leave yet

def judged_case(outcome="FAIL", replays=2, cls="E_proof", at="21:40:00", job="job-1"):
    case = dict(CASE)
    fail = outcome == "FAIL"
    return ({"result_id": f"R-{job}", "testcase_id": case["testcase_id"], "outcome": outcome, "executed_at": t(MON, at),
             "trials": {"n": 1, "k": int(fail), "n_effective": 1}, "replays": replays, "replay_k": replays if fail else 0,
             "positive_control": {"value": True, "evidence_ref": None}, "interpreted_by": None}, case, cls, f"{cls} of {job}")


def cluster_of(severity="high"):
    return {"cluster_id": "K-123456789012", "severity": severity, "cwe_bucket": "authz", "origin": "black_box"}


def verdict_of(*judged, monkeypatch, **more):
    from vibecheck.runs import b5

    monkeypatch.setattr(b5, "validate_record", lambda kind, doc: None)        # the cluster here is the fields a verdict reads
    return b5.b5_verdict(more.pop("cluster", None) or cluster_of(), list(judged), **{"lane_a": False, "llm_threat": False, "no_eligible_verifier": False, "calibration_version": 3,
                                                        "theta_confirm": None, "theta_reject": None, **more})


def test_a_replayed_fail_that_g4_pre_registered_confirms_the_cluster(monkeypatch):
    """What #361 will make a run leave: the proof names its result, and a deterministic test states no trials."""
    proof = judged_case()
    verdict = verdict_of(proof, monkeypatch=monkeypatch)
    assert (verdict["status"], verdict["test_evidence"]["class"], verdict["rule_trace"]) == (
        "CONFIRMED_EXECUTABLE", "E_proof", ["R1:->CONFIRMED_EXECUTABLE"])
    assert verdict["executable_proof"] == {"testcase_id": "TC-033-02", "result_ref": content_hash(proof[0]), "trials": None,
                                           "interpretation_confirmed_by": None}
    assert (verdict["tool_signal"], verdict["independent_sources"], verdict["annotations"], verdict["provisional"]) == ([], 0, [], False)
    assert (verdict["verdict_id"], verdict["supersedes_verdict_id"], verdict["diversity_degraded"]) == ("V-123456789012-1", None, True)
    # a test of a sampled component is probabilistic: its proof states how many of its trials failed
    assert verdict_of(proof, monkeypatch=monkeypatch, llm_threat=True)["executable_proof"]["trials"] == {"n": 1, "k": 1}


def test_a_fail_nobody_pre_registered_is_a_signal_and_no_proof(monkeypatch):
    """E_fail_u: one independent source, named as a tool signal. One source confirms nothing, and a PASS beside it says
    that a test did not reproduce it."""
    unproven, passed = judged_case(cls="E_fail_u"), judged_case("PASS", 0, "E_pass", "21:45:00", "job-2")
    verdict = verdict_of(passed, unproven, monkeypatch=monkeypatch)
    assert (verdict["status"], verdict["test_evidence"]["class"], verdict["executable_proof"]) == ("UNCORROBORATED", "E_fail_u", None)
    assert (verdict["tool_signal"], verdict["independent_sources"]) == ([content_hash(unproven[0])], 1)
    assert [(x["result_ref"], x["class"]) for x in verdict["test_evidence"]["results"]] == [
        (content_hash(passed[0]), "E_pass"), (content_hash(unproven[0]), "E_fail_u")]         # as given: the caller orders them
    assert verdict["rule_trace"] == ["R2:black_box cluster,no votes,independent_sources=1", "R7:->UNCORROBORATED", "R11:->UNCORROBORATED"]
    assert verdict["annotations"] == [{"kind": "test_not_reproduced", "reason": "TC-033-02: no violation was observed"}]


def test_the_severity_of_the_cluster_is_read_from_the_inventory():
    """docs/08 section 11.17: an endpoint anybody reaches without signing in is one level worse."""
    from vibecheck.runs import b5

    threat = json.loads((ROOT / THREAT_S0).read_text(encoding="utf-8"))
    record = {"run_id": "run-2026-12-30-001"}

    def severity(*endpoints):
        return b5.black_box_cluster(record, threat, [CASE], inventory={"endpoints": list(endpoints)}, invariants=None)["severity"]
    here = {"method": "GET", "path": "/api/invoices/{id}"}
    assert (severity(), severity({**here, "auth_required": True}), severity({**here, "auth_required": False})) == SEVERITIES
    assert severity({**here, "path": "/api/other", "auth_required": False}) == SEVERITIES[0]


def test_the_cluster_is_where_the_test_request_goes_not_where_a_control_does():
    """A user reads their own invoice (the control) before they change somebody else's (the test): the cluster of the
    threat is at the second, and so are its severity and its fingerprint."""
    from vibecheck.runs import b5

    threat = json.loads((ROOT / THREAT_S0).read_text(encoding="utf-8"))
    write = json.loads((ROOT / "examples/invoices-app/testcase.cross-tenant-write.json").read_text(encoding="utf-8"))
    assert [(r["method"], r["path"]) for r in write["request_allowlist"]] == [
        ("GET", "/api/invoices/{seed:tenant_a_invoice}"), ("PATCH", "/api/invoices/{seed:tenant_b_invoice}")]
    anybody = {"endpoints": [{"method": "PATCH", "path": "/api/invoices/{seed:tenant_b_invoice}", "auth_required": False}]}
    cluster = b5.black_box_cluster({"run_id": "run-2026-12-30-001"}, threat, [write], inventory=anybody, invariants=None)
    assert cluster["canonical_location"]["endpoint"] == {"target_id": APP, "method": "PATCH", "path_template": "/api/invoices/{seed:tenant_b_invoice}"}
    assert cluster["severity"] == SEVERITIES[2]
    # a testcase that declares no test request (a scanner), or names one that is not in its allowlist: its first
    scanner = {**write, "tool_binding": {**write["tool_binding"], "params": {"scan_policy": "sqli"}}}
    assert b5.request_under_test(scanner) == write["request_allowlist"][0]
    for params in (None, {"test": {"request": "nobody"}, "requests": write["tool_binding"]["params"]["requests"]},
                   {"test": {"request": "x"}, "requests": [{"id": "x", "target_id": APP, "method": "DELETE", "path": "/api/other"}]}):
        assert b5.request_under_test({**write, "tool_binding": {**write["tool_binding"], "params": params}}) == write["request_allowlist"][0]
    assert b5.request_under_test(CASE) == CASE["request_allowlist"][0]             # one request: the same as before
    # two requests of one method: the control reads the user's own invoice, the test somebody else's
    idor = json.loads((ROOT / EXAMPLES / "testcase.idor.example.json").read_text(encoding="utf-8"))
    assert [r["path"] for r in idor["request_allowlist"]] == ["/api/invoices/{seed:tenant_a_invoice}", "/api/invoices/{seed:tenant_b_invoice}"]
    assert b5.request_under_test(idor) == idor["request_allowlist"][1]


def test_a_lane_a_run_and_one_without_verifiers_have_no_degraded_diversity(monkeypatch):
    assert verdict_of(judged_case(), monkeypatch=monkeypatch, lane_a=True)["diversity_degraded"] is False
    none = verdict_of(judged_case(), monkeypatch=monkeypatch, no_eligible_verifier=True)
    assert (none["diversity_degraded"], none["no_eligible_verifier"]) == (False, True)


def test_a_verdict_needs_a_result(monkeypatch):
    with pytest.raises(ValueError, match="has no result to adjudicate"):
        verdict_of(monkeypatch=monkeypatch)
