# SPDX-License-Identifier: Apache-2.0
"""#363, the third part: the report of a run with white-box clusters, and its end.

Before: `run report` refused a run with a white-box cluster, so a run whose test confirmed a white-box finding never
ended. MVP1-X1 is this file's first test: a finding of the white-box phase is CONFIRMED_EXECUTABLE in the report of a
COMPLETED run, and the reference implementation has nothing to say of the bundle."""

import json

import pytest
from s2chain import INVENTORY, THREAT_S0
from test_issue_310_job_proxy import pytestmark  # noqa: F401 -- the mark skips this file without a proxy
from test_issue_314_http_executor import CASE, CASE_PATH
from test_issue_360_b5_adjudicate import RESULT
from test_issue_362_b6_report import REPORT_ID, THE_END, THE_PLAN, docs_of, manifest_of, report, reports, state
from test_issue_363_b5_white_source import adjudicate, ran
from test_issue_363_seed_threats import HIGH, MEDIUM, errors, got, log_args, put


def judged(tmp_path, monkeypatch, capfd, mode="vulnerable", **more):
    """The run of test_issue_363_b5_white_source with its job over and the next version of K-901 written."""
    run = ran(tmp_path, monkeypatch, capfd, mode, **more)
    assert adjudicate(run) == 0, capfd.readouterr().err
    capfd.readouterr()
    return run


def counts(run):
    return {status: n for status, n in manifest_of(run)["verdict_counts"].items() if n}


@pytest.mark.parametrize("mode, status, outcome", [("vulnerable", "CONFIRMED_EXECUTABLE", "FAIL"), ("fixed", "UNCORROBORATED", "PASS")])
def test_a_white_box_finding_a_test_ran_on_is_reported_with_the_verdict_of_the_test(tmp_path, monkeypatch, capfd, mode, status, outcome):
    mvp1_x1(tmp_path, monkeypatch, capfd, mode, status, outcome)


def mvp1_x1(tmp_path, monkeypatch, capfd, mode, status, outcome):
    """MVP1-X1 (docs/07): the run, from its white-box finding to its report. Returns the run."""
    run = judged(tmp_path, monkeypatch, capfd, mode)
    lines = len(run.events())
    assert report(run, log_args(run)) == 0, capfd.readouterr().err
    assert json.loads(capfd.readouterr().out)["status"] == "COMPLETED"
    # the invariants of this run have no W4 testcase: each is on the untested list as a manual one, which ends no run with gaps
    # #372: a finding a test proved has a regression draft, whose plan is pinned before the end
    plan = THE_PLAN if status == "CONFIRMED_EXECUTABLE" else []
    assert (run.record["status"], {g["kind"] for g in run.record["gaps"]}, [e["event_type"] for e in run.events()[lines:]]) == (
        "COMPLETED", {"manual"}, [*plan, *THE_END])
    assert run.record["followup_drafts"] == (["FD-001"] if plan else [])
    assert [g["ref"] for g in run.record["gaps"]] == [m.partition("=")[0] for m in run.manual]
    manifest = manifest_of(run)
    assert counts(run) == {status: 1} and manifest["report_only_clusters"] == []
    assert [a["ref"] for a in manifest["artifacts"] if a["kind"] == "verdict"] == ["V-901-1", "V-901-2"]
    doc = json.loads((reports(run) / "blackbox.json").read_text(encoding="utf-8"))
    result, cluster = json.loads((run.root / RESULT).read_text(encoding="utf-8")), got(run, "cluster", "K-901")
    assert doc["traceability"] and doc["report_id"] == REPORT_ID
    for row in doc["traceability"]:
        assert (row["source_cluster_id"], row["cluster_fingerprint"], row["testcase_id"]) == ("K-901", cluster["fingerprint"], CASE["testcase_id"])
        assert (row["result_ids"], row["outcome"], row["verdict_status"]) == ([result["result_id"]], outcome, status)
    (found,) = json.loads((reports(run) / "blackbox.sarif").read_text(encoding="utf-8"))["runs"][0]["results"]
    assert found["properties"]["vc_status"] == status
    assert run.errors() == []
    # MVP1-X1: no analyst read the result (G4 approved its reading), no verifier voted on it, and every control passed
    assert (result["outcome"], result["interpreted_by"], result["interpretation"]) == (outcome, None, None)
    assert result["controls"] and {c["outcome"] for c in result["controls"]} == {"PASS"} and result["positive_control"]["value"] is True
    after = got(run, "verdict", "V-901-2")
    assert (after["status"], after["readjudicated_by"], after["votes"]) == (status, "B5_readjudicate", [])
    return run


def test_a_seed_nobody_tested_is_reported_as_w3_left_it(tmp_path, monkeypatch, capfd):
    run = judged(tmp_path, monkeypatch, capfd, buckets=(HIGH, MEDIUM))
    assert report(run, log_args(run)) == 0, capfd.readouterr().err
    assert run.record["status"] == "COMPLETED" and counts(run) == {"CONFIRMED_EXECUTABLE": 1, "UNCORROBORATED": 1}
    statuses = {r["properties"]["vc_status"] for r in json.loads((reports(run) / "blackbox.sarif").read_text(encoding="utf-8"))["runs"][0]["results"]}
    assert statuses == {"CONFIRMED_EXECUTABLE", "UNCORROBORATED"}
    assert errors(run) == []                    # but for the threat file of K-902, which the G3 of this run did not decide


def test_a_cluster_g2_rejected_is_reported_as_rejected(tmp_path, monkeypatch, capfd):
    run = judged(tmp_path, monkeypatch, capfd, buckets=(HIGH, HIGH), rejected=["K-902"])
    assert run.record["verdicts"] == ["V-901-1", "V-902-1", "V-902-2", "V-901-2"]
    assert report(run, log_args(run)) == 0, capfd.readouterr().err
    assert run.record["status"] == "COMPLETED" and counts(run) == {"CONFIRMED_EXECUTABLE": 1, "REJECTED": 1}
    assert run.errors() == []


def refused(run, capfd, *words, **given):
    before = state(run)
    capfd.readouterr()
    try:
        code = report(run, log_args(run), **given)
    except Exception as exc:        # a crash is not a refusal
        pytest.fail(f"{type(exc).__name__}: {exc}")
    said = capfd.readouterr().err
    assert (code, state(run)) == (3, before), said
    for word in words:
        assert word in said, said


def test_results_on_a_white_box_cluster_are_adjudicated_before_the_report(tmp_path, monkeypatch, capfd):
    run = ran(tmp_path, monkeypatch, capfd)
    refused(run, capfd, "cluster K-901 has results and no verdict of them (its latest is V-901-1)", "`run adjudicate` comes before")
    assert adjudicate(run) == 0, capfd.readouterr().err
    assert report(run, log_args(run)) == 0, capfd.readouterr().err


def test_a_white_box_cluster_and_its_versions_are_those_the_log_pins(tmp_path, monkeypatch, capfd):
    run = judged(tmp_path, monkeypatch, capfd, buckets=(HIGH, HIGH), rejected=["K-902"])
    cluster, w3, applied, tested = (got(run, "cluster", "K-901"), got(run, "verdict", "V-901-1"), got(run, "verdict", "V-902-2"),
                                    got(run, "verdict", "V-901-2"))
    # a cluster that is not the one W3 adjudicated, or of another run
    for change in ({"cwes": ["CWE-284"]}, {"run_id": "run-2026-09-23-001"}):
        put(run, "cluster", "K-901", {**cluster, **change})
        refused(run, capfd, "cluster K-901 is not the one the W3 of run", "it changed")
    put(run, "cluster", "K-901", cluster)
    # a version that is not the one its line pins: W3's, the one of the G2 rejection, B5's
    for vid, verdict in (("V-901-1", w3), ("V-902-2", applied), ("V-901-2", tested)):
        put(run, "verdict", vid, {**verdict, "score": 0.5})
        refused(run, capfd, f"verdict {vid} is not the one its verdict_changed pins")
        put(run, "verdict", vid, verdict)
    # a cluster with members, and one that reviewers found
    for change in ({"member_finding_ids": ["F-001"]}, {"origin": "white_box"}):
        put(run, "cluster", "K-901", {**cluster, **change})
        refused(run, capfd, "the cluster(s) K-901 are not tool-only ones", "only a tool-only white-box cluster")
    put(run, "cluster", "K-901", cluster)
    assert report(run, log_args(run)) == 0, capfd.readouterr().err


def test_every_verdict_the_log_has_is_one_the_report_has(tmp_path, monkeypatch, capfd):
    """A white-box cluster nobody tested has no result that asks for its verdict: the log does. A record that lost a
    version (the step that wrote it stopped before the record was saved) would report a rejected cluster as W3 left it,
    or not at all, and the end of a run is not undone."""
    run = judged(tmp_path, monkeypatch, capfd, buckets=(HIGH, HIGH, MEDIUM), rejected=["K-902"])
    record = json.loads(json.dumps(run.record))
    assert record["verdicts"] == ["V-901-1", "V-902-1", "V-903-1", "V-902-2", "V-901-2"]

    def without(*ids):
        for name in ("verdicts", "cluster_ids"):
            run.record[name] = [x for x in record[name] if x not in ids]
    without("V-902-2")                                           # the version of the G2 rejection
    refused(run, capfd, "the log of run run-2026-12-17-g0b has the verdict(s) V-902-2", "its record does not name")
    without("V-903-1", "K-903")                                  # a seed nobody tested, and its cluster
    refused(run, capfd, "has the verdict(s) V-903-1", "its record does not name")
    without("V-901-2")                                           # B5's: its results ask for it
    refused(run, capfd, "cluster K-901 has results and no verdict of them")
    without("K-903")                                             # the cluster alone: its verdict is of no cluster of the run
    refused(run, capfd, "verdict V-903-1 is of cluster K-903, which is no cluster of run")
    without()
    assert report(run, log_args(run)) == 0, capfd.readouterr().err
    assert counts(run) == {"CONFIRMED_EXECUTABLE": 1, "REJECTED": 1, "UNCORROBORATED": 1}


def test_a_b5_version_has_an_anchor_of_its_own_and_the_others_the_anchor_of_their_step(tmp_path, monkeypatch, capfd):
    from vibecheck.audit.trust import VerifiedLog
    from vibecheck.runs import b6

    run = judged(tmp_path, monkeypatch, capfd, buckets=(HIGH, HIGH), rejected=["K-902"])
    read = b6._read_log

    def typed_with(change):
        """`run report` on the log as `change` leaves it: what it says."""
        def reader(*a, **k):
            log = read(*a, **k)
            return VerifiedLog(*change(json.loads(json.dumps(log.events)), log.tail, log.own))
        monkeypatch.setattr(b6, "_read_log", reader)
        before = state(run)
        try:
            b6.publish_b6_report(run.root, run.writer, run.record, report_id=REPORT_ID, at="2026-12-21T22:00:00+00:00", countersigner=None,
                                 results=[RESULT], testcases=[CASE_PATH], threats=[THREAT_S0], clusters=docs_of(run)[0],
                                 verdicts=docs_of(run)[1], out_dir=run.examples, report_dir=reports(run), inventory=INVENTORY,
                                 allow_test_keys=True)
            said = "not refused"
        except ValueError as refusal:
            said = str(refusal)
        except Exception as crash:      # it went on to write the report, with nobody to countersign
            said = f"not refused: {type(crash).__name__}"
        assert state(run) == before or said.startswith("not refused")
        return said

    def seq_of(events, vid):
        return next(e["seq"] for e in events if e["event_type"] == "verdict_changed" and e["payload"]["verdict_id"] == vid)

    def renamed(vid, **change):
        def changed(events, tail, own):
            i = next(i for i, e in enumerate(events) if e["seq"] == seq_of(events, vid))
            anchor = next(e for e in events[i:] if e["event_type"] == "audit_anchor")
            anchor.update({k: v for k, v in change.items() if k != "reason"})
            anchor["payload"].update({k: v for k, v in change.items() if k == "reason"})
            return events, tail, own
        return changed
    # B5's: the line is in the log, an anchor covers it, and it is not the anchor of its own step
    assert "verdict V-901-2 is not the one its verdict_changed pins" in typed_with(lambda ev, tail, own: (ev, tail, own - {seq_of(ev, "V-901-2")}))
    # W3's and the one of the G2 rejection: the anchor after them is not the one of their step
    for vid, change in (("V-901-1", {"reason": "w5_seed_threats"}), ("V-901-1", {"node": "W5"}),
                        ("V-902-2", {"reason": "w3_verdicts"}), ("V-902-2", {"node": "W3"})):
        assert f"verdict {vid} is not the one its verdict_changed pins" in typed_with(renamed(vid, **change)), (vid, change)


def line(seq, event_type, node, reason=None):
    return {"seq": seq, "event_type": event_type, "node": node, "payload": {"reason": reason} if reason else {}}


def test_which_lines_a_step_wrote_with_its_anchor():
    from vibecheck.runs.b6 import step_anchored

    events = [line(1, "verdict_changed", "W3"),                                # written before the step: something else comes after it
              line(2, "gate_decision", "G1"),
              line(3, "verdict_changed", "W3"), line(4, "verdict_changed", "W3"), line(5, "audit_anchor", "W3", "w3_verdicts"),
              line(6, "verdict_changed", "W3"),                                # after the step: the anchor it is under is another step's
              line(7, "verdict_changed", "G2"), line(8, "audit_anchor", "G2", "g2_apply"),
              line(9, "verdict_changed", "B5"), line(10, "audit_anchor", "B5", "verdict_changed"),
              line(11, "verdict_changed", "W3"), line(12, "audit_anchor", "G2", "w3_verdicts"),
              line(13, "verdict_changed", "W3"), line(14, "audit_anchor", "W3", "run_end")]
    assert step_anchored(events, "W3", "w3_verdicts") == {3, 4}
    assert step_anchored(events, "G2", "g2_apply") == {7}
    assert step_anchored(events[:4], "W3", "w3_verdicts") == set()


def test_a_testcase_names_a_white_box_cluster_of_the_run(tmp_path, monkeypatch, capfd):
    run = judged(tmp_path, monkeypatch, capfd)
    cluster = got(run, "cluster", "K-901")
    # the cluster the testcase names is made a black-box one: no white-box cluster of the run is named
    put(run, "cluster", "K-901", {**cluster, "origin": "black_box", "threat_id": "T-033"})
    refused(run, capfd, "names the source cluster K-901: no white-box cluster of run", "([])")
    put(run, "cluster", "K-901", cluster)
    assert report(run, log_args(run)) == 0, capfd.readouterr().err
