# SPDX-License-Identifier: Apache-2.0
"""#363, the second part: B5 writes the next verdict version of a white-box cluster a test was run on.

Before: `run adjudicate` left the results of a testcase with `source_cluster_id` aside (`not_here`, exit 4), so the
cluster of a seed threat stayed at its W3 verdict whatever its test showed."""

import copy
import json

import pytest
from s2chain import INVENTORY, ITEMS, THREAT, THREAT_S0
from test_audit_log import ROOT
from test_g0b_gate_writer import COMMIT
from test_gate_timing_check import MON, t
from test_gate_writer import KEYS
from test_issue_302_target_checks import command as check_command
from test_issue_303_execute_job import G4_AT, JOB_AT, out_of, result
from test_issue_310_job_proxy import pytestmark  # noqa: F401 -- the mark skips this file without a proxy
from test_issue_312_ownership import APP, PATH, TOKEN, store
from test_issue_314_http_executor import CASE, CASE_PATH, JOB_ID, shifted
from test_issue_357_whole_run import CLAIM_AT, G0B_AT, G3_AT, OWN_AT, typed
from test_issue_360_b5_adjudicate import B5_AT, RESULT
from test_issue_363_seed_threats import EXAMPLES, HIGH, MEDIUM, errors, g2, got, log_args, put, rel, seed, state, threat_for, white_run
from test_roe_gate_approver_check import ERIN, FRANK, decide, g4

from vibecheck.keys.canonical import content_hash
from vibecheck.keys.secret_store import STORE_ENV
from vibecheck.runs.seeds import seeds_path

SEEDS = EXAMPLES + "seed-threats.run-2026-12-17-g0b.example.json"


def source(run, path, cluster_id):
    """The threat or testcase file with the cluster as its source."""
    doc = json.loads((run.root / path).read_text(encoding="utf-8")) if (run.root / path).is_file() else copy.deepcopy(CASE)
    (run.root / path).write_text(json.dumps({**doc, "source_cluster_id": cluster_id}, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def ran(tmp_path, monkeypatch, capfd, mode="vulnerable", buckets=(HIGH,), rejected=(), seeded=None, threat_names="K-901", case_names="K-901",
        planned=0):
    """The run of #357 with W1, W3, G2 and the seeds, after its job on the example app: the result is on a white-box cluster.
    `seeded`: {cluster: the threat file the seeds have for it} (default: the testcase's threat for K-901, one of its own
    for every other cluster that is a seed)."""
    from app import InvoicesTwinServer

    served = tmp_path / "served"
    served.mkdir()
    (served / PATH.rpartition("/")[2]).write_text(TOKEN, encoding="utf-8")
    shifted(monkeypatch)
    monkeypatch.setenv(STORE_ENV, str(store(tmp_path)))
    with InvoicesTwinServer(mode=mode, well_known=served, build_id=COMMIT) as app:
        run = white_run(tmp_path, *buckets, url=app.base_url.replace("127.0.0.1", "localhost"))
        root, log = run.root, log_args(run)
        routed = [c for c, b in zip(run.record["cluster_ids"], buckets, strict=True) if b == HIGH]
        if routed:
            assert not isinstance(g2(run, *routed, says={c: ("reject", "no") for c in rejected} or None), ValueError)
        source(run, THREAT_S0, threat_names)
        if seeded is None:
            seeded = {c: (THREAT_S0 if c == threat_names else threat_for(run, c)) for c in run.record["cluster_ids"] if c not in rejected}
        for cid, path in seeded.items():
            if path != THREAT_S0:
                source(run, path, cid)
        assert seed(run, threats=list(seeded.values())) == 0, capfd.readouterr().err
        assert typed(run, "claim", *log, "--claimant", f"erin:security_reviewer:{KEYS / 'erin.TEST_ONLY.pem'}", "--at", CLAIM_AT,
                     "--allow-test-keys") == 0
        assert run.g0b(at=G0B_AT)["outcome"] == "VERIFIED"
        monkeypatch.setitem(ITEMS, "G3", [THREAT, THREAT_S0])
        assert not isinstance(decide(run, "G3", ERIN, FRANK, at=G3_AT, gate_record_id="GR-G3-threat"), ValueError)
        assert check_command(run, "ownership-check", "own-1", "--at", OWN_AT, "--target", APP) == 0
        source(run, CASE_PATH, case_names)
        monkeypatch.setitem(ITEMS, "G4", [CASE_PATH])
        g4(run, at=G4_AT)
        assert typed(run, "plan-job", "--root", str(root), "--job-id", JOB_ID, "--testcase", CASE_PATH, "--target", APP,
                     "--inventory", INVENTORY) == planned, capfd.readouterr().err
        if planned:
            return run
        capfd.readouterr()
        assert typed(run, "execute-job", "--root", str(root), *log, "--job-ledger", str(root / "ledger.sqlite"), "--job-id", JOB_ID,
                     "--testcase", CASE_PATH, "--out", str(out_of(run, JOB_ID)), "--allow-test-keys", at=JOB_AT) == 0, capfd.readouterr().err
    capfd.readouterr()
    assert seeds_path(root / EXAMPLES, run.record["run_id"]) == root / SEEDS
    return run


def adjudicate(run, *, clusters=("K-901",), verdicts=None, seeds=SEEDS, at=B5_AT):
    """`vibecheck run adjudicate` as a person types it, with the white-box clusters that got a result, every version the
    run has of them, and its seed threats."""
    if verdicts is None:
        verdicts = [v for v in run.record["verdicts"] if any(v.startswith(f"V-{c[2:]}-") for c in clusters)]
    argv = ["--root", str(run.root), *log_args(run), "--out-dir", str(run.root / EXAMPLES), "--allow-test-keys", "--result", RESULT,
            "--testcase", CASE_PATH, "--threat", THREAT_S0, "--inventory", INVENTORY]
    for flag, values in (("--cluster", [rel("cluster", c) for c in clusters]), ("--verdict", [rel("verdict", v) for v in verdicts])):
        for value in values:
            argv += [flag, value]
    return typed(run, "adjudicate", *argv, *(["--seed-threats", seeds] if seeds else []), at=at)


@pytest.mark.parametrize("mode, outcome, status, annotated", [("vulnerable", "FAIL", "CONFIRMED_EXECUTABLE", []),
                                                             ("fixed", "PASS", "UNCORROBORATED", ["test_not_reproduced"])])
def test_the_cluster_of_a_seed_gets_its_next_version_from_its_test(tmp_path, monkeypatch, capfd, mode, outcome, status, annotated):
    run = ran(tmp_path, monkeypatch, capfd, mode)
    (run.root / rel("cluster", "K-901")).write_text(json.dumps(got(run, "cluster", "K-901")), encoding="utf-8")      # as nobody here writes it
    got_result, cluster, lines = result(run, JOB_ID), (run.root / rel("cluster", "K-901")).read_bytes(), len(run.events())
    assert (got_result["outcome"], got_result["cluster_ids"]) == (outcome, ["K-901"])
    assert adjudicate(run) == 0, capfd.readouterr().err
    assert json.loads(capfd.readouterr().out) == {"verdicts": [{"verdict_id": "V-901-2", "cluster_id": "K-901", "status": status,
                                                                "evidence_class": "E_proof" if outcome == "FAIL" else "E_pass"}],
                                                  "already": [], "waiting": {}}
    w3, version = got(run, "verdict", "V-901-1"), got(run, "verdict", "V-901-2")
    assert (version["supersedes_verdict_id"], version["readjudicated_by"], version["g2_decision_ref"], version["status"], w3["status"]) == (
        "V-901-1", "B5_readjudicate", "GR-G2-seeds", status, "UNCORROBORATED")
    assert [a["kind"] for a in version["annotations"]] == annotated
    assert [r["result_ref"] for r in version["test_evidence"]["results"]] == [content_hash(got_result)]
    assert (version["cluster_sha256"], (run.root / rel("cluster", "K-901")).read_bytes()) == (w3["cluster_sha256"], cluster)
    assert not any("black_box" in line for line in version["rule_trace"])
    changed, anchor = run.events()[lines:]
    assert (changed["event_type"], changed["node"], changed["payload"]) == (
        "verdict_changed", "B5", {"verdict_id": "V-901-2", "status": status, "verdict_sha256": content_hash(version)})
    assert anchor["event_type"] == "audit_anchor"
    assert (run.record["verdicts"], run.record["cluster_ids"]) == (["V-901-1", "V-901-2"], ["K-901"])
    assert run.errors() == []


def test_a_cluster_no_g2_decided_names_none(tmp_path, monkeypatch, capfd):
    """A cluster below the protection floor is not in the G2 queue: its next version has no G2 to name."""
    run = ran(tmp_path, monkeypatch, capfd, buckets=(MEDIUM,))
    assert adjudicate(run) == 0, capfd.readouterr().err
    version = got(run, "verdict", "V-901-2")
    assert (version["g2_decision_ref"], version["status"], version["supersedes_verdict_id"]) == (None, "CONFIRMED_EXECUTABLE", "V-901-1")
    assert run.errors() == []


def test_a_version_votes_could_have_decided_is_provisional_without_calibration(tmp_path, monkeypatch, capfd):
    """A white-box cluster is one verifiers may vote on: where its bucket has no threshold, a version no test proved is
    provisional, as W3's is (E-VERDICT-PROVISIONAL). A black-box cluster never is."""
    run = ran(tmp_path, monkeypatch, capfd, "fixed", buckets=(MEDIUM,))
    assert adjudicate(run) == 0, capfd.readouterr().err
    w3, version = got(run, "verdict", "V-901-1"), got(run, "verdict", "V-901-2")
    assert [(v["status"], v["theta_confirm"], v["provisional"]) for v in (w3, version)] == [("UNCORROBORATED", None, True)] * 2
    assert run.errors() == []


def test_when_a_b5_version_is_provisional(monkeypatch):
    from test_issue_360_b5_adjudicate import cluster_of, judged_case, verdict_of

    white = {**cluster_of(), "origin": "tool_only", "cluster_id": "K-901"}
    before = {"verdict_id": "V-901-1", "status": "UNCORROBORATED"}

    def provisional(case=("PASS", 0, "E_pass"), cluster=white, **more):
        given = {"calibration_version": 3, "theta_confirm": 2.1, "theta_reject": -2.1, "weightless": False, **more}
        return verdict_of(judged_case(*case), monkeypatch=monkeypatch, cluster=cluster, before=before if cluster is white else None,
                          **given)["provisional"]
    assert provisional() is False                                    # calibrated, and a verifier has a weight
    assert provisional(calibration_version=None) is True
    assert provisional(theta_confirm=None) is True
    assert provisional(weightless=True) is True
    assert provisional(theta_reject=None) is False                   # the threshold to reject is not what it is about
    # a FAIL that is no proof, and one that was not replayed, are row 13 too; proof is not decided by votes
    assert provisional(("FAIL", 2, "E_fail_u"), theta_confirm=None) is True and provisional(("FAIL", 0, "E_inc"), weightless=True) is True
    assert provisional(("FAIL", 2, "E_proof"), calibration_version=None, theta_confirm=None, weightless=True) is False
    assert provisional(cluster=cluster_of(), calibration_version=None, theta_confirm=None, weightless=True) is False


def refused(run, capfd, *words, **given):
    """`run adjudicate` refuses (exit 3) with a message that has `words`, and nothing is written."""
    before = state(run)
    capfd.readouterr()
    code = adjudicate(run, **given)
    said = capfd.readouterr().err
    assert (code, state(run)) == (3, before), said
    for word in words:
        assert word in said, said


def test_the_cluster_its_versions_and_the_seeds_are_those_the_log_pins(tmp_path, monkeypatch, capfd):
    run = ran(tmp_path, monkeypatch, capfd, buckets=(HIGH, MEDIUM))
    cluster, verdict, seeds = got(run, "cluster", "K-901"), got(run, "verdict", "V-901-1"), json.loads((run.root / SEEDS).read_text(encoding="utf-8"))
    # the clusters that got a result, and no other
    refused(run, capfd, "the clusters given are []", "['K-901']", clusters=[], verdicts=[])
    refused(run, capfd, "the clusters given are ['K-901', 'K-902']", clusters=["K-901", "K-902"])
    # every version of each, and no other
    refused(run, capfd, "the verdicts given are []", "are ['V-901-1']", verdicts=[])
    refused(run, capfd, "the verdicts given are ['V-901-1', 'V-902-1']", verdicts=["V-901-1", "V-902-1"])
    # the seed threats the log pins
    refused(run, capfd, "give the seed threats the log of run", seeds=None)
    (run.root / SEEDS).write_text(json.dumps({**seeds, "generated_at": t(MON, "20:55:41")}), encoding="utf-8")
    refused(run, capfd, "give the seed threats the log of run")
    (run.root / SEEDS).write_text(json.dumps(seeds), encoding="utf-8")
    # a verdict that is not the one W3 logged, a cluster that is not the one it adjudicated
    put(run, "verdict", "V-901-1", {**verdict, "score": 0.5})
    refused(run, capfd, "verdict V-901-1 is not the one an anchored verdict_changed", "it changed")
    put(run, "verdict", "V-901-1", verdict)
    put(run, "cluster", "K-901", {**cluster, "cwes": ["CWE-284"]})
    refused(run, capfd, "cluster K-901 is not the one W3 adjudicated", "it changed")
    for change, word in (({"run_id": "run-2026-09-23-001"}, "run run-2026-09-23-001"), ({"origin": "black_box", "threat_id": "T-033"}, "origin black_box")):
        put(run, "cluster", "K-901", {**cluster, **change})
        refused(run, capfd, "K-901 is not a white-box cluster of run", word)
    # a cluster with members, or one that was voted on: its next version is not made here
    put(run, "cluster", "K-901", {**cluster, "member_finding_ids": ["F-001"]})
    refused(run, capfd, "the cluster(s) K-901 have member findings or votes", "only a tool-only cluster's")
    put(run, "cluster", "K-901", cluster)
    voted = json.loads((ROOT / "docs/schemas/examples/verdict.k-011-b5.example.json").read_text(encoding="utf-8"))["votes"][:1]
    put(run, "verdict", "V-901-1", {**verdict, "votes": voted})
    refused(run, capfd, "the cluster(s) K-901 have member findings or votes")
    put(run, "verdict", "V-901-1", verdict)
    assert adjudicate(run) == 0, capfd.readouterr().err
    assert errors(run) == []                    # but for the threat file of K-902, which the G3 of this test did not decide


def test_clusters_are_given_for_the_results_on_them_only(tmp_path, monkeypatch, capfd):
    """A run whose results are all on black-box clusters takes no cluster, verdict or seed threats."""
    from test_issue_360_b5_adjudicate import adjudicate as plain
    from test_issue_360_b5_adjudicate import ran as black_ran

    run, log = black_ran(tmp_path, monkeypatch, capfd)
    before = state(run)
    argv = ["--root", str(run.root), *log, "--out-dir", str(run.root / EXAMPLES), "--allow-test-keys", "--result", RESULT, "--testcase", CASE_PATH,
            "--threat", THREAT_S0, "--inventory", INVENTORY]
    for more in (["--cluster", rel("cluster", "K-901")], ["--verdict", rel("verdict", "V-901-1")], ["--seed-threats", SEEDS]):
        assert typed(run, "adjudicate", *argv, *more, at=B5_AT) == 3
        assert "no result of run run-2026-12-17-g0b is on a white-box cluster" in capfd.readouterr().err and state(run) == before
    assert plain(run, log) == 0, capfd.readouterr().err


def test_a_test_on_a_white_box_cluster_is_one_of_its_seeds_threat(tmp_path, monkeypatch, capfd):
    """E-TRACE-SEED: the seed of the cluster has another threat than the one the testcase is of."""
    run = ran(tmp_path, monkeypatch, capfd, seeded={"K-901": THREAT}, threat_names="K-901")
    other = json.loads((run.root / THREAT).read_text(encoding="utf-8"))["threat_id"]
    assert [(s["source_cluster_id"], s["threat_id"]) for s in json.loads((run.root / SEEDS).read_text(encoding="utf-8"))["seeds"]] == [("K-901", other)]
    refused(run, capfd, "have no seed of cluster K-901 with threat T-033", "(E-TRACE-SEED)")


def test_no_job_is_planned_on_a_cluster_g2_rejected(tmp_path, monkeypatch, capfd):
    """Its version after W3's is the one of its rejection: it is no seed, and B5 never has a result on it."""
    run = ran(tmp_path, monkeypatch, capfd, buckets=(HIGH, HIGH), rejected=["K-902"], seeded={"K-901": THREAT}, threat_names="K-902",
              case_names="K-902", planned=3)
    assert "has a verdict after W3's (of its tests, or of its rejection at G2): V-902-2" in capfd.readouterr().err
    assert run.record["verdicts"] == ["V-901-1", "V-902-1", "V-902-2"] and not run.record["jobs"]


def test_the_testcase_and_its_threat_name_one_source_cluster(tmp_path, monkeypatch, capfd):
    run = ran(tmp_path, monkeypatch, capfd, buckets=(MEDIUM, MEDIUM), seeded={"K-901": THREAT_S0, "K-902": THREAT}, threat_names="K-901",
              case_names="K-902")
    refused(run, capfd, "testcase TC-033-02 names the source cluster K-902, its threat T-033 names K-901", clusters=["K-902"])


def test_a_second_time_writes_nothing_and_a_record_that_lost_the_version_gets_it_back(tmp_path, monkeypatch, capfd):
    run = ran(tmp_path, monkeypatch, capfd)
    before = copy.deepcopy(run.record)
    assert adjudicate(run) == 0, capfd.readouterr().err
    capfd.readouterr()
    after, saved = state(run), copy.deepcopy(run.record)
    assert adjudicate(run, at=t(MON, "21:50:00")) == 0, capfd.readouterr().err
    assert json.loads(capfd.readouterr().out) == {"verdicts": [], "already": ["V-901-2"], "waiting": {}}
    assert state(run) == after
    # the version is in the log and the record was not saved: typed again with the versions the record has
    run.record = before
    assert adjudicate(run, at=t(MON, "21:50:00")) == 0, capfd.readouterr().err
    assert [v["verdict_id"] for v in json.loads(capfd.readouterr().out)["verdicts"]] == ["V-901-2"]
    assert run.record == saved and state(run)[0] == after[0] and run.errors() == []
    # a version of the log that the results no longer make is not written over
    version = got(run, "verdict", "V-901-2")
    put(run, "verdict", "V-901-2", {**version, "score": 0.5})
    refused(run, capfd, "verdict V-901-2 is not the one an anchored verdict_changed", at=t(MON, "21:50:00"))


def test_the_cluster_waits_for_its_jobs_and_takes_none_after_its_version(tmp_path, monkeypatch, capfd):
    from test_issue_360_b5_adjudicate import plan

    run = ran(tmp_path, monkeypatch, capfd)
    assert plan(run, "job-later") == 0, capfd.readouterr().err
    capfd.readouterr()
    before = state(run)
    assert adjudicate(run) == 4
    out, err = capfd.readouterr()
    assert json.loads(out) == {"verdicts": [], "already": [], "waiting": {"K-901": ["job-later"]}}
    assert "cluster K-901 has no verdict yet" in err and state(run)[0] == before[0]
    del run.record["jobs"]["job-later"]
    assert adjudicate(run) == 0, capfd.readouterr().err
    capfd.readouterr()
    assert plan(run, "job-later") == 3
    assert "has a verdict after W3's (of its tests, or of its rejection at G2): V-901-2" in capfd.readouterr().err
    assert list(run.record["jobs"]) == [JOB_ID]


def test_which_version_of_a_white_box_cluster_closes_it_to_jobs():
    from vibecheck.runs.b5 import adjudicated

    def closed(*verdicts, source="K-901"):
        try:
            return adjudicated({"run_id": "run-x", "verdicts": list(verdicts)}, {"source_cluster_id": source, "threat_id": "T-033"})
        except ValueError as no_number:
            return str(no_number)
    assert closed("V-901-1") is None and closed() is None
    assert (closed("V-901-1", "V-901-2"), closed("V-901-1", "V-901-3", "V-901-2")) == ("V-901-2", "V-901-3")
    # the versions of other clusters: K-9011, K-90, and one that is no version id
    assert closed("V-9011-2", "V-90-2", "V-902-2", "V-901-x", "V-901-1") is None


def test_the_next_version_of_a_tool_only_cluster(monkeypatch):
    from test_issue_360_b5_adjudicate import cluster_of, judged_case, verdict_of

    cluster = {**cluster_of(), "origin": "tool_only", "cluster_id": "K-901"}
    first = verdict_of(judged_case(), monkeypatch=monkeypatch, cluster=cluster)
    before = {"verdict_id": "V-901-4", "status": "UNCORROBORATED"}
    later = verdict_of(judged_case(), monkeypatch=monkeypatch, cluster=cluster, before=before, g2_decision_ref="GR-G2-x")
    assert (first["verdict_id"], first["supersedes_verdict_id"], first["g2_decision_ref"]) == ("V-901-1", None, None)
    assert {k: v for k, v in later.items() if v != first[k]} == {"verdict_id": "V-901-5", "supersedes_verdict_id": "V-901-4", "g2_decision_ref": "GR-G2-x"}
    passed = verdict_of(judged_case("PASS", 0, "E_pass"), monkeypatch=monkeypatch, cluster=cluster, before=before)
    assert passed["rule_trace"][0] == "R2:tool_only cluster,no votes,independent_sources=0"
