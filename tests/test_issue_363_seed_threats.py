# SPDX-License-Identifier: Apache-2.0
"""#363, the first part: a run that tests afterwards keeps its white-box clusters. G2 decides clusters one by one, what
it rejected gets the version that says so, and W5 leaves the seed threats without ending the run; a job then runs a
testcase of a seed's cluster, and the validator has nothing to say of the bundle at any of these points.

Before: a black-box run had no white-box cluster (W5 ended a white-box run with its report), a G2 decided a file by its
name, which the validator looks up as a cluster and does not find, and nothing wrote seed threats."""

import copy
import json
from types import SimpleNamespace

import pytest
import yaml
from s2chain import INVENTORY, ITEMS, THREAT, THREAT_S0, place
from test_audit_log import Z3_KEY, z3
from test_g0b_gate_writer import EVENING, G1_AT, INVARIANTS, Run, key, new_bundle
from test_gate_timing_check import MON, t
from test_gate_writer import KEYS
from test_issue_302_target_checks import command as check_command
from test_issue_303_execute_job import G4_AT, JOB_AT, out_of, result
from test_issue_310_job_proxy import pytestmark as needs_proxy
from test_issue_312_ownership import APP, PATH, TOKEN, store
from test_issue_314_http_executor import CASE, CASE_PATH, JOB_ID, shifted
from test_issue_357_whole_run import CLAIM_AT, COMMIT, G0B_AT, G3_AT, OWN_AT, the_examples_roe, typed, w0
from test_roe_gate_approver_check import ERIN, FRANK, decide, g4, people

from vibecheck import __main__ as cli
from vibecheck.gates import Approver, decide_g1, decide_gate
from vibecheck.keys.canonical import approval_hash, content_hash
from vibecheck.keys.secret_store import STORE_ENV
from vibecheck.runs.manifest import write_run
from vibecheck.runs.seeds import seeds_path
from vibecheck.runs.w1 import record_w1
from vibecheck.runs.w3 import adjudicate_w3_tool_only

EXAMPLES = "docs/schemas/examples/"
W1_AT, W3_AT, G2_AT, G2_LATER, W5_AT = (t(MON, x) for x in ("20:55:10", "20:55:20", "20:55:30", "20:55:35", "20:55:40"))
HIGH, MEDIUM = ("authz", "CWE-639"), ("config", "CWE-16")           # the rubric's base severity of the bucket
T_SEED = "T-033"                                                    # the threat of THREAT_S0, whose testcase the job runs
WHY = "no W4 test in this run"


def found(bucket, cwe, n):
    """A result of a W1 check, as export_sarif leaves it: a file, a symbol and a CWE bucket, so it forms a cluster."""
    return SimpleNamespace(adapter="rules:rls", tool_version="1.0.0", rule_id=f"rule-{n}", cwe=(cwe,), cwe_bucket=bucket,
                           location=SimpleNamespace(file="routes/invoices.ts", line_start=40 + n, symbol=f"handler{n}"),
                           sarif_ref="sha256:" + f"{n:02x}" * 32)


def white_run(tmp_path, *buckets, url="http://localhost:1", g1_says=None):
    """A black-box run after G1 with W1's clusters (one for each of `buckets`, K-901 on) and their W3 verdicts, as files."""
    root = new_bundle(tmp_path)
    the_examples_roe(root, url)
    run = Run(root, g1=None)
    place(root)
    w0(run)
    opened, decided = G1_AT[EVENING]
    run.store(decide_g1(root, run.writer, run.record, invariants=INVARIANTS, approvers=[Approver("frank", "app_owner", key("frank"))],
                        gate_record_id="GR-G1-newg0b", opened_at=opened, at=decided, countersigner=z3(root), allow_test_keys=True,
                        decisions_doc=g1_says and {"run_id": run.record["run_id"], "gate": "G1", "gate_id": "GR-G1-newg0b", "answers": [], "decisions": [
                            {"item_id": i, "decision": d, "note": "not ours", "risk_override": None, "carried_from": None, "edited_item": None}
                            for i, d in g1_says.items()]}))
    inventory = json.loads((root / INVENTORY).read_text(encoding="utf-8"))
    invariants = yaml.safe_load((root / INVARIANTS).read_text(encoding="utf-8"))
    clusters = record_w1(run.writer, run.record, [found(*b, n) for n, b in enumerate(buckets or [HIGH], 1)], at=W1_AT, countersigner=z3(root),
                         next_cluster_number=901, inventory=inventory, invariants=invariants, allow_test_keys=True)
    verdicts = adjudicate_w3_tool_only(root, run.writer, run.record, clusters, at=W3_AT, countersigner=z3(root))
    for kind, key_, docs in (("cluster", "cluster_id", clusters), ("verdict", "verdict_id", verdicts)):
        for doc in docs:
            put(run, kind, doc[key_], doc)
    run.manual = [f"{i['requirement_id']}={WHY}" for i in invariants["invariants"]]
    return run


def rel(kind, ident):
    return EXAMPLES + f"{kind}.{ident.lower()}.example.json"


def put(run, kind, ident, doc):
    (run.root / rel(kind, ident)).write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def got(run, kind, ident):
    return json.loads((run.root / rel(kind, ident)).read_text(encoding="utf-8"))


def g2(run, *cluster_ids, says=None, at=G2_AT, gate_record_id="GR-G2-seeds", who=(ERIN,), outcome="APPROVED"):
    """The stored G2 record on these clusters, or the ValueError that refused it. `says`: {cluster id: (decision, note)}."""
    decisions = None if says is None else {
        "run_id": run.record["run_id"], "gate": "G2", "gate_id": gate_record_id,
        "decisions": [{"item_id": cid, "decision": decision, "note": note, "risk_override": None, "carried_from": None, "edited_item": None}
                      for cid, (decision, note) in says.items()], "answers": []}
    try:
        record = decide_gate(run.root, run.writer, run.record, gate="G2", approvers=people(*who), gate_record_id=gate_record_id,
                             opened_at=at, at=at, countersigner=z3(run.root), items=[rel("cluster", c) for c in cluster_ids],
                             decisions_doc=decisions, outcome=outcome, allow_test_keys=True)
    except ValueError as refused:
        return refused
    return run.store(record)


def log_args(run):
    return ["--audit-log", str(run.log), "--z3-key", str(Z3_KEY), "--anchor-state", str(z3(run.root)._path)]


def threat_for(run, cluster_id):
    """A threat B2 modeled from the cluster (T-9nn for K-9nn), as a file."""
    threat = json.loads((run.root / THREAT_S0).read_text(encoding="utf-8"))
    put(run, "threat", "T-" + cluster_id[2:], {**threat, "threat_id": "T-" + cluster_id[2:], "source_cluster_id": cluster_id,
                                                   "attack_tree_ref": threat["attack_tree_ref"].replace(threat["threat_id"], "T-" + cluster_id[2:])})
    return rel("threat", "T-" + cluster_id[2:])


def seed(run, *, clusters=None, verdicts=None, threats=..., none_for=(), manual=..., at=W5_AT):
    """`vibecheck run seed-threats` as a person types it; every cluster and verdict of the run unless named, and a threat
    for every cluster but those of `none_for` (the ones G2 rejected) unless `threats` are given."""
    if threats is ...:
        threats = [threat_for(run, c) for c in run.record["cluster_ids"] if c not in none_for]
    argv = ["--root", str(run.root), *log_args(run), "--out-dir", str(run.root / EXAMPLES), "--allow-test-keys"]
    for flag, values in (("--cluster", [rel("cluster", c) for c in (run.record["cluster_ids"] if clusters is None else clusters)]),
                         ("--verdict", [rel("verdict", v) for v in (run.record["verdicts"] if verdicts is None else verdicts)]),
                         ("--threat", list(threats)), ("--manual", run.manual if manual is ... else manual)):
        for value in values or []:
            argv += [flag, value]
    return typed(run, "seed-threats", *argv, at=at)


def seeds_of(run):
    path = seeds_path(run.root / EXAMPLES, run.record["run_id"])
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def state(run):
    """What a refused step must leave as it was: the log, the record and the files of the bundle's examples."""
    files = {p.name: p.read_bytes() for p in sorted((run.root / EXAMPLES).iterdir()) if p.is_file() and not p.name.startswith("run.")}
    return run.log.read_bytes(), json.dumps(run.record, sort_keys=True), files


def refused(run, capfd, *words, **how):
    """`run seed-threats` refuses (exit 3) with a message that has `words`, and nothing is written."""
    if "threats" not in how:
        how["threats"] = [threat_for(run, c) for c in run.record["cluster_ids"] if c not in how.pop("none_for", ())]
    before = state(run)
    capfd.readouterr()
    code = seed(run, **how)
    said = capfd.readouterr().err
    assert (code, state(run)) == (3, before), said
    for word in words:
        assert word in said, said
    return said


def errors(run):
    """What the validator says of the bundle before the run's G3. The threat files B2 left (s2chain.place) are the
    examples', reviewed by the G3 of the example run until this run's G3 decides them: that is said of them until then."""
    return [e for e in run.errors() if not (e[0] == "E-THREAT-REVIEW" and (e[1] in (THREAT, THREAT_S0) or "threat.t-9" in e[1]))]


def of_cluster(run, cluster_id):
    """B2's threat with the cluster as its source (the threat file G3 will decide)."""
    threat = json.loads((run.root / THREAT_S0).read_text(encoding="utf-8"))
    (run.root / THREAT_S0).write_text(json.dumps({**threat, "source_cluster_id": cluster_id}, ensure_ascii=False, indent=2), encoding="utf-8")
    return THREAT_S0


# ------------------------------------------------------------------ G2 decides clusters

def test_g2_decides_each_cluster_and_is_approved_whatever_it_says_of_one(tmp_path):
    """Before: a G2 decided one file under its name; the validator looks a G2's item up as a cluster of the run."""
    run = white_run(tmp_path, HIGH, HIGH, MEDIUM)
    record = g2(run, "K-901", "K-902", "K-903", says={"K-901": ("reject", "typed parameters"), "K-902": ("needs_info", "ask the owner")})
    assert not isinstance(record, ValueError), record
    assert [(d["item_id"], d["decision"], d["note"]) for d in record["decisions"]] == [
        ("K-901", "reject", "typed parameters"), ("K-902", "needs_info", "ask the owner"), ("K-903", "accept", None)]
    assert [d["item_sha256"] for d in record["decisions"]] == [approval_hash(got(run, "cluster", c)) for c in ("K-901", "K-902", "K-903")]
    assert (record["outcome"], record["artifact"]["kind"]) == ("APPROVED", "disputed_clusters")
    # the rejection wants its version (E-VERDICT-G2) and the clusters are neither seeds nor report-only yet (E-PIPELINE): of
    # the gate record itself the validator says nothing
    assert {code for code, _, _ in errors(run)} <= {"E-VERDICT-G2", "E-PIPELINE"}


@pytest.mark.parametrize("outcome", ["REJECTED", "NEEDS_INFO", "PARTIALLY_APPROVED"])
def test_a_g2_is_not_rejected_as_a_whole(tmp_path, outcome):
    run = white_run(tmp_path)
    before = state(run)
    assert "G2 as a whole is APPROVED" in str(g2(run, "K-901", outcome=outcome))
    assert state(run) == before


def test_g2_decides_only_white_box_clusters_of_the_run(tmp_path):
    run = white_run(tmp_path)
    cluster = got(run, "cluster", "K-901")
    for change, word in (({"run_id": "run-2026-09-23-001"}, "run run-2026-09-23-001"), ({"origin": "black_box", "threat_id": "T-033"}, "origin black_box")):
        put(run, "cluster", "K-901", {**cluster, **change})
        before = state(run)
        said = str(g2(run, "K-901"))
        assert "is not a white-box cluster of run" in said and word in said, said
        assert state(run) == before
    put(run, "cluster", "K-777", {**cluster, "cluster_id": "K-777"})
    assert "K-777 is not a white-box cluster of run" in str(g2(run, "K-777"))


def test_no_g2_after_g0b(tmp_path):
    """E-GATE-ORDER: the first decision of each gate follows G0a, G1, G2, G0b."""
    run = white_run(tmp_path)
    assert run.g0b(at=G0B_AT)["outcome"] == "VERIFIED"
    before = state(run)
    said = str(g2(run, "K-901", at=G3_AT))
    assert "G2 cannot be decided after G0b decided" in said, said
    assert state(run) == before


def test_a_lite_g2_only_acknowledges(tmp_path, monkeypatch):
    """E-GATE-OUTCOME: with assurance_profile lite every G2 decision is needs_info."""
    import vibecheck.runs.w3 as w3

    run, kept = white_run(tmp_path, HIGH, HIGH), w3._load
    monkeypatch.setattr(w3, "_load", lambda root, record, name: {**kept(root, record, name), "assurance_profile": "lite"}
                        if name == "engagement.yaml" else kept(root, record, name))
    before = state(run)
    for says in (None, {"K-901": ("needs_info", "read")}, {"K-901": ("needs_info", "read"), "K-902": ("accept", None)}):
        said = str(g2(run, "K-901", "K-902", says=says))
        assert "assurance_profile lite" in said and "every decision is needs_info; " + ("K-901, K-902" if says is None else "K-902") in said, said
        assert state(run) == before
    assert not isinstance(g2(run, "K-901", "K-902", says={"K-901": ("needs_info", "read"), "K-902": ("needs_info", "read")}), ValueError)


def test_gate_approve_takes_the_clusters_of_a_g2_as_items(tmp_path, capfd):
    run = white_run(tmp_path)
    path, out = run.root / "run.json", run.root / EXAMPLES / "gate-record.gr-g2-cli.example.json"
    write_run(path, run.record)
    argv = ["gate", "approve", "--gate", "G2", "--root", str(run.root), "--run", str(path), *log_args(run), "--gate-record-id", "GR-G2-cli",
            "--approver", f"erin:security_reviewer:{KEYS / 'erin.TEST_ONLY.pem'}", "--at", G2_AT, "--out", str(out), "--allow-test-keys"]
    assert cli.main([*argv, "--item", rel("cluster", "K-901")]) == 0, capfd.readouterr().err
    assert [d["item_id"] for d in json.loads(out.read_text(encoding="utf-8"))["decisions"]] == ["K-901"]
    with pytest.raises(SystemExit):
        cli.main(argv)                                  # a G2 with no item
    with pytest.raises(SystemExit):
        cli.main([*argv, "--subject", rel("cluster", "K-901")])


# ------------------------------------------------------------------ the seed threats

def test_every_cluster_that_is_not_rejected_is_a_seed_and_the_run_goes_on(tmp_path, capfd):
    run = white_run(tmp_path, HIGH, MEDIUM)
    assert got(run, "verdict", "V-901-1")["status"] == got(run, "verdict", "V-902-1")["status"] == "UNCORROBORATED"
    assert (got(run, "cluster", "K-901")["severity"], got(run, "cluster", "K-902")["severity"]) == ("high", "medium")
    assert not isinstance(g2(run, "K-901"), ValueError)                          # K-902 is not in the queue: no one decides it
    lines = len(run.events())
    assert seed(run, threats=[of_cluster(run, "K-901"), threat_for(run, "K-902")]) == 0, capfd.readouterr().err
    assert json.loads(capfd.readouterr().out) == {"seeds": {"ST-001": "K-901", "ST-002": "K-902"}, "rejected": [], "verdicts": [], "already": False}
    document = seeds_of(run)
    assert document["seeds"] == [
        {"seed_id": "ST-001", "source_cluster_id": "K-901", "verdict_id": "V-901-1", "cluster_status": "UNCORROBORATED", "cwe_bucket": "authz",
         "threat_id": T_SEED, "disputed_after_g2": False, "reason": "UNCORROBORATED (G2 accept)"},
        {"seed_id": "ST-002", "source_cluster_id": "K-902", "verdict_id": "V-902-1", "cluster_status": "UNCORROBORATED", "cwe_bucket": "config",
         "threat_id": "T-902", "disputed_after_g2": False, "reason": "UNCORROBORATED (not in the G2 queue)"}]
    assert (document["run_id"], document["generated_at"]) == (run.record["run_id"], W5_AT)
    stored, anchor = run.events()[lines:]
    assert (stored["event_type"], stored["node"], stored["zone"], stored["payload"]) == (
        "artifact_stored", "W5", "Z1", {"artifact": "seed-threats", "sha256": content_hash(document)})
    assert (anchor["event_type"], anchor["payload"]["reason"]) == ("audit_anchor", "w5_seed_threats")
    assert (run.record["seed_threats_ref"], run.record["status"], run.record["current_node"] is not None) == (content_hash(document), "RUNNING", True)
    assert run.record["w4_manual_requirements"] == [{"requirement_id": m.partition("=")[0], "reason": WHY} for m in run.manual]
    assert errors(run) == []


def test_what_g2_rejected_gets_its_version_and_is_no_seed(tmp_path, capfd):
    """docs/05 R10: the W3 version is what G2 saw; the rejection is a version after it (E-VERDICT-G2)."""
    run = white_run(tmp_path, HIGH, HIGH)
    assert not isinstance(g2(run, "K-901", "K-902", says={"K-902": ("reject", "the query is typed")}), ValueError)
    lines = len(run.events())
    assert seed(run, none_for=["K-902"]) == 0, capfd.readouterr().err
    assert json.loads(capfd.readouterr().out) == {"seeds": {"ST-001": "K-901"}, "rejected": ["K-902"], "verdicts": ["V-902-2"], "already": False}
    assert (run.root / rel("verdict", "V-902-2")).is_file()
    first, version = got(run, "verdict", "V-902-1"), got(run, "verdict", "V-902-2")
    assert {k: v for k, v in version.items() if v != first[k]} == {
        "verdict_id": "V-902-2", "readjudicated_by": "G2_apply", "supersedes_verdict_id": "V-902-1", "g2_decision_ref": "GR-G2-seeds",
        "status": "REJECTED",
        "rule_trace": ["R10:G2 GR-G2-seeds rejected K-902 and no G4-approved replayed black-box proof overrides it->REJECTED"]}
    changed, anchor, stored, _ = run.events()[lines:]
    assert (changed["event_type"], changed["node"], changed["actor"]["id"], changed["payload"]) == (
        "verdict_changed", "G2", "aggregator", {"verdict_id": "V-902-2", "status": "REJECTED", "verdict_sha256": content_hash(version)})
    assert (anchor["payload"]["reason"], stored["event_type"]) == ("g2_apply", "artifact_stored")
    assert run.record["verdicts"] == ["V-901-1", "V-902-1", "V-902-2"]
    assert [s["source_cluster_id"] for s in seeds_of(run)["seeds"]] == ["K-901"]
    assert errors(run) == []


def test_a_step_that_stopped_after_the_rejections_goes_on(tmp_path, capfd, monkeypatch):
    """The version of a rejection is written with its line before the seeds are: a step cut between the two is typed again
    with the versions the record has now. A G2 that decides otherwise in between is not the one the version names."""
    import vibecheck.runs.seeds as module

    run = white_run(tmp_path, HIGH, HIGH)
    assert not isinstance(g2(run, "K-901", "K-902", says={"K-902": ("reject", "the query is typed")}), ValueError)
    real = module.write_text_atomic

    def no_seeds(path, text):
        if path.name.startswith("seed-threats."):
            raise OSError("disk full")
        real(path, text)
    monkeypatch.setattr(module, "write_text_atomic", no_seeds)
    assert seed(run, none_for=["K-902"]) == 9
    assert "disk full" in capfd.readouterr().err
    assert (run.record["verdicts"], run.record["seed_threats_ref"], seeds_of(run)) == (["V-901-1", "V-902-1", "V-902-2"], None, None)
    assert [e["event_type"] for e in run.events()[-2:]] == ["verdict_changed", "audit_anchor"]
    monkeypatch.setattr(module, "write_text_atomic", real)
    other = copy.deepcopy(run.record), run.log.read_bytes(), z3(run.root)._path.read_bytes()
    assert seed(run, none_for=["K-902"], at=t(MON, "20:55:45")) == 0, capfd.readouterr().err
    assert json.loads(capfd.readouterr().out) == {"seeds": {"ST-001": "K-901"}, "rejected": ["K-902"], "verdicts": [], "already": False}
    assert errors(run) == []

    def again():
        seeds_path(run.root / EXAMPLES, run.record["run_id"]).unlink(missing_ok=True)
        (run.root / rel("verdict", "V-901-2")).unlink(missing_ok=True)
        run.record = copy.deepcopy(other[0])
        run.log.write_bytes(other[1])
        z3(run.root)._path.write_bytes(other[2])
    # a G2 in between on the cluster whose rejection has its version: refused, whatever it says (review of PR 367: it was
    # decided, and the step then refused for good, the version naming a G2 that was no longer the latest)
    again()
    for says in (("needs_info", "look again"), ("reject", "still typed")):
        before = state(run)
        said = str(g2(run, "K-902", says={"K-902": says}, at=t(MON, "20:55:42"), gate_record_id="GR-G2-again"))
        assert "the rejection of K-902 at an earlier G2 was applied (V-902-2)" in said and "abort the run" in said, said
        assert state(run) == before
    # and were there such a G2, the step would not go on from it
    import vibecheck.gates.decide as gates
    with monkeypatch.context() as patched:
        patched.setattr(gates, "g2_problems", lambda *a: [])
        assert not isinstance(g2(run, "K-902", says={"K-902": ("needs_info", "look again")}, at=t(MON, "20:55:42"), gate_record_id="GR-G2-again"),
                              ValueError)
    refused(run, capfd, "V-902-2 names the G2 record GR-G2-seeds", "the latest G2 that decided K-902 is GR-G2-again", "abort the run",
            none_for=["K-902"], at=t(MON, "20:55:45"))
    # a G2 in between that rejects the other cluster: its version has its own line and anchor (review of PR 367: the
    # anchor of the first rejection was taken for it, and the line was not written)
    again()
    assert not isinstance(g2(run, "K-901", says={"K-901": ("reject", "typed too")}, at=t(MON, "20:55:42"), gate_record_id="GR-G2-again"), ValueError)
    lines = len(run.events())
    assert seed(run, none_for=["K-901", "K-902"], at=t(MON, "20:55:45")) == 0, capfd.readouterr().err
    assert json.loads(capfd.readouterr().out) == {"seeds": {}, "rejected": ["K-901", "K-902"], "verdicts": ["V-901-2"], "already": False}
    changed, anchor = run.events()[lines:lines + 2]
    assert (changed["event_type"], changed["payload"].get("verdict_id"), anchor["event_type"], anchor["payload"].get("reason")) == (
        "verdict_changed", "V-901-2", "audit_anchor", "g2_apply")
    assert errors(run) == []


def test_a_step_cut_before_its_record_was_saved_gets_its_versions_and_anchors_back(tmp_path, capfd):
    """Review of PR 367: the second time only named the seeds, and the record lacked the version and two anchors."""
    run = white_run(tmp_path, HIGH, HIGH)
    assert not isinstance(g2(run, "K-901", "K-902", says={"K-902": ("reject", "the query is typed")}), ValueError)
    before = copy.deepcopy(run.record)
    assert seed(run, none_for=["K-902"]) == 0, capfd.readouterr().err
    saved = copy.deepcopy(run.record)
    assert len(saved["audit_anchors"]) == len(before["audit_anchors"]) + 2 and capfd.readouterr()
    run.record = before                                                      # the log has the step, the record does not
    lines = run.log.read_bytes()
    assert seed(run, none_for=["K-902"], manual=None, at=t(MON, "20:55:45")) == 0, capfd.readouterr().err
    assert json.loads(capfd.readouterr().out)["already"] is False
    assert run.log.read_bytes() == lines
    assert {**run.record, "w4_manual_requirements": saved["w4_manual_requirements"]} == saved
    run.record = copy.deepcopy(before)
    assert seed(run, none_for=["K-902"], at=t(MON, "20:55:45")) == 0, capfd.readouterr().err
    capfd.readouterr()
    assert run.record == saved and errors(run) == []
    assert seed(run, none_for=["K-902"], at=t(MON, "20:55:50")) == 0 and json.loads(capfd.readouterr().out)["already"] is True


def test_every_seed_has_its_threat_when_the_seeds_are_written(tmp_path, capfd):
    """Review of PR 367: a seed without a threat was written, and after G3 every seed has one (E-PIPELINE); the document
    is pinned once."""
    run = white_run(tmp_path, MEDIUM, MEDIUM, HIGH)
    assert not isinstance(g2(run, "K-903", says={"K-903": ("reject", "no")}), ValueError)
    refused(run, capfd, "no threat given names the cluster(s) K-901, K-902", "the threats are given now", threats=[])
    refused(run, capfd, "no threat given names the cluster(s) K-902", threats=[threat_for(run, "K-901")])
    assert seed(run, none_for=["K-903"]) == 0, capfd.readouterr().err
    assert [s["threat_id"] for s in seeds_of(run)["seeds"]] == ["T-901", "T-902"]


def test_no_g2_once_the_seeds_are_written(tmp_path, capfd):
    """Review of PR 367: a G2 after the seeds rejected a cluster that stayed a seed, with no version (E-VERDICT-G2)."""
    run = white_run(tmp_path, MEDIUM)
    assert seed(run) == 0, capfd.readouterr().err
    before = state(run)
    said = str(g2(run, "K-901", says={"K-901": ("reject", "no")}, at=t(MON, "20:55:45")))
    assert "the seed threats of run run-2026-12-17-g0b are written" in said and "not decided at G2 after them" in said, said
    assert state(run) == before



def test_a_later_g2_is_the_one_that_counts(tmp_path, capfd):
    run = white_run(tmp_path)
    assert not isinstance(g2(run, "K-901", says={"K-901": ("reject", "no")}), ValueError)
    assert not isinstance(g2(run, "K-901", says={"K-901": ("needs_info", "look again")}, at=G2_LATER, gate_record_id="GR-G2-again"), ValueError)
    assert seed(run) == 0, capfd.readouterr().err
    assert [(s["source_cluster_id"], s["reason"]) for s in seeds_of(run)["seeds"]] == [("K-901", "UNCORROBORATED (G2 needs_info)")]
    assert run.record["verdicts"] == ["V-901-1"] and errors(run) == []


def test_a_cluster_the_routing_sends_to_g2_is_no_seed_until_g2_decided_it(tmp_path, capfd):
    """E-PIPELINE: an UNCORROBORATED cluster at the protection floor is seen by a person."""
    run = white_run(tmp_path, HIGH, MEDIUM)
    refused(run, capfd, "cluster K-901 is UNCORROBORATED after W3 (rubric severity high)", "no G2 of run")
    # the bucket nobody can place is at the floor too, whatever its severity
    other = white_run(tmp_path / "other", ("other", "CWE-1"))
    assert got(other, "cluster", "K-901")["severity"] not in ("critical", "high")
    refused(other, capfd, "cluster K-901 is UNCORROBORATED", "no G2 of run")


def test_needs_g2_as_the_validator_routes_it():
    from vibecheck.runs.seeds import needs_g2

    def routed(status, severity="low", bucket="config", no_eligible=False):
        return needs_g2({"severity": severity, "cwe_bucket": bucket}, {"status": status, "no_eligible_verifier": no_eligible})
    assert [routed("DISPUTED"), routed("UNCORROBORATED"), routed("LIKELY"), routed("REJECTED", "critical", "other", True)] == [True, False, False, False]
    assert [routed("UNCORROBORATED", s) for s in ("critical", "high", "medium", "info")] == [True, True, False, False]
    assert [routed("UNCORROBORATED", bucket="other"), routed("LIKELY", "high", "other")] == [True, False]
    assert [routed(s, no_eligible=True) for s in ("LIKELY", "CONFIRMED_CORROBORATED", "UNCORROBORATED")] == [True, True, True]
    # review of PR 367: members in two buckets are an uncertain bucket too; the findings are not read, so members count
    members = {"severity": "low", "cwe_bucket": "config", "member_finding_ids": ["F-001"]}
    assert [needs_g2(members, {"status": s, "no_eligible_verifier": False}) for s in ("UNCORROBORATED", "LIKELY")] == [True, False]


def test_the_files_are_those_the_log_and_g2_pin(tmp_path, capfd):
    run = white_run(tmp_path)
    assert not isinstance(g2(run, "K-901"), ValueError)
    cluster, verdict = got(run, "cluster", "K-901"), got(run, "verdict", "V-901-1")
    # a verdict that is not the one W3 logged
    put(run, "verdict", "V-901-1", {**verdict, "status": "REJECTED"})
    refused(run, capfd, "verdict V-901-1 is not the one an anchored verdict_changed", "it changed")
    put(run, "verdict", "V-901-1", verdict)
    # a cluster that is not the one W3 adjudicated: `severity` is in what the verdict pins, not in what G2 approves
    put(run, "cluster", "K-901", {**cluster, "severity": "low"})
    refused(run, capfd, "cluster K-901 is not the one W3 adjudicated", "it changed")
    put(run, "cluster", "K-901", cluster)
    # not every cluster, or not every verdict, of the run
    refused(run, capfd, "are not those of run", clusters=[])
    refused(run, capfd, "are not those of run", verdicts=[])
    # a record of another commit than the run was created for
    run.record["repo_commit"] = "0" * 40
    refused(run, capfd, "its record says " + "0" * 40, "it was changed")
    run.record["repo_commit"] = COMMIT
    # a run that is not RUNNING
    run.record["status"] = "SUSPENDED"
    refused(run, capfd, "is SUSPENDED", "while it is RUNNING")


def test_the_versions_of_a_cluster_are_one_chain_from_its_w3_version():
    from vibecheck.runs.seeds import _heads

    def version(n, before=None, phase="W3_adjudicate", cluster="K-901"):
        return {"verdict_id": f"V-{n}", "cluster_id": cluster, "supersedes_verdict_id": before and f"V-{before}", "readjudicated_by": phase}

    def chain(*versions):
        try:
            return _heads(["K-901"], {v["verdict_id"]: v for v in versions})["K-901"]
        except ValueError as refused:
            return str(refused)
    w3, g2_, b5 = version(1), version(2, 1, "G2_apply"), version(3, 2, "B5_readjudicate")
    assert (chain(w3), chain(b5, w3, g2_, version(9, cluster="K-902"))) == ((w3, w3), (w3, b5))
    for n, versions in ((0, []),                                                # no version: W3 did not adjudicate it
                        (2, [w3, version(4)]),                                  # two versions that supersede nothing
                        (3, [w3, g2_, version(5, 1, "G2_apply")]),              # a version superseded twice
                        (3, [w3, version(6, 7, "G2_apply"), version(7, 6, "G2_apply")]),        # versions beside the chain
                        (1, [version(1, 8)]),                                   # a first version that supersedes one not there
                        (1, [version(1, phase="B5_readjudicate")])):            # a black-box cluster's
        assert chain(*versions) == (f"cluster K-901 has {n} verdict version(s) that are not one chain from its W3 version: W3 adjudicates "
                                    "every cluster of the run, and the seeds are written before the black-box phase (E-PIPELINE, "
                                    "E-VERDICT-CHAIN, E-VERDICT-PHASE)"), versions


def test_a_cluster_changed_after_g2_is_not_what_g2_decided(tmp_path, capfd, monkeypatch):
    """The W3 verdict pins all of the cluster, G2 what it was shown: a G2 on another cluster of the same id decided nothing."""
    run = white_run(tmp_path)
    cluster = got(run, "cluster", "K-901")
    put(run, "cluster", "K-901", {**cluster, "cwes": ["CWE-284"]})
    assert not isinstance(g2(run, "K-901"), ValueError)
    put(run, "cluster", "K-901", cluster)
    refused(run, capfd, "cluster K-901 is not as GR-G2-seeds decided it at G2")


def test_every_approved_invariant_is_left_to_people_with_a_reason(tmp_path, capfd):
    """E-W4-COVERAGE: once a run has seed threats, each G1 invariant has a W4 test or a reason; no W4 test runs here."""
    run = white_run(tmp_path, MEDIUM)
    refused(run, capfd, "the invariants G1 approved for run", "(E-W4-COVERAGE)", manual=[])
    refused(run, capfd, "the invariants G1 approved for run", manual=run.manual[:-1])
    refused(run, capfd, "the invariants G1 approved for run", manual=[*run.manual, "INV-NONE-001=made up"])
    refused(run, capfd, "with a reason", manual=[run.manual[0].partition("=")[0] + "= ", *run.manual[1:]])
    assert seed(run) == 0, capfd.readouterr().err
    assert errors(run) == []
    # an invariant G1 did not accept is not one of them
    other = white_run(tmp_path / "other", MEDIUM, g1_says={"INV-LLM-003": "reject"})
    assert sorted(m.partition("=")[0] for m in other.manual) == ["INV-AC-007", "INV-LLM-003"]
    refused(other, capfd, "the invariants G1 approved for run run-2026-12-17-g0b are ['INV-AC-007'], those left to people")
    assert seed(other, manual=[m for m in other.manual if m.startswith("INV-AC-007=")]) == 0, capfd.readouterr().err


def test_a_threat_names_one_cluster_of_the_run_and_a_seed_has_one(tmp_path, capfd):
    run = white_run(tmp_path, MEDIUM, HIGH)
    assert not isinstance(g2(run, "K-902", says={"K-902": ("reject", "no")}), ValueError)
    refused(run, capfd, "threat T-033 names the cluster None", threats=[THREAT_S0])
    refused(run, capfd, "threat T-033 names the cluster K-777", threats=[of_cluster(run, "K-777")])
    refused(run, capfd, "names the cluster K-902, which is REJECTED", threats=[of_cluster(run, "K-902")])
    of_cluster(run, "K-901")
    other = json.loads((run.root / THREAT).read_text(encoding="utf-8"))
    (run.root / THREAT).write_text(json.dumps({**other, "source_cluster_id": "K-901"}, ensure_ascii=False), encoding="utf-8")
    refused(run, capfd, "a seed has one threat", threats=[THREAT, THREAT_S0])


def test_a_run_has_one_seed_document(tmp_path, capfd):
    """E-AUDIT-ARTIFACT: exactly one anchored artifact_stored pins it. A second time writes nothing; a record that lost
    the step gets it from the log; a file that is not the pinned one is refused."""
    run = white_run(tmp_path, MEDIUM)
    assert seed(run) == 0, capfd.readouterr().err
    capfd.readouterr()
    after, ref = state(run), run.record["seed_threats_ref"]
    assert seed(run, at=t(MON, "20:55:50")) == 0
    assert json.loads(capfd.readouterr().out) == {"seeds": {"ST-001": "K-901"}, "rejected": [], "verdicts": [], "already": True}
    assert state(run) == after
    # the record was not saved after the lines were written
    run.record.update(seed_threats_ref=None, w4_manual_requirements=[])
    assert seed(run, at=t(MON, "20:55:50")) == 0
    assert json.loads(capfd.readouterr().out)["already"] is False
    assert (run.record["seed_threats_ref"], len(run.record["w4_manual_requirements"]), state(run)[0]) == (ref, len(run.manual), after[0])
    assert errors(run) == []
    document = seeds_of(run)
    seeds_path(run.root / EXAMPLES, run.record["run_id"]).write_text(json.dumps({**document, "seeds": []}), encoding="utf-8")
    said = refused(run, capfd, "is not the seed threats the log of run", "a run has one seed document")
    assert "seed-threats." in said


def test_the_seeds_are_written_before_g3(tmp_path, capfd, monkeypatch):
    run = white_run(tmp_path, MEDIUM)
    assert typed(run, "claim", *log_args(run), "--claimant", f"erin:security_reviewer:{KEYS / 'erin.TEST_ONLY.pem'}", "--at", CLAIM_AT,
                 "--allow-test-keys") == 0
    assert run.g0b(at=G0B_AT)["outcome"] == "VERIFIED"
    monkeypatch.setitem(ITEMS, "G3", [THREAT, THREAT_S0])
    assert not isinstance(decide(run, "G3", ERIN, FRANK, at=G3_AT, gate_record_id="GR-G3-threat"), ValueError)
    refused(run, capfd, "has a G3 decision", "written before it", at=t(MON, "21:02:00"))


# ------------------------------------------------------------------ the whole run

@needs_proxy
def test_a_job_runs_a_testcase_of_a_seeds_cluster_and_the_validator_has_nothing_to_say(tmp_path, monkeypatch, capfd):
    """W1, W3, G2 and the seeds in the run of #357, then its job on the example app: the result names the white-box
    cluster. B5 does not write that cluster's next version yet (the next part of #363)."""
    from app import InvoicesTwinServer

    served = tmp_path / "served"
    served.mkdir()
    (served / PATH.rpartition("/")[2]).write_text(TOKEN, encoding="utf-8")
    shifted(monkeypatch)
    monkeypatch.setenv(STORE_ENV, str(store(tmp_path)))
    with InvoicesTwinServer(mode="vulnerable", well_known=served, build_id=COMMIT) as app:
        run = white_run(tmp_path, HIGH, url=app.base_url.replace("127.0.0.1", "localhost"))
        root, log = run.root, log_args(run)
        assert not isinstance(g2(run, "K-901"), ValueError)
        assert seed(run, threats=[of_cluster(run, "K-901")]) == 0, capfd.readouterr().err
        assert errors(run) == []
        assert typed(run, "claim", *log, "--claimant", f"erin:security_reviewer:{KEYS / 'erin.TEST_ONLY.pem'}", "--at", CLAIM_AT,
                     "--allow-test-keys") == 0
        assert run.g0b(at=G0B_AT)["outcome"] == "VERIFIED"
        monkeypatch.setitem(ITEMS, "G3", [THREAT, THREAT_S0])
        assert not isinstance(decide(run, "G3", ERIN, FRANK, at=G3_AT, gate_record_id="GR-G3-threat"), ValueError)
        assert check_command(run, "ownership-check", "own-1", "--at", OWN_AT, "--target", APP) == 0
        (root / CASE_PATH).write_text(json.dumps({**copy.deepcopy(CASE), "source_cluster_id": "K-901"}, ensure_ascii=False), encoding="utf-8")
        monkeypatch.setitem(ITEMS, "G4", [CASE_PATH])
        g4(run, at=G4_AT)
        assert typed(run, "plan-job", "--root", str(root), "--job-id", JOB_ID, "--testcase", CASE_PATH, "--target", APP, "--inventory", INVENTORY) == 0
        capfd.readouterr()
        assert typed(run, "execute-job", "--root", str(root), *log, "--job-ledger", str(root / "ledger.sqlite"), "--job-id", JOB_ID,
                     "--testcase", CASE_PATH, "--out", str(out_of(run, JOB_ID)), "--allow-test-keys", at=JOB_AT) == 0, capfd.readouterr().err
    got_result = result(run, JOB_ID)
    assert (got_result["outcome"], got_result["cluster_ids"], run.record["jobs"][JOB_ID]["status"]) == ("FAIL", ["K-901"], "EXECUTED")
    assert seeds_of(run)["seeds"][0]["threat_id"] == CASE["threat_id"] == T_SEED
    assert run.errors() == []
