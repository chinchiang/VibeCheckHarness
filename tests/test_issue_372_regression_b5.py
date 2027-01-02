# SPDX-License-Identifier: Apache-2.0
"""#372, the fourth part (c): the B5 of a regression run makes the carried cluster of a draft and its verdict."""
import copy
import json
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
import yaml
from s2chain import EXAMPLES, INVENTORY, ITEMS, THREAT_S0
from test_audit_log import ROOT, Z3_KEY, z3
from test_gate_timing_check import MON, t
from test_gate_writer import semantic_errors
from test_issue_302_target_checks import command as check_command
from test_issue_310_job_proxy import PYTHON, pytestmark  # noqa: F401 -- the mark skips this file without a proxy
from test_issue_312_ownership import APP
from test_issue_314_http_executor import CASE_PATH
from test_issue_357_whole_run import REDACTION
from test_issue_357_whole_run import typed as run_command
from test_issue_360_b5_adjudicate import CASE, cluster_of, judged_case, verdict_of
from test_issue_372_regression_g3 import after_g0b, g3
from test_issue_372_regression_start import FIXED_COMMIT, NEW, new_files
from test_roe_gate_approver_check import ERIN, decide

from vibecheck.audit import AuditWriter
from vibecheck.executor.http_executor import HttpExecutor
from vibecheck.keys.canonical import content_hash
from vibecheck.runs import b5
from vibecheck.runs import execute_job as ex
from vibecheck.runs.manifest import write_run
from vibecheck.runs.w0 import record_w0
from vibecheck.scope_proxy import job_proxy

W0_AT, OWN_AT, G4_AT, JOB_AT, B5_AT = (t(MON, x) for x in ("22:31:00", "22:33:00", "22:36:00", "22:45:00", "22:52:00"))
JOB = "job-http-002"
RESULT = EXAMPLES + f"testresult.{JOB}.example.json"
INVENTORY_NOW = INVENTORY.replace("inventory.", "inventory.regression.")
SOURCE, SOURCE_VERDICT = EXAMPLES + "cluster.k-406584953955.example.json", EXAMPLES + "verdict.v-406584953955-1.example.json"
CARRIED, VERDICT = "K-674874978483", "V-674874978483-1"            # reserved_cluster_id of the run and the threat


class Reg:
    """The regression run as the helpers of the other steps take a run: its record, its log, its folder."""

    def __init__(self, run):
        self.parent, self.root, self.examples = run, run.root, run.examples
        self.out, self.log = new_files(run)
        self.record = json.loads(self.out.read_text(encoding="utf-8"))
        self.writer = AuditWriter(self.log, run_id=NEW, engagement_id=self.record["engagement_id"], data_class=self.record["data_class"])
        self.args = ["--audit-log", str(self.log), "--z3-key", str(Z3_KEY), "--anchor-state", str(z3(self.root)._path)]

    def store(self, gate_record):
        path = self.examples / f"gate-record.{gate_record['gate_record_id'].lower()}.example.json"
        path.write_text(json.dumps(gate_record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return gate_record

    def save(self):
        write_run(self.out, self.record)

    def errors(self):
        self.save()
        return semantic_errors(self.root)


def job_time(monkeypatch, at):
    """The run is in October 2026; the proxy has the time of this host (test_issue_314_http_executor.shifted)."""
    real = job_proxy.JobProxies.open_job

    def open_job(self, run_id, job_id, testcase, roe, *, expires_at, **options):
        left = datetime.fromisoformat(expires_at) - datetime.fromisoformat(at)
        soon = min(datetime.now(UTC) + left, datetime.fromisoformat(expires_at) if left.total_seconds() < 0 else datetime.max.replace(tzinfo=UTC))
        return real(self, run_id, job_id, testcase, roe, expires_at=soon.isoformat(), **options)
    monkeypatch.setattr(job_proxy.JobProxies, "open_job", open_job)
    monkeypatch.setattr(ex, "configured_executor", lambda: HttpExecutor(PYTHON, now=lambda: datetime.fromisoformat(at)))


def port_of(run):
    roe = yaml.safe_load((run.root / "docs" / "examples" / "roe.yaml").read_text(encoding="utf-8"))
    return int(next(x for x in roe["targets"] if x["id"] == APP)["base_url"].rpartition(":")[2])


def w0(reg):
    """The inventory of the regression run: B3 reads the run's own (runs.jobs)."""
    def of(rel, **more):
        return {**json.loads((ROOT / rel).read_text(encoding="utf-8")), "run_id": NEW, "repo_commit": FIXED_COMMIT, **more}
    redaction = of(REDACTION)
    found = SimpleNamespace(inventory=of(INVENTORY, redaction_map_ref=content_hash(redaction)), redaction_map=redaction)
    for rel, doc in zip((INVENTORY_NOW, REDACTION.replace(".example", ".regression.example")),
                        record_w0(reg.writer, reg.record, found, at=W0_AT, countersigner=z3(reg.root)), strict=True):
        (reg.root / rel).write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def job_done(tmp_path, monkeypatch, capfd, mode="fixed"):
    """The regression run with the testcase of its draft run again, on the app as it is after the fix (`mode`)."""
    from app import InvoicesTwinServer

    run = after_g0b(tmp_path, monkeypatch, capfd)
    assert g3(run) == 0, capfd.readouterr().err
    reg = Reg(run)
    w0(reg)
    job_time(monkeypatch, JOB_AT)
    monkeypatch.setitem(ITEMS, "G4", [CASE_PATH])
    with InvoicesTwinServer(mode=mode, port=port_of(run), well_known=tmp_path / "served", build_id=FIXED_COMMIT):
        assert check_command(reg, "ownership-check", "own-2", "--at", OWN_AT, "--target", APP) == 0, capfd.readouterr().err
        assert not isinstance(decide(reg, "G4", ERIN, at=G4_AT, gate_record_id="GR-G4-reg"), ValueError)
        assert run_command(reg, "plan-job", "--root", str(reg.root), "--job-id", JOB, "--testcase", CASE_PATH, "--target", APP,
                           "--inventory", INVENTORY_NOW) == 0, capfd.readouterr().err
        assert run_command(reg, "execute-job", "--root", str(reg.root), *reg.args, "--job-ledger", str(reg.root / "ledger.sqlite"),
                           "--job-id", JOB, "--testcase", CASE_PATH, "--out", str(reg.root / RESULT), "--allow-test-keys",
                           at=JOB_AT) == 0, capfd.readouterr().err
    capfd.readouterr()
    return reg


def parent_args(reg, *, run=True, log=True, plans=True, clusters=(SOURCE,), verdicts=(SOURCE_VERDICT,)):
    out = (["--parent-run", str(reg.examples / "run.newg0b.example.json")] if run else []) \
        + (["--parent-audit-log", str(reg.parent.log)] if log else []) + (["--plans-dir", str(reg.examples)] if plans else [])
    for flag, paths in (("--parent-cluster", clusters), ("--parent-verdict", verdicts)):
        for path in paths:
            out += [flag, path]
    return out


def adjudicate(reg, **parent):
    """`vibecheck run adjudicate` of the regression run as a person types it: its exit code."""
    return run_command(reg, "adjudicate", "--root", str(reg.root), *reg.args, "--out-dir", str(reg.examples), "--allow-test-keys",
                       "--result", RESULT, "--testcase", CASE_PATH, "--threat", THREAT_S0, "--inventory", INVENTORY_NOW,
                       *parent_args(reg, **parent), at=B5_AT)


def made(reg):
    return tuple(json.loads((reg.examples / f"{kind}.{name.lower()}.example.json").read_text(encoding="utf-8"))
                 for kind, name in (("cluster", CARRIED), ("verdict", VERDICT)))


@pytest.mark.parametrize("mode, outcome, status, trace, cls", [
    ("fixed", "PASS", "FIXED", ["R14:->FIXED"], "E_pass"),
    # the fix did not work: the test proves the defect again, on the new commit
    ("vulnerable", "FAIL", "CONFIRMED_EXECUTABLE", ["R1:->CONFIRMED_EXECUTABLE"], "E_proof"),
])
def test_the_cluster_of_a_regression_run_is_carried_from_its_parent(tmp_path, monkeypatch, capfd, mode, outcome, status, trace, cls):
    reg = job_done(tmp_path, monkeypatch, capfd, mode)
    result = json.loads((reg.root / RESULT).read_text(encoding="utf-8"))
    assert (result["outcome"], result["cluster_ids"], result["observed_build_id"]) == (outcome, [CARRIED], FIXED_COMMIT)
    assert adjudicate(reg) == 0, capfd.readouterr().err
    cluster, verdict = made(reg)
    source = json.loads((reg.root / SOURCE).read_text(encoding="utf-8"))
    assert cluster["carried_from"] == {"run_id": reg.parent.record["run_id"], "cluster_id": source["cluster_id"],
                                       "fingerprint": source["fingerprint"]}
    assert (cluster["run_id"], cluster["fingerprint"], cluster["baseline_state"], cluster["origin"], cluster["member_finding_ids"]) == (
        NEW, source["fingerprint"], "unchanged", "black_box", [])
    assert (verdict["status"], verdict["rule_trace"], verdict["test_evidence"]["class"], verdict["annotations"]) == (status, trace, cls, [])
    assert (verdict["readjudicated_by"], verdict["supersedes_verdict_id"], verdict["cluster_sha256"]) == (
        "B5_readjudicate", None, content_hash(cluster))
    assert (reg.record["cluster_ids"], reg.record["verdicts"]) == ([CARRIED], [VERDICT])
    assert reg.errors() == []                                   # E-CLUSTER-CARRY, E-CLUSTER-BASELINE, E-DERIVED among them
    # the parent's files are read, never written
    assert json.loads((reg.root / SOURCE).read_text(encoding="utf-8")) == source


def state(reg):
    return (reg.log.read_text(encoding="utf-8"), copy.deepcopy(reg.record), sorted(p.name for p in reg.examples.iterdir()),
            (reg.root / SOURCE).read_text(encoding="utf-8"), (reg.root / SOURCE_VERDICT).read_text(encoding="utf-8"))


def refused(reg, capfd, why, **parent):
    before = state(reg)
    try:
        code = adjudicate(reg, **parent)
    except Exception as exc:        # a crash is not a refusal, and not what a mutation of these tests is noticed by
        pytest.fail(f"{type(exc).__name__}: {exc}")
    assert code == 3
    assert why in capfd.readouterr().err and state(reg) == before


def changed(reg, rel, change, name="changed"):
    """A copy of a file of the parent with a change, as a path under the root: the parent's own file stays."""
    doc = json.loads((reg.root / rel).read_text(encoding="utf-8"))
    change(doc)
    out = rel.replace(".example.json", f".{name}.json")
    (reg.root / out).write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return out


@pytest.fixture(scope="module")
def shared(tmp_path_factory):
    """One regression run with its job over for the refusals, which leave it as it was (state)."""
    with pytest.MonkeyPatch.context() as patch:
        yield lambda capfd: shared_run(tmp_path_factory, patch, capfd)


_RUN: list = []


def shared_run(factory, patch, capfd):
    if not _RUN:
        _RUN.append(job_done(factory.mktemp("shared"), patch, capfd))
    return _RUN[0]


def test_a_regression_run_is_not_adjudicated_without_its_parent(shared, capfd):
    reg = shared(capfd)
    for missing in ("run", "log", "plans"):
        refused(reg, capfd, "its B5 needs the run record, the audit log and the plan of its parent", **{missing: False})


def test_every_cluster_of_the_parent_is_given_with_its_latest_verdict(shared, capfd):
    reg = shared(capfd)
    refused(reg, capfd, "give every one, and no other", clusters=())
    refused(reg, capfd, "give every one, and no other", clusters=(SOURCE, SOURCE))
    refused(reg, capfd, "give those, and no other", verdicts=())
    refused(reg, capfd, "give those, and no other", verdicts=(SOURCE_VERDICT, SOURCE_VERDICT))
    other = changed(reg, SOURCE_VERDICT, lambda v: v.update(verdict_id="V-406584953955-2"), "other")
    refused(reg, capfd, "give those, and no other", verdicts=(other,))


def test_a_verdict_of_the_parent_that_changed_is_not_carried(shared, capfd):
    reg = shared(capfd)
    # what the parent said of the defect decides what a test that did not run leaves (R16), and whether a PASS is a fix
    softer = changed(reg, SOURCE_VERDICT, lambda v: v.update(status="UNCORROBORATED"))
    refused(reg, capfd, "is not the one an anchored verdict_changed of run run-2026-12-17-g0b pins", verdicts=(softer,))


def test_a_cluster_of_the_parent_that_changed_is_not_carried(shared, capfd):
    reg = shared(capfd)
    moved = changed(reg, SOURCE, lambda k: k.update(severity="low"))
    refused(reg, capfd, "is not the one its verdict V-406584953955-1 was made of", clusters=(moved,))


def test_a_confirmed_cluster_without_a_draft_is_not_carried(shared, capfd, monkeypatch):
    """The tests a FIXED needs are those of the draft (R14): a cluster the parent kept confirmed without a proof of its own
    has none, and the proof further back is not read here."""
    from vibecheck.runs import regression

    real = regression.plan_to_pin

    def without_its_draft(record, plans_dir):
        plan = real(record, plans_dir)
        return {**plan, "followup_drafts": [{**d, "cluster_ids": ["K-000000000001"]} for d in plan["followup_drafts"]]}
    reg = shared(capfd)
    monkeypatch.setattr(regression, "plan_to_pin", without_its_draft)
    refused(reg, capfd, "no draft of its plan plan-run-2026-12-17-g0b-cmd5 names it")


def test_the_parent_given_is_the_parent_of_the_run(shared, capfd):
    reg = shared(capfd)
    path = reg.examples / "run.newg0b.example.json"
    kept = path.read_text(encoding="utf-8")
    try:
        path.write_text(kept.replace('"run_id": "run-2026-12-17-g0b"', '"run_id": "run-2026-12-17-other"'), encoding="utf-8")
        refused(reg, capfd, "is not the parent of run")
    finally:
        path.write_text(kept, encoding="utf-8")


def test_a_run_of_another_kind_is_given_no_parent(tmp_path):
    record = {"run_id": "run-1", "run_kind": "black_box"}
    assert b5.parent_clusters(tmp_path, record, parent=None, parent_log=None, plans_dir=None, clusters=(), verdicts=()) == {}
    for given in ({"parent": {}}, {"parent_log": tmp_path}, {"plans_dir": tmp_path}, {"clusters": ["x"]}, {"verdicts": ["x"]}):
        with pytest.raises(ValueError, match="are for the B5 of a regression run"):
            b5.parent_clusters(tmp_path, record, **{"parent": None, "parent_log": None, "plans_dir": None, "clusters": (),
                                                    "verdicts": (), **given})


# ------------------------------------------------------------------ the cluster and the verdict, without a run

def source_of(status="CONFIRMED_EXECUTABLE", required=(CASE["testcase_id"],), **cluster):
    threat = json.loads((ROOT / THREAT_S0).read_text(encoding="utf-8"))
    made = b5.black_box_cluster({"run_id": "run-parent"}, threat, [CASE], inventory=None, invariants=None)
    return b5.Carried({**made, **cluster}, {"verdict_id": "V-1-1", "status": status}, frozenset(required))


def cluster_now(parent):
    threat = json.loads((ROOT / THREAT_S0).read_text(encoding="utf-8"))
    return b5.black_box_cluster({"run_id": "run-now"}, threat, [CASE], inventory=None, invariants=None, parent=parent)


def test_a_cluster_the_parent_does_not_have_is_new():
    source = source_of()
    assert (cluster_now(None)["baseline_state"], cluster_now(None)["carried_from"]) == (None, None)       # no regression run
    here = cluster_now({"sha256:" + "0" * 64: source})
    assert (here["baseline_state"], here["carried_from"]) == ("new", None)
    carried = cluster_now({source.cluster["fingerprint"]: source})
    assert (carried["baseline_state"], carried["carried_from"]["cluster_id"]) == ("unchanged", source.cluster["cluster_id"])


@pytest.mark.parametrize("change", [{"origin": "white_box"}, {"cwe_bucket": "injection"}])
def test_only_a_black_box_cluster_of_the_same_bucket_is_carried(change):
    source = source_of(**change)
    with pytest.raises(ValueError, match="only a black-box cluster is carried here yet"):
        cluster_now({source.cluster["fingerprint"]: source})


def passed(job="job-1", at="21:40:00", control=True, case=None):
    result, testcase, cls, why = judged_case("PASS", 0, "E_pass", at, job)
    result["positive_control"]["value"] = control
    if case:
        result["testcase_id"] = case
    return result, testcase, cls, why


def failed_elsewhere():
    result, testcase, cls, why = judged_case("FAIL", 0, "E_fail_u", "21:41:00", "job-2")
    return {**result, "testcase_id": "TC-000-01"}, testcase, cls, why


KEPT = "CONFIRMED_EXECUTABLE"


@pytest.mark.parametrize("judged, source, status, rule, notes", [
    ([passed()], {}, "FIXED", "R14", []),
    ([passed(), passed("job-2", "21:41:00")], {}, "FIXED", "R14", []),
    # R16: what the parent confirmed stays confirmed until every test that proved it passes again
    ([passed(control=False)], {}, KEPT, "R16", ["fix_unverified", "test_not_reproduced"]),
    ([passed(case="TC-000-01")], {}, KEPT, "R16", ["fix_unverified", "test_not_reproduced"]),
    ([passed()], {"required": (CASE["testcase_id"], "TC-000-01")}, KEPT, "R16", ["fix_unverified", "test_not_reproduced"]),
    ([passed()], {"required": ()}, KEPT, "R16", ["fix_unverified", "test_not_reproduced"]),
    ([passed(), judged_case("ERROR", 0, "E_inc", "21:41:00", "job-2")], {}, KEPT, "R16",
     ["fix_unverified", "test_inconclusive", "test_not_reproduced"]),
    ([passed(), judged_case("FAIL", 0, "E_fail_u", "21:41:00", "job-2")], {}, KEPT, "R16", ["regression_failed", "test_not_reproduced"]),
    # a FAIL of any test of the cluster: the defect may still be there
    ([passed(), failed_elsewhere()], {}, KEPT, "R16", ["regression_failed", "test_not_reproduced"]),
    # the defect is proved again
    ([passed(), judged_case(at="21:41:00", job="job-2")], {}, KEPT, "R1", ["conflicting_test_results"]),
    # what the parent did not confirm is no defect a PASS fixes, and nothing to keep
    ([passed()], {"status": "UNCORROBORATED"}, "UNCORROBORATED", "R7", ["test_not_reproduced"]),
])
def test_the_verdict_of_a_carried_cluster(monkeypatch, judged, source, status, rule, notes):
    verdict = verdict_of(*judged, monkeypatch=monkeypatch, carried=source_of(**source))
    fired = [x.partition(":")[0] for x in verdict["rule_trace"]]
    assert (verdict["status"], rule in fired, "R14" in fired, "R16" in fired, sorted(x["kind"] for x in verdict["annotations"])) == (
        status, True, rule == "R14", rule == "R16", notes)


def test_a_cluster_that_is_not_carried_is_never_fixed(monkeypatch):
    assert verdict_of(passed(), monkeypatch=monkeypatch)["status"] == "UNCORROBORATED"
    assert cluster_of()["origin"] == "black_box"
