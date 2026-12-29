# SPDX-License-Identifier: Apache-2.0
"""#357: one run on the example app from run_init to the result of its job, nothing put in by hand, and the validator
has nothing to say of the bundle.

Before: the runs of the other tests of B4 had their inventory pinned without W0 and a second initiator whose claim was
not in the log, and what the validator said of that was left out of what they compare (SHORTCUTS of
test_issue_303_execute_job; an inventory of another commit was not looked at either)."""

import copy
import json
from datetime import datetime
from types import SimpleNamespace

import pytest
import yaml
from s2chain import EXAMPLES, INVENTORY, ITEMS, THREAT, THREAT_S0, place
from test_audit_log import ROOT, Z3_KEY, z3
from test_g0b_gate_writer import COMMIT, EVENING, G1_AT, INVARIANTS, Run, key, new_bundle, rewrite
from test_gate_timing_check import MON, t
from test_gate_writer import KEYS
from test_issue_302_target_checks import command as check_command
from test_issue_303_execute_job import G4_AT, JOB_AT, Clock, out_of, result
from test_issue_310_job_proxy import PYTHON, pytestmark  # noqa: F401 -- the mark skips this file without a proxy
from test_issue_312_ownership import APP, PATH, TOKEN, store
from test_issue_314_http_executor import CASE, CASE_PATH, JOB_ID, shifted
from test_roe_gate_approver_check import ERIN, FRANK, decide, g4

from vibecheck import __main__ as cli
from vibecheck.gates import Approver, decide_g1
from vibecheck.keys.canonical import content_hash
from vibecheck.keys.secret_store import STORE_ENV
from vibecheck.runs.manifest import write_run
from vibecheck.runs.w0 import record_w0

W0_AT, CLAIM_AT, G0B_AT, G3_AT, OWN_AT = (t(MON, x) for x in ("20:51:30", "20:56:00", "21:00:00", "21:01:00", "21:10:00"))
REDACTION = EXAMPLES + "redaction-map.example.json"
# what the validator says of a result until B5 has made its cluster (#358): of the result, and nothing else
NOT_YET = ["E-CLUSTER-ORIGIN", "E-TRACE"]
# docs/02: the nodes of a black-box run in their order, and what each writes
STEPS = ["START:run_created", "claim_run:initiator_claim", "G0a:gate_decision", "W0:artifact_stored", "W0:artifact_stored",
         "G1:gate_decision", "claim_run:initiator_claim", "G0b:gate_decision", "G3:gate_decision", "B0:ownership_check",
         "G4:gate_decision", "B4:sandbox_job_start", "B4:sandbox_job_end"]
WRITTEN = ("run_created", "initiator_claim", "gate_decision", "artifact_stored", "ownership_check", "sandbox_job_start", "sandbox_job_end")


def steps(run):
    return [f"{e['node']}:{e['event_type']}" for e in run.writer.events() if e["event_type"] in WRITTEN]


def the_examples_roe(root, url):
    """The example ROE with the app at `url`, signed again by its signers: what the people of the engagement agree on
    before the run begins."""
    folder = root / "docs/examples"

    def roe(doc):
        next(x for x in doc["targets"] if x["id"] == APP).update(base_url=url)
        doc["activities"]["allowed_tools"].append("http")
        doc["stop_conditions"].update(health_url=url + "/health")
        doc["db_access"]["seed_manifest_sha256"] = content_hash(yaml.safe_load((folder / "seed-manifest.yaml").read_text(encoding="utf-8")))
    signers = [s["signer"] for s in yaml.safe_load((folder / "roe.yaml").read_text(encoding="utf-8"))["signatures"]]
    rewrite(folder / "roe.yaml", roe, signers=signers)


def w0(run):
    """W0 as the run records it (runs.w0.record_w0). What it found is the example inventory, as an inventory of this
    run and of its commit: the scanner of W0 does not read an app like the example one."""
    def of_this_run(rel, **more):
        return {**json.loads((ROOT / rel).read_text(encoding="utf-8")), "run_id": run.record["run_id"], "repo_commit": COMMIT, **more}
    redaction_map = of_this_run(REDACTION)
    found = SimpleNamespace(inventory=of_this_run(INVENTORY, redaction_map_ref=content_hash(redaction_map)), redaction_map=redaction_map)
    for rel, doc in zip((INVENTORY, REDACTION), record_w0(run.writer, run.record, found, at=W0_AT, countersigner=z3(run.root)), strict=True):
        (run.root / rel).write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def typed(run, *argv, at=None):
    """A `vibecheck run` command as a person types it, on the run record as a file; `at`: the time of the computer."""
    path = run.root / "run.json"
    write_run(path, run.record)
    argv = ["run", argv[0], "--run", str(path), *argv[1:]]
    if at is None:
        code = cli.main(argv)
    else:
        clock = Clock(at)

        class Now(datetime):
            @classmethod
            def now(cls, tz=None):
                return datetime.fromisoformat(clock())
        with pytest.MonkeyPatch.context() as m:
            m.setattr("datetime.datetime", Now)
            code = cli.main(argv)
    run.record = json.loads(path.read_text(encoding="utf-8"))
    return code


def whole_run(tmp_path, monkeypatch, url):
    """Every step of a black-box run before its job, in the order of docs/02."""
    root = new_bundle(tmp_path)
    the_examples_roe(root, url)
    run = Run(root, g1=None)                                              # run_init, alice's claim, G0a
    place(root)                                                           # the threats of B2; the inventory is W0's
    w0(run)
    opened, decided = G1_AT[EVENING]
    run.store(decide_g1(root, run.writer, run.record, invariants=INVARIANTS, approvers=[Approver("frank", "app_owner", key("frank"))],
                        gate_record_id="GR-G1-newg0b", opened_at=opened, at=decided, countersigner=z3(root), allow_test_keys=True))
    log = ["--audit-log", str(run.log), "--z3-key", str(Z3_KEY), "--anchor-state", str(z3(root)._path)]
    assert typed(run, "claim", *log, "--claimant", f"erin:security_reviewer:{KEYS / 'erin.TEST_ONLY.pem'}", "--at", CLAIM_AT, "--allow-test-keys") == 0
    assert run.g0b(at=G0B_AT)["outcome"] == "VERIFIED"
    monkeypatch.setitem(ITEMS, "G3", [THREAT, THREAT_S0])
    assert not isinstance(decide(run, "G3", ERIN, FRANK, at=G3_AT, gate_record_id="GR-G3-threat"), ValueError)
    assert check_command(run, "ownership-check", "own-1", "--at", OWN_AT, "--target", APP) == 0
    (root / CASE_PATH).write_text(json.dumps(copy.deepcopy(CASE), ensure_ascii=False), encoding="utf-8")       # B3's testcase
    monkeypatch.setitem(ITEMS, "G4", [CASE_PATH])
    g4(run, at=G4_AT)
    assert typed(run, "plan-job", "--root", str(root), "--job-id", JOB_ID, "--testcase", CASE_PATH, "--target", APP, "--inventory", INVENTORY) == 0
    return run, log


@pytest.mark.parametrize("mode, outcome", [("vulnerable", "FAIL"), ("fixed", "PASS")])
def test_a_run_of_the_example_app_with_nothing_put_in_by_hand(tmp_path, monkeypatch, capfd, mode, outcome):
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
    assert (result(run, JOB_ID)["outcome"], run.record["jobs"][JOB_ID]["status"], run.record["initiators"]) == (outcome, "EXECUTED", ["alice", "erin"])
    assert steps(run) == STEPS
    # all of the bundle, not only the files of this run
    assert sorted((code, where) for code, where, _ in run.errors()) == [(code, EXAMPLES + f"testresult.{JOB_ID}.example.json") for code in NOT_YET]
