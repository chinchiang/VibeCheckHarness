# SPDX-License-Identifier: Apache-2.0
"""`run execute-job` runs a planned B4 job and records it (#303; docs/02 B4, docs/03 sections 5.5 to 5.8).

Before: a job stayed AWAITING_G5 or PENDING for good; nothing wrote snapshot_created, sandbox_job_start / _end,
snapshot_restored / restore_failed, a testresult, executed_jobs or testresults. The target is behind two interfaces; the
tests use stand-ins and the command refuses without real ones (#304). The oracle is the reference validator on a copy of
the example bundle, as in the tests of the two checks a job needs (#302).
"""

import json
import shutil
import sqlite3
import threading
import time
from contextlib import closing, suppress
from datetime import datetime, timedelta

import pytest
from s2chain import EXAMPLES, ITEMS, JOB, S0_CASE, TESTCASE, plan
from test_audit_log import ROOT, Z3_KEY, z3
from test_g0b_gate_writer import COMMIT, RUN_ID, key, rewrite
from test_gate_timing_check import MON, t
from test_issue_302_target_checks import API, DB, Verifier, done, drill, events, own
from test_roe_gate_approver_check import ERIN, FRANK, HEIDI, decide, g4, verified

from vibecheck import __main__ as cli
from vibecheck.audit import AnchorRejected, AuditConflict, AuditUnavailable, Z3Unavailable
from vibecheck.errors import IntegrityError
from vibecheck.executor import SignedJobLedger, SignedRestoreScopes, StaleLease
from vibecheck.gates import writer as gates
from vibecheck.keys import crypto, yamlstrict
from vibecheck.keys.canonical import approval_hash, content_hash, result_pin_hash
from vibecheck.runs import execute_job as ex
from vibecheck.runs import target_checks as checks
from vibecheck.runs.artifacts import ArtifactBlocked
from vibecheck.runs.manifest import run_to_write, write_run
from vibecheck.runs.resume import resume_suspended_run

Z3 = crypto.load_private_pem(Z3_KEY)
S1_CASE = EXAMPLES + "testcase.idor.example.json"
# TC-012-01 as a test that writes (a DELETE judged by the row, #349): the main example only reads since #346
S1_SOURCE = ROOT / "tests" / "fixtures" / "testcase.cross-tenant-delete.json"
S0_JOB, S1_JOB = "job-s0-001", "job-s1-001"
OWN_AT, DRILL_AT, G4_AT, G5_AT, JOB_AT = (t(MON, x) for x in ("21:10:00", "21:15:00", "21:20:00", "21:30:00", "21:40:00"))
LOG = "sha256:" + "ab" * 32
# what the validator says of a black-box result until B5 has made its cluster (reserved_cluster_id), and of a bundle
# that has no example of a kind; every other code must be absent
UNTIL_B5 = {"E-CLUSTER-ORIGIN", "E-TRACE", "E-SCHEMA-NO-EXAMPLE"}
# said of these test runs before any job is run: their inventory is pinned without W0 (s2chain.pin_inventory). The run of
# test_issue_357_whole_run has nothing put in by hand, and nothing is left out of what the validator says of it
SHORTCUTS = {("E-AUDIT-ARTIFACT", "inventory.example.json")}
REFUSED = (ValueError, IntegrityError, AnchorRejected, ArtifactBlocked, AuditConflict, Z3Unavailable, AuditUnavailable, StaleLease, OSError, ex.TargetNotRestored)


class Died(BaseException):
    """The process ends here: nothing after it runs."""


class Clock:
    def __init__(self, at=JOB_AT, step=10):
        self.now, self.step = datetime.fromisoformat(at), timedelta(seconds=step)

    def __call__(self):
        now, self.now = self.now, self.now + self.step
        return now.isoformat()


class Target:
    """Executor and TargetState in one: a database with one row, which a job changes. `answer` replaces fields of the
    observation, `fail` maps a step to what it raises (or to how many times it fails). `db`: the database it is; `others`:
    who else writes to it."""

    db, others, refuses, no_start, database, foreign = "db-1", (), None, None, None, None

    def __init__(self, *, build=COMMIT[:12], fail=None, in_run=None, **answer):
        self.row, self.saved, self.calls, self.build, self.answer = "seed", {}, [], build, answer
        self.discarded = []
        self.fail, self.in_run = dict(fail or {}), in_run

    def resource(self):
        return self.db

    def other_writers(self):
        return list(self.others)

    def _step(self, name):
        self.calls.append(name)
        problem = self.fail.get(name)
        if isinstance(problem, int):
            self.fail[name] = problem - 1
            problem = OSError(f"{name} failed") if problem > 0 else None
        if problem is not None:
            raise problem

    def problem(self, job, testcase, targets, step):
        return self.answer.pop("problem", None)

    def observe_build_id(self, target, step, permit):
        self._step("build")
        return self.build

    def snapshot(self):
        self._step("snapshot")
        self.saved["snap-1"] = self.row
        return "snap-1"

    def restore(self, ref):
        self._step("restore")
        self.row = self.saved[ref]

    def discard(self, ref):
        self.discarded.append(ref)

    def checksum(self):
        self._step("checksum")
        return f"sum-{self.row}"

    def use(self, database):
        self.database = database

    def refusal(self, job):
        return self.refuses or self.no_start

    def cannot_restore(self, job):
        return self.refuses

    def not_ours(self):
        return self.foreign

    def oracle(self):                       # what the oracle query of the testcase answers (#349): the row, as a hash
        return f"hash-{self.row}"

    def setup_seeds(self):
        self._step("setup")
        self.row = "seed"
        return f"sum-{self.row}"

    def reset_seeds(self, fingerprint):
        self._step("reset")
        self.row, self.fingerprint = "seed", fingerprint

    def run(self, job, testcase, targets, step, permit):
        self.row, self.deadline, self.targets, self.permit = "changed", step.deadline, [x["id"] for x in targets], permit
        self._step("run")
        if self.in_run:
            self.in_run()
        seen = {"outcome": "PASS", "controls": {c["control_id"]: "PASS" for c in testcase["controls"]}, "k": 0,
                "n_effective": testcase["trials"]["n"], "observations": ("seen",), "request_count": 3, "request_log_sha256": LOG}
        return ex.JobObservation(**{**seen, **self.answer})


def out_of(run, job_id):
    return run.examples / f"testresult.{job_id}.example.json"


def ledger_of(run):
    return SignedJobLedger(run.root / "ledger.sqlite", lease_seconds=ex.LEASE_SECONDS, z3_key=Z3)


def scopes_of(run):
    return SignedRestoreScopes(run.root / "ledger.sqlite", lease_seconds=ex.LEASE_SECONDS, z3_key=Z3)


def execute(run, target, job_id=JOB, *, testcase=TESTCASE, clock=None, **options):
    """What execute_job returned, or the refusal it raised."""
    try:
        return ex.execute_job(run.root, run.writer, run.record, **{
            "executor": target, "state": target, "job_id": job_id, "testcase": testcase, "out": out_of(run, job_id),
            "clock": clock or Clock(), "z3_key": Z3, "countersigner": z3(run.root), "ledger": ledger_of(run),
            "scopes": scopes_of(run),
            "allow_test_keys": True, **options})
    except REFUSED as refusal:
        return refusal
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"execute_job raised {error!r}")


def state(run):
    return run.log.read_bytes(), json.dumps(run.record, sort_keys=True), sorted(p.name for p in run.examples.iterdir())


def problems(run):
    """What the validator says of the run's files and of its results (named by file, not by the run's id)."""
    said = [e for e in run.errors() if RUN_ID in e[1] + e[2] or "testresult." in e[1]]
    return sorted(e for e in said if e[0] not in UNTIL_B5 and not any(e[0] == c and e[1].endswith(f) for c, f in SHORTCUTS))


def types_since(run, seq):
    return [e["event_type"] for e in run.writer.events()[seq:] if e["event_type"] != "audit_anchor"]


def result(run, job_id=JOB):
    return json.loads(out_of(run, job_id).read_text(encoding="utf-8"))


def s2_ready(tmp_path, *, owned=True, drilled=True, g5=True, driver=None):
    run = verified(tmp_path)
    if owned:
        done(own(run))
    if drilled:
        done(drill(run, driver))
    g4(run, at=G4_AT)
    plan(run)
    if g5:
        assert not isinstance(decide(run, "G5", HEIDI, FRANK, at=G5_AT), ValueError)
    return run


def low_ready(tmp_path, monkeypatch, *cases, owned=True):
    """A run whose G4 approved the S0 and S1 testcases, their jobs planned."""
    cases = cases or ((S0_CASE, S0_JOB),)
    run = verified(tmp_path)
    if owned:
        done(own(run))
    rels = list(dict.fromkeys(rel for rel, _ in cases))
    monkeypatch.setitem(ITEMS, "G4", rels)
    g4(run, at=G4_AT)
    for rel, job_id in cases:
        plan(run, job_id, testcase=rel)
    return run


@pytest.fixture
def s1_run(tmp_path, monkeypatch):
    """TC-012-01 writes (S1_SOURCE, in the place of the example); its threat T-012 is put in the bundle without its white-box
    source and accepted at G3."""
    run = verified(tmp_path, threat_accepted=False)
    threat = next(p for p in (ROOT / EXAMPLES).glob("threat*.json")
                  if json.loads(p.read_text(encoding="utf-8")).get("threat_id") == "T-012")
    shutil.copy(threat, run.root / EXAMPLES / threat.name)
    shutil.copy(S1_SOURCE, run.root / S1_CASE)
    monkeypatch.setitem(ITEMS, "G3", [EXAMPLES + threat.name])
    monkeypatch.setitem(ITEMS, "G4", [S1_CASE])
    g3 = decide(run, "G3", ERIN, FRANK, at=t(MON, "21:05:00"), gate_record_id="GR-G3-s1")
    assert not isinstance(g3, ValueError), g3
    done(own(run))
    g4(run, at=G4_AT)
    plan(run, S1_JOB, testcase=S1_CASE)
    return run


# ------------------------------------------------------------------ a job from its approval to its result

def test_an_s2_job_runs_between_its_snapshot_and_its_restore(tmp_path):
    run, target = s2_ready(tmp_path), Target()
    before = len(run.writer.events())
    job = done(execute(run, target))
    assert types_since(run, before) == ["snapshot_created", "sandbox_job_start", "sandbox_job_end", "snapshot_restored"]
    assert (job["status"], job["snapshot_ref"], job["restore_verified"]) == ("RESTORED", "snap-1", True)
    tr = result(run)
    assert job["result_ref"] == content_hash(tr) and run.record["testresults"][-1:] == [content_hash(tr)] and run.record["executed_jobs"] == [JOB]
    end = events(run, "sandbox_job_end")[0]
    assert end["payload"]["result_sha256"] == result_pin_hash(tr) and end["payload_refs"] == [LOG]
    assert tr["executed_at"] == events(run, "sandbox_job_start")[0]["ts"] and tr["observed_build_id"] == COMMIT[:12]
    assert target.row == "seed" and target.targets == [API] and target.deadline == t(MON, "23:00:00")
    assert problems(run) == []


def test_an_s0_job_has_no_snapshot(tmp_path, monkeypatch):
    run, target = low_ready(tmp_path, monkeypatch), Target()
    before = len(run.writer.events())
    job = done(execute(run, target, S0_JOB, testcase=S0_CASE))
    assert types_since(run, before) == ["sandbox_job_start", "sandbox_job_end"] and target.calls == ["build", "run"]
    assert (job["status"], job["snapshot_ref"], job["restore_verified"]) == ("EXECUTED", None, False)
    assert result(run, S0_JOB)["positive_control"] == {"value": True, "evidence_ref": LOG} and problems(run) == []


def test_an_s1_job_that_writes_has_its_seeds_reset(s1_run):
    target = Target()
    job = done(execute(s1_run, target, S1_JOB, testcase=S1_CASE))
    assert (job["status"], target.row, target.calls) == ("EXECUTED", "seed", ["build", "setup", "run", "reset"])
    assert target.fingerprint == "sum-seed"
    source = json.loads((s1_run.root / S1_CASE).read_text(encoding="utf-8"))["source_cluster_id"]
    assert result(s1_run, S1_JOB)["cluster_ids"] == [source]
    assert [p for p in problems(s1_run) if p[0].startswith(("E-RUN-JOB", "E-RESULT", "E-JOB", "E-RUN-WINDOW", "E-DERIVED"))] == []


def test_the_reserved_cluster_is_the_threats_and_the_runs():
    ids = {ex.reserved_cluster_id(r, th) for r, th in (("run-a", "T-1"), ("run-a", "T-1"), ("run-a", "T-2"), ("run-b", "T-1"))}
    assert len(ids) == 3 and all(len(i) == 14 and i[2:].isdigit() and i.startswith("K-") for i in ids)


def test_a_control_that_did_not_pass_makes_the_result_invalid(tmp_path):
    run = s2_ready(tmp_path)
    done(execute(run, Target(outcome="FAIL", k=1, fail_oracles=("TOOL_CHECK",), controls={"CTL-01": "ERROR"})))
    tr = result(run)
    assert (tr["outcome"], tr["fail_oracles"], tr["precondition_reached"]["value"]) == ("INVALID", [], False)
    assert [g["kind"] for g in run.record["gaps"] if g["ref"] == "TC-027-01"] == ["error"] and problems(run) == []


def test_a_fail_keeps_its_oracles(tmp_path):
    run = s2_ready(tmp_path)
    done(execute(run, Target(outcome="FAIL", k=1, fail_oracles=("TOOL_CHECK",), replays=1, replay_k=1, replay_logs=(LOG,))))
    assert (result(run)["outcome"], result(run)["fail_oracles"]) == ("FAIL", ["TOOL_CHECK"]) and problems(run) == []


# ------------------------------------------------------------------ refused: the target is not touched, nothing is written

def edit(name, change, *signers):
    return lambda run: rewrite(run.root / "docs/examples" / name, change, signers)


def put(**fields):
    return lambda run: run.record.update(**fields)


def job_put(**fields):
    return lambda run: run.record["jobs"][JOB].update(**fields)


def revoke_carol(doc):
    """She signed the ROE and no line of the log: the log verifies, the ROE does not."""
    for k in doc["entries"]:
        if k["person_id"] == "carol":
            k.update(revoked_at=t(MON, "21:35:00"), revocation_reason="compromised")
    doc["issued_at"] = t(MON, "21:36:00")


def changed_testcase(run):
    path = run.root / TESTCASE
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc["steps"].append("one more step")
    path.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")


def approved_again(run):
    """The testcase changed and a later G4 approved it; the job's G5 saw the one before."""
    changed_testcase(run)
    g4(run, at=t(MON, "21:35:00"), gate_record_id="GR-G4-again")


def another_job(**fields):
    def change(run):
        run.record["jobs"]["job-other"] = {**run.record["jobs"][JOB], "job_id": "job-other", **fields}
    return change


def out_exists(run):
    out_of(run, JOB).write_text("{}", encoding="utf-8")


@pytest.mark.parametrize("change, options, says", [
    (put(status="WAITING_GATE"), {}, "while the run is RUNNING"),
    (put(kill_switch=True), {}, "kill switch"),
    (job_put(status="EXECUTED"), {}, "a job runs once"),
    (another_job(status="EXECUTING"), {}, "job-other is not finished"),
    (another_job(status="INTERRUPTED", snapshot_ref="snap-9"), {}, "job-other is not finished"),
    (edit("roe.yaml", lambda d: d["rate_limits"].update(max_concurrency=1)), {}, "no ROE its last G0b verified"),
    (edit("key-registry.yaml", revoke_carol, "org_root"), {}, "does not verify now"),
    (None, {"clock": Clock(t(MON, "23:30:00"))}, "E-RUN-WINDOW"),
    (None, {"clock": Clock(t(MON, "21:29:00"))}, "E-AUDIT-TS"),
    (changed_testcase, {}, "changed since"),
    (approved_again, {}, "needs a new G5"),
    (None, {"testcase": S0_CASE}, "not one the G4"),
    (None, {"job_id": "job-none"}, "not planned"),
    (None, {"job_id": "a:b"}, "letters, digits"),
    (None, {"allow_test_keys": False}, "TEST ONLY key"),
    (out_exists, {}, "cannot be written there"),
    (None, {"clock": Clock(t(MON, "22:11:00"))}, "the batch checked at 2026-10-12T21:10:00+08:00 is over"),
])
def test_a_refused_job_touches_nothing(tmp_path, change, options, says):
    run, target = s2_ready(tmp_path), Target()
    if change is not None:
        change(run)
    before = state(run)
    refusal = execute(run, target, **options)
    assert isinstance(refusal, REFUSED) and says in str(refusal), refusal
    assert target.calls == [] and state(run) == before


@pytest.mark.parametrize("ready, says", [
    ({"owned": False, "drilled": False}, "no restore drill"),
    ({"drilled": False}, "no restore drill"),
    ({"g5": False}, "no G5 decision"),
])
def test_an_s2_job_needs_its_gate_and_its_checks(tmp_path, ready, says):
    run, target = s2_ready(tmp_path, **ready), Target()
    before = state(run)
    refusal = execute(run, target)
    assert says in str(refusal) and target.calls == [] and state(run) == before


def test_a_rejected_s2_job_does_not_run(tmp_path):
    from vibecheck.gates.writer import note_g5_decision
    run, target = s2_ready(tmp_path, g5=False), Target()
    note_g5_decision(run.record, {"job_id": JOB, "outcome": "REJECTED", "gate_record_id": "GR-G5-no"})
    assert "SKIPPED" in str(execute(run, target)) and target.calls == []


def test_an_unchecked_target_refuses_an_s0_job(tmp_path, monkeypatch):
    run = low_ready(tmp_path, monkeypatch, owned=False)
    assert "run ownership-check first" in str(execute(run, Target(), S0_JOB, testcase=S0_CASE))


def test_every_target_failing_refuses_the_job(tmp_path):
    run, target = s2_ready(tmp_path), Target()
    no = checks.OwnershipObservation(False)
    done(own(run, Verifier(tgt_staging_api=no, tgt_staging_app=no, tgt_canary=no, tgt_staging_db=no), batch="own-2",
             at=t(MON, "21:35:00")))
    before = state(run)
    assert "every target checked failed" in str(execute(run, target)) and target.calls == [] and state(run) == before


def test_a_batch_has_a_size_and_an_s2_job_one_of_its_own(tmp_path, monkeypatch):
    run = low_ready(tmp_path, monkeypatch, (S0_CASE, S0_JOB), (S0_CASE, "job-s0-002"), (S0_CASE, "job-s0-003"), (TESTCASE, JOB))
    limit = edit("toolkit.yaml", lambda d: d["b4_batch"].update(max_jobs=2))
    limit(run)
    done(drill(run, at=t(MON, "21:25:00")))
    assert not isinstance(decide(run, "G5", HEIDI, FRANK, at=G5_AT), ValueError)
    done(execute(run, Target(), S0_JOB, testcase=S0_CASE))
    assert "a batch of its own: check the targets again" in str(execute(run, Target(), clock=Clock(t(MON, "21:45:00"))))
    done(execute(run, Target(), "job-s0-002", testcase=S0_CASE, clock=Clock(t(MON, "21:46:00"))))
    third = {"testcase": S0_CASE, "clock": Clock(t(MON, "21:50:00"))}
    over = str(execute(run, Target(), "job-s0-003", **third))
    assert "the batch checked at" in over and "is over (2 jobs" in over        # the one of the ownership, not of the sessions
    done(own(run, batch="own-2", at=t(MON, "21:55:00")))
    done(execute(run, Target(), clock=Clock(t(MON, "21:56:00"))))
    assert problems(run) == []


def test_two_jobs_do_not_start_at_the_same_time(tmp_path, monkeypatch):
    run = low_ready(tmp_path, monkeypatch, (S0_CASE, S0_JOB), (S0_CASE, "job-s0-002"))
    done(execute(run, Target(), S0_JOB, testcase=S0_CASE, clock=Clock(step=0)))
    assert "another job started at" in str(execute(run, Target(), "job-s0-002", testcase=S0_CASE, clock=Clock()))


def test_a_drill_is_at_most_as_old_as_the_toolkit_says():
    drills = [{"event_type": "restore_drill", "ts": t("2026-10-05", "21:40:00"), "payload": {"target_id": DB, "ok": True}}]
    assert ex._drill(drills, DB, 7, JOB_AT) is None
    for days, db in ((6.9, DB), (7, "tgt-other")):
        with pytest.raises(ValueError, match="E-RUN-RESTORE-DRILL"):
            ex._drill(drills, db, days, JOB_AT)


def abort_line(run):
    run.writer.append("kill_switch", ts=t(MON, "21:35:00"), actor=ex.RUN_CONTROLLER, node="abort_handler", zone="Z1",
                      idempotency_key=f"{RUN_ID}:abort_handler:kill_switch:aborted", payload={"reason": "stop", "signer": "heidi"})


def abort_status(run):
    run.writer.append("run_status_changed", ts=t(MON, "21:35:00"), actor=ex.RUN_CONTROLLER, node="END", zone="Z1",
                      idempotency_key=f"{RUN_ID}:END:run_status_changed:1", payload={"from": "RUNNING", "to": "ABORTED"})


def abort_file(run):
    (run.log.parent / "kill_switch.json").write_text(json.dumps({"reason": "stop", "signer": "heidi"}), encoding="utf-8")


@pytest.mark.parametrize("abort, says", [(abort_line, "a kill_switch line"), (abort_status, "ABORTED"), (abort_file, "kill_switch.json")])
def test_an_aborted_run_runs_no_job(tmp_path, abort, says):
    """`run abort` writes its line and kill_switch.json; the run record still says RUNNING and kill_switch false."""
    run, target = s2_ready(tmp_path), Target()
    abort(run)
    before = state(run)
    refusal = execute(run, target)
    assert says in str(refusal) and "no job runs" in str(refusal) and target.calls == [] and state(run) == before


@pytest.mark.parametrize("abort, recorded", [(abort_file, True), (abort_status, False)])
def test_a_run_aborted_after_the_checks_does_not_start_the_job(tmp_path, abort, recorded):
    run, target = s2_ready(tmp_path), Target()
    snapshot = target.snapshot
    target.snapshot = lambda: (abort(run), snapshot())[1]
    said = execute(run, target)
    assert "run" not in target.calls and "restore" in target.calls and events(run, "sandbox_job_start") == []
    if recorded:
        assert (said["status"], said["restore_verified"]) == ("INTERRUPTED", True)
    else:
        assert isinstance(said, AuditConflict) and "ended ABORTED" in str(said) and events(run, "snapshot_restored") == []


@pytest.mark.parametrize("change, says", [
    (lambda tc: tc["tool_binding"].update(kind="MANUAL"), "MANUAL"), (lambda tc: tc.update(artifact_sha256=None), "no artifact"),
])
def test_a_testcase_nothing_can_run_is_not_sent(tmp_path, monkeypatch, change, says):
    run, target, real = s2_ready(tmp_path), Target(), ex.approved_testcase

    def approved(*args):
        tc = json.loads(json.dumps(real(*args)))
        change(tc)
        return tc

    monkeypatch.setattr(ex, "approved_testcase", approved)
    before = state(run)
    assert says in str(execute(run, target)) and target.calls == [] and state(run) == before


def test_a_job_after_an_s2_job_needs_its_own_ownership_check(tmp_path, monkeypatch):
    run = low_ready(tmp_path, monkeypatch, (S0_CASE, S0_JOB), (TESTCASE, JOB))
    done(drill(run, at=t(MON, "21:25:00")))
    assert not isinstance(decide(run, "G5", HEIDI, FRANK, at=G5_AT), ValueError)
    done(execute(run, Target()))
    target = Target()
    assert "a batch of its own: check the targets again" in str(execute(run, target, S0_JOB, testcase=S0_CASE, clock=Clock(t(MON, "21:45:00"))))
    assert target.calls == []


# ------------------------------------------------------------------ who can write the state directory, and holds no key

def forge(run, event_type, payload, step="forged", *, node="B4", at="21:35:00", **options):
    """A line nobody signed, in the log's chain."""
    run.writer.append(event_type, ts=t(MON, at), actor=ex.RUN_CONTROLLER, node=node, zone="Z1", payload=payload,
                      idempotency_key=f"{RUN_ID}:{node}:{step if event_type == 'gate_decision' else event_type + ':' + step}", **options)


def cover(run, reason, anchor_id, node="B4"):
    """Z3 countersigns the lines so far with another step of the run: it cannot tell what a line without a signature is."""
    run.writer.anchor(ts=t(MON, "21:36:00"), node=node, zone="Z1", reason=reason, anchor_id=anchor_id, countersigner=z3(run.root))


COVERS = [None, ("ownership_check", "ownership_check-other"), ("restore_drill", "restore_drill-other"),
          ("gate_decision", "GR-other"), ("run_resume", "run_resume:9"), ("snapshot_restored", "snapshot_restored-other")]


def forged_drill(run):
    forge(run, "restore_drill", {"target_id": DB, "ok": True})


def forged_ownership(run):
    forge(run, "ownership_check", {"batch_id": "forged", "results": [{"target_id": x, "method": "dns_txt", "ok": True}
                                                                       for x in (API, DB)], "ok": True})


def forged_resume(run):
    forge(run, "run_status_changed", {"from": "RUNNING", "to": "SUSPENDED"}, "1", node="END")
    forge(run, "run_status_changed", {"from": "SUSPENDED", "to": "RUNNING"}, "1", node="resume")


def forged_gate(run, gate, change):
    """A copy of the run's decision of `gate`, changed, with a line that pins it; the run record says it is the gate's."""
    path = next(run.examples.glob(f"gate-record.gr-{gate.lower()}-roe.*"))
    kept = json.loads(path.read_text(encoding="utf-8"))
    kept["gate_record_id"] = f"GR-{gate}-forged"
    change(kept)
    gates.keep_gate_record(run.writer, kept)
    forge(run, "gate_decision", {"gate": gate, "gate_record_id": kept["gate_record_id"], "outcome": kept["outcome"],
                                 "gate_record_sha256": content_hash(kept)}, kept["gate_record_id"], node=gate)


def forged_g4(run):
    changed_testcase(run)
    now = approval_hash(json.loads((run.root / TESTCASE).read_text(encoding="utf-8")))
    run.record["artifact_hashes"]["TC-027-01"] = now
    forged_gate(run, "G4", lambda kept: kept["decisions"][0].update(item_sha256=now))


@pytest.mark.parametrize("covered", COVERS)
@pytest.mark.parametrize("ready, line, says", [
    ({"drilled": False}, forged_drill, "no restore drill"), ({}, forged_resume, "the log says SUSPENDED"),
    ({}, forged_g4, "no anchor of its own"),
])
def test_a_forged_line_lets_no_s2_job_run(tmp_path, ready, line, says, covered):
    """A later step's anchor covers the line all the same: only the anchor written with it is the word of its own step."""
    run, target = s2_ready(tmp_path, **ready), Target()
    line(run)
    if covered:
        cover(run, *covered)
    before = state(run)
    refusal = execute(run, target)
    assert says in str(refusal) and target.calls == [] and state(run) == before


@pytest.mark.parametrize("covered", COVERS)
def test_a_forged_ownership_check_lets_no_job_run(tmp_path, monkeypatch, covered):
    run, target = low_ready(tmp_path, monkeypatch, owned=False), Target()
    forged_ownership(run)
    if covered:
        cover(run, *covered)
    assert "run ownership-check first" in str(execute(run, target, S0_JOB, testcase=S0_CASE)) and target.calls == []


def test_a_forged_line_that_stops_a_job_counts(tmp_path):
    run, target = s2_ready(tmp_path), Target()
    forge(run, "ownership_check", {"batch_id": "x", "results": [{"target_id": API, "method": "dns_txt", "ok": False}], "ok": False})
    assert execute(run, target)["skip_reason"] == "ownership_failed" and target.calls == []


def test_a_resumed_run_goes_on(tmp_path):
    run = s2_ready(tmp_path)
    run.record["status"] = "SUSPENDED"
    forge(run, "run_status_changed", {"from": "RUNNING", "to": "SUSPENDED"}, "1", node="END")
    resume_suspended_run(run.root, run.writer, run.record, person_id="alice", key=key("alice"), at=t(MON, "21:36:00"),
                         countersigner=z3(run.root), allow_test_keys=True)
    log = ex._read_log(run.root, run.writer, run.record, True)
    assert ex._aborted(run.writer, ex._believed(log)) is None


def decided_by_z3_alone(run, change):
    """A G4 of the changed testcase that has its anchor, and no signature of a security reviewer that holds."""
    changed_testcase(run)
    now = approval_hash(json.loads((run.root / TESTCASE).read_text(encoding="utf-8")))
    kept = json.loads(next(run.examples.glob("gate-record.gr-g4-roe.*")).read_text(encoding="utf-8"))
    kept.update(gate_record_id="GR-G4-alone", timestamp=t(MON, "21:35:00"))
    kept["decisions"][0].update(item_sha256=now)
    change(kept)
    gates._decide(run.writer, run.record, kept, node="G4", at=t(MON, "21:35:00"), countersigner=z3(run.root))
    run.record["artifact_hashes"]["TC-027-01"] = now


@pytest.mark.parametrize("change", [
    lambda kept: kept.update(signatures=[]), lambda kept: None,
    lambda kept: kept.update(signatures=[crypto.sign_document(kept, "frank", key("frank"))]),       # an app_owner
])
def test_a_g4_needs_the_signature_of_a_security_reviewer(tmp_path, change):
    run, target = s2_ready(tmp_path), Target()
    decided_by_z3_alone(run, change)
    assert "no valid signature of a security reviewer" in str(execute(run, target)) and target.calls == []


def replayed_roe(run):
    """Another ROE the same people signed (the one before, say), which no G0b of this run verified."""
    edit("roe.yaml", lambda d: d["rate_limits"].update(max_concurrency=1), "alice", "carol", "dave")(run)
    run.record["roe_ref"] = content_hash(yamlstrict.load((run.root / "docs/examples/roe.yaml").read_text(encoding="utf-8")))


def rejected_since(run):
    kept = json.loads(next(run.examples.glob("gate-record.gr-g4-roe.*")).read_text(encoding="utf-8"))
    kept.update(gate_record_id="GR-G4-no", outcome="REJECTED")
    kept["decisions"][0].update(decision="reject")
    gates._decide(run.writer, run.record, kept, node="G4", at=t(MON, "21:35:00"), countersigner=z3(run.root))


def other_hash(run):
    changed_testcase(run)
    run.record["artifact_hashes"]["TC-027-01"] = approval_hash(json.loads((run.root / TESTCASE).read_text(encoding="utf-8")))


@pytest.mark.parametrize("change, build, says", [
    (job_put(safety_class="S0", status="PENDING"), COMMIT[:12], "the testcase G4 approved is S2"),
    (other_hash, COMMIT[:12], "is not as GR-G4-roe approved it"), (rejected_since, COMMIT[:12], "no G4 that approves"),
    (replayed_roe, COMMIT[:12], "is not the one its last G0b verified in the log"),
    (put(repo_commit="f" * 40), "f" * 12, "was created for commit"),
])
def test_a_run_record_that_was_changed_lets_no_job_run(tmp_path, change, build, says):
    run, target = s2_ready(tmp_path), Target(build=build)
    change(run)
    before = state(run)
    assert says in str(execute(run, target)) and target.calls == [] and state(run) == before


def test_a_job_that_ran_is_known_from_the_log(tmp_path):
    """The record, the progress and the ledger are put back as they were before the job."""
    run = s2_ready(tmp_path)
    planned = json.dumps(run.record)
    done(execute(run, Target()))
    done(own(run, batch="own-2", at=t(MON, "21:45:00")))
    run.record.clear()
    run.record.update(json.loads(planned))
    for path in (out_of(run, JOB), ex.progress_path(out_of(run, JOB)), run.root / "ledger.sqlite"):
        path.unlink()
    target = Target()
    assert "the log has job" in str(execute(run, target, clock=Clock(t(MON, "21:50:00")))) and target.calls == []


def test_an_s2_job_is_known_from_the_log(tmp_path, monkeypatch):
    run = low_ready(tmp_path, monkeypatch, (S0_CASE, S0_JOB), (TESTCASE, JOB))
    done(drill(run, at=t(MON, "21:25:00")))
    assert not isinstance(decide(run, "G5", HEIDI, FRANK, at=G5_AT), ValueError)
    done(execute(run, Target()))
    run.record["jobs"][JOB]["safety_class"] = "S0"
    target = Target()
    assert "a batch of its own: check the targets again" in str(execute(run, target, S0_JOB, testcase=S0_CASE, clock=Clock(t(MON, "21:45:00"))))
    assert target.calls == []


@pytest.mark.parametrize("covered", [None, ("restore_drill", "restore_drill-other")])
def test_a_snapshot_that_was_not_restored_is_known_from_the_log(tmp_path, monkeypatch, covered):
    run = low_ready(tmp_path, monkeypatch, (S0_CASE, S0_JOB), (TESTCASE, JOB))
    done(drill(run, at=t(MON, "21:25:00")))
    assert not isinstance(decide(run, "G5", HEIDI, FRANK, at=G5_AT), ValueError)
    dies(run, Target(), 4, monkeypatch)
    run.record["jobs"][JOB].update(status="INTERRUPTED", snapshot_ref=None)
    forge(run, "snapshot_restored", {"job_id": JOB, "verified": True}, JOB, at="21:41:00")
    if covered:
        run.writer.anchor(ts=t(MON, "21:42:00"), node="B4", zone="Z1", reason=covered[0], anchor_id=covered[1], countersigner=z3(run.root))
    target = Target()
    said = str(execute(run, target, S0_JOB, testcase=S0_CASE, clock=Clock(t(MON, "21:45:00"))))
    assert "the log does not say that the snapshot was restored" in said and target.calls == []


def cut_back(run):
    """`run abort` ended the run, countersigned; the log is cut back to before it and kill_switch.json is gone."""
    before = run.log.read_bytes()
    abort_line(run)
    run.writer.anchor(ts=t(MON, "21:35:00"), node="END", zone="Z1", reason="run_end", countersigner=z3(run.root))
    run.log.write_bytes(before)


def cut_during(run, target):
    """The log is cut back after the checks: while the build is read."""
    def build(*_):
        cut_back(run)
        return target.build

    target.observe_build_id = build


def test_a_log_that_was_cut_back_before_the_job_is_refused_first(tmp_path):
    run, target = s2_ready(tmp_path), Target()
    cut_back(run)
    before = state(run)
    refusal = execute(run, target)
    assert isinstance(refusal, ValueError) and "not the last one Z3 signed" in str(refusal)
    assert target.calls == [] and state(run) == before


def test_a_log_that_was_cut_back_starts_no_job(tmp_path, monkeypatch):
    run, target = low_ready(tmp_path, monkeypatch), Target()
    cut_during(run, target)
    refusal = execute(run, target, S0_JOB, testcase=S0_CASE)
    assert isinstance(refusal, AnchorRejected) and "already anchored" in str(refusal) and "run" not in target.calls
    assert events(run, "sandbox_job_start") == []


def test_a_log_that_was_cut_back_leaves_the_target_restored(tmp_path):
    run, target = s2_ready(tmp_path), Target()
    cut_during(run, target)
    assert isinstance(execute(run, target), AnchorRejected)
    assert "run" not in target.calls and "restore" in target.calls and target.row == "seed"


def test_a_line_put_in_after_the_log_was_verified_starts_no_job(tmp_path, monkeypatch):
    run, target, real, count = s2_ready(tmp_path), Target(), ex.verified_log, [0]

    def verified_log(*args, **options):
        log = real(*args, **options)
        count[0] += 1
        if count[0] == 3:                           # the one the start is countersigned over
            forge(run, "kill_switch", {"reason": "stop", "signer": "heidi"}, at="21:41:00")
        return log

    monkeypatch.setattr(ex, "verified_log", verified_log)
    refusal = execute(run, target)
    assert "changed after it was verified" in str(refusal) and "run" not in target.calls and target.row == "seed"
    assert "restore" in target.calls and events(run, "sandbox_job_start") == []


def test_a_log_that_does_not_verify_is_not_believed(tmp_path, monkeypatch, capsys):
    run, target = s2_ready(tmp_path), Target()
    real = run.writer.events()[-1]                  # an anchor of one's own over a forged line, with a signature of another
    forge(run, "restore_drill", {"target_id": DB, "ok": True})
    run.writer.append("audit_anchor", ts=t(MON, "21:35:00"), actor=real["actor"], node="B4", zone="Z1", payload={
        **real["payload"], "reason": "restore_drill", "anchor_counter": real["payload"]["anchor_counter"] + 1},
        idempotency_key=f"{RUN_ID}:B4:audit_anchor:restore_drill-forged")
    before = state(run)
    refusal = execute(run, target)
    assert isinstance(refusal, IntegrityError) and "does not verify" in str(refusal) and target.calls == [] and state(run) == before
    path, args = command(run)
    monkeypatch.setattr(ex, "configured_executor", lambda: target)
    monkeypatch.setattr(ex, "configured_target_state", lambda: target)
    assert cli.main(args) == 8 and "does not verify" in capsys.readouterr().err


def test_z3_countersigns_the_start_before_the_executor_is_called(tmp_path, monkeypatch):
    run = low_ready(tmp_path, monkeypatch)
    seen = []
    done(execute(run, Target(in_run=lambda: seen.extend(run.writer.events()[-2:])), S0_JOB, testcase=S0_CASE))
    assert [e["event_type"] for e in seen] == ["sandbox_job_start", "audit_anchor"]


# ------------------------------------------------------------------ skipped: recorded, with its gap

def unowned(run):
    done(own(run, Verifier(tgt_staging_db=checks.OwnershipObservation(False)), batch="own-2", at=t(MON, "21:35:00")))


def failed_drill(run):
    from test_issue_302_target_checks import Driver
    done(drill(run, Driver(restore_works=False), drill_id="drill-2", at=t(MON, "21:35:00")))


def seeds_lost(run):
    run.writer.append("seed_reset_failed", ts=t(MON, "21:35:00"), actor=checks.SNAPSHOT_SERVICE, node="B4", zone="Z3",
                      idempotency_key=f"{run.record['run_id']}:B4:seed_reset_failed:job-x", payload={"job_id": "job-x"})


@pytest.mark.parametrize("change, target, reason, calls", [
    (unowned, Target(), "ownership_failed", []),
    (failed_drill, Target(), "no_snapshot", []),
    (seeds_lost, Target(), "seed_reset_failed", []),
    (None, Target(build="f" * 12), "build_mismatch", ["build"]),
    (None, Target(build=None), "build_mismatch", ["build"]),
    (None, Target(fail={"build": OSError("no route")}), "build_mismatch", ["build"]),
    (None, Target(fail={"snapshot": OSError("disk")}), "no_snapshot", ["build", "setup", "checksum", "snapshot"]),
    (None, Target(fail={"checksum": OSError("disk")}), "no_snapshot", ["build", "setup", "checksum"]),
])
def test_a_job_that_cannot_run_is_skipped_with_its_gap(tmp_path, change, target, reason, calls):
    run = s2_ready(tmp_path)
    target.calls.clear()
    if change is not None:
        change(run)
    job = done(execute(run, target))
    assert (job["status"], job["skip_reason"], job["snapshot_ref"]) == ("SKIPPED", reason, None) and target.calls == calls
    assert events(run, "job_skipped")[0]["payload"]["reason"] == reason and events(run, "sandbox_job_start") == []
    assert (reason, "TC-027-01") in {(g["kind"], g["ref"]) for g in run.record["gaps"]} and problems(run) == []
    before = run.log.read_bytes()
    again = Target()
    assert done(execute(run, again, clock=Clock(t(MON, "21:50:00"))))["skip_reason"] == reason
    assert again.calls == [] and run.log.read_bytes() == before


def test_a_skip_that_could_not_be_logged_is_logged_with_the_same_request(tmp_path):
    """Z3 signed the anchor and the log could not be written: the request is in flight, and only the same one, with the same
    time, can follow it. The targets pass their next check by then; the skip stands."""
    run, target = s2_ready(tmp_path), Target()
    unowned(run)

    def full(events):
        del run.writer._write_all
        raise AuditUnavailable("the disk is full")

    run.writer._write_all = full
    assert isinstance(execute(run, target), AuditUnavailable) and run.writer.in_flight() is not None
    expire(run)
    job = execute(run, target, clock=Clock(t(MON, "21:50:00")))
    assert not isinstance(job, REFUSED), job
    assert (job["skip_reason"], run.writer.in_flight(), target.calls) == ("ownership_failed", None, []) and problems(run) == []


# ------------------------------------------------------------------ what goes wrong while it runs

FAILED, LOG = {"outcome": "FAIL", "k": 1, "fail_oracles": ("TOOL_CHECK",)}, "sha256:" + "5" * 64     # the testcase replays once

@pytest.mark.parametrize("answer", [
    {"fail": {"run": OSError("proxy gone")}}, {"request_count": 3001}, {"outcome": "SKIPPED"}, {"outcome": "INVALID"},
    {"outcome": "FAIL"}, {"k": 1}, {"outcome": "FAIL", "k": 1}, {"outcome": "FAIL", "k": 1, "fail_oracles": ("CANARY",)},
    {"n_effective": 2}, {**FAILED, "replays": 2, "replay_k": 2, "replay_logs": (LOG, LOG)}, {**FAILED, "replays": 1, "replay_k": 2, "replay_logs": (LOG,)},
    {"replays": 1, "replay_k": 1, "replay_logs": (LOG,)}, {**FAILED, "replays": 1, "replay_k": 1}, {**FAILED, "replays": 1, "replay_k": 1, "replay_logs": ("5" * 64,)},
    {"controls": {}}, {"controls": {"CTL-01": "PASS", "CTL-99": "FAIL"}}, {"request_log_sha256": None},
    {"request_log_sha256": "no hash"}, {"fail_oracles": ("TOOL_CHECK",)},
])
def test_an_answer_that_is_no_result_interrupts_the_job_and_the_target_is_restored(tmp_path, answer):
    run, target = s2_ready(tmp_path), Target(**answer)
    before = len(run.writer.events())
    job = done(execute(run, target))
    assert (job["status"], job["restore_verified"], job["result_ref"]) == ("INTERRUPTED", True, None) and target.row == "seed"
    assert types_since(run, before) == ["snapshot_created", "sandbox_job_start", "snapshot_restored"]
    assert run.record["executed_jobs"] == [] and not out_of(run, JOB).exists()
    assert ("stopped", "TC-027-01") in {(g["kind"], g["ref"]) for g in run.record["gaps"]} and problems(run) == []


def test_a_restore_is_tried_three_times(tmp_path):
    run, target = s2_ready(tmp_path), Target(fail={"restore": 2})
    assert done(execute(run, target))["status"] == "RESTORED" and target.calls.count("restore") == 3


@pytest.mark.parametrize("how", ["raises", "checksum"])
def test_a_failed_restore_ends_the_run_failed(tmp_path, how):
    run, target = s2_ready(tmp_path), Target(fail={"restore": 3} if how == "raises" else None)
    if how == "checksum":
        target.restore = lambda ref: target.calls.append("restore")
    before = len(run.writer.events())
    job = done(execute(run, target))
    assert (job["status"], job["restore_verified"], run.record["status"]) == ("RESTORE_FAILED", False, "FAILED")
    assert target.calls.count("restore") == 3 and "snap-1" in run.record["status_reason"]
    assert types_since(run, before)[-2:] == ["restore_failed", "run_status_changed"]
    last = run.writer.events()[-1]
    assert (last["event_type"], last["payload"]["reason"]) == ("audit_anchor", "run_end") and problems(run) == []
    before = state(run)
    done(execute(run, target))
    assert state(run) == before


def test_a_seed_reset_that_fails_skips_the_later_jobs(s1_run):
    plan(s1_run, "job-s1-002", testcase=S1_CASE)
    job = done(execute(s1_run, Target(fail={"reset": 1}), S1_JOB, testcase=S1_CASE))
    assert job["status"] == "EXECUTED" and len(events(s1_run, "seed_reset_failed")) == 1
    later = Target()
    job = done(execute(s1_run, later, "job-s1-002", testcase=S1_CASE, clock=Clock(t(MON, "21:50:00"))))
    assert (job["skip_reason"], later.calls) == ("seed_reset_failed", [])


def test_a_job_does_not_start_after_its_window(tmp_path):
    run = s2_ready(tmp_path)
    done(own(run, batch="own-2", at=t(MON, "22:50:00")))
    times = iter([t(MON, "22:59:57"), t(MON, "22:59:58"), t(MON, "22:59:59"), t(MON, "23:00:00"), t(MON, "23:00:01")])
    target = Target()
    job = done(execute(run, target, clock=lambda: next(times)))
    assert (job["status"], job["restore_verified"]) == ("INTERRUPTED", True) and "run" not in target.calls


# ------------------------------------------------------------------ stopped half way

def expire_scope(run, resource="db-1"):
    """The lease on the database has run out: its last renewal was for no time at all."""
    last = scopes_of(run).unreleased(resource)
    if last is not None:
        with suppress(StaleLease):                  # it ran out before
            SignedRestoreScopes(run.root / "ledger.sqlite", lease_seconds=0, z3_key=Z3).renew(last.lease)


def expire(run):
    """The leases of the process that died have run out (the job ledger is append-only: a row like the last, in the past)."""
    expire_scope(run)
    with closing(sqlite3.connect(run.root / "ledger.sqlite")) as db, db:
        db.execute("INSERT INTO job_ledger (run_id, job_id, g5_gate_record_id, started_at, finished_at, result_ref, holder,"
                   " fencing_token, lease_expires_at) SELECT run_id, job_id, g5_gate_record_id, started_at, finished_at,"
                   " result_ref, holder, fencing_token, '2000-01-01T00:00:00.000Z' FROM job_ledger ORDER BY seq DESC LIMIT 1")


def dies(run, target, at_save, monkeypatch):
    """Run the job in a process that ends right before (`at_save` negative: right after) its nth write of the progress."""
    real, count = ex._Job.save, [0]

    def save(self, **step):
        count[0] += 1
        if count[0] == abs(at_save) and at_save > 0:
            raise Died
        real(self, **step)
        if count[0] == abs(at_save):
            raise Died

    saved = json.dumps(run.record)
    written = [saved]
    with monkeypatch.context() as patch:
        patch.setattr(ex._Job, "save", save)
        with pytest.raises(Died):
            execute(run, target, persist=lambda: written.append(json.dumps(run.record)))
    run.record.clear()
    run.record.update(json.loads(written[-1]))            # the next process reads the run record the last one wrote
    expire(run)


# the saves of an S2 job: 1 facts, 2 seeds made (an unproven read), 3 snapshot, 4 started, 5 result, 6 restored, 7 seeds, 8 sealed
@pytest.mark.parametrize("at_save, status, ran", [
    (2, "RESTORED", 1), (-2, "RESTORED", 1), (3, "RESTORED", 1), (-3, "INTERRUPTED", 0), (4, "INTERRUPTED", 0), (-4, "INTERRUPTED", 0),
    (5, "INTERRUPTED", 1), (-5, "RESTORED", 1), (6, "RESTORED", 1), (-6, "RESTORED", 1), (8, "RESTORED", 1), (-8, "RESTORED", 1),
])
def test_a_job_that_stopped_is_finished_and_not_run_again(tmp_path, monkeypatch, at_save, status, ran):
    run, target = s2_ready(tmp_path), Target()
    dies(run, target, at_save, monkeypatch)
    job = done(execute(run, target, clock=Clock(t(MON, "21:50:00"))))
    assert (job["status"], job["restore_verified"], target.row, target.calls.count("run")) == (status, True, "seed", ran)
    assert len(events(run, "snapshot_created")) == len(events(run, "snapshot_restored")) == 1 and problems(run) == []
    before = state(run)
    assert done(execute(run, target, clock=Clock(t(MON, "21:55:00"))))["status"] == status
    assert state(run) == before and target.calls.count("run") == ran


def test_the_command_of_a_finished_job_changes_nothing(tmp_path):
    """B5 fills in the interpretation of a result: the job's command, given again, must not write the old one back."""
    run = s2_ready(tmp_path)
    done(execute(run, Target()))
    path = out_of(run, JOB)
    path.write_text(json.dumps({**result(run), "interpretation": "by B5"}), encoding="utf-8")
    before = path.read_bytes()
    assert done(execute(run, Target()))["status"] == "RESTORED" and path.read_bytes() == before


@pytest.mark.parametrize("nth, status", [(1, "INTERRUPTED"), (2, "INTERRUPTED"), (3, "RESTORED"), (4, "RESTORED")])
def test_a_log_that_cannot_be_written_leaves_the_target_restored(tmp_path, nth, status):
    run, target, real, count = s2_ready(tmp_path), Target(), None, [0]
    real = run.writer.anchor_after

    def anchor_after(*args, **options):
        count[0] += 1
        if count[0] == nth:
            raise Z3Unavailable("no answer")
        return real(*args, **options)

    run.writer.anchor_after = anchor_after
    assert isinstance(execute(run, target), Z3Unavailable) and target.row == "seed" and "restore" in target.calls
    expire(run)
    job = done(execute(run, target, clock=Clock(t(MON, "21:50:00"))))
    assert (job["status"], target.calls.count("run")) == (status, 0 if nth <= 2 else 1) and problems(run) == []


def test_a_job_another_process_has_is_left_alone(tmp_path):
    run, target = s2_ready(tmp_path), Target()
    ledger_of(run).claim(run.record["run_id"], JOB, "z3-executor", None)
    assert "job ledger already" in str(execute(run, target))
    out = ex.progress_path(out_of(run, JOB))
    out.touch()
    assert isinstance(execute(run, target), StaleLease) and target.calls == [] and events(run, "sandbox_job_start") == []


def test_a_worker_whose_lease_ran_out_writes_no_result(tmp_path):
    run = s2_ready(tmp_path)
    target = Target(in_run=lambda: expire(run))
    assert isinstance(execute(run, target), StaleLease) and "restore" not in target.calls
    assert not out_of(run, JOB).exists() and events(run, "sandbox_job_end") == []
    job = done(execute(run, target, clock=Clock(t(MON, "21:50:00"))))
    assert (job["status"], target.row, target.calls.count("run")) == ("INTERRUPTED", "seed", 1)


def test_a_worker_whose_lease_ran_out_leaves_the_progress_alone(tmp_path):
    """The process that has the job now goes on from that file."""
    run, seen = s2_ready(tmp_path), []
    target = Target()
    real, progress = target.checksum, ex.progress_path(out_of(run, JOB))

    def checksum():
        if not seen:
            expire(run)
            seen.append(progress.read_bytes())
        return real()

    target.checksum = checksum
    assert isinstance(execute(run, target), StaleLease) and "run" not in target.calls
    assert seen == [progress.read_bytes()]


def test_a_worker_whose_lease_ran_out_does_not_restore_again(tmp_path):
    """The next restore would undo the work of the process that has the job now."""
    run, target = s2_ready(tmp_path), Target()

    def restore(ref):
        target.calls.append("restore")
        expire(run)
        raise OSError("slow")

    target.restore = restore
    assert isinstance(execute(run, target), StaleLease) and target.calls.count("restore") == 1


@pytest.mark.parametrize("fails", [0, 3])
def test_a_worker_whose_lease_ran_out_logs_nothing_more(tmp_path, fails):
    run, real = s2_ready(tmp_path), None
    real = run.writer.anchor_after

    def anchor_after(events_, **options):
        line = real(events_, **options)
        if events_[0].event_type == "sandbox_job_end":
            expire(run)
        return line

    run.writer.anchor_after = anchor_after
    assert isinstance(execute(run, Target(fail={"restore": fails})), StaleLease)
    assert run.writer.events()[-2]["event_type"] == "sandbox_job_end" and run.record["status"] == "RUNNING"


def test_a_second_process_leaves_the_progress_of_the_first_alone(tmp_path, monkeypatch):
    run, target, real = s2_ready(tmp_path), Target(), ex._ready
    progress = ex.progress_path(out_of(run, JOB))
    progress.touch()

    def ready(*args):                               # the first process gets on while the second is still checking
        got = real(*args)
        ledger_of(run).claim(run.record["run_id"], JOB, "z3-executor", None)
        progress.write_text("the first one's snapshot", encoding="utf-8")
        return got

    monkeypatch.setattr(ex, "_ready", ready)
    assert isinstance(execute(run, target), StaleLease) and progress.read_text(encoding="utf-8") == "the first one's snapshot"


def test_a_job_is_completed_after_its_last_renewal(tmp_path):
    """The ledger adds a row and signs the latest one in two steps: two threads at once would sign one row twice."""
    run, before, seen = s2_ready(tmp_path), set(threading.enumerate()), []
    ledger = ledger_of(run)
    real = ledger.complete
    ledger.complete = lambda *args: (seen.append(set(threading.enumerate()) - before), real(*args))[1]
    done(execute(run, Target(), ledger=ledger))
    assert seen == [set()] and ledger.verify_all() > 0


def test_a_ledger_that_does_not_answer_once_does_not_end_the_renewal(tmp_path):
    run, renewed = s2_ready(tmp_path), []
    ledger = ledger_of(run)
    real = ledger.renew

    def renew(lease):
        renewed.append(lease)
        if len(renewed) == 1:
            raise sqlite3.OperationalError("database is locked")
        return real(lease)

    def wait():
        until = time.monotonic() + 10
        while len(renewed) < 3 and time.monotonic() < until:
            time.sleep(0.05)

    ledger.renew = renew
    done(execute(run, Target(in_run=wait), ledger=ledger, lease_seconds=1))
    assert len(renewed) >= 3


def test_a_restore_that_failed_is_told_when_it_cannot_be_logged(tmp_path):
    run, target = s2_ready(tmp_path), Target(fail={"restore": 3})
    real = run.writer.anchor_after

    def down(*args, **options):
        raise Z3Unavailable("no answer")

    run.writer.anchor_after = down
    refusal = execute(run, target)
    assert "no answer" in str(refusal) and "NOT restored to snap-1" in str(refusal) and run.record["status"] == "RUNNING"
    run.writer.anchor_after = real
    expire(run)
    assert done(execute(run, target, clock=Clock(t(MON, "21:50:00"))))["snapshot_ref"] == "snap-1"
    assert run.record["status"] == "FAILED" and len(events(run, "restore_failed")) == 1


def test_the_lease_is_renewed_while_the_job_runs(tmp_path):
    run = s2_ready(tmp_path)

    def rows():
        with closing(sqlite3.connect(run.root / "ledger.sqlite")) as db:
            return db.execute("SELECT count(*) FROM job_ledger").fetchone()[0]

    def wait():
        until = time.monotonic() + 30
        while rows() < 3 and time.monotonic() < until:
            time.sleep(0.05)

    done(execute(run, Target(in_run=wait), lease_seconds=1))        # the ledger's lease is longer: only the renewal is quick
    assert rows() >= 4 and ledger_of(run).verify_all() == rows()
    assert ledger_of(run).lookup(run.record["run_id"], JOB).finished_at is not None


def test_a_progress_file_that_is_not_the_jobs_is_not_used(tmp_path, monkeypatch):
    run, target = s2_ready(tmp_path), Target()
    dies(run, target, -5, monkeypatch)
    path = ex.progress_path(out_of(run, JOB))
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc["result"]["outcome"] = "FAIL"
    path.write_text(json.dumps(doc), encoding="utf-8")
    calls = list(target.calls)
    assert "is not the progress of job" in str(execute(run, target)) and target.calls == calls


def test_a_run_that_ended_meanwhile_still_has_its_target_restored(tmp_path, monkeypatch):
    run, target = s2_ready(tmp_path), Target()
    dies(run, target, -4, monkeypatch)
    target.row, run.record["status"] = "changed", "ABORTED"
    before = run.log.read_bytes()
    assert isinstance(execute(run, target), AuditConflict) and target.row == "seed" and run.log.read_bytes() == before


# ------------------------------------------------------------------ the validator: every batch is checked before its jobs

def test_the_validator_judges_each_job_by_the_last_check_before_it(tmp_path, monkeypatch):
    """docs/03 section 5.5 checks every batch; until #303 any check after the first job of a target was an error, and a
    job that started after a failed one was not."""
    run = low_ready(tmp_path, monkeypatch, (S0_CASE, S0_JOB), (S0_CASE, "job-s0-002"))
    done(execute(run, Target(), S0_JOB, testcase=S0_CASE))
    done(own(run, batch="own-2", at=t(MON, "21:50:00")))
    assert problems(run) == []
    lost = Verifier(tgt_staging_api=checks.OwnershipObservation(False))
    done(own(run, lost, batch="own-3", at=t(MON, "21:55:00")))
    assert problems(run) == []
    run.writer.append("sandbox_job_start", ts=t(MON, "21:56:00"), actor=checks.Z3_EXECUTOR, node="B4", zone="Z3",
                      idempotency_key=f"{RUN_ID}:B4:sandbox_job_start:job-s0-002", payload={"job_id": "job-s0-002"})
    assert ["the last ownership_check of the target before it failed" in m for c, _, m in problems(run) if c == "E-RUN-OWNERSHIP"] == [True]


# ------------------------------------------------------------------ the command

def command(run, *extra):
    path = run.root / "run.json"
    write_run(path, run.record)
    return path, ["run", "execute-job", "--root", str(run.root), "--run", str(path), "--audit-log", str(run.log), "--z3-key",
                  str(Z3_KEY), "--anchor-state", str(z3(run.root)._path), "--job-ledger", str(run.root / "ledger.sqlite"),
                  "--job-id", JOB, "--testcase", TESTCASE, "--out", str(out_of(run, JOB)), "--allow-test-keys", *extra]


def test_the_command_refuses_without_an_executor(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("VIBECHECK_SCOPE_PROXY_PYTHON", raising=False)
    run = s2_ready(tmp_path)
    path, args = command(run)
    ledger = run.root / "ledger.sqlite"             # the restore drill held the database in it
    before = state(run), path.read_bytes(), ledger.read_bytes()
    assert cli.main(args) == 3 and "VIBECHECK_SCOPE_PROXY_PYTHON" in capsys.readouterr().err
    assert (state(run), path.read_bytes(), ledger.read_bytes()) == before


@pytest.mark.parametrize("target, code, says", [
    (Target(), 0, ""), (Target(fail={"restore": 3}), 4, "oncall-staging@example.com"), (Target(build="f" * 12), 4, ""),
    (Target(fail={"reset": 1}), 4, "seeds could not be reset"),
])
def test_the_command_writes_the_run_record(tmp_path, monkeypatch, capsys, target, code, says):
    run = s2_ready(tmp_path)
    path, args = command(run)
    clock = Clock()

    class Now(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.fromisoformat(clock())

    monkeypatch.setattr("datetime.datetime", Now)
    monkeypatch.setattr(ex, "configured_executor", lambda: target)
    monkeypatch.setattr(ex, "configured_target_state", lambda: target)
    got = cli.main(args)
    said = capsys.readouterr()
    assert got == code and says in said.err, said.err
    record = json.loads(path.read_text(encoding="utf-8"))
    assert record["jobs"][JOB]["status"] == json.loads(said.out)["status"] and record["status"] == json.loads(said.out)["run_status"]
    before = path.read_bytes(), run.log.read_bytes()
    if code == 0:
        assert cli.main(args) == 0 and (path.read_bytes(), run.log.read_bytes()) == before


def test_the_command_names_the_contacts_when_a_failed_restore_cannot_be_logged(tmp_path, monkeypatch, capsys):
    run, target = s2_ready(tmp_path), Target(fail={"restore": 3})
    path, args = command(run)
    clock = Clock()
    monkeypatch.setattr(ex, "configured_executor", lambda: target)
    monkeypatch.setattr(ex, "configured_target_state", lambda: target)
    real = ex.execute_job

    def execute_job(root, writer, record, **options):
        writer.anchor_after = lambda *a, **o: (_ for _ in ()).throw(Z3Unavailable("no answer"))
        return real(root, writer, record, **{**options, "clock": clock})

    monkeypatch.setattr(ex, "execute_job", execute_job)
    assert cli.main(args) == 9
    said = capsys.readouterr().err
    assert "NOT restored" in said and "oncall-staging@example.com" in said


def writers(run, path):
    """Every command that writes a run record there is already."""
    z3_args = ["--z3-key", str(Z3_KEY), "--anchor-state", str(z3(run.root)._path)]
    common = ["--root", str(run.root), "--run", str(path)]
    logged = [*common, "--audit-log", str(run.log), *z3_args]
    out = ["--out", str(run.root / "x.json")]
    return {
        "plan-job": ["run", "plan-job", *common, "--job-id", "job-x", "--testcase", S0_CASE, "--target", API,
                     "--inventory", EXAMPLES + "inventory.example.json"],
        "execute-job": command(run)[1],
        "ownership-check": ["run", "ownership-check", *logged, "--batch-id", "own-x", *out],
        "restore-drill": ["run", "restore-drill", *logged, "--drill-id", "drill-x", *out,
                          "--job-ledger", str(run.root / "ledger.sqlite")],
        "claim": ["run", "claim", "--run", str(path), "--audit-log", str(run.log), *z3_args, "--claimant", f"erin:security_reviewer:{Z3_KEY}"],
        "unsuspend": ["run", "unsuspend", *logged, "--signer", f"erin:{Z3_KEY}"],
        "expire": ["run", "expire", *logged],
        "gate approve": ["gate", "approve", *logged, "--gate", "G4", "--item", S0_CASE, "--gate-record-id", "GR-x", *out,
                         "--approver", f"heidi:test_lead:{Z3_KEY}"],
        "gate verify": ["gate", "verify", *logged, "--gate", "G0b", "--gate-record-id", "GR-x", *out],
    }


@pytest.mark.parametrize("name", ["plan-job", "execute-job", "ownership-check", "restore-drill", "claim", "unsuspend", "expire",
                                  "gate approve", "gate verify"])
def test_no_command_writes_a_run_record_another_one_holds(tmp_path, monkeypatch, capsys, name):
    """docs/03 section 5.8: a job writes its run record after each step, over what another command wrote meanwhile."""
    run, target = s2_ready(tmp_path), Target()
    path, _ = command(run)
    args = writers(run, path)[name]
    for module, configured in ((ex, "configured_executor"), (ex, "configured_target_state"), (checks, "configured_verifier"),
                               (checks, "configured_drill_driver")):
        monkeypatch.setattr(module, configured, lambda: target)
    before = path.read_bytes(), run.log.read_bytes()
    with run_to_write(path):
        assert cli.main(args) == 7
    assert "another command is working on this run" in capsys.readouterr().err
    assert (path.read_bytes(), run.log.read_bytes()) == before and target.calls == []


def test_the_run_record_is_held_while_a_job_runs(tmp_path, monkeypatch, capsys):
    run, codes = s2_ready(tmp_path), []
    path, args = command(run)
    target = Target(in_run=lambda: codes.append(cli.main(writers(run, path)["plan-job"])))
    clock, real = Clock(), ex.execute_job
    monkeypatch.setattr(ex, "configured_executor", lambda: target)
    monkeypatch.setattr(ex, "configured_target_state", lambda: target)
    monkeypatch.setattr(ex, "execute_job", lambda *a, **o: real(*a, **{**o, "clock": clock}))
    assert (cli.main(args), codes) == (0, [7]), capsys.readouterr().err
    with run_to_write(path) as record:
        assert record["jobs"][JOB]["status"] == "RESTORED"


def test_a_run_record_that_is_not_there_is_not_made(tmp_path):
    with pytest.raises(FileNotFoundError), run_to_write(tmp_path / "run.json"):
        pass
    assert list(tmp_path.iterdir()) == []
