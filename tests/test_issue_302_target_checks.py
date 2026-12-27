# SPDX-License-Identifier: Apache-2.0
"""`run ownership-check` and `run restore-drill` record what a B4 job needs on its target (#302; docs/02 B0, docs/03
sections 5.5 and 7.6).

Before: nothing in the runtime wrote an ownership_check or a restore_drill event, run.ownership_results or
restore_drill_ref, so no run it made could satisfy E-RUN-OWNERSHIP and E-RUN-RESTORE-DRILL. The target itself is behind
two interfaces; the tests use stand-ins and the commands refuse without a real one (#304). As in the gate tests the
oracle is the reference validator on a copy of the example bundle.

SnapshotService.restore_drill also left its own change in the database when a step after the change failed.
"""

import json

import pytest
import yaml
from s2chain import JOB, plan
from test_audit_log import Z3_KEY, z3
from test_g0b_gate_writer import rewrite
from test_gate_timing_check import MON, t
from test_issue_212_s2_preconditions import Database
from test_roe_gate_approver_check import FRANK, HEIDI, decide, g4, verified

from vibecheck import __main__ as cli
from vibecheck.audit import AuditConflict, Z3Unavailable
from vibecheck.executor import SignedRestoreScopes
from vibecheck.keys import crypto
from vibecheck.keys.canonical import content_hash
from vibecheck.runs import target_checks as checks
from vibecheck.runs.manifest import write_run
from vibecheck.snapshot import SnapshotService

Z3 = crypto.load_private_pem(Z3_KEY)
DB = "tgt-staging-db"
API = "tgt-staging-api"
OWN_AT, DRILL_AT, G4_AT, G5_AT, JOB_AT = (t(MON, x) for x in ("21:10:00", "21:15:00", "21:20:00", "21:30:00", "21:40:00"))
CODES = {"E-RUN-OWNERSHIP", "E-RUN-WINDOW", "E-ROE-PLATFORM", "E-AUDIT-CHAIN", "E-AUDIT-TS", "E-AUDIT-IDEMPOTENCY",
         "E-AUDIT-ANCHOR", "E-AUDIT-TAIL", "E-SCHEMA", "E-RUN-RESUME"}


class Verifier:
    """Finds every target ok, except what `answers` says of it (an observation, or an exception to raise)."""

    def __init__(self, **answers):
        self.answers, self.asked = {k.replace("_", "-"): v for k, v in answers.items()}, []

    def problem(self, target, step):
        return None

    def verify(self, target, step):
        self.asked.append(target["id"])
        answer = self.answers.get(target["id"], checks.OwnershipObservation(True))
        if isinstance(answer, Exception):
            raise answer
        return answer


class Driver(Database):
    database = refuses = foreign = None

    def __init__(self, **options):
        super().__init__(**options)
        self.calls, self.discarded = [], []

    def use(self, database):
        self.database = database

    def refusal(self, job):
        return self.refuses if job == {"safety_class": "S2"} else "not asked for a snapshot"

    def not_ours(self):
        return self.foreign

    def discard(self, ref):
        self.discarded.append(ref)

    def resource(self):
        return "db-1"

    def other_writers(self):
        return []

    def __getattribute__(self, name):
        if name in ("snapshot", "mutate", "restore", "checksum"):
            self.calls.append(name)
        return super().__getattribute__(name)


def out_of(run, name):
    return run.root / f"{name}.signed.json"


def attempt(step, run, **options):
    """What the step returned, or the refusal it raised."""
    try:
        return step(run.root, run.writer, run.record, z3_key=Z3, **{"allow_test_keys": True, "countersigner": z3(run.root), **options})
    except (ValueError, AuditConflict, Z3Unavailable) as refusal:
        return refusal
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"{step.__name__} raised {error!r}")


class Whoami:
    """Finds the session of every role its own."""

    def problem(self, role, step):
        return None

    def whoami(self, role, step):
        return checks.SessionObservation(True)


def own(run, verifier=None, *, batch="own-1", at=OWN_AT, sessions=True, **options):
    """The ownership check of a batch and, when the targets the roles sign in at are ours, the whoami of every role (#313):
    a job that is sent as a role needs both."""
    rows = attempt(checks.check_ownership, run, **{"verifier": verifier or Verifier(), "batch_id": batch, "at": at,
                                                  "out": out_of(run, batch), **options})
    if sessions and not isinstance(rows, Exception):
        roe = checks._roe_in_force(run.root, run.record, run.writer.events())
        where = {role["login"]["target_id"] for role in roe["test_roles"]}
        if all(checks._owned_now(run.writer.events(), target) for target in where):
            kept = {k: v for k, v in options.items() if k in ("countersigner", "allow_test_keys")}
            done(attempt(checks.check_sessions, run, checker=Whoami(), batch_id=f"who-{batch}", at=run.writer.events()[-1]["ts"],
                         out=out_of(run, f"who-{batch}"), **kept))
    return rows


def scopes_of(run):
    return SignedRestoreScopes(run.root / "ledger.sqlite", lease_seconds=checks.LEASE_SECONDS, z3_key=Z3)


def drill(run, driver=None, *, drill_id="drill-1", at=DRILL_AT, **options):
    return attempt(checks.run_restore_drill, run, **{"driver": driver or Driver(), "scopes": scopes_of(run), "drill_id": drill_id, "at": at,
                                                     "out": out_of(run, drill_id), **options})


def done(result):
    assert not isinstance(result, Exception), f"refused: {result}"
    return result


def state(run):
    return run.log.read_bytes(), json.dumps(run.record, sort_keys=True), sorted(p.name for p in run.root.glob("*.signed.json"))


def events(run, event_type):
    return [e for e in run.writer.events() if e["event_type"] == event_type]


def said(run, codes=CODES):
    return sorted((code, message) for code, _, message in run.own_errors() if code in codes)


# ------------------------------------------------------------------ what the validator needs is recorded

def test_a_batch_records_every_roe_target_and_the_validator_accepts_it(tmp_path):
    run, verifier = verified(tmp_path), Verifier()
    rows = done(own(run, verifier))
    assert verifier.asked == [r["target_id"] for r in rows] and {API, DB} <= set(verifier.asked)
    event = events(run, "ownership_check")[0]
    assert (event["node"], event["zone"], event["actor"], event["ts"]) == ("B0", "Z3", {"kind": "system", "id": "z3-executor"}, OWN_AT)
    assert event["payload"] == {"batch_id": "own-1", "ok": True, "results": [
        {k: r[k] for k in ("target_id", "method", "ok")} for r in rows]}
    assert run.record["ownership_results"] == rows and event["payload_refs"] == [r["signed_result_ref"] for r in rows]
    assert {r["target_id"]: r["method"] for r in rows}[DB] == "db_comment"            # the ROE's method
    assert said(run) == []


def test_a_later_batch_is_b4s_and_one_target_may_be_named(tmp_path):
    run = verified(tmp_path)
    done(own(run))
    rows = done(own(run, batch="own-2", at=DRILL_AT, target_ids=[API]))
    assert [r["target_id"] for r in rows] == [API]
    assert [e["node"] for e in events(run, "ownership_check")] == ["B0", "B4"] and said(run) == []


def test_a_drill_is_recorded_and_the_validator_accepts_it(tmp_path):
    run, driver = verified(tmp_path), Driver()
    done(own(run))
    result = done(drill(run, driver))
    event = events(run, "restore_drill")[0]
    assert (event["payload"], event["actor"]["id"], event["zone"]) == ({"target_id": DB, "ok": True}, "snapshot-service", "Z3")
    assert run.record["restore_drill_ref"] == checks.result_ref(result) == event["payload_refs"][0]
    assert driver.row == "seed-v1" and said(run) == []


@pytest.mark.parametrize("with_checks", [True, False])
def test_an_s2_job_that_ran_has_its_drill_and_its_ownership(tmp_path, with_checks):
    """The two rules this is for, on an S2 job whose sandbox_job_start is in the log; without the checks both fail."""
    run = verified(tmp_path)
    if with_checks:
        done(own(run))
        done(drill(run))
    g4(run, at=G4_AT)
    plan(run)
    decide(run, "G5", HEIDI, FRANK, at=G5_AT)
    run.record["jobs"][JOB]["status"] = "EXECUTING"
    rid = run.record["run_id"]
    run.writer.append("sandbox_job_start", ts=JOB_AT, actor={"kind": "system", "id": "z3-executor"}, node="B4", zone="Z3",
                      idempotency_key=f"{rid}:B4:sandbox_job_start:{JOB}", payload={"job_id": JOB})
    found = {code for code, _ in said(run, {"E-RUN-OWNERSHIP", "E-RUN-RESTORE-DRILL"})}
    assert found == (set() if with_checks else {"E-RUN-OWNERSHIP", "E-RUN-RESTORE-DRILL"})


# ------------------------------------------------------------------ a failure is recorded as one

def test_a_target_that_cannot_be_checked_fails_alone(tmp_path):
    run = verified(tmp_path)
    rows = done(own(run, Verifier(tgt_staging_app=OSError("no route"), tgt_canary=checks.OwnershipObservation(False, (), "no token"))))
    assert sorted(r["target_id"] for r in rows if not r["ok"]) == ["tgt-canary", "tgt-staging-app"]
    assert events(run, "ownership_check")[0]["payload"]["ok"] is False and said(run) == []
    kept = {r["target_id"]: r["detail"] for r in json.loads(out_of(run, "own-1").read_text(encoding="utf-8"))["results"]}
    assert (kept["tgt-staging-app"], kept["tgt-canary"]) == ("OSError: no route", "no token")


def test_a_host_that_resolves_into_an_undeclared_shared_platform_is_not_ok(tmp_path):
    run = verified(tmp_path)
    rows = done(own(run, Verifier(tgt_staging_app=checks.OwnershipObservation(True, ("edge.example.net", "acme.vercel.app")))))
    row = next(r for r in rows if r["target_id"] == "tgt-staging-app")
    assert (row["ok"], row["cname_chain"]) == (False, ["edge.example.net", "acme.vercel.app"]) and said(run) == []


@pytest.mark.parametrize("proof, policies, problem", [
    ({"method": "platform_project", "platform": "vercel"}, [{"platform": "vercel"}], None),
    ({"method": "platform_project", "platform": "vercel"}, [], "no platform_policies entry"),
    ({"method": "platform_project", "platform": "netlify"}, [{"platform": "vercel"}], "must declare platform_project"),
    ({"method": "dns_txt", "platform": "vercel"}, [{"platform": "vercel"}], "must declare platform_project"),
])
def test_a_shared_platform_needs_its_project_and_its_policy(proof, policies, problem):
    from vibecheck.roe_rules import cname_platform_problem
    said_ = cname_platform_problem({"platform_policies": policies}, {"id": "x", "ownership_proof": proof}, ("acme.vercel.app",))
    assert (said_ is None) if problem is None else (problem in str(said_))


def test_a_failed_drill_is_recorded_as_failed(tmp_path):
    run = verified(tmp_path)
    done(own(run))
    result = done(drill(run, Driver(restore_works=False)))
    assert result["ok"] is False and "NOT restored" in result["detail"]
    assert events(run, "restore_drill")[0]["payload"]["ok"] is False and said(run) == []


# ------------------------------------------------------------------ a refused step touches nothing

def suspended(run):
    run.record["status"] = "SUSPENDED"


def unverified_roe(run):
    rewrite(run.root / "docs/examples/roe.yaml", lambda d: d["rate_limits"].update(max_concurrency=1))


def resumed(run):
    run.writer.append("run_resume", ts=t(MON, "21:05:00"), actor={"kind": "human", "id": "alice"}, node="resume", zone="Z1",
                      idempotency_key=f"{run.record['run_id']}:resume:1", payload={"from_status": "SUSPENDED"})


@pytest.mark.parametrize("change, options, says", [
    (suspended, {}, "is SUSPENDED"),
    (unverified_roe, {}, "no ROE its last G0b verified"),
    (resumed, {}, "not verified again since"),
    (None, {"at": t(MON, "23:30:00")}, "E-RUN-WINDOW"),
    (None, {"at": "2027-10-11T21:10:00+08:00"}, "E-RUN-WINDOW"),               # a Monday evening, after the ROE ended
    (None, {"at": t(MON, "20:59:00")}, "E-AUDIT-TS"),
    (None, {"at": "yesterday"}, "RFC 3339"),
    (None, {"allow_test_keys": False}, "TEST ONLY key"),
    (None, {"batch": "own:1"}, "letters, digits"),
    (None, {"target_ids": ["tgt-other"]}, "not a target of the ROE"),
])
def test_a_refused_ownership_check_touches_no_target(tmp_path, change, options, says):
    run, verifier = verified(tmp_path), Verifier()
    if change is not None:
        change(run)
    before = state(run)
    refusal = own(run, verifier, **options)
    assert isinstance(refusal, ValueError) and says in str(refusal), refusal
    assert verifier.asked == [] and state(run) == before


def test_a_step_is_refused_while_another_request_is_in_flight(tmp_path):
    run, verifier = verified(tmp_path), Verifier()
    run.writer.in_flight = lambda countersigner=None: {"key": "another"}
    before = state(run)
    refusal = own(run, verifier)
    assert "in flight" in str(refusal) and verifier.asked == [] and state(run) == before


def no_database(run):
    path = run.root / "docs/examples/roe.yaml"
    rewrite(path, lambda d: d.update(db_access=None))
    run.record["roe_ref"] = content_hash(yaml.safe_load(path.read_text(encoding="utf-8")))


@pytest.mark.parametrize("prepare, says", [
    (lambda run: None, "no ok ownership check"),
    (lambda run: done(own(run, Verifier(tgt_staging_db=OSError("down")))), "no ok ownership check"),
    (lambda run: (done(own(run)), done(own(run, Verifier(tgt_staging_db=OSError("down")), batch="own-2"))), "no ok ownership check"),
    (no_database, "no db_access"),
])
def test_a_drill_changes_only_a_database_whose_ownership_holds(tmp_path, prepare, says):
    run, driver = verified(tmp_path), Driver()
    prepare(run)
    before = state(run)
    refusal = drill(run, driver)
    assert isinstance(refusal, ValueError) and says in str(refusal), refusal
    assert driver.calls == [] and state(run) == before


def test_a_resume_needs_the_ownership_checked_again_before_a_drill(tmp_path):
    run = verified(tmp_path)
    done(own(run, at=t(MON, "21:02:00")))
    resumed(run)
    assert checks._owned_now(run.writer.events(), DB) is False


def test_the_drill_is_refused_outside_the_window_too(tmp_path):
    run, driver = verified(tmp_path), Driver()
    done(own(run))
    refusal = drill(run, driver, at=t(MON, "23:30:00"))
    assert "E-RUN-WINDOW" in str(refusal) and driver.calls == []


# ------------------------------------------------------------------ a step that stopped half way

def test_a_drill_that_was_run_is_recorded_although_the_ownership_was_lost_since(tmp_path):
    run, driver = verified(tmp_path), Driver()
    done(own(run))
    result, log = done(drill(run)), run.log.read_bytes()
    done(own(run, Verifier(tgt_staging_db=OSError("down")), batch="own-2", at=G4_AT))
    run.record["restore_drill_ref"] = None                                     # its record was not written
    assert log in run.log.read_bytes() and done(drill(run, driver)) == result and driver.calls == []
    assert run.record["restore_drill_ref"] == checks.result_ref(result)


class DownZ3:
    def __init__(self, real):
        self.real = real

    def countersign(self, request, timeout_s=10.0):
        raise Z3Unavailable("down")

    def signed_time(self, *args, **options):
        return self.real.signed_time(*args, **options)


def test_a_step_that_was_not_anchored_is_finished_without_touching_the_target_again(tmp_path):
    run, again, driver = verified(tmp_path), Verifier(), Driver()
    before = state(run)[:2]
    assert isinstance(own(run, countersigner=DownZ3(z3(run.root))), Z3Unavailable)
    assert state(run)[:2] == before and out_of(run, "own-1").exists()
    rows = done(own(run, again, at=t(MON, "21:12:00")))                        # a later clock: the time is the check's
    assert again.asked == [] and {r["checked_at"] for r in rows} == {OWN_AT} == {e["ts"] for e in events(run, "ownership_check")}
    assert isinstance(drill(run, countersigner=DownZ3(z3(run.root))), Z3Unavailable)
    done(drill(run, driver))
    assert driver.calls == [] and len(events(run, "restore_drill")) == 1 and said(run) == []


def test_a_step_the_log_has_is_only_filled_in_the_run_record(tmp_path):
    run, again, driver = verified(tmp_path), Verifier(), Driver()
    rows, result = done(own(run)), done(drill(run))
    log = run.log.read_bytes()
    results, ref, anchors = run.record["ownership_results"], run.record["restore_drill_ref"], list(run.record["audit_anchors"])
    run.record.update(ownership_results=[], restore_drill_ref=None, audit_anchors=anchors[:-2])    # the record was not written
    assert (done(own(run, again)), done(drill(run, driver))) == (rows, result)
    assert again.asked == [] and driver.calls == [] and run.log.read_bytes() == log
    assert (run.record["ownership_results"], run.record["restore_drill_ref"], run.record["audit_anchors"]) == (results, ref, anchors)
    done(own(run, again))
    assert run.record["ownership_results"] == results                          # and not twice


@pytest.mark.parametrize("change, options, says", [
    (lambda doc: doc["results"][0].update(ok=False), {}, "does not hold results signed"),
    (lambda doc: doc["results"][0]["signature"].update(value=crypto.b64(b"0" * 64)), {}, "does not hold results signed"),
    (lambda doc: doc.update(results=[]), {}, "does not hold results signed"),
    (lambda doc: None, {"batch": "own-2"}, "results of another step"),
    (lambda doc: doc["results"].pop(), {}, "not of"),
])
def test_results_that_are_not_this_steps_are_refused_and_kept(tmp_path, change, options, says):
    run, again, out = verified(tmp_path), Verifier(), None
    own(run, countersigner=DownZ3(z3(run.root)))
    out = out_of(run, "own-1")
    doc = json.loads(out.read_text(encoding="utf-8"))
    change(doc)
    out.write_text(json.dumps(doc), encoding="utf-8")
    kept, before = out.read_bytes(), state(run)
    refusal = own(run, again, out=out, **options)
    assert isinstance(refusal, ValueError) and says in str(refusal), refusal
    assert again.asked == [] and out.read_bytes() == kept and state(run) == before


def test_a_drill_result_is_not_an_ownership_result(tmp_path):
    run = verified(tmp_path)
    done(own(run))
    result = done(drill(run))
    assert result["domain"] == "vibecheck/restore_drill/v1"
    refusal = own(run, Verifier(), batch="own-2", at=t(MON, "21:16:00"), out=out_of(run, "drill-1"))
    assert "results of another step" in str(refusal)


def test_a_drill_that_died_half_way_leaves_a_note_and_is_not_run_again(tmp_path):
    class Killed(BaseException):
        pass

    class Dies(Driver):
        def restore(self, ref):
            raise Killed()

    run, again = verified(tmp_path), Driver()
    done(own(run))
    with pytest.raises(Killed):
        checks.run_restore_drill(run.root, run.writer, run.record, driver=Dies(), scopes=scopes_of(run), drill_id="drill-1", out=out_of(run, "drill-1"),
                                 at=DRILL_AT, z3_key=Z3, countersigner=z3(run.root), allow_test_keys=True)
    note = out_of(run, "drill-1")
    assert note.exists(), "the step that died left no trace"
    assert json.loads(note.read_text(encoding="utf-8"))["started"]["drill_id"] == "drill-1"
    before = state(run)
    refusal = drill(run, again)
    assert isinstance(refusal, ValueError) and "did not finish" in str(refusal)
    assert again.calls == [] and state(run) == before


def test_a_step_whose_results_cannot_be_written_does_not_touch_the_target(tmp_path):
    run, verifier, driver = verified(tmp_path), Verifier(), Driver()
    nowhere, before = run.root / "no" / "such" / "x.json", state(run)
    refusal = own(run, verifier, out=nowhere)
    assert isinstance(refusal, ValueError) and "cannot create it" in str(refusal) and verifier.asked == [] and state(run) == before
    done(own(run))
    refusal = drill(run, driver, out=nowhere)
    assert isinstance(refusal, ValueError) and "cannot create it" in str(refusal) and driver.calls == []


def log_line(run, at):
    rid = run.record["run_id"]
    run.writer.append("tool_invocation_start", ts=at, actor={"kind": "system", "id": "z3-executor"}, node="B1", zone="Z3",
                      idempotency_key=f"{rid}:B1:tool:{at}", payload={"invocation_id": "x"})


def test_a_line_logged_while_a_step_runs_does_not_keep_it_out_of_the_log(tmp_path):
    run, meanwhile = verified(tmp_path), t(MON, "21:10:30")

    class Slow(Verifier):
        def verify(self, target, step):
            if not self.asked:
                log_line(run, meanwhile)
            return super().verify(target, step)

    rows = done(own(run, Slow()))
    assert events(run, "ownership_check")[0]["ts"] == meanwhile and {r["checked_at"] for r in rows} == {OWN_AT}
    # the same for a step that is finished later: Z3 was down, and the log went on
    driver = Driver()
    assert isinstance(drill(run, driver, countersigner=DownZ3(z3(run.root))), Z3Unavailable)
    calls = list(driver.calls)
    log_line(run, G4_AT)
    result = done(drill(run, driver))
    assert driver.calls == calls and (events(run, "restore_drill")[0]["ts"], result["checked_at"]) == (G4_AT, DRILL_AT)
    # and what is in the log is the same event when the step is held once more
    log = run.log.read_bytes()
    assert done(drill(run, driver)) == result and done(own(run)) == rows and run.log.read_bytes() == log
    assert said(run) == []


def test_a_request_z3_signed_is_finished_at_its_time(tmp_path, monkeypatch):
    """The anchor was signed at the time of the log's last line, and the write failed: held again, it is the same request."""
    from vibecheck.audit import AuditUnavailable

    run = verified(tmp_path)
    assert isinstance(own(run, countersigner=DownZ3(z3(run.root))), Z3Unavailable)
    log_line(run, DRILL_AT)
    write = type(run.writer)._write_all

    def full(self, events):
        raise AuditUnavailable("disk full")

    monkeypatch.setattr(type(run.writer), "_write_all", full)
    with pytest.raises(AuditUnavailable):
        checks.check_ownership(run.root, run.writer, run.record, verifier=Verifier(), batch_id="own-1", out=out_of(run, "own-1"),
                               at=OWN_AT, z3_key=Z3, countersigner=z3(run.root), allow_test_keys=True)
    monkeypatch.setattr(type(run.writer), "_write_all", write)
    done(own(run))
    assert [e["ts"] for e in events(run, "ownership_check")] == [DRILL_AT] and said(run) == []


def test_a_check_made_before_a_resume_is_not_recorded_after_it(tmp_path):
    run = verified(tmp_path)
    assert isinstance(own(run, at=t(MON, "21:02:00"), countersigner=DownZ3(z3(run.root))), Z3Unavailable)
    resumed(run)
    run.g0a_again(t(MON, "21:06:00"))
    run.g0b(at=t(MON, "21:07:00"), gate_record_id="GR-G0b-again")
    refusal = own(run, at=OWN_AT)
    assert isinstance(refusal, ValueError) and "was resumed after batch own-1" in str(refusal)
    assert events(run, "ownership_check") == []
    done(own(run, batch="own-2"))                                               # checked again, it is the B0 of this resume
    assert [e["node"] for e in events(run, "ownership_check")] == ["B0"]


def test_an_older_drill_held_again_is_not_the_runs_latest(tmp_path):
    run = verified(tmp_path)
    done(own(run))
    done(drill(run))
    latest = done(drill(run, Driver(restore_works=False), drill_id="drill-2", at=G4_AT))
    done(drill(run))
    assert run.record["restore_drill_ref"] == checks.result_ref(latest)


def test_ownership_shown_under_an_earlier_roe_lets_no_drill_run(tmp_path):
    """The new ROE keeps the target's id and names another database."""
    run, driver = verified(tmp_path), Driver()
    done(own(run))

    def moved(roe):
        roe["db_access"]["endpoint"] = "other-db.staging.example.com:5432"
        next(x for x in roe["targets"] if x["id"] == DB)["endpoint"] = "other-db.staging.example.com:5432"

    path = run.root / "docs/examples/roe.yaml"
    rewrite(path, moved, signers=[s["signer"] for s in yaml.safe_load(path.read_text(encoding="utf-8"))["signatures"]])
    assert run.g0b(at=t(MON, "21:12:00"), gate_record_id="GR-G0b-moved")["outcome"] == "VERIFIED"
    refusal = drill(run, driver)
    assert isinstance(refusal, ValueError) and "no ok ownership check" in str(refusal) and driver.calls == []
    done(own(run, batch="own-2", at=t(MON, "21:13:00")))
    assert done(drill(run, driver))["ok"] is True


@pytest.mark.parametrize("answer", [
    None, "ok", checks.OwnershipObservation("yes"), checks.OwnershipObservation(True, ("",)),
    checks.OwnershipObservation(True, (None,)), checks.OwnershipObservation(True, None), OSError("caf\udce9"),
])
def test_an_answer_that_is_no_observation_fails_its_target_alone(tmp_path, answer):
    run = verified(tmp_path)
    rows = done(own(run, Verifier(tgt_canary=answer)))
    assert [(r["target_id"], r["cname_chain"]) for r in rows if not r["ok"]] == [("tgt-canary", [])]
    try:
        write_run(run.root / "run.json", run.record)
    except Exception as error:
        pytest.fail(f"the run record cannot be written: {error}")
    assert said(run) == []


def test_a_batch_in_the_log_is_not_checked_again_into_another_file(tmp_path):
    run, again = verified(tmp_path), Verifier()
    done(own(run))
    refusal = own(run, again, out=out_of(run, "elsewhere"), at=DRILL_AT)
    assert "is in the log already" in str(refusal) and again.asked == [] and not out_of(run, "elsewhere").exists()


# ------------------------------------------------------------------ the drill puts back what it changed

@pytest.mark.parametrize("fails", ["checksum", "restore"])
def test_a_drill_that_fails_after_its_change_restores_the_target(fails):
    class Flaky(Database):
        """The first call of `fails` after the change raises."""
        failed = False

        def once(self, name):
            if name == fails and self.row != "seed-v1" and not self.failed:
                self.failed = True
                raise OSError("connection lost")

        def checksum(self):
            self.once("checksum")
            return super().checksum()

        def restore(self, ref):
            self.once("restore")
            super().restore(ref)

    db = Flaky()
    record = SnapshotService().restore_drill("db", snapshot_fn=db.snapshot, mutate_fn=db.mutate, restore_fn=db.restore,
                                             checksum_fn=db.checksum, at="2026-12-12T00:00:00Z")
    assert db.failed and db.row == "seed-v1"
    assert record.ok is False and record.detail == "OSError: connection lost; the target was restored afterwards"


def test_a_drill_that_never_took_its_snapshot_restores_nothing():
    db, restored = Database(), []

    def no_snapshot():
        raise OSError("disk full")

    record = SnapshotService().restore_drill("db", snapshot_fn=no_snapshot, mutate_fn=db.mutate, restore_fn=restored.append,
                                             checksum_fn=db.checksum, at="2026-12-12T00:00:00Z")
    assert (record.ok, record.detail, restored) == (False, "OSError: disk full", [])


# ------------------------------------------------------------------ the commands

def command(run, action, step_id, *more):
    run_path = run.root / "run.json"
    write_run(run_path, run.record)
    flag = "--batch-id" if action == "ownership-check" else "--drill-id"
    argv = ["run", action, "--root", str(run.root), "--run", str(run_path), "--audit-log", str(run.log), "--z3-key", str(Z3_KEY),
            "--anchor-state", str(z3(run.root)._path), flag, step_id, "--out", str(out_of(run, step_id)),
            "--allow-test-keys", *(["--job-ledger", str(run.root / "ledger.sqlite")] if action == "restore-drill" else []), *more]
    code = cli.main(argv)
    run.record = json.loads(run_path.read_text(encoding="utf-8"))
    return code


@pytest.mark.parametrize("action, says", [("ownership-check", "VIBECHECK_Z3_SECRET_STORE"), ("restore-drill", "VIBECHECK_Z3_SNAPSHOT_DIR")])
def test_the_commands_refuse_without_a_real_implementation(tmp_path, monkeypatch, capsys, action, says):
    monkeypatch.delenv("VIBECHECK_Z3_SECRET_STORE", raising=False)
    run = verified(tmp_path)
    before = state(run)
    assert command(run, action, "x-1", "--at", OWN_AT) == 3
    assert says in capsys.readouterr().err and state(run) == before


def test_the_commands_record_the_checks(tmp_path, monkeypatch, capsys):
    run = verified(tmp_path)
    monkeypatch.setattr(checks, "configured_verifier", lambda: Verifier(tgt_canary=OSError("down")))
    monkeypatch.setattr(checks, "configured_drill_driver", Driver)
    assert command(run, "ownership-check", "own-1", "--at", OWN_AT, "--target", DB) == 0
    assert command(run, "restore-drill", "drill-1", "--at", DRILL_AT) == 0
    assert command(run, "ownership-check", "own-2", "--at", G4_AT) == 4         # recorded, a target failed
    assert command(run, "ownership-check", "own-3", "--at", t(MON, "23:30:00")) == 3
    assert [r["batch_id"] for r in run.record["ownership_results"]].count("own-2") == 4
    assert run.record["restore_drill_ref"] and said(run) == []
    capsys.readouterr()
