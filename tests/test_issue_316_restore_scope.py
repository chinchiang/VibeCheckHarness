# SPDX-License-Identifier: Apache-2.0
"""The exclusive lease on a database that a whole-database restore puts back (#316; BL-28, docs/03 section 5.8).

Before: only a lock per run. A second run, a second target id of one database or anyone else could write to a database
between the snapshot and the restore of an S2 job, and lost those writes. The database is a stand-in (Target, Driver)."""

import itertools
import json
import sqlite3
import threading
from contextlib import closing, nullcontext

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from s2chain import JOB, S0_CASE
from test_audit_log import Z3_KEY, z3
from test_g0b_gate_writer import RUN_ID, key, rewrite
from test_gate_timing_check import MON, t
from test_issue_302_target_checks import Driver, Verifier, done, drill, events, out_of as drill_out, own
from test_issue_303_execute_job import (  # noqa: F401 -- s1_run is a fixture
    S0_JOB, S1_CASE, S1_JOB, Z3, Clock, Target, command, dies, execute, expire, expire_scope, low_ready, out_of, problems,
    s1_run, s2_ready, scopes_of, state)
from test_roe_gate_approver_check import verified

from vibecheck import __main__ as cli
from vibecheck.audit import AuditConflict, AuditUnavailable
from vibecheck.errors import IntegrityError
from vibecheck.executor import RestoreScopeHeld, SignedRestoreScopes, StaleLease
from vibecheck.executor.restore_scope import not_alone, resource_of
from vibecheck.runs import execute_job as ex
from vibecheck.runs import target_checks as checks
from vibecheck.runs.manifest import run_to_write, write_run
from vibecheck.runs.release_scope import release_scope
from vibecheck.snapshot import SnapshotService

DB1, LATER, NOW = "db-1", t(MON, "21:50:00"), "2026-10-05T22:00:00+08:00"
STEP = f"job:{JOB}"


def scopes_at(path, seconds=120, signer=Z3):
    return SignedRestoreScopes(path, lease_seconds=seconds, z3_key=signer)


@pytest.fixture
def path(tmp_path):
    return tmp_path / "ledger.sqlite"


def refusal(kind, call, *args, **options):
    """The refusal `call` raised, or None: a missing one fails an assertion of the test."""
    try:
        call(*args, **options)
    except kind as error:
        return error
    return None


def rows(run_or_path, db=DB1):
    file = run_or_path if hasattr(run_or_path, "suffix") else run_or_path.root / "ledger.sqlite"
    with closing(sqlite3.connect(file)) as con:
        return con.execute("SELECT step_id, event FROM restore_scope WHERE resource = ? ORDER BY seq", (db,)).fetchall()


def other_holds(run, db=DB1):
    return scopes_of(run).claim(db, "run-other", "job:other", "z3-executor")


# ------------------------------------------------------------------ the lease

def test_of_many_runs_that_want_one_database_one_gets_it(path):
    scopes_at(path)
    gate, got = threading.Barrier(8), []

    def want(n):
        gate.wait()
        try:
            got.append(scopes_at(path).claim(DB1, f"run-{n}", "job:x", "z3-executor"))
        except RestoreScopeHeld as held:
            got.append(held)

    threads = [threading.Thread(target=want, args=(n,)) for n in range(8)]
    [x.start() for x in threads]
    [x.join() for x in threads]
    assert len(got) == 8 and sum(not isinstance(x, RestoreScopeHeld) for x in got) == 1 and scopes_at(path).verify_all() == 1


def test_a_lease_that_ran_out_is_only_its_own_steps(path):
    old = scopes_at(path, 0).claim(DB1, "run-a", "job:x", "z3-executor")
    scopes = scopes_at(path)
    for run_id, step, again in (("run-b", "job:x", True), ("run-a", "job:y", True), ("run-a", "job:x", False)):
        held = refusal(RestoreScopeHeld, scopes.claim, DB1, run_id, step, "z3-executor", again=again)
        assert held is not None and "job:x of run run-a" in str(held) and "never released" in str(held)
    new = scopes.claim(DB1, "run-a", "job:x", "z3-executor", again=True)
    assert new.fencing_token == old.fencing_token + 1
    assert [refusal(StaleLease, step, old) is not None for step in (scopes.check, scopes.renew, scopes.release)] == [True] * 3
    assert refusal(StaleLease, scopes.check, new) is None


def test_its_own_step_does_not_take_a_live_lease(path):
    scopes_at(path).claim(DB1, "run-a", "job:x", "z3-executor")
    assert refusal(RestoreScopeHeld, scopes_at(path).claim, DB1, "run-a", "job:x", "z3-executor", again=True) is not None


def test_a_released_database_is_free_and_another_one_never_was_held(path):
    scopes = scopes_at(path)
    first = scopes.claim(DB1, "run-a", "job:x", "z3-executor")
    assert scopes.claim("db-2", "run-b", "job:y", "z3-executor").fencing_token == 1
    scopes.release(first)
    assert scopes.unreleased(DB1) is None and scopes.claim(DB1, "run-b", "job:y", "z3-executor").fencing_token == 2
    assert refusal(StaleLease, scopes.release, first) is not None


def test_a_lease_that_ran_out_does_not_let_a_write_through(path):
    lease = scopes_at(path, 0).claim(DB1, "run-a", "job:x", "z3-executor")
    assert refusal(StaleLease, scopes_at(path).check, lease) is not None
    assert refusal(StaleLease, scopes_at(path).renew, lease) is not None


@pytest.mark.parametrize("change", [
    "UPDATE restore_scope SET event = 'release' WHERE seq = 3",
    "UPDATE restore_scope SET resource = 'db-9' WHERE seq = 3",
    "UPDATE restore_scope SET signature = '' WHERE seq = 3",
    "UPDATE restore_scope SET lease_expires_at = '2000-01-01T00:00:00.000Z' WHERE seq = 3",
    "DELETE FROM restore_scope WHERE seq = 2",
    "INSERT INTO restore_scope SELECT 4, resource, run_id, step_id, 'release', holder, fencing_token, lease_expires_at, at, detail,"
    " signer_fingerprint, signature FROM restore_scope WHERE seq = 3",
])
def test_a_ledger_that_was_changed_grants_nothing(path, change):
    scopes = scopes_at(path)
    scopes.claim("db-2", "run-a", "job:x", "z3-executor")
    scopes.claim("db-3", "run-a", "job:x", "z3-executor")
    scopes.claim(DB1, "run-a", "job:x", "z3-executor")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("DROP TRIGGER restore_scope_no_update")
        db.execute("DROP TRIGGER restore_scope_no_delete")
        db.execute(change)
    assert isinstance(refusal(Exception, scopes.claim, DB1, "run-b", "job:y", "z3-executor"), IntegrityError)
    assert refusal(IntegrityError, scopes.verify_all) is not None


def test_rows_of_another_key_are_not_believed(path):
    lease = scopes_at(path, signer=key("dave")).claim(DB1, "run-a", "job:x", "z3-executor")
    assert refusal(IntegrityError, scopes_at(path).check, lease) is not None


def test_the_table_takes_no_change(path):
    scopes_at(path).claim(DB1, "run-a", "job:x", "z3-executor")
    with closing(sqlite3.connect(path)) as db:
        for change in ("UPDATE restore_scope SET event = 'release'", "DELETE FROM restore_scope"):
            assert "append-only" in str(refusal(sqlite3.IntegrityError, db.execute, change))


@pytest.mark.parametrize("seconds", [True, 1.9, -1])
def test_a_lease_length_nobody_meant_is_refused(path, seconds):
    assert refusal(ValueError, scopes_at, path, seconds) is not None


@pytest.mark.parametrize("name", [None, "", "two words", "x" * 201, 7, "db\n", OSError("down")])
def test_a_database_that_is_not_known_is_not_touched(name):
    class Nameless(Target):
        def resource(self):
            if isinstance(name, Exception):
                raise name
            return name

    assert "is not touched" in str(refusal(ValueError, resource_of, Nameless()))


@pytest.mark.parametrize("answer, says", [
    (["cron"], "others write to db-1: ['cron']"), (None, "cannot be told"), ("", "cannot be told"), ([""], "cannot be told"),
    ([None], "cannot be told"), (OSError("down"), "cannot be told"), ([], None), ((), None)])
def test_who_else_writes_must_be_known(answer, says):
    class Asked(Target):
        def other_writers(self):
            if isinstance(answer, Exception):
                raise answer
            return answer

    seen = not_alone(Asked(), DB1)
    assert seen is None if says is None else says in str(seen)
    assert "is on db-1 now" in str(not_alone(Target(), "db-2"))


# ------------------------------------------------------------------ jobs

def test_an_s2_job_holds_its_database_until_it_is_restored(tmp_path):
    run, seen = s2_ready(tmp_path), []
    target = Target(in_run=lambda: seen.append(scopes_of(run).unreleased(DB1)))
    done(execute(run, target))
    assert (seen[0].run_id, seen[0].step_id, seen[0].resource) == (RUN_ID, STEP, DB1)
    assert scopes_of(run).unreleased(DB1) is None and rows(run)[-1] == (STEP, "release")


def test_an_s2_job_that_only_reads_holds_its_database(tmp_path, monkeypatch):
    run, seen = s2_ready(tmp_path), []
    monkeypatch.setattr(ex, "is_mutation", lambda *_: False)
    done(execute(run, Target(in_run=lambda: seen.append(scopes_of(run).unreleased(DB1)))))
    assert seen[0] is not None and scopes_of(run).unreleased(DB1) is None


@pytest.mark.parametrize("db, runs", [(DB1, False), ("db-2", True)])
def test_a_job_of_another_run_waits_for_the_same_database_only(tmp_path, request, db, runs):
    """Whatever the two runs' ROEs call it: the driver says which database it is."""
    first, second, got = s2_ready(tmp_path / "first"), Target(), []
    s1_run = request.getfixturevalue("s1_run")      # after the first: it changes what a G3 decides  # noqa: F811
    second.db, before = db, state(s1_run)

    def meanwhile():
        got.append(execute(s1_run, second, S1_JOB, testcase=S1_CASE, scopes=scopes_of(first)))

    done(execute(first, Target(in_run=meanwhile)))
    if runs:
        assert done(got[0])["status"] == "EXECUTED"
    else:
        assert isinstance(got[0], RestoreScopeHeld) and second.calls == [] and state(s1_run) == before


@pytest.mark.parametrize("others", [["cron"], None])
def test_an_s2_job_does_not_start_while_others_write(tmp_path, others):
    run, target = s2_ready(tmp_path), Target()
    target.other_writers = lambda: others
    before = state(run)
    refused = execute(run, target)
    assert isinstance(refused, ValueError) and "does not start" in str(refused)
    assert target.calls == [] and state(run) == before and scopes_of(run).unreleased(DB1) is None
    target.other_writers = lambda: []
    assert done(execute(run, target))["status"] == "RESTORED"


def test_a_job_on_an_unknown_database_does_not_start(tmp_path):
    run, target = s2_ready(tmp_path), Target()
    target.db, before = "", state(run)
    assert isinstance(execute(run, target), ValueError) and target.calls == [] and state(run) == before


def test_writers_that_come_before_the_snapshot_stop_the_job(tmp_path):
    run, target = s2_ready(tmp_path), Target()

    def build(*_):
        target.others = ["cron"]
        return target.build

    target.observe_build_id = build
    refused = execute(run, target)
    assert isinstance(refused, ValueError) and "no snapshot is taken" in str(refused) and target.calls == ["setup"]
    assert scopes_of(run).unreleased(DB1) is None and events(run, "snapshot_created") == []
    del target.observe_build_id
    target.others = []
    expire(run)
    assert done(execute(run, target, clock=Clock(LATER)))["status"] == "RESTORED"


def test_writers_that_come_before_the_restore_stop_it_and_the_same_command_finishes_it(tmp_path):
    run, target = s2_ready(tmp_path), Target()
    target.in_run = lambda: setattr(target, "others", ["cron"])
    refused = execute(run, target)
    assert isinstance(refused, ex.TargetNotRestored) and "cron" in str(refused) and "restore" not in target.calls
    assert run.record["status"] == "RUNNING" and events(run, "restore_failed") == [] and scopes_of(run).unreleased(DB1)
    expire(run)
    assert isinstance(execute(run, target, clock=Clock(LATER)), ex.TargetNotRestored) and "restore" not in target.calls
    assert refusal(RestoreScopeHeld, other_holds, run) is not None
    target.others = []
    expire(run)
    job = done(execute(run, target, clock=Clock(LATER)))
    assert (job["status"], target.row, target.calls.count("run")) == ("RESTORED", "seed", 1) and problems(run) == []
    assert refusal(RestoreScopeHeld, other_holds, run) is None


def test_a_job_that_lost_its_database_restores_nothing(tmp_path):
    """Its job lease is still good."""
    run = s2_ready(tmp_path)
    target = Target(in_run=lambda: expire_scope(run))
    assert isinstance(execute(run, target), StaleLease) and "restore" not in target.calls and target.row == "changed"
    expire(run)
    done(execute(run, target, clock=Clock(LATER)))
    assert target.row == "seed" and scopes_of(run).unreleased(DB1) is None


@pytest.mark.parametrize("at_save, status", [(-4, "INTERRUPTED"), (5, "INTERRUPTED"), (6, "RESTORED"), (-7, "RESTORED")])
def test_the_database_of_a_job_that_died_is_free_once_the_job_is_finished(tmp_path, monkeypatch, at_save, status):
    run, target = s2_ready(tmp_path), Target()
    dies(run, target, at_save, monkeypatch)
    assert refusal(RestoreScopeHeld, other_holds, run) is not None
    assert done(execute(run, target, clock=Clock(LATER)))["status"] == status and target.row == "seed"
    assert refusal(RestoreScopeHeld, other_holds, run) is None


def test_a_job_that_was_put_back_needs_no_lease_to_be_logged(tmp_path):
    run, target, real = s2_ready(tmp_path), Target(), None
    real = run.writer.anchor_after

    def anchor_after(events_, **options):
        if events_[0].event_type == "snapshot_restored":
            raise ex.AuditConflict("not now")
        return real(events_, **options)

    run.writer.anchor_after = anchor_after
    assert isinstance(execute(run, target), ex.AuditConflict) and scopes_of(run).unreleased(DB1) is None
    run.writer.anchor_after = real
    expire(run)
    other_holds(run)
    assert done(execute(run, target, clock=Clock(LATER)))["status"] == "RESTORED" and target.calls.count("restore") == 1


@pytest.mark.parametrize("step", ["restored", "seeds"])
def test_a_restore_that_is_not_in_the_progress_does_not_free_the_database(tmp_path, monkeypatch, step):
    """The job, finished later from that file, would restore over what others wrote since."""
    run, target, real = s2_ready(tmp_path), Target(), ex.write_text_atomic

    def full(path, text):
        if step in json.loads(text):
            raise OSError("disk full")
        real(path, text)

    monkeypatch.setattr(ex, "write_text_atomic", full)
    assert isinstance(execute(run, target), OSError) and target.row == "seed" and scopes_of(run).unreleased(DB1) is not None


def test_a_database_that_was_not_restored_stays_held(tmp_path):
    run = s2_ready(tmp_path)
    assert done(execute(run, Target(fail={"restore": 3})))["status"] == "RESTORE_FAILED"
    expire_scope(run)
    assert refusal(RestoreScopeHeld, other_holds, run) is not None


@pytest.mark.parametrize("change, says", [
    (lambda run, target: {"scopes": scopes_at(run.root / "other.sqlite")}, "does not say that it holds db-1"),
    (lambda run, target: setattr(target, "db", "db-2") or {}, "the driver is on db-2"),
    (lambda run, target: setattr(target, "db", "") or {}, "is NOT restored")])
def test_a_job_is_finished_only_on_its_own_database_and_ledger(tmp_path, monkeypatch, change, says):
    run, target = s2_ready(tmp_path), Target()
    dies(run, target, 5, monkeypatch)
    options = change(run, target)
    refused = execute(run, target, clock=Clock(LATER), **options)
    assert isinstance(refused, ex.TargetNotRestored) and says in str(refused) and "restore" not in target.calls


def test_seeds_are_not_reset_in_another_database(s1_run):  # noqa: F811
    target = Target(in_run=lambda: expire(s1_run))
    assert isinstance(execute(s1_run, target, S1_JOB, testcase=S1_CASE), StaleLease)
    target.db = "db-2"
    refused = execute(s1_run, target, S1_JOB, testcase=S1_CASE, clock=Clock(LATER))
    assert isinstance(refused, ex.TargetNotRestored) and "the driver is on db-2" in str(refused) and "reset" not in target.calls


def test_a_job_with_the_wrong_build_frees_the_database(tmp_path):
    run = s2_ready(tmp_path)
    assert done(execute(run, Target(build="f" * 12)))["status"] == "SKIPPED" and scopes_of(run).unreleased(DB1) is None


def test_an_s1_job_that_writes_holds_the_database_whoever_else_writes(s1_run):  # noqa: F811
    """Its seeds are reset by a script, in its own namespace: only the restore of another run would hurt."""
    seen, target = [], Target()
    target.others, target.in_run = ["cron"], lambda: seen.append(scopes_of(s1_run).unreleased(DB1))
    assert done(execute(s1_run, target, S1_JOB, testcase=S1_CASE))["status"] == "EXECUTED" and target.row == "seed"
    assert seen[0].step_id == f"job:{S1_JOB}" and scopes_of(s1_run).unreleased(DB1) is None


def test_seeds_a_script_did_not_reset_do_not_hold_the_database(s1_run):  # noqa: F811
    done(execute(s1_run, Target(fail={"reset": 1}), S1_JOB, testcase=S1_CASE))
    assert events(s1_run, "seed_reset_failed") and scopes_of(s1_run).unreleased(DB1) is None


def test_an_s1_job_that_lost_the_database_resets_nothing(s1_run):  # noqa: F811
    target, real, count = Target(), ex._Job.save, []

    def save(self, **step):
        real(self, **step)
        if "result" in step:
            count.append(1)
            expire_scope(s1_run)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(ex._Job, "save", save)
        assert isinstance(execute(s1_run, target, S1_JOB, testcase=S1_CASE), StaleLease)
    assert count and "reset" not in target.calls


@pytest.fixture
def reset_by_restore(s1_run, monkeypatch):  # noqa: F811
    real = ex.seed_manifest_doc
    monkeypatch.setattr(ex, "seed_manifest_doc", lambda m: {**real(m), "reset": {**real(m)["reset"], "method": "snapshot_restore"}})
    return s1_run


def test_seeds_reset_by_a_restore_need_the_database_alone(reset_by_restore):
    run, target = reset_by_restore, Target()
    target.others = ["cron"]
    refused = execute(run, target, S1_JOB, testcase=S1_CASE)
    assert isinstance(refused, ValueError) and "does not start" in str(refused) and target.calls == []
    target.others, target.in_run = [], lambda: setattr(target, "others", ["cron"])
    assert isinstance(execute(run, target, S1_JOB, testcase=S1_CASE), ex.TargetNotRestored) and "reset" not in target.calls
    assert scopes_of(run).unreleased(DB1) is not None


def test_seeds_a_restore_did_not_reset_hold_the_database(reset_by_restore):
    done(execute(reset_by_restore, Target(fail={"reset": 1}), S1_JOB, testcase=S1_CASE))
    assert scopes_of(reset_by_restore).unreleased(DB1) is not None


def test_an_s0_job_needs_no_database(tmp_path, monkeypatch):
    run = low_ready(tmp_path, monkeypatch)
    other_holds(run)
    assert done(execute(run, Target(), S0_JOB, testcase=S0_CASE))["status"] == "EXECUTED"


def test_the_lease_on_the_database_is_renewed_while_the_job_runs(tmp_path):
    run, long = s2_ready(tmp_path), threading.Event()

    def wait():
        for _ in range(100):
            if rows(run).count((STEP, "renew")) >= 2:
                return
            long.wait(0.05)

    done(execute(run, Target(in_run=wait), lease_seconds=1))
    assert rows(run).count((STEP, "renew")) >= 2 and scopes_of(run).verify_all() > 0


# ------------------------------------------------------------------ the restore drill

@pytest.fixture
def owned(tmp_path):
    run = verified(tmp_path)
    done(own(run, Verifier()))
    return run


def held_or_free(call, *args, **options):
    """`drill` fails the test on a RestoreScopeHeld; here it is the answer."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr("test_issue_302_target_checks.AuditConflict", StaleLease)
        return call(*args, **options)


def test_a_drill_holds_the_database_and_releases_it(owned):
    seen = []

    class Seen(Driver):
        def mutate(self):
            seen.append(scopes_of(owned).unreleased(DB1).step_id)
            super().mutate()

    result = done(drill(owned, Seen()))
    assert result["ok"] and result["restored"] and seen == ["drill:drill-1"] and scopes_of(owned).unreleased(DB1) is None


def test_a_drill_waits_for_a_database_another_run_holds(owned):
    other_holds(owned)
    driver = Driver()
    assert isinstance(held_or_free(drill, owned, driver), RestoreScopeHeld)
    assert driver.calls == [] and not drill_out(owned, "drill-1").exists()


def test_a_drill_does_not_start_while_others_write(owned):
    class Shared(Driver):
        def other_writers(self):
            return ["cron"]

    driver = Shared()
    refused = drill(owned, driver)
    assert isinstance(refused, ValueError) and "does not start" in str(refused) and driver.calls == []
    assert not drill_out(owned, "drill-1").exists() and scopes_of(owned).unreleased(DB1) is None


def test_a_drill_restores_nothing_once_others_write(owned):
    class Joined(Driver):
        others = ()

        def other_writers(self):
            return list(self.others)

        def mutate(self):
            super().mutate()
            self.others = ("cron",)

    driver = Joined()
    result = done(drill(owned, driver))
    assert (result["ok"], result["restored"]) == (False, False) and "cron" in result["detail"] and "restore" not in driver.calls
    assert scopes_of(owned).unreleased(DB1) is not None


def test_a_drill_that_lost_the_database_changes_nothing_more(owned):
    class Slow(Driver):
        def snapshot(self):
            expire_scope(owned)
            return super().snapshot()

    driver = Slow()
    assert done(drill(owned, driver))["ok"] is False and "mutate" not in driver.calls and "restore" not in driver.calls


def test_a_drill_that_could_not_restore_keeps_the_database(owned):
    result = done(drill(owned, Driver(restore_works=False)))
    assert (result["ok"], result["restored"]) == (False, False) and scopes_of(owned).unreleased(DB1) is not None


def test_a_drill_that_died_after_its_results_frees_the_database_when_run_again(owned, monkeypatch):
    with monkeypatch.context() as patch:
        patch.setattr(checks, "_let_go", lambda *_: None)
        done(drill(owned))
    assert scopes_of(owned).unreleased(DB1) is not None
    again = Driver()
    done(drill(owned, again))
    assert again.calls == [] and scopes_of(owned).unreleased(DB1) is None


@pytest.mark.parametrize("options, broken, ok, restored", [
    ({}, None, True, True), ({"restore_works": False}, None, False, False), ({"change_is_visible": False}, None, False, False),
    ({}, "snapshot", False, True), ({}, "mutate", False, False), ({}, "restore", False, False)])
def test_a_drill_says_whether_the_target_is_as_it_was(options, broken, ok, restored):
    db = Driver(**options)

    def fails(*_):
        raise OSError("down")

    steps = {name: fails if name == broken else getattr(db, name) for name in ("snapshot", "mutate", "restore", "checksum")}
    seen = SnapshotService().restore_drill("db", **{f"{name}_fn": step for name, step in steps.items()}, at=NOW)
    assert (seen.ok, seen.restored) == (ok, restored)


# ------------------------------------------------------------------ a person releases it

def release(run, **options):
    return release_scope(run.root, run.record, scopes_of(run), **{
        "resource": DB1, "reason": "restored by hand, checksums compared", "person_id": "dave", "key": key("dave"), "z3_key": Z3,
        "at": NOW, "allow_test_keys": True, **options})


def not_restored(tmp_path, *, out=True):
    run = s2_ready(tmp_path)
    done(execute(run, Target(fail={"restore": 3})))
    if out:
        expire_scope(run)
    return run


def test_the_owner_of_the_database_releases_it(tmp_path):
    run = not_restored(tmp_path)
    before = run.log.read_bytes()
    signed = release(run)
    last = json.loads(scopes_of(run).overridden(DB1, RUN_ID, STEP, 1))
    assert last == signed and (signed["statement"]["signer"], signed["statement"]["step_id"]) == ("dave", STEP)
    assert run.log.read_bytes() == before and rows(run)[-1] == (STEP, "override")
    assert refusal(RestoreScopeHeld, other_holds, run) is None


@pytest.mark.parametrize("options, says", [
    ({"person_id": "erin", "key": key("erin")}, "infrastructure_owner"),
    ({"key": key("erin")}, "infrastructure_owner"),
    ({"at": "2030-01-01T00:00:00Z"}, "valid at"),
    ({"reason": "  "}, "needs its reason"),
    ({"resource": "db-2"}, "nothing to release"),
    ({"allow_test_keys": False}, "z3_key is the published TEST ONLY key"),
    ({"allow_test_keys": False, "z3_key": Ed25519PrivateKey.generate()}, "the signer's key"),
])
def test_a_release_nobody_may_make_is_refused(tmp_path, options, says):
    run = not_restored(tmp_path)
    before = rows(run)
    refused = refusal(ValueError, release, run, **options)
    assert refused is not None and says in str(refused) and rows(run) == before


def test_a_step_that_may_be_running_is_not_released(tmp_path):
    run = not_restored(tmp_path, out=False)
    assert refusal(RestoreScopeHeld, release, run) is not None and scopes_of(run).unreleased(DB1) is not None


def test_the_run_that_holds_it_is_named(tmp_path):
    run = s2_ready(tmp_path)
    scopes_at(run.root / "ledger.sqlite", 0).claim(DB1, "run-other", "job:other", "z3-executor")
    assert "of run run-other" in str(refusal(ValueError, release, run))


def test_a_key_registry_that_was_changed_releases_nothing(tmp_path):
    run = not_restored(tmp_path)
    registry = run.root / "docs/examples/key-registry.yaml"
    text = registry.read_text(encoding="utf-8")
    registry.write_text(text.replace("security_reviewer", "infrastructure_owner"), encoding="utf-8")
    refused = refusal(ValueError, release, run, person_id="erin", key=key("erin"))
    assert refused is not None and "cannot be trusted" in str(refused)


def test_a_key_that_was_revoked_releases_nothing(tmp_path):
    run = not_restored(tmp_path)

    def revoke(registry):
        entry = next(e for e in registry["entries"] if e["person_id"] == "dave")
        entry.update(revoked_at=registry["issued_at"], revocation_reason="retired")

    rewrite(run.root / "docs/examples/key-registry.yaml", revoke, ("org_root",))
    refused = refusal(ValueError, release, run)
    assert refused is not None and "infrastructure_owner, valid at" in str(refused) and scopes_of(run).unreleased(DB1) is not None


def test_a_job_restores_nothing_in_a_database_that_was_released(tmp_path, monkeypatch):
    run, target = s2_ready(tmp_path), Target()
    dies(run, target, 5, monkeypatch)
    release(run)
    other_holds(run)
    job = done(execute(run, target, clock=Clock(LATER)))
    assert "restore" not in target.calls and "reset" not in target.calls and job["restore_verified"] is False
    assert run.record["status"] == "FAILED" and "released by dave" in run.record["status_reason"]


def test_seeds_are_not_reset_in_a_database_that_was_released(s1_run, monkeypatch):  # noqa: F811
    target = Target()
    target.in_run = lambda: expire(s1_run)
    assert isinstance(execute(s1_run, target, S1_JOB, testcase=S1_CASE), StaleLease)
    release(s1_run)
    done(execute(s1_run, target, S1_JOB, testcase=S1_CASE, clock=Clock(LATER)))
    assert "reset" not in target.calls and "released by dave" in events(s1_run, "seed_reset_failed")[0]["payload"]["detail"]


def test_a_job_released_before_it_began_may_still_run(tmp_path):
    run = s2_ready(tmp_path)
    scopes_at(run.root / "ledger.sqlite", 0).claim(DB1, RUN_ID, STEP, "z3-executor")
    release(run)
    assert done(execute(run, Target()))["status"] == "RESTORED"


# ------------------------------------------------------------------ the commands

def release_args(run, *more):
    path = run.root / "run.json"
    write_run(path, run.record)
    pem = run.root / "dave.pem"
    pem.write_bytes(key("dave").private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return ["run", "release-scope", "--root", str(run.root), "--run", str(path), "--job-ledger", str(run.root / "ledger.sqlite"),
            "--z3-key", str(Z3_KEY), "--resource", DB1, "--reason", "restored by hand", "--signer", f"dave:{pem}",
            "--allow-test-keys", *more]


def test_the_release_command(tmp_path, capsys):
    run = not_restored(tmp_path, out=False)
    assert cli.main(release_args(run)) == 7 and "is held by" in capsys.readouterr().err
    expire_scope(run)
    assert cli.main(release_args(run, "--job-ledger", str(run.root / "none.sqlite"))) == 6
    assert not (run.root / "none.sqlite").exists()
    assert cli.main(release_args(run)) == 0
    assert json.loads(capsys.readouterr().out)["statement"]["resource"] == DB1
    assert cli.main(release_args(run)) == 3 and "nothing to release" in capsys.readouterr().err


def test_the_release_command_wants_a_person_and_a_key(tmp_path, capsys):
    run = s2_ready(tmp_path)
    left = refusal(SystemExit, cli.main, release_args(run, "--signer", "dave"))
    assert left is not None and "must be person_id:key_pem" in capsys.readouterr().err


def spoil(run):
    with closing(sqlite3.connect(run.root / "ledger.sqlite")) as db, db:
        db.execute("DROP TRIGGER restore_scope_no_update")
        db.execute("UPDATE restore_scope SET signature = ''")


def test_the_commands_take_nothing_from_a_changed_ledger(tmp_path, monkeypatch, capsys):
    run = s2_ready(tmp_path)
    monkeypatch.setattr(ex, "configured_executor", Target)
    monkeypatch.setattr(ex, "configured_target_state", Target)
    spoil(run)
    real = ex.execute_job
    monkeypatch.setattr(ex, "execute_job", lambda *a, **o: real(*a, **{**o, "clock": Clock()}))
    assert cli.main(command(run)[1]) == 8 and "not signed" in capsys.readouterr().err
    assert cli.main(release_args(run)) == 8


def drill_args(run):
    path = run.root / "run.json"
    write_run(path, run.record)
    return ["run", "restore-drill", "--root", str(run.root), "--run", str(path), "--audit-log", str(run.log), "--z3-key", str(Z3_KEY),
            "--anchor-state", str(z3(run.root)._path), "--drill-id", "drill-9", "--out", str(drill_out(run, "drill-9")),
            "--job-ledger", str(run.root / "ledger.sqlite"), "--at", t(MON, "21:15:00"), "--allow-test-keys"]


def test_the_drill_command_tells_whom_to_call(owned, monkeypatch, capsys):
    monkeypatch.setattr(checks, "configured_drill_driver", lambda: Driver(restore_works=False))
    assert cli.main(drill_args(owned)) == 4
    said = capsys.readouterr().err
    assert "NOT put back" in said and "oncall-staging@example.com" in said


def test_the_drill_command_waits_for_the_database(owned, monkeypatch, capsys):
    monkeypatch.setattr(checks, "configured_drill_driver", Driver)
    other_holds(owned)
    assert cli.main(drill_args(owned)) == 7 and "is held by job:other of run run-other" in capsys.readouterr().err
    spoil(owned)
    assert cli.main(drill_args(owned)) == 8


# ------------------------------------------------------------------ the review of PR #320

def rolled_back(run, before):
    """What a writer of the state directory, without a key, puts back: the log and the run record from before the job, and
    an empty progress file."""
    log, record = before
    run.log.write_bytes(log)
    run.record.clear()
    run.record.update(json.loads(record))
    ex.progress_path(out_of(run, JOB)).write_bytes(b"")


@pytest.mark.parametrize("failed", [False, True])
def test_a_log_cut_back_to_before_the_job_does_not_free_its_database(tmp_path, failed):
    """The job died after it changed the database, or its restore failed; its files are put back as they were before it."""
    run = s2_ready(tmp_path)
    before, target = (run.log.read_bytes(), json.dumps(run.record)), Target(fail={"restore": 3})
    if not failed:
        target = Target(in_run=lambda: expire(run))
    execute(run, target)
    assert target.row == "changed" and scopes_of(run).unreleased(DB1) is not None
    expire_scope(run)
    if failed:
        out_of(run, JOB).unlink()
    rolled_back(run, before)
    calls, held = list(target.calls), rows(run)
    refused = execute(run, target, clock=Clock(LATER))
    assert isinstance(refused, ValueError) and "not the last one Z3 signed" in str(refused)
    assert target.calls == calls and rows(run) == held and run.log.read_bytes() == before[0]


def test_a_log_without_an_anchor_is_not_the_one_z3_signed(owned):
    refused = refusal(ValueError, checks.refuse_cut_back, [], z3(owned.root))
    assert refused is not None and "seq None" in str(refused)
    assert refusal(ValueError, checks.refuse_cut_back, owned.writer.events(), z3(owned.root)) is None


def test_what_a_step_holds_is_told(path):
    scopes = scopes_at(path, 0)
    for db in (DB1, "db-2", "db-3"):
        scopes.claim(db, "run-1", "job:a", "z3")
    scopes.release(scopes.unreleased("db-2").lease)
    scopes.release(scopes.unreleased("db-3").lease)
    scopes.claim("db-3", "run-2", "job:a", "z3")
    assert [row.resource for row in scopes.held_by("run-1", "job:a")] == [DB1]
    assert [row.resource for row in scopes.held_by("run-2", "job:a")] == ["db-3"]


def test_a_step_on_a_log_that_was_cut_back_touches_nothing(owned):
    cut = owned.log.read_bytes()
    done(drill(owned))
    owned.log.write_bytes(cut)
    driver, verifier = Driver(), Verifier()
    for refused in (drill(owned, driver, drill_id="drill-2"), own(owned, verifier, batch="own-2", at=t(MON, "21:25:00"))):
        assert isinstance(refused, ValueError) and "not the last one Z3 signed" in str(refused)
    assert driver.calls == [] and verifier.asked == []


class Killed(BaseException):
    """The process ends."""


def dies_before_its_snapshot(run):
    target = Target(fail={"build": Killed()})
    assert refusal(Killed, execute, run, target) is not None and target.calls == ["build"]
    expire(run)
    assert scopes_of(run).unreleased(DB1) is not None


def test_a_job_that_died_before_its_snapshot_runs_when_run_again(tmp_path):
    run = s2_ready(tmp_path)
    dies_before_its_snapshot(run)
    assert done(execute(run, Target(), clock=Clock(LATER)))["status"] == "RESTORED" and scopes_of(run).unreleased(DB1) is None


def test_a_job_skipped_on_its_second_try_frees_the_database(tmp_path, monkeypatch):
    run = s2_ready(tmp_path)
    dies_before_its_snapshot(run)
    monkeypatch.setattr(ex, "_drill", lambda *_: "the last restore drill is too old")
    assert done(execute(run, Target(), clock=Clock(LATER)))["status"] == "SKIPPED" and scopes_of(run).unreleased(DB1) is None


def test_a_job_refused_on_its_second_try_frees_the_database(tmp_path):
    run = s2_ready(tmp_path)
    dies_before_its_snapshot(run)
    run.record["kill_switch"] = True
    refused = execute(run, Target(), clock=Clock(LATER))
    assert isinstance(refused, ValueError) and "kill switch" in str(refused) and scopes_of(run).unreleased(DB1) is None


@pytest.mark.parametrize("live", [True, False])
def test_a_refused_job_frees_nothing_that_may_be_changed(tmp_path, live):
    """Another process of the job may be at work, or the log tells that it started."""
    run = s2_ready(tmp_path)
    if live:
        scopes_of(run).claim(DB1, RUN_ID, STEP, "z3-executor")
    else:
        target = Target(in_run=lambda: expire(run))
        assert isinstance(execute(run, target), StaleLease)
        ex.progress_path(out_of(run, JOB)).write_bytes(b"")
    run.record["kill_switch"], held = True, rows(run)
    assert isinstance(execute(run, Target(), clock=Clock(LATER)), ValueError) and rows(run) == held


def test_a_refused_job_frees_nothing_when_the_log_was_cut_back(tmp_path):
    run = s2_ready(tmp_path)
    before = run.log.read_bytes(), json.dumps(run.record)
    assert isinstance(execute(run, Target(in_run=lambda: expire(run))), StaleLease)
    rolled_back(run, before)
    run.record["kill_switch"], held = True, rows(run)
    assert "kill switch" in str(execute(run, Target(), clock=Clock(LATER))) and rows(run) == held


def test_a_drill_that_is_refused_asks_the_database_nothing(owned):
    asked = []

    class Asked(Driver):
        def resource(self):
            asked.append("resource")
            return super().resource()

    done(drill(owned))
    late = t(MON, "23:30:00")
    refused = drill(owned, Asked(), drill_id="drill-2", at=late)
    assert isinstance(refused, ValueError) and "E-RUN-WINDOW" in str(refused)
    drill_out(owned, "drill-1").unlink()
    refused = drill(owned, Asked())
    assert isinstance(refused, ValueError) and "is in the log already" in str(refused) and asked == []


def test_a_drill_the_checksum_does_not_see_keeps_the_database(owned):
    result = done(drill(owned, Driver(change_is_visible=False)))
    assert (result["ok"], result["restored"]) == (False, False) and scopes_of(owned).unreleased(DB1) is not None


def with_target(monkeypatch, target):
    """The commands work with `target`, at the time of the tests."""
    monkeypatch.setattr(ex, "configured_executor", lambda: target)
    monkeypatch.setattr(ex, "configured_target_state", lambda: target)
    real = ex.execute_job
    monkeypatch.setattr(ex, "execute_job", lambda *a, **o: real(*a, **{**o, "clock": Clock()}))


CONTACT = "oncall-staging@example.com"


@pytest.mark.parametrize("harm, code", [(spoil, 8), (expire_scope, 7)])
def test_the_command_says_that_the_target_was_left_changed(tmp_path, monkeypatch, capsys, harm, code):
    run = s2_ready(tmp_path)
    target = Target(in_run=lambda: harm(run))
    with_target(monkeypatch, target)
    path, args = command(run)
    assert cli.main(args) == code and target.row == "changed"
    said = capsys.readouterr().err
    assert "NOT as it was" in said and CONTACT in said
    if harm is spoil:                               # and when the same command is run again
        assert cli.main(args) == code and CONTACT in capsys.readouterr().err


def test_the_command_says_nothing_of_a_target_it_did_not_touch(tmp_path, monkeypatch, capsys):
    run = s2_ready(tmp_path)
    with_target(monkeypatch, Target())
    other_holds(run)
    assert cli.main(command(run)[1]) == 7 and CONTACT not in capsys.readouterr().err


def test_the_command_calls_nobody_while_another_process_has_the_job(tmp_path, monkeypatch, capsys):
    run = s2_ready(tmp_path)
    assert refusal(Killed, execute, run, Target(fail={"run": Killed()})) is not None
    with_target(monkeypatch, Target())
    assert cli.main(command(run)[1]) == 7
    said = capsys.readouterr().err
    assert "is held by" in said and CONTACT not in said


@pytest.mark.parametrize("fails", ["results", "log"])
def test_the_drill_command_says_that_the_target_was_left_changed(owned, monkeypatch, capsys, fails):
    monkeypatch.setattr(checks, "configured_drill_driver", lambda: Driver(restore_works=False))

    def full(*_, **__):
        raise OSError("disk full") if fails == "results" else checks.AuditUnavailable("disk full")

    if fails == "results":
        monkeypatch.setattr(checks, "write_text_atomic", full)
    else:
        monkeypatch.setattr(checks.AuditWriter, "anchor_after", full)
    assert cli.main(drill_args(owned)) == 9
    said = capsys.readouterr().err
    assert "NOT as it was" in said and CONTACT in said


def test_the_command_names_the_database_a_failed_reset_left_held(reset_by_restore, monkeypatch, capsys):
    run = reset_by_restore
    with_target(monkeypatch, Target(fail={"reset": 1}))
    args = command(run)[1]
    for flag, value in (("--job-id", S1_JOB), ("--testcase", S1_CASE), ("--out", str(out_of(run, S1_JOB)))):
        args[args.index(flag) + 1] = value
    assert cli.main(args) == 4
    said = capsys.readouterr().err
    assert "db-1 is not as it was" in said and "release-scope" in said and CONTACT in said


def test_the_command_does_not_ask_for_a_release_that_was_made(tmp_path, monkeypatch, capsys):
    run = s2_ready(tmp_path)
    target = Target(in_run=lambda: expire(run))
    assert isinstance(execute(run, target), StaleLease)
    release(run)
    with_target(monkeypatch, target)
    assert cli.main(command(run)[1]) == 4
    said = capsys.readouterr().err
    assert "NOT restored" in said and "release-scope" not in said


@pytest.mark.parametrize("which", ["job", "drill", "release"])
def test_a_ledger_that_cannot_be_read_ends_a_command_with_its_reason(owned, monkeypatch, capsys, which):
    with_target(monkeypatch, Target())
    monkeypatch.setattr(checks, "configured_drill_driver", Driver)
    args = {"job": lambda: command(owned)[1], "drill": lambda: drill_args(owned), "release": lambda: release_args(owned)}[which]()
    (owned.root / "ledger.sqlite").write_bytes(b"not a database " * 100)
    codes = []
    crash = refusal(sqlite3.Error, lambda: codes.append(cli.main(args)))
    assert crash is None and codes == [9] and "the job ledger" in capsys.readouterr().err


@pytest.mark.parametrize("locked, code", [(True, 7), (False, 9)])
def test_the_release_command_waits_for_the_run(tmp_path, capsys, locked, code):
    run = not_restored(tmp_path)
    args, codes = release_args(run), []
    lock = run.root / "run.json.lock"
    if not locked:
        lock.unlink(missing_ok=True)
        lock.mkdir()
    with run_to_write(run.root / "run.json") if locked else nullcontext():
        crash = refusal((AuditConflict, AuditUnavailable), lambda: codes.append(cli.main(args)))
    assert crash is None and codes == [code] and "run.json" in capsys.readouterr().err
    assert scopes_of(run).unreleased(DB1) is not None


# ------------------------------------------------------------------ the second review of PR #320

class Row:
    """A database of one row, whose steps raise or answer nothing: `plan` maps a step to what its first call does."""

    def __init__(self, plan, seen):
        self.row, self.saved, self.plan, self.seen = "seed", {}, dict(plan), seen

    def step(self, name):
        how = self.plan.pop(name, "works")
        if how == "raises":
            raise OSError(f"{name} failed")
        return how == "works"

    def snapshot(self):
        if self.step("snapshot"):
            self.saved["snap-1"] = self.row
            return "snap-1"
        return None

    def mutate(self):
        if self.step("mutate"):
            self.row = "changed"

    def restore(self, ref):
        if self.step("restore"):
            self.row = self.saved[ref]

    def checksum(self):
        return (f"sum-{self.row}" if self.seen else "sum") if self.step("checksum") else None


STEPS = ("checksum", "snapshot", "mutate", "restore")


def service_drill(db):
    return SnapshotService().restore_drill("db", snapshot_fn=db.snapshot, mutate_fn=db.mutate, restore_fn=db.restore,
                                           checksum_fn=db.checksum, at=NOW)


@pytest.mark.parametrize("seen", [True, False])
@pytest.mark.parametrize("how", list(itertools.product(("works", "raises", "nothing"), repeat=4)))
def test_a_drill_never_calls_a_changed_target_restored(how, seen):
    """Every step works, raises or does nothing the first time; the checksum sees the change or does not."""
    db = Row(zip(STEPS, how, strict=True), seen)
    record = service_drill(db)
    assert not record.restored or db.row == "seed", record
    assert not record.ok or (record.restored and seen and set(how) == {"works"})


@pytest.mark.parametrize("plan, restored", [
    ({}, True), ({"restore": "raises"}, True), ({"restore": "nothing"}, True), ({"snapshot": "raises"}, True),
    ({"snapshot": "nothing"}, True), ({"checksum": "raises"}, True), ({"checksum": "nothing"}, True), ({"mutate": "raises"}, False)])
def test_a_drill_that_put_its_change_back_or_made_none_says_so(plan, restored):
    db = Row(plan, True)
    record = service_drill(db)
    assert (record.restored, db.row) == (restored, "seed") and record.ok is (plan == {})


def test_a_change_that_was_half_made_is_seen_before_it_is_put_back():
    db = Row({}, True)

    def mutate():
        db.row = "changed"
        raise OSError("connection lost")

    db.mutate = mutate
    record = service_drill(db)
    assert (record.ok, record.restored, db.row) == (False, True, "seed")


def test_a_checksum_that_did_not_answer_after_the_change_proves_no_restore():
    db = Row({"restore": "nothing"}, False)
    answers = iter(("sum", OSError("down"), OSError("down"), "sum"))

    def checksum():
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer
        return answer

    db.checksum = checksum
    record = service_drill(db)
    assert (record.ok, record.restored, db.row) == (False, False, "changed") and "not known" in record.detail


@pytest.mark.parametrize("ref", [None, "", "  ", 7])
def test_a_drill_without_a_snapshot_changes_nothing(owned, ref):
    class Without(Driver):
        def snapshot(self):
            return ref

    driver = Without()
    result = done(drill(owned, driver))
    assert (result["ok"], result["restored"], driver.row) == (False, True, "seed-v1") and "mutate" not in driver.calls
    assert "no reference" in result["detail"] and scopes_of(owned).unreleased(DB1) is None


def test_a_drill_whose_checksum_is_blind_keeps_the_database_when_its_restore_raises(owned):
    class Blind(Driver):
        failed = False

        def restore(self, ref):                     # the first one raises, the next one does nothing
            if not self.failed:
                self.failed = True
                raise OSError("connection lost")

    driver = Blind(change_is_visible=False)
    result = done(drill(owned, driver))
    assert (result["ok"], result["restored"]) == (False, False) and "not known" in result["detail"]
    assert scopes_of(owned).unreleased(DB1) is not None


@pytest.mark.parametrize("what", ["snapshot", "checksum"])
def test_a_job_without_a_snapshot_is_skipped(tmp_path, what):
    run, target = s2_ready(tmp_path), Target()
    setattr(target, what, lambda: None)
    job = done(execute(run, target))
    assert (job["status"], job["skip_reason"], target.row) == ("SKIPPED", "no_snapshot", "seed") and "run" not in target.calls
    assert scopes_of(run).unreleased(DB1) is None


@pytest.mark.parametrize("harm, kind", [("cron", ValueError), ("lost", StaleLease), ("ledger", sqlite3.OperationalError)])
def test_a_drill_that_may_not_take_its_snapshot_is_refused_not_failed(owned, monkeypatch, harm, kind):
    """It is found between the first check and the snapshot: nothing was changed, so nothing is recorded."""
    class Late(Driver):
        others = ()

        def other_writers(self):
            return list(self.others)

        def checksum(self):
            if harm == "cron":
                self.others = ("cron",)
            elif harm == "lost":
                expire_scope(owned)
            else:
                def locked(*_):
                    raise sqlite3.OperationalError("database is locked")
                patch.setattr(SignedRestoreScopes, "check", locked)
            return super().checksum()

    before, driver = (owned.log.read_bytes(), json.dumps(owned.record)), Late()
    with monkeypatch.context() as patch:
        refused = refusal(Exception, checks.run_restore_drill, owned.root, owned.writer, owned.record, driver=driver, drill_id="drill-1",
                          at=t(MON, "21:15:00"), out=drill_out(owned, "drill-1"), z3_key=Z3, countersigner=z3(owned.root),
                          scopes=scopes_of(owned), allow_test_keys=True)
    assert isinstance(refused, kind) and checks.left_changed(refused) is None and not {"snapshot", "mutate"} & set(driver.calls)
    assert (owned.log.read_bytes(), json.dumps(owned.record)) == before and not drill_out(owned, "drill-1").exists()
    assert scopes_of(owned).unreleased(DB1) is None and done(drill(owned))["ok"]        # the same drill may be run again


class Stopped(Driver):
    """Ctrl-C while the driver does `step`."""

    def __init__(self, step):
        super().__init__()
        self.step = step

    def stop(self, step):
        if step == self.step:
            raise KeyboardInterrupt

    def other_writers(self):
        self.stop("other_writers")
        return super().other_writers()

    def snapshot(self):
        self.stop("snapshot")
        return super().snapshot()

    def restore(self, ref):
        self.stop("restore")
        super().restore(ref)


@pytest.mark.parametrize("step", ["other_writers", "snapshot"])
def test_a_drill_stopped_before_its_change_frees_the_database(owned, step):
    stopped = refusal(KeyboardInterrupt, drill, owned, Stopped(step))
    assert stopped is not None and checks.left_changed(stopped) is None and scopes_of(owned).unreleased(DB1) is None
    assert not drill_out(owned, "drill-1").exists() and done(drill(owned))["ok"]


def test_a_drill_stopped_after_its_change_keeps_the_database_and_says_so(owned, monkeypatch, capsys):
    monkeypatch.setattr(checks, "configured_drill_driver", lambda: Stopped("restore"))
    assert refusal(KeyboardInterrupt, cli.main, drill_args(owned)) is not None
    said = capsys.readouterr().err
    assert "NOT as it was" in said and CONTACT in said and scopes_of(owned).unreleased(DB1) is not None
    assert drill_out(owned, "drill-9").exists()


@pytest.mark.parametrize("step", ["other_writers", "build"])
def test_a_job_stopped_before_its_snapshot_frees_the_database(tmp_path, step):
    run, target = s2_ready(tmp_path), Target(fail={"build": KeyboardInterrupt()} if step == "build" else {})
    if step == "other_writers":
        def asked():
            raise KeyboardInterrupt
        target.other_writers = asked
    stopped = refusal(KeyboardInterrupt, execute, run, target)
    assert stopped is not None and checks.left_changed(stopped) is None and scopes_of(run).unreleased(DB1) is None


def test_a_job_stopped_while_it_runs_keeps_the_database_and_says_so(tmp_path, monkeypatch, capsys):
    run, target = s2_ready(tmp_path), Target(fail={"run": KeyboardInterrupt()})
    with_target(monkeypatch, target)
    assert refusal(KeyboardInterrupt, cli.main, command(run)[1]) is not None
    said = capsys.readouterr().err
    assert "NOT as it was" in said and CONTACT in said and target.row == "changed" and scopes_of(run).unreleased(DB1) is not None


def test_a_job_is_not_skipped_while_its_own_lease_still_runs(tmp_path, monkeypatch):
    """The first try died before it had the job lease, so nothing else stops the second one."""
    run = s2_ready(tmp_path)
    scopes_of(run).claim(DB1, RUN_ID, STEP, "z3-executor")
    before = state(run)
    with monkeypatch.context() as patch:
        patch.setattr(ex, "_drill", lambda *_: "the last restore drill failed")
        assert isinstance(execute(run, Target()), RestoreScopeHeld) and state(run) == before
        expire_scope(run)
        assert done(execute(run, Target(), clock=Clock(LATER)))["status"] == "SKIPPED"
    assert scopes_of(run).unreleased(DB1) is None


def no_answer(*_, **__):
    raise sqlite3.OperationalError("database is locked")


@pytest.mark.parametrize("where, call", [("ledger", "complete"), ("scopes", "held_by")])
def test_a_failed_restore_is_told_when_the_ledger_does_not_answer(tmp_path, monkeypatch, capsys, where, call):
    from vibecheck.executor import SignedJobLedger

    run, target = s2_ready(tmp_path), Target(fail={"restore": 3})
    with_target(monkeypatch, target)
    monkeypatch.setattr(SignedJobLedger if where == "ledger" else SignedRestoreScopes, call, no_answer)
    assert cli.main(command(run)[1]) == 9 and target.row == "changed"
    said = capsys.readouterr().err
    assert "NOT as it was" in said and "release-scope" in said and CONTACT in said and "does not answer" in said


@pytest.mark.parametrize("progress, says", [("kept", "NOT as it was"), ("spoiled", "is not known"), ("none", None)])
def test_an_unfinished_job_is_told_when_the_ledger_cannot_be_opened(tmp_path, monkeypatch, capsys, progress, says):
    run = s2_ready(tmp_path)
    if progress != "none":
        assert isinstance(execute(run, Target(in_run=lambda: expire(run))), StaleLease)
    if progress == "spoiled":
        ex.progress_path(out_of(run, JOB)).write_text("{}", encoding="utf-8")
    with_target(monkeypatch, Target())
    args = command(run)[1]
    (run.root / "ledger.sqlite").write_bytes(b"not a database " * 100)
    assert cli.main(args) == 9
    said = capsys.readouterr().err
    assert (CONTACT in said) is (says is not None) and (says or "does not answer") in said


def no_disk(path, *_):
    raise PermissionError(f"{path}: read-only")


@pytest.mark.parametrize("works", [True, False])
def test_a_drill_that_was_not_restored_is_told_before_the_run_record_is_written(owned, monkeypatch, capsys, works):
    from vibecheck.runs import manifest

    monkeypatch.setattr(checks, "configured_drill_driver", lambda: Driver(restore_works=works))
    args, codes = drill_args(owned), []
    monkeypatch.setattr(manifest, "write_run", no_disk)
    crash = refusal(OSError, lambda: codes.append(cli.main(args)))
    said = capsys.readouterr().err
    assert crash is None and codes == [9] and "read-only" in said
    assert ("NOT put back" in said and CONTACT in said) is not works


def test_a_target_left_changed_is_told_when_the_roe_cannot_be_read(owned, monkeypatch, capsys):
    monkeypatch.setattr(checks, "configured_drill_driver", lambda: Driver(restore_works=False))

    def gone(*_):
        raise OSError("roe.yaml is gone")

    monkeypatch.setattr(ex, "stop_contacts", gone)
    codes = []
    crash = refusal(OSError, lambda: codes.append(cli.main(drill_args(owned))))
    said = capsys.readouterr().err
    assert crash is None and codes == [4] and "NOT put back" in said and "the ROE cannot be read (roe.yaml is gone)" in said


def test_the_release_command_says_what_it_cannot_read(tmp_path, monkeypatch, capsys):
    from vibecheck.runs import release_scope as module

    run, codes = not_restored(tmp_path), []
    args = release_args(run)
    monkeypatch.setattr(module, "release_scope", lambda *_, **__: no_disk("key-registry.yaml"))
    crash = refusal(OSError, lambda: codes.append(cli.main(args)))
    assert crash is None and codes == [9] and "key-registry.yaml" in capsys.readouterr().err
