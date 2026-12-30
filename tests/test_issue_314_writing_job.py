# SPDX-License-Identifier: Apache-2.0
"""#314: an S1 job that writes. Its seeds are made before it starts, put back before each trial and after it, and the
database they are in is shown to be ours first.

Before: `run execute-job` refused every such job, and with a TargetState (tests only) it asked neither whose the database
is nor what the seeds were before the job."""

import copy
import json

import pytest
from pgtest import APP_DIR, REFS, SEEDS, TOKEN, postgres  # noqa: F401 -- a fixture (db)
from test_g0b_gate_writer import COMMIT, ROOT
from test_gate_timing_check import MON, t
from test_issue_302_target_checks import DB, Verifier, done, events, own
from test_issue_302_target_checks import command as check_command
from test_issue_303_execute_job import S1_CASE, S1_JOB, Clock, Target, execute, expire, problems, result, s1_run, state  # noqa: F401
from test_issue_310_job_proxy import PYTHON
from test_issue_312_ownership import APP, PATH
from test_issue_314_http_executor import CASE_PATH, JOB_ID, approved, command, local, shifted
from test_issue_316_restore_scope import LATER, scopes_of

from vibecheck.keys import yamlstrict
from vibecheck.keys.canonical import content_hash
from vibecheck.runs import execute_job as ex
from vibecheck.runs.target_checks import OwnershipObservation
from vibecheck.snapshot import local_postgres as pg

WRITE = json.loads((APP_DIR / "testcase.cross-tenant-write.json").read_text(encoding="utf-8"))
ORDER = ["build", "setup", "run", "reset"]


def gaps(run, job=S1_JOB):
    return [g["kind"] for g in run.record["gaps"] if job in g["reason"]]


# ================================================================ the steps, on a target that is not there

def test_the_target_is_told_which_database_it_is(s1_run):  # noqa: F811
    target = Target()
    done(execute(s1_run, target, S1_JOB, testcase=S1_CASE))
    used = target.database
    assert target.calls == ORDER and target.fingerprint == "sum-seed" and used["db_access"]["target_id"] == DB
    assert used["seeds"]["u2_order"] == {"table": "orders", "id": "ord-u2-0001"} and used["reset"]["method"] == "seed_script"
    assert used["verify_query"]["params"] == ["seed_batch_2026q4"]


def test_seeds_that_cannot_be_made_skip_the_job(s1_run):  # noqa: F811
    target = Target(fail={"setup": 1})
    job = done(execute(s1_run, target, S1_JOB, testcase=S1_CASE))
    assert (job["status"], job["skip_reason"], target.calls) == ("SKIPPED", "seed_setup_failed", ["build", "setup"])
    assert events(s1_run, "sandbox_job_start") == [] and scopes_of(s1_run).unreleased("db-1") is None and gaps(s1_run) == ["seed_setup_failed"]
    assert [p for p in problems(s1_run) if p[0].startswith(("E-RUN-JOB", "E-SCHEMA", "E-JOB"))] == []


@pytest.mark.parametrize("said", [None, "", 3])
def test_seeds_that_are_not_told_skip_the_job(s1_run, monkeypatch, said):  # noqa: F811
    monkeypatch.setattr(Target, "setup_seeds", lambda self: said)
    target = Target()
    assert done(execute(s1_run, target, S1_JOB, testcase=S1_CASE))["skip_reason"] == "seed_setup_failed" and "run" not in target.calls


def test_a_target_that_cannot_be_put_back_refuses_the_job(s1_run):  # noqa: F811
    target = Target()
    target.refuses = "no way back"
    refused = execute(s1_run, target, S1_JOB, testcase=S1_CASE)
    assert isinstance(refused, ValueError) and "no way back" in str(refused) and target.calls == []
    assert s1_run.record["jobs"][S1_JOB]["status"] == "PENDING"


def another_object(manifest):
    manifest["seeds"]["u2_order"]["id"] = "ord-of-a-customer"


def write_said_to_be_a_read(manifest):
    request = json.loads((ROOT / S1_CASE).read_text(encoding="utf-8"))["request_allowlist"][0]
    manifest["read_only_endpoints"] = [{"method": request["method"], "path": request["path"], "reason": "said by nobody"}]


@pytest.mark.parametrize("forge", [another_object, write_said_to_be_a_read])
def test_the_seed_manifest_in_use_is_the_one_the_roe_signs(s1_run, monkeypatch, forge):  # noqa: F811
    """Who writes the run record names a manifest of their own there, and puts the signed one in its place once it was
    read: the ROE was checked with the second."""
    ref, read = s1_run.record["config_refs"]["seed_manifest"], ex.load_pinned_seed_manifest
    signed = (s1_run.root / ref["path"]).read_text(encoding="utf-8")
    forged = yamlstrict.load(signed)
    forge(forged)
    file = s1_run.root / "manifest-of-somebody.yaml"
    file.write_text(json.dumps(forged), encoding="utf-8")
    ref.update(path=file.name, sha256=content_hash(forged))

    def then_changed(*args, **options):
        manifest = read(*args, **options)
        file.write_text(signed, encoding="utf-8")
        return manifest

    monkeypatch.setattr(ex, "load_pinned_seed_manifest", then_changed)
    target, before = Target(), state(s1_run)
    refused = execute(s1_run, target, S1_JOB, testcase=S1_CASE)
    assert "E-ROE-SEED-MANIFEST" in str(refused) and "in use" in str(refused), refused
    assert (target.calls, target.database, state(s1_run)) == ([], None, before)


@pytest.mark.parametrize("asked", ["foreign", "not known"])
def test_a_database_that_is_not_shown_to_be_ours_now_is_not_written_to(s1_run, monkeypatch, asked):  # noqa: F811
    target = Target()
    target.foreign = "another comment"
    if asked == "not known":
        monkeypatch.setattr(target, "not_ours", lambda: target._step("ask"), raising=False)
        target.fail["ask"] = 1
    refused = execute(s1_run, target, S1_JOB, testcase=S1_CASE)
    assert isinstance(refused, ValueError) and ("another comment" if asked == "foreign" else "cannot be told") in str(refused)
    assert "setup" not in target.calls and "run" not in target.calls and s1_run.record["jobs"][S1_JOB]["status"] == "PENDING"
    assert scopes_of(s1_run).unreleased("db-1") is None


def test_a_run_stopped_before_the_seeds_are_made(s1_run, monkeypatch):  # noqa: F811
    target, real = Target(), Target.observe_build_id

    def build(self, *args):
        (s1_run.log.parent / "kill_switch.json").write_text("{}")
        return real(self, *args)
    monkeypatch.setattr(Target, "observe_build_id", build)
    done(execute(s1_run, target, S1_JOB, testcase=S1_CASE))
    assert target.calls == ["build"] and s1_run.record["jobs"][S1_JOB]["status"] == "INTERRUPTED"


def test_a_run_stopped_while_the_seeds_are_made(s1_run, monkeypatch):  # noqa: F811
    target, real = Target(), Target.setup_seeds

    def setup(self):
        (s1_run.log.parent / "kill_switch.json").write_text("{}")
        return real(self)
    monkeypatch.setattr(Target, "setup_seeds", setup)
    done(execute(s1_run, target, S1_JOB, testcase=S1_CASE))
    assert target.calls == ["build", "setup"] and s1_run.record["jobs"][S1_JOB]["status"] == "INTERRUPTED"


def test_the_seeds_are_not_made_by_a_worker_that_lost_the_job(s1_run, monkeypatch):  # noqa: F811
    target, real = Target(), Target.observe_build_id

    def build(self, *args):
        expire(s1_run)
        return real(self, *args)
    monkeypatch.setattr(Target, "observe_build_id", build)
    assert isinstance(execute(s1_run, target, S1_JOB, testcase=S1_CASE), ex.StaleLease) and target.calls == ["build"]


class Trials(Target):
    """Asks for the seeds before a trial, as the executor does."""

    replay = False

    def run(self, job, testcase, targets, step, permit):
        self.reseed, self.replay_reset = step.reseed, step.replay_reset
        if self.replay:
            step.replay_reset()
        if step.reseed:
            step.reseed()
        if self.in_trial:
            self.in_trial()
            step.reseed()
        return super().run(job, testcase, targets, step, permit)

    in_trial = None


def test_the_seeds_are_put_back_before_a_trial(s1_run):  # noqa: F811
    target = Trials()
    done(execute(s1_run, target, S1_JOB, testcase=S1_CASE))
    assert target.calls == ["build", "setup", "reset", "run", "reset"]


def test_not_when_the_seed_manifest_does_not_want_it(s1_run, monkeypatch):  # noqa: F811
    real, target = ex.seed_manifest_doc, Trials()
    monkeypatch.setattr(ex, "seed_manifest_doc", lambda m: {**real(m), "reseed_per_trial": False})
    done(execute(s1_run, target, S1_JOB, testcase=S1_CASE))
    assert target.reseed is None and target.calls == ORDER


@pytest.mark.parametrize("wanted", [True, False])
def test_a_job_that_writes_can_be_put_back_before_a_replay_whatever_the_seed_manifest_wants_between_trials(s1_run, monkeypatch, wanted):  # noqa: F811
    """A replay begins where the job did (#361): what the job changed is not there when it is run again."""
    real, target = ex.seed_manifest_doc, Trials()
    target.replay = True
    monkeypatch.setattr(ex, "seed_manifest_doc", lambda m: {**real(m), "reseed_per_trial": wanted})
    done(execute(s1_run, target, S1_JOB, testcase=S1_CASE))
    assert target.replay_reset is not None and (target.reseed is not None) == wanted
    assert target.calls == ["build", "setup", "reset", *(["reset"] if wanted else []), "run", "reset"]


@pytest.mark.parametrize("stop", ["stopped", "lost", "failed"])
def test_a_trial_without_its_seeds_ends_the_job(s1_run, stop):  # noqa: F811
    target = Trials()

    def in_trial():
        if stop == "stopped":
            (s1_run.log.parent / "kill_switch.json").write_text("{}")
        elif stop == "lost":
            expire(s1_run)
        else:
            target.fail["reset"] = 2                    # one more reset succeeds: Target counts down
    target.in_trial = in_trial
    ended = execute(s1_run, target, S1_JOB, testcase=S1_CASE)
    assert "run" not in target.calls
    if stop == "lost":
        assert isinstance(ended, ex.StaleLease) and target.calls.count("reset") == 1
        target.in_trial = None
        ended = execute(s1_run, target, S1_JOB, testcase=S1_CASE, clock=Clock(LATER))
    assert done(ended)["status"] == "INTERRUPTED" and target.calls[-1] == "reset" and target.row == "seed"


def killed_in_run(run):
    def die():
        raise KeyboardInterrupt
    target = Target(in_run=die)
    with pytest.raises(KeyboardInterrupt):
        execute(run, target, S1_JOB, testcase=S1_CASE)
    expire(run)
    return target


def test_a_job_that_stopped_half_way_is_put_back_as_it_was_begun(s1_run):  # noqa: F811
    first, second = killed_in_run(s1_run), Target()
    assert first.calls == ["build", "setup", "run"]
    done(execute(s1_run, second, S1_JOB, testcase=S1_CASE, clock=Clock(LATER)))
    assert (second.calls, second.fingerprint, second.database) == (["reset"], "sum-seed", first.database) and first.database


@pytest.mark.parametrize("state", ["none", "refuses"])
def test_an_installation_that_cannot_put_it_back_leaves_it_to_another(s1_run, state):  # noqa: F811
    killed_in_run(s1_run)
    target = Target()
    target.refuses = "no script"
    ended = execute(s1_run, target, S1_JOB, testcase=S1_CASE, clock=Clock(LATER), **({"state": None} if state == "none" else {}))
    assert isinstance(ended, ex.TargetNotRestored) and "use the installation it was started with" in str(ended) and target.calls == []
    assert state == "none" or "(no script)" in str(ended)
    done(execute(s1_run, Target(), S1_JOB, testcase=S1_CASE, clock=Clock(LATER)))
    assert events(s1_run, "seed_reset_failed") == []


def test_what_keeps_a_job_from_starting_does_not_keep_one_from_being_put_back(s1_run):  # noqa: F811
    killed_in_run(s1_run)
    target = Target()
    target.no_start = "another role may make functions"
    done(execute(s1_run, target, S1_JOB, testcase=S1_CASE, clock=Clock(LATER)))
    assert target.calls == ["reset"]


def test_a_verify_query_about_a_seed_that_is_not_there():
    seeds = {"reset": {"verify_query_id": "Q-1"}, "seeds": {}, "oracle_queries": {"Q-1": {"sql_sha256": "x", "params": ["seed:gone"]}}}
    try:
        said = ex.database_of({}, seeds)
    except Exception as error:  # noqa: BLE001
        said = error
    assert type(said) is ValueError and "gone" in str(said)


# ================================================================ whose database it is

def planned(tmp_path, monkeypatch, verifier=None, change=None):
    run = local(tmp_path, "http://localhost:9", tc=lambda case: (case.clear(), case.update(copy.deepcopy(WRITE))), change=change)
    done(own(run, verifier))
    approved(run, monkeypatch)
    return run


def test_a_database_that_failed_its_check_skips_the_job(tmp_path, monkeypatch):
    run = planned(tmp_path, monkeypatch, Verifier(tgt_staging_db=OwnershipObservation(False)))
    target = Target()
    job = done(execute(run, target, JOB_ID, testcase=CASE_PATH))
    assert (job["skip_reason"], target.calls) == ("ownership_failed", [])


def test_a_database_that_was_not_checked_refuses_the_job(tmp_path, monkeypatch):
    run = local(tmp_path, "http://localhost:9", tc=lambda case: (case.clear(), case.update(copy.deepcopy(WRITE))))
    done(own(run, target_ids=[APP]))
    approved(run, monkeypatch)
    refused = execute(run, Target(), JOB_ID, testcase=CASE_PATH)
    assert isinstance(refused, ValueError) and "tgt-staging-db" in str(refused) and "no ownership check" in str(refused)


def test_a_job_that_writes_without_a_database_is_refused(tmp_path, monkeypatch):
    run = local(tmp_path, "http://localhost:9", tc=lambda case: (case.clear(), case.update(copy.deepcopy(WRITE))))
    done(own(run))
    approved(run, monkeypatch)
    real = ex._roe_in_force
    monkeypatch.setattr(ex, "_roe_in_force", lambda *args: {**real(*args), "db_access": None})
    target = Target()
    refused = execute(run, target, JOB_ID, testcase=CASE_PATH)
    assert isinstance(refused, ValueError) and "no database (db_access)" in str(refused) and target.calls == []


# ================================================================ the real thing

class Rows:
    """The invoices of the example app in the test database."""

    def __init__(self, db, login=None):
        self.db, self.login, self.changes = db, login, 0

    def get(self, invoice_id):
        assert invoice_id.replace("-", "").isalnum()
        row = self.db.run(f"SELECT to_jsonb(i) FROM invoices i WHERE invoice_id = '{invoice_id}'", self.login)
        return json.loads(row) if row else None

    def set_amount(self, invoice_id, amount_usd):
        self.changes += 1
        self.db.run(f"UPDATE invoices SET amount_usd = {amount_usd} WHERE invoice_id = '{invoice_id}'", self.login)


def twin(tmp_path, monkeypatch, db, mode="vulnerable", *, script=None, trials=1, started=True, testcase=WRITE, rows=None, access=None,
         change=None):
    """The example app on the test database, and a run whose G4 approved the write test, up to its job. `change("roe", doc)`
    and `change("seeds", doc)`: what a test declares on top of the examples."""
    from app import InvoicesTwinServer

    if not PYTHON:
        pytest.skip("no proxy")
    served = tmp_path / "served"
    served.mkdir()
    (served / PATH.rpartition("/")[2]).write_text(TOKEN, encoding="utf-8")
    db.comment(TOKEN)
    if script:
        db.script = db.put(script)
    shifted(monkeypatch)
    app = InvoicesTwinServer(mode=mode, well_known=served, build_id=COMMIT, rows=rows or Rows(db))
    app.start()

    def roe(doc):
        next(x for x in doc["targets"] if x["id"] == DB)["endpoint"] = db.endpoint
        doc["db_access"].update(endpoint=db.endpoint, oracle_tables=["invoices", "agent_tool_calls", "orders"], **(access or {}))
        if change:
            change("roe", doc)

    def seeds(doc):
        doc["reset"]["script_sha256"] = db.script
        doc["oracle_queries"]["Q-seed-count"].update(sql_sha256=db.count, params=["seed:tenant_a_invoice", "seed:tenant_b_invoice"])
        if change:
            change("seeds", doc)

    def case(doc):
        doc.clear()
        doc.update(copy.deepcopy(testcase))
        doc["trials"]["n"] = trials
        doc["rate_limit"]["max_requests"] = 6
    monkeypatch.setenv(pg.SQL_DIR_ENV, str(db.sql_dir))
    monkeypatch.setenv("VIBECHECK_Z3_SECRET_STORE", str(db.store))
    monkeypatch.setenv("VIBECHECK_SCOPE_PROXY_PYTHON", PYTHON)
    run = local(tmp_path, app.base_url.replace("127.0.0.1", "localhost"), change=roe, seeds=seeds, tc=case)
    if started:
        assert check_command(run, "ownership-check", "own-1", "--at", t(MON, "21:10:00"), "--target", APP, "--target", DB) == 0
        approved(run, monkeypatch)
    return run, app


ERRORS = ("E-RUN-JOB", "E-JOB-", "E-RESULT-", "E-RUN-OWNERSHIP", "E-SCHEMA", "E-AUDIT", "E-RUN-GAP")
SEEDED = ["inv-a-0001|tenant-a|120", "inv-b-0001|tenant-b|9900"]


@pytest.mark.parametrize("mode, outcome", [("vulnerable", "FAIL"), ("fixed", "PASS")])
def test_the_example_app_from_g0b_to_the_result_of_a_write(tmp_path, monkeypatch, capfd, db, mode, outcome):
    run, app = twin(tmp_path, monkeypatch, db, mode)
    db.run(SEEDS + "UPDATE invoices SET amount_usd = 5")             # what someone left there
    assert command(run, monkeypatch) == 0, capfd.readouterr().err
    app.stop()
    tr = result(run, JOB_ID)
    assert (tr["outcome"], tr["trials"]["k"], tr["request_count"]) == (outcome, int(mode == "vulnerable"), 3)
    assert tr["precondition_reached"]["value"] is True and tr["positive_control"]["value"] is True
    # the job and its two replays (#361): the owner's change and the other tenant's, three times
    assert app.rows.changes == (6 if mode == "vulnerable" else 1) and db.rows() == SEEDED
    assert (tr["replays"], tr["replay_k"]) == ((2, 2) if mode == "vulnerable" else (0, 0))
    assert run.record["jobs"][JOB_ID]["status"] == "EXECUTED" and events(run, "seed_reset_failed") == []
    assert [p for p in problems(run) if p[0].startswith(ERRORS)] == []
    assert scopes_of(run).held_by(run.record["run_id"], f"job:{JOB_ID}") == []
    out = capfd.readouterr()
    everything = [out.out.encode(), out.err.encode(), *(p.read_bytes() for p in run.root.rglob("*") if p.is_file())]
    assert not any(TOKEN.encode() in data or f"//{db.login.user}:".encode() in data for data in everything)


def test_each_trial_begins_with_the_seeds(tmp_path, monkeypatch, capfd, db):
    run, app = twin(tmp_path, monkeypatch, db, trials=3)
    seen, real = [], app.rows.set_amount
    app.rows.set_amount = lambda key, amount: (seen.append(app.rows.get(key)["amount_usd"]), real(key, amount))
    assert command(run, monkeypatch) == 0, capfd.readouterr().err
    app.stop()
    tr = result(run, JOB_ID)
    # 4 changes in the job (the owner's, and three trials), and as many in each of its two replays (#361)
    assert seen == [9900] * 12 and (tr["trials"]["k"], tr["replays"], tr["replay_k"]) == (3, 2, 2) and db.rows() == SEEDED


def test_what_the_app_changes_elsewhere_is_told(tmp_path, monkeypatch, capfd, db):
    """The script does not know the table the app writes its calls to: the job after this one is skipped."""
    run, app = twin(tmp_path, monkeypatch, db)
    real = app.rows.set_amount
    app.rows.set_amount = lambda key, amount: (real(key, amount), db.run(f"INSERT INTO agent_tool_calls (order_id) VALUES ('{key}')"))
    code = command(run, monkeypatch)
    app.stop()
    said = capfd.readouterr().err
    assert code == 4 and "seeds could not be reset" in said
    [event] = events(run, "seed_reset_failed")
    assert "not those from before the job" in event["payload"]["detail"]


def test_a_script_that_does_not_make_the_seeds_skips_the_job(tmp_path, monkeypatch, capfd, db):
    run, app = twin(tmp_path, monkeypatch, db, script="DELETE FROM invoices;")
    assert command(run, monkeypatch) == 4
    app.stop()
    assert run.record["jobs"][JOB_ID]["skip_reason"] == "seed_setup_failed" and app.rows.changes == 0
    assert [p for p in problems(run) if p[0].startswith(ERRORS)] == []


def test_a_script_that_changed_since_it_was_signed_refuses_the_job(tmp_path, monkeypatch, capfd, db):
    run, app = twin(tmp_path, monkeypatch, db)
    (db.sql_dir / (db.script.removeprefix("sha256:") + ".sql")).write_text("DROP TABLE invoices")
    assert command(run, monkeypatch) == 3 and "does not have that hash" in capfd.readouterr().err
    app.stop()
    assert run.record["jobs"][JOB_ID]["status"] == "PENDING" and app.rows.changes == 0 and db.rows() == []


def test_a_secret_store_that_cannot_be_used(tmp_path, monkeypatch, capfd, db):
    run, app = twin(tmp_path, monkeypatch, db)
    db.store.chmod(0o644)
    assert command(run, monkeypatch) == 3 and "chmod 600" in capfd.readouterr().err
    app.stop()


def test_credentials_changed_since_the_ownership_check(tmp_path, monkeypatch, capfd, db):
    """The check was of one database, and the secret store leads to another on the same server by now."""
    run, app = twin(tmp_path, monkeypatch, db)
    db.values.update({ref: db.values[ref].rpartition("/")[0] + "/postgres" for ref in REFS.values()})
    assert db.store.exists() and command(run, monkeypatch) == 3
    app.stop()
    assert "is not the token of this engagement" in capfd.readouterr().err
    assert run.record["jobs"][JOB_ID]["status"] == "PENDING" and app.rows.changes == 0


def test_a_database_with_another_comment_is_not_written_to(tmp_path, monkeypatch, capfd, db):
    run, app = twin(tmp_path, monkeypatch, db, started=False)
    db.comment("the token of somebody else")
    assert check_command(run, "ownership-check", "own-1", "--at", t(MON, "21:10:00"), "--target", APP, "--target", DB) == 4
    approved(run, monkeypatch)
    assert command(run, monkeypatch) == 4 and run.record["jobs"][JOB_ID]["skip_reason"] == "ownership_failed" and db.rows() == []
    app.stop()
