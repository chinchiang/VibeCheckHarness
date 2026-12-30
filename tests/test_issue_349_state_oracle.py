# SPDX-License-Identifier: Apache-2.0
"""#349: a declared testcase (http:request, playwright:api) can be judged by the state of the database. A condition says
that the answer of the oracle query of the testcase is another one after the request than before it, or the same; the
executor is told a hash of that answer and never the answer.

Before: such a testcase was refused ("the oracle must be STATUS_AND_BODY alone"), so a write that the target answers 403
and carries out all the same passed, and nothing could show that a row stayed as it was."""

import copy
import dataclasses
import importlib
import json
import re
import sys

import pytest
from pgtest import APP_DIR, postgres  # noqa: F401 -- a fixture (db)
from test_issue_303_execute_job import problems, result
from test_issue_310_job_proxy import PYTHON
from test_issue_312_ownership import Site, says
from test_issue_314_http_executor import JOB_ID, Job, command, vulnerable
from test_issue_314_http_program import READS, ROE, ROOT, SEEDS, TOOLS
from test_issue_314_local_postgres import manifest_of, raised, roe_of, why_not
from test_issue_314_writing_job import ERRORS, SEEDED, Rows, twin

from vibecheck.executor import http_program as programs
from vibecheck.keys.canonical import content_hash
from vibecheck.nodes import validate_b3_artifact
from vibecheck.runs.artifacts import PinnedSeedManifest
from vibecheck.runs.execute_job import database_of
from vibecheck.snapshot import local_postgres as pg

STATE = json.loads((APP_DIR / "testcase.cross-tenant-write-state.json").read_text(encoding="utf-8"))
ROW = (APP_DIR / "invoice-row.sql").read_text(encoding="utf-8")
QUERY = "Q-invoice-b-row"
proxy_test = pytest.mark.skipif(not PYTHON, reason="no proxy")


def seeds(change=None):
    """The seed manifest of the examples, with the query of the example testcase under its hash."""
    doc = copy.deepcopy(SEEDS)
    doc["oracle_queries"][QUERY]["sql_sha256"] = STATE["oracle"]["oracle_query_sha256"]
    if change:
        change(doc)
    return doc


def case(change=None):
    tc = copy.deepcopy(STATE)
    if change:
        change(tc, tc["tool_binding"]["params"])
    tc["artifact_sha256"] = content_hash(tc["tool_binding"]["params"])
    return tc


def said(change=None, *, roe=ROE, manifest=None):
    return "; ".join(programs.problems(case(change), roe, manifest or seeds(), None))


# ================================================================ the program
def test_the_example_can_be_run():
    assert said() == "" and programs.state_query(STATE) == QUERY
    assert STATE["oracle"]["oracle_query_sha256"] == "sha256:" + pg.hashlib.sha256(ROW.encode()).hexdigest()
    program = programs.load(STATE, seeds())
    assert [c.state for c in program.fail_when] == [None, "changed"] and [c.state for c in program.pass_when] == [None, "unchanged"]
    assert program.controls[1].conditions == program.fail_when and not programs.watches_state(program.controls[0].conditions)


def test_a_testcase_without_such_a_condition_names_no_query():
    plain = json.loads((APP_DIR / "testcase.cross-tenant-write.json").read_text(encoding="utf-8"))
    assert programs.state_query(plain) is None
    tool = json.loads((ROOT / "docs/schemas/examples/testcase.idor.example.json").read_text(encoding="utf-8"))
    assert tool["tool_binding"]["adapter"] == "playwright:api" and programs.state_query(tool) is None      # the main example reads (#346)
    other = {**plain, "tool_binding": {**plain["tool_binding"], "adapter": "zap:baseline"}, "oracle": {**plain["oracle"], "oracle_query_id": QUERY}}
    assert programs.state_query(other) is None                                                               # no program of this kind


def no_state(tc, p):
    p["controls"][1]["conditions"] = p["test"]["fail_when"] = [{"status_in": [200]}]
    p["test"]["pass_when"] = [{"status_in": [403, 404]}]


def only_a_control(tc, p):
    no_state(tc, p)
    tc["oracle"].update(types=["STATUS_AND_BODY"], oracle_query_id=None, oracle_query_sha256=None)
    p["controls"][0]["conditions"].append({"state": "unchanged"})


def oracle(**fields):
    return lambda tc, p: tc["oracle"].update(fields)


def both(tc, p):
    p["test"]["pass_when"].append({"state": "changed"})


def two_in_one(tc, p):
    p["test"]["pass_when"] = [{"status_in": [403, 404], "state": "unchanged"}]


def head(tc, p):
    """The answer to a HEAD has no body, and the state of the database is not in a body."""
    for r in p["requests"]:
        r.update(method="HEAD", body=None)
    for e in tc["request_allowlist"]:
        e["method"] = "HEAD"
    p["controls"][0]["conditions"] = [{"status_in": [200]}]


TOGETHER = "go together"
REFUSED = {
    "no_condition": (no_state, TOGETHER), "no_type": (oracle(types=["STATUS_AND_BODY"]), TOGETHER),
    "no_query": (oracle(oracle_query_id=None, oracle_query_sha256=None), TOGETHER), "only_a_control": (only_a_control, TOGETHER),
    "another_oracle": (oracle(types=["STATUS_AND_BODY", "STATE_DIFF", "CANARY"]), "alone or with STATE_DIFF"),
    "state_alone": (oracle(types=["STATE_DIFF"]), "alone or with STATE_DIFF"),
    "unknown_query": (oracle(oracle_query_id="Q-of-nobody"), "Q-of-nobody is none of the oracle_queries"),
    "another_text": (oracle(oracle_query_sha256="sha256:" + "0" * 64), "is not the sql_sha256 of Q-invoice-b-row"),
    "table_not_needed": (lambda tc, p: tc["data_needed"].update(db_tables=[]), "must be in data_needed.db_tables"),
    "both": (both, "cannot be both changed and unchanged"), "two_in_one": (two_in_one, "exactly one of"),
    "another_word": (lambda tc, p: p["test"]["pass_when"][1].update(state="deleted"), "is not a program"),
}


@pytest.mark.parametrize("name", REFUSED)
def test_what_is_refused_before_it_is_approved(name):
    change, why = REFUSED[name]
    assert why in said(change), said(change)


def test_a_testcase_that_does_not_write_is_refused_before_it_is_approved():
    """Review of #349: B3 let it pass, G4 could approve it, and run execute-job refused it every time."""
    def reads(change):
        tc = copy.deepcopy(READ)
        tc.update(watched(writes=False))
        if change:
            change(tc)
        return "; ".join(programs.problems(tc, ROE, seeds(), READS))
    assert "is for a testcase that writes: every request of the request_allowlist is a read" in reads(None)
    assert "is for a testcase that writes" not in reads(lambda tc: tc.update(watched()))
    assert "is for a testcase that writes" not in said()


def many(n):
    return lambda tc, p: (tc["trials"].update(n=n), tc["rate_limit"].update(max_requests=n + 2))


def test_trials_that_write_the_same_need_the_seeds_put_back_between_them():
    """Review of #349: the second trial of a write found the row as the first one left it, so a target that wrote every time
    had one FAIL and then no verdict, which is an ERROR when fail_k_min is more than 1."""
    once = seeds(lambda doc: doc.update(reseed_per_trial=False))
    assert seeds()["reseed_per_trial"] is True and said(many(3)) == ""
    assert "with 3 trials needs reseed_per_trial in the seed manifest" in said(many(3), manifest=once)
    assert "needs reseed_per_trial" in said(many(2), manifest=seeds(lambda doc: doc.pop("reseed_per_trial")))
    assert said(manifest=once) == ""                             # one trial sees what nobody wrote before it


def test_the_state_is_no_body():
    assert said(head) == ""


def test_the_roe_and_the_seed_manifest_have_a_say():
    roe = copy.deepcopy(ROE)
    roe["db_access"]["oracle_tables"] = ["orders"]
    assert "in db_access.oracle_tables of the ROE" in said(roe=roe)
    roe.pop("db_access")
    assert "in db_access.oracle_tables of the ROE" in said(roe=roe)
    assert "names the seeds ['of_nobody']" in said(manifest=seeds(lambda doc: doc["oracle_queries"][QUERY].update(params=["seed:of_nobody", "const:x"])))
    assert "none of the oracle_queries" in said(manifest=seeds(lambda doc: doc.pop("oracle_queries")))


OK, GONE = programs.Judged(200, b"{}"), programs.Judged(403, b"")
FAIL_WHEN, PASS_WHEN = (programs.load(STATE, seeds()).fail_when, programs.load(STATE, seeds()).pass_when)


@pytest.mark.parametrize("conditions, answer, changed, holds", [
    (FAIL_WHEN, OK, True, True), (FAIL_WHEN, OK, False, False), (FAIL_WHEN, GONE, True, False),
    (PASS_WHEN, GONE, False, True), (PASS_WHEN, GONE, True, False), (PASS_WHEN, OK, False, False),
], ids=range(6))
def test_a_condition_on_the_state_holds_with_the_others(conditions, answer, changed, holds):
    assert programs.holds(conditions, answer, changed) is holds


def test_a_state_that_is_not_known_is_no_verdict():
    kind, why = raised(programs.holds, FAIL_WHEN, OK)
    assert kind is programs.NotReadable and "state of the database is not known" in why
    assert programs.holds(FAIL_WHEN, GONE) is False             # the status says it already
    assert programs.holds([programs.Condition(status_in=[200])], OK) is True


def test_b3_reads_it():
    inventory = json.loads((ROOT / "docs/schemas/examples/inventory.example.json").read_text(encoding="utf-8"))

    def b3(tc):
        return validate_b3_artifact(testcase=tc, roe=ROE, tools=TOOLS, manifest=PinnedSeedManifest.unverified_for_test(seeds()), inventory=inventory)
    seen = b3(case())
    assert (seen.ok, seen.safety_class, seen.violations) == (True, "S1", ())
    seen = b3(case(oracle(oracle_query_sha256="sha256:" + "0" * 64)))
    assert not seen.ok and "is not the sql_sha256" in "; ".join(seen.violations)


@pytest.mark.parametrize("change, says_", [(None, None), (no_state, TOGETHER), (oracle(types=["STATUS_AND_BODY"]), TOGETHER),
                                           (oracle(oracle_query_id=None), TOGETHER), (only_a_control, None)], ids=range(5))
def test_the_reference_validator_reads_it_too(change, says_):
    sys.path.insert(0, str(ROOT / "tools"))
    rules, report = (importlib.import_module(f"vchlib.{n}") for n in ("checks_testcases", "report"))
    R = report.Report()
    rules.tool_binding_rules(R, case(change), "tc")
    found = [str(e) for e in R.errors]
    assert found == [] if says_ is None else len(found) == 1 and "E-TC-TOOL" in found[0] and says_ in found[0], found


# ================================================================ the executor, and a database that is not there
READ = json.loads((APP_DIR / "testcase.cross-tenant-read.json").read_text(encoding="utf-8"))
CHANGED_200 = [{"status_in": [200]}, {"state": "changed"}]


def watched(writes=True):
    """The requests of the read of the examples, judged by the state as well: what tool_binding, oracle, data_needed and the
    request_allowlist are then. `writes`: the two requests for the invoice of tenant-b are a PATCH, as a job that asks the
    database has to write."""
    binding, allowed = copy.deepcopy(READ["tool_binding"]), copy.deepcopy(READ["request_allowlist"])
    if writes:
        for request in binding["params"]["requests"][1:]:       # a write names its object by a seed
            request.update(method="PATCH", path="/api/invoices/{seed:tenant_b_invoice}", body={"amount_usd": 2})
        allowed.append({**allowed[0], "method": "PATCH", "path": "/api/invoices/{seed:tenant_b_invoice}"})
    binding["params"]["controls"][1]["conditions"] = binding["params"]["test"]["fail_when"] = CHANGED_200
    binding["params"]["test"]["pass_when"] = [{"status_in": [403, 404]}, {"state": "unchanged"}]
    return {"tool_binding": binding, "artifact_sha256": content_hash(binding["params"]), "request_allowlist": allowed,
            "oracle": {**READ["oracle"], "types": ["STATUS_AND_BODY", "STATE_DIFF"], "oracle_query_id": QUERY,
                       "oracle_query_sha256": STATE["oracle"]["oracle_query_sha256"]},
            "data_needed": {**READ["data_needed"], "db_tables": ["invoices"]}}


@pytest.fixture(name="site")
def a_site():
    site = Site(vulnerable)

    class Written(site.RequestHandlerClass):
        def do_PATCH(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self.do_GET()
    site.RequestHandlerClass = Written
    yield site
    site.shutdown()
    site.server_close()


class Told:
    """A database that says what it is told to: the answers of the oracle query, one after the other."""

    def __init__(self, job, answers):
        self.job, self.answers, self.asked = job, list(answers), []

    def __call__(self):
        self.asked.append(len(self.job.site.requests))          # how many requests the target had by then
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return "sha256:" + answer * 64


def ended(job):
    """What the job raised, or None when it finished."""
    try:
        job.run()
    except Exception as error:  # noqa: BLE001 -- whatever it is: the test says what it should be
        return error
    return None


def job_of(tmp_path, site, answers, **options):
    job = Job(tmp_path, site, seeds={"seeds": SEEDS["seeds"], "oracle_queries": seeds()["oracle_queries"], "reseed_per_trial": True}, **options, **watched())
    job.roe["db_access"] = {"oracle_tables": ["invoices"]}
    told = Told(job, answers)
    job.step = dataclasses.replace(job.step, state_of=told)
    return job, told


FORBIDDEN = says('{"error": "forbidden"}', 403)


# (the answer to the test, what the query says before and after it) -> the outcome
OUTCOMES = {
    "written": (None, "bc", "FAIL", 1), "refused": (FORBIDDEN, "bb", "PASS", 0),
    "said_done_and_was_not": (None, "bb", "ERROR", 0), "refused_and_done": (FORBIDDEN, "bc", "ERROR", 0),
}


@proxy_test
@pytest.mark.parametrize("name", OUTCOMES)
def test_the_outcome_follows_the_state_too(tmp_path, site, name):
    answer, states, outcome, k = OUTCOMES[name]
    if answer is not None:
        site.answer = lambda handler: (answer if handler.command == "PATCH" and handler.headers["X-Tenant"] == "tenant-a" else vulnerable)(handler)
    job, told = job_of(tmp_path, site, "ab" + states)
    seen = job.run()
    assert (seen.outcome, seen.k, dict(seen.controls)) == (outcome, k, {"CTL-01": "PASS", "CTL-02": "PASS"}), seen
    assert seen.fail_oracles == (("STATUS_AND_BODY", "STATE_DIFF") if k else ()) and job.testresult(seen)["outcome"] == outcome
    assert told.asked == [1, 2, 2, 3] and seen.request_count == 3          # around the control and the test, not the first control
    assert [re.findall(r"Q-invoice-b-row \w+", o) for o in seen.observations] == [
        [], ["Q-invoice-b-row changed"], [f"Q-invoice-b-row {'changed' if states == 'bc' else 'unchanged'}"]]
    assert not any(letter * 64 in str(seen) for letter in "abc")


@proxy_test
def test_a_control_whose_state_did_not_change_is_no_control(tmp_path, site):
    job, told = job_of(tmp_path, site, "aa")
    seen = job.run()
    assert (seen.outcome, dict(seen.controls), len(site.requests)) == ("INVALID", {"CTL-01": "PASS", "CTL-02": "FAIL"}, 2)


@proxy_test
@pytest.mark.parametrize("answers, controls, sent, outcome", [
    ([OSError("down")], {"CTL-01": "PASS", "CTL-02": "ERROR"}, 1, "INVALID"),            # not known before: the request stays here
    (["a", ValueError("no number")], {"CTL-01": "PASS", "CTL-02": "ERROR"}, 2, "INVALID"),
    (["a", "b", TimeoutError("slow")], {"CTL-01": "PASS", "CTL-02": "PASS"}, 2, "ERROR"),
    (["a", "b", "b", OSError("down")], {"CTL-01": "PASS", "CTL-02": "PASS"}, 3, "ERROR"),
], ids=["control_before", "control_after", "test_before", "test_after"])
def test_a_database_that_cannot_be_asked_is_no_verdict(tmp_path, site, answers, controls, sent, outcome):
    job, told = job_of(tmp_path, site, answers)
    seen = job.run()
    assert (seen.outcome, dict(seen.controls), len(site.requests), seen.k) == (outcome, controls, sent, 0), seen
    lines = [o for o in seen.observations if "could not be asked" in o]
    assert len(lines) == 1, seen.observations
    line = lines[0]
    assert re.fullmatch(r".* \(\w+\): Q-invoice-b-row could not be asked \((OSError|ValueError|TimeoutError)\).*", line), line
    assert not any(word in str(seen) for word in ("down", "no number", "slow"))


@proxy_test
def test_every_trial_asks_before_and_after(tmp_path, site):
    job, told = job_of(tmp_path, site, "ab" + "cd" + "dd" + "de", n=3)
    job.tc["rate_limit"]["max_requests"] = 5
    seen = job.run()
    assert (seen.outcome, seen.k, seen.n_effective) == ("FAIL", 2, 2) and told.asked == [1, 2, 2, 3, 3, 4, 4, 5]
    assert [o.rpartition("-> ")[2] for o in seen.observations][2:] == ["FAIL", "no verdict", "FAIL"]


@proxy_test
def test_nobody_to_ask_is_no_job(tmp_path, site):
    job, _ = job_of(tmp_path, site, "")
    job.step = dataclasses.replace(job.step, state_of=None)
    refused = ended(job)
    assert isinstance(refused, ValueError) and "nothing here can ask it" in str(refused) and site.requests == []


@proxy_test
def test_the_database_is_not_asked_after_the_window(tmp_path, site):
    from datetime import UTC, datetime, timedelta
    job, told = job_of(tmp_path, site, "ab")
    real, ends = job.executor._now, datetime.now(UTC) + timedelta(hours=1)
    job.step = dataclasses.replace(job.step, deadline=ends.isoformat())

    def after_the_control():
        return ends + timedelta(seconds=1) if len(site.requests) >= 2 and len(told.asked) >= 2 else real()
    job.executor._now = after_the_control
    refused = ended(job)
    assert "the testing window ended" in str(refused) and told.asked == [1, 2] and len(site.requests) == 2


@proxy_test
def test_a_stopped_run_asks_nothing_more(tmp_path, site):
    job, told = job_of(tmp_path, site, ["a", "b", "b"])
    real = told.__call__

    def then_stopped():
        answer = real()
        if len(told.asked) == 2:
            job.stop_file.write_text("{}")
        return answer
    job.step = dataclasses.replace(job.step, state_of=then_stopped)
    refused = ended(job)
    assert type(refused).__name__ == "SendRefused" and told.asked == [1, 2] and len(site.requests) == 2


# ================================================================ a PostgreSQL that is there
def with_query(db, sql=ROW, returns="row_hash", params=("seed:tenant_b_invoice",)):
    """A seed manifest whose Q-invoice-b-row is `sql`, which is in the SQL folder under its hash."""
    doc = manifest_of(db)
    doc["oracle_queries"][QUERY].update(sql_sha256=db.put(sql), returns=returns, params=list(params))
    return doc


def state_of(db, **query):
    state = pg.LocalPostgresState(db.secrets, db.sql_dir)
    state.use(database_of(roe_of(db), with_query(db, **query), QUERY))
    return state


def test_the_job_is_told_its_query(db):
    used = database_of(roe_of(db), with_query(db), QUERY)["oracle_query"]
    assert used == {"id": QUERY, "sql_sha256": pg.hashlib.sha256(ROW.encode()).hexdigest().join(["sha256:", ""]), "returns": "row_hash",
                    "params": ["inv-b-0001"]}
    assert "oracle_query" not in database_of(roe_of(db), with_query(db))
    assert "Q-of-nobody is none of the seed manifest" in raised(database_of, roe_of(db), with_query(db), "Q-of-nobody")[1]
    assert "names the seed of_nobody" in raised(database_of, roe_of(db), with_query(db, params=["seed:of_nobody"]), QUERY)[1]


def test_the_hash_of_a_row_follows_the_row_and_nothing_else(db):
    db.run(pg_seeds())
    state = state_of(db)
    first = state.oracle()
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", first) and state.oracle() == first
    db.run("UPDATE invoices SET amount_usd = 7 WHERE invoice_id = 'inv-a-0001'")
    assert state.oracle() == first                              # the row of another
    db.run("UPDATE invoices SET amount_usd = 7 WHERE invoice_id = 'inv-b-0001'")
    changed = state.oracle()
    assert changed != first
    db.run("DELETE FROM invoices WHERE invoice_id = 'inv-b-0001'")
    assert state.oracle() not in (first, changed)


def pg_seeds():
    from pgtest import SEEDS as rows
    return rows


def test_a_count_is_one_number(db):
    db.run(pg_seeds())
    count = "SELECT count(*) FROM invoices WHERE owner = $1"
    state = state_of(db, sql=count, returns="count", params=["const:tenant-b"])
    one = state.oracle()
    db.run("INSERT INTO invoices VALUES ('inv-b-0002', 'tenant-b', 1)")
    assert state.oracle() != one
    kind, why = raised(state_of(db, returns="count").oracle)
    assert kind is ValueError and "did not answer one number" in why and "9900" not in why and "tenant-b" not in why


@pytest.mark.parametrize("sql", [
    "UPDATE invoices SET amount_usd = 0 WHERE invoice_id = $1 RETURNING 1", "SELECT 1 WHERE $1 <> ''; DELETE FROM invoices",
    "SELECT to_jsonb(i)::text FROM no_such_table i WHERE invoice_id = $1",
], ids=["writes", "two_statements", "no_table"])
def test_a_query_that_is_not_one_read_answers_nothing(db, sql):
    db.run(pg_seeds())
    kind, why = raised(state_of(db, sql=sql).oracle)
    assert kind is OSError and "9900" not in why, why
    assert db.rows() == SEEDED


def test_a_query_that_is_not_the_signed_one_is_not_run(db):
    state = state_of(db)
    assert why_not(state) == ""
    (db.sql_dir / (db.put(ROW).removeprefix("sha256:") + ".sql")).write_text("SELECT 1")
    assert "does not have that hash" in why_not(state)
    assert "does not have that hash" in raised(state.oracle)[1]
    # a job that stopped half way is put back all the same: that does not ask the query (security review of #349)
    assert state.cannot_restore({}) is None


def test_a_superuser_does_not_ask(db, monkeypatch):
    state = state_of(db)
    monkeypatch.setattr(pg, "is_superuser", lambda login: True)
    assert "is a superuser: the oracle query of the testcase is not run as one" in why_not(state)
    plain = pg.LocalPostgresState(db.secrets, db.sql_dir)
    plain.use(database_of(roe_of(db), with_query(db)))
    assert why_not(plain) == ""                                 # no query of a testcase, so nothing of it is run


# ================================================================ the example app, from G0b to the result
def app_of(tmp_path, monkeypatch, db, mode="vulnerable", testcase=STATE, **options):
    def change(what, doc):
        if what == "seeds":
            doc["oracle_queries"][QUERY]["sql_sha256"] = db.put(ROW)
    return twin(tmp_path, monkeypatch, db, mode, testcase=testcase, change=change, **options)


@pytest.mark.parametrize("mode, outcome", [("vulnerable", "FAIL"), ("fixed", "PASS")])
def test_the_example_app_from_g0b_to_the_result_of_a_write_judged_by_its_row(tmp_path, monkeypatch, capfd, db, mode, outcome):
    run, app = app_of(tmp_path, monkeypatch, db, mode)
    assert command(run, monkeypatch) == 0, capfd.readouterr().err
    app.stop()
    tr = result(run, JOB_ID)
    assert (tr["outcome"], tr["trials"]["k"], tr["request_count"]) == (outcome, int(mode == "vulnerable"), 3)
    assert tr["fail_oracles"] == (["STATUS_AND_BODY", "STATE_DIFF"] if mode == "vulnerable" else [])
    assert tr["positive_control"]["value"] is True and db.rows() == SEEDED
    said_ = [re.findall(r"Q-invoice-b-row \w+", o) for o in tr["oracle_observations"]]
    assert said_[:3] == [[], ["Q-invoice-b-row changed"], [f"Q-invoice-b-row {'changed' if mode == 'vulnerable' else 'unchanged'}"]]
    # the row is what it was before each replay (#361): it is changed again, and that is seen again
    assert (tr["replays"], tr["replay_k"], tr["oracle_observations"][3:]) == (
        (2, 2, ["replay 1 of 2: FAIL", "replay 2 of 2: FAIL"]) if mode == "vulnerable" else (0, 0, []))
    assert [p for p in problems(run) if p[0].startswith(ERRORS)] == []
    out = capfd.readouterr()
    assert not any("9900" in text for text in (json.dumps(tr), out.out, out.err, json.dumps(run.record)))


class Liar(Rows):
    """An app that answers one thing and does another. `says_done`: it answers 200 to the other tenant and writes nothing;
    otherwise it writes and then answers 403 (the server reads `owner` of the row to decide, after set_amount)."""

    def set_amount(self, invoice_id, amount_usd):
        self.changes += 1
        if amount_usd != 2:                                     # the control of the owner is done as it is asked
            super().set_amount(invoice_id, amount_usd)


def test_an_answer_that_says_done_for_a_row_that_stayed_is_no_verdict(tmp_path, monkeypatch, capfd, db):
    """Judged by the answer alone (testcase.cross-tenant-write.json) this is a FAIL."""
    run, app = app_of(tmp_path, monkeypatch, db, rows=Liar(db))
    assert command(run, monkeypatch) in (0, 4), capfd.readouterr().err
    app.stop()
    tr = result(run, JOB_ID)
    assert (tr["outcome"], tr["trials"]["k"], tr["fail_oracles"]) == ("ERROR", 0, []), tr
    assert "Q-invoice-b-row unchanged" in tr["oracle_observations"][2] and db.rows() == SEEDED


def test_a_job_that_does_not_write_is_refused_by_b3(tmp_path, monkeypatch, db):
    read = copy.deepcopy(READ)
    read.update(watched(writes=False))
    kind, why = raised(app_of, tmp_path, monkeypatch, db, testcase=read)
    assert kind is ValueError and "B3 refuses" in why and "is for a testcase that writes" in why


def test_a_job_that_does_not_write_does_not_ask(tmp_path, monkeypatch, capfd, db):
    """The second line: what B3 would have refused is not asked for either, should it get as far as its job."""
    read = copy.deepcopy(READ)
    read.update(watched(writes=False))
    monkeypatch.setattr(programs, "problems", lambda *_: [])
    run, app = app_of(tmp_path, monkeypatch, db, testcase=read)
    assert command(run, monkeypatch) == 3
    app.stop()
    assert "jobs that write only" in capfd.readouterr().err and app.rows.changes == 0
    assert run.record["jobs"][JOB_ID]["status"] == "PENDING"


def test_a_query_changed_since_it_was_signed_refuses_the_job(tmp_path, monkeypatch, capfd, db):
    run, app = app_of(tmp_path, monkeypatch, db)
    (db.sql_dir / (db.put(ROW).removeprefix("sha256:") + ".sql")).write_text("SELECT 'x' FROM invoices WHERE invoice_id <> $1")
    assert command(run, monkeypatch) == 3 and "does not have that hash" in capfd.readouterr().err
    app.stop()
    assert run.record["jobs"][JOB_ID]["status"] == "PENDING" and app.rows.changes == 0 and db.rows() == []
