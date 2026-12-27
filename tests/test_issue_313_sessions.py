# SPDX-License-Identifier: Apache-2.0
"""#313: a request is sent as a test role of the ROE, with the token of that role, and only once the whoami of the role
was its own for the batch (`run session-check`; docs/03 section 7.4, docs/08 section 11.8). The real proxy, as in #310.

Before: a testcase that needed a role was refused, nothing held a token, and nothing asked a whoami."""

import copy
import json
import pathlib
import sys
from datetime import datetime

import pytest
import yaml
from test_audit_log import Z3_KEY, z3
from test_g0b_gate_writer import COMMIT
from test_gate_timing_check import MON, t
from test_issue_302_target_checks import OWN_AT, DownZ3, Verifier, attempt, done, events, out_of, resumed, said, state
from test_issue_302_target_checks import own as own_and_sessions
from test_issue_303_execute_job import JOB_AT, problems, result
from test_issue_303_execute_job import out_of as job_out
from test_issue_310_job_proxy import PYTHON, pytestmark  # noqa: F401 -- the mark skips this file without a proxy
from test_issue_312_ownership import APP, PATH, REF, TOKEN, Site, says, step_of, target_of
from test_issue_314_http_executor import JOB_ID, Job, approved, command, local, shifted
from test_roe_gate_approver_check import verified

from vibecheck import __main__ as cli
from vibecheck.audit import Z3Unavailable
from vibecheck.executor import http_program as programs
from vibecheck.executor.http_executor import HttpExecutor
from vibecheck.keys.canonical import content_hash
from vibecheck.keys.secret_store import STORE_ENV, SecretStore
from vibecheck.runs import execute_job as ex
from vibecheck.runs import sessions
from vibecheck.runs import target_checks as checks
from vibecheck.runs.manifest import write_run
from vibecheck.runs.sessions import ApiTokenSessions
from vibecheck.runs.target_checks import CannotCheck, OwnershipObservation, SessionObservation
from vibecheck.scope_proxy import job_proxy


def own(run, *args, **options):
    """The ownership check alone: the whoami is what is tested here."""
    return own_and_sessions(run, *args, sessions=False, **options)


ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "examples" / "invoices-app"))
ROLES_CASE = json.loads((ROOT / "examples/invoices-app/testcase.cross-tenant-read-roles.json").read_text(encoding="utf-8"))
ROE = yaml.safe_load((ROOT / "docs/examples/roe.yaml").read_text(encoding="utf-8"))
SEEDS = yaml.safe_load((ROOT / "docs/examples/seed-manifest.yaml").read_text(encoding="utf-8"))
A, B = "tenantA_user", "tenantB_user"
CRED = "vault://engagements/eng-acme-invoices-2026q4/roles/"
TOKEN_A, TOKEN_B = "tok-A-" + "x9Kq" * 8, "tok-B-" + "m4Zr" * 8
SECRETS = {REF: TOKEN, CRED + A: TOKEN_A, CRED + B: TOKEN_B, CRED + A + "#user_id": "u-a", CRED + B + "#user_id": "u-b"}
PEOPLE = {TOKEN_A: {"user_id": "u-a", "tenant": "tenant-a"}, TOKEN_B: {"user_id": "u-b", "tenant": "tenant-b"}}
SESSION_AT = t(MON, "21:12:00")
READS = {("GET", "/api/invoices/{}")}


def at_app(doc):
    """The two tenants sign in at the app of the example, where their whoami is."""
    for role in doc["test_roles"]:
        if role["role"] in (A, B):
            role["login"]["target_id"] = APP


def roe_of(change=None):
    doc = copy.deepcopy(ROE)
    doc["activities"]["allowed_tools"].append("http")
    at_app(doc)
    if change:
        change(doc)
    return doc


def role_of(name=A, **login):
    role = sessions.role_of(roe_of(), name)
    role["login"].update(login)
    return role


def store(tmp_path, values=None, **changes):
    path = tmp_path / "secrets.json"
    kept = {k: v for k, v in {**(SECRETS if values is None else values), **changes}.items() if v is not None}
    path.write_text(json.dumps(kept), encoding="utf-8")
    path.chmod(0o600)
    return path


def me(handler):
    """The whoami and the invoices of the example, as a site that notes what it was sent."""
    who = PEOPLE.get((handler.headers.get("Authorization") or "").removeprefix("Bearer "))
    if who is None:
        return says('{"error": "unauthorized"}', 401)(handler)
    if handler.path == "/api/me":
        return says(json.dumps(who), 200, ("Content-Type", "application/json"))(handler)
    name = handler.path.rpartition("/")[2]
    return says(json.dumps({"invoice_id": name}), 200, ("Content-Type", "application/json"), ("x-build-sha", COMMIT))(handler)


@pytest.fixture
def site():
    site = Site(me)
    yield site
    site.shutdown()
    site.server_close()


# ================================================================ the program names roles, never a credential
def roles_case(change=None):
    tc = copy.deepcopy(ROLES_CASE)
    if change:
        change(tc, tc["tool_binding"]["params"])
    tc["artifact_sha256"] = content_hash(tc["tool_binding"]["params"])
    return tc


def refused(change=None, roe=None):
    return "; ".join(programs.problems(roles_case(change), roe or roe_of(), SEEDS, READS))


def test_the_example_is_sent_as_two_roles_and_holds_no_credential():
    assert refused() == ""
    program = programs.load(ROLES_CASE, SEEDS)
    assert [(c.request.role, c.request.headers) for c in program.controls] == [(A, ()), (B, ())] and program.test.role == A
    assert "tok-" not in json.dumps(ROLES_CASE) and "Bearer" not in json.dumps(ROLES_CASE["tool_binding"])


@pytest.mark.parametrize("change, why", [
    (lambda tc, p: tc["data_needed"].update(roles=[A]), f"request owner_reads: its role {B} is not in data_needed.roles"),
    (lambda tc, p: tc["data_needed"]["roles"].append("admin"), "data_needed.roles ['admin']: no request is sent as them"),
    (lambda tc, p: (p["requests"][0].update(role="nobody"), tc["data_needed"]["roles"].append("nobody")), "nobody is no test role of the ROE"),
    (lambda tc, p: p["requests"][0].update(headers={"Authorization": "Bearer x"}), "carry a credential"),
    (lambda tc, p: p["requests"][0].update(role=7), "requests.0.role")], ids=range(5))
def test_a_role_that_is_not_the_testcases_or_the_roes(change, why):
    assert why in refused(change)


def test_a_token_goes_to_the_target_its_role_signs_in_at_only():
    """Before the fix of this test's mutation, the token of the API would be sent to whatever target a request names."""
    assert f"request own_invoice: {A} signs in at tgt-staging-api, not at {APP}" in refused(roe=roe_of(
        lambda doc: sessions.role_of(doc, A) and next(r for r in doc["test_roles"] if r["role"] == A)["login"].update(target_id="tgt-staging-api")))


def test_a_role_that_cannot_sign_in_is_no_problem_of_the_testcase():
    """Its jobs are skipped; a testcase that is refused would never be run, whatever the ROE says later."""
    assert refused(roe=roe_of(lambda doc: next(r for r in doc["test_roles"] if r["role"] == A)["login"].update(method="form"))) == ""


# ================================================================ the whoami of a role
def checker(tmp_path, values=None, **changes):
    return ApiTokenSessions(SecretStore(store(tmp_path, values, **changes)), PYTHON, sleep=lambda seconds: None)


class Time:
    """A clock that goes on when something sleeps."""

    def __init__(self):
        self.now, self.slept, self.on_sleep = 100.0, [], None

    def clock(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds
        if self.on_sleep is not None:
            self.on_sleep()


def paced(tmp_path, monkeypatch, rps, answers):
    """A checker whose requests are answered with `answers` in turn, the step it checks, and when each request went out."""
    time, sent = Time(), []
    made = ApiTokenSessions(SecretStore(store(tmp_path)), PYTHON, sleep=time.sleep, clock=time.clock)
    step = step_of(tmp_path, {"id": APP, "kind": "http", "base_url": "http://localhost:1"})
    step.roe.update(test_roles=roe_of(None)["test_roles"], rate_limits={"per_host_rps": rps})

    def read(target, path, step, headers, limit):
        sent.append(time.now)
        return answers[len(sent) - 1]
    monkeypatch.setattr(made._reader, "read", read)
    return made, step, sent, time


IS_A, IS_B, NOT_FOUND = (200, b'{"user_id": "u-a"}', None), (200, b'{"user_id": "u-b"}', None), (404, b"", None)


def test_the_whoami_requests_keep_the_rate_of_the_roe(tmp_path, monkeypatch):
    """Before the fix the roles were asked one right after the other, and the second try came after 5 seconds at most."""
    made, step, sent, _ = paced(tmp_path, monkeypatch, 0.1, [NOT_FOUND, IS_A, IS_B, IS_A])
    assert [made.whoami(role_of(name), step).ok for name in (A, B, A)] == [True, True, True]
    assert sent == [100.0, 110.0, 120.0, 130.0]                 # the second try, the next role, and the same role again


def test_a_rate_above_one_a_second_is_kept_too(tmp_path, monkeypatch):
    made, step, sent, _ = paced(tmp_path, monkeypatch, 4, [IS_A, IS_B])
    assert [made.whoami(role_of(name), step).ok for name in (A, B)] == [True, True] and sent == [100.0, 100.25]


def test_a_run_that_is_stopped_during_the_wait_is_not_asked(tmp_path, monkeypatch):
    made, step, sent, time = paced(tmp_path, monkeypatch, 0.1, [IS_A, IS_B])
    assert made.whoami(role_of(A), step).ok is True
    time.on_sleep = lambda: step.stop_file.write_text("{}")
    error = raised(made.whoami, role_of(B), step)
    assert isinstance(error, CannotCheck) and "was stopped" in str(error) and (len(sent), time.slept) == (1, [1.0])


def step_at(tmp_path, site, change=None):
    step = step_of(tmp_path, target_of(site))
    step.roe.update(test_roles=roe_of(change)["test_roles"], rate_limits={"per_host_rps": 1000})
    return step


def asked(site):
    return [(path, headers.get("authorization")) for path, headers in site.requests]


def test_a_whoami_that_answers_what_the_role_is(tmp_path, site):
    seen = checker(tmp_path).whoami(role_of(A), step_at(tmp_path, site))
    assert seen == SessionObservation(True, None) and asked(site) == [("/api/me", f"Bearer {TOKEN_A}")]
    assert "proxy-authorization" not in site.requests[0][1]


@pytest.mark.parametrize("answer, reason", [
    (says('{"user_id": "u-b"}'), "mismatch"), (says('{"user_id": "u-a "}'), "mismatch"), (says('{"user": {"user_id": "u-a"}}'), "mismatch"),
    (says('{"user_id": ["u-a"]}'), "mismatch"), (says('{"user_id": true}'), "mismatch"), (says("u-a"), "mismatch"),
    (says('{"user_id": "u-a", "user_id": "u-b"}'), "mismatch"), (says("<html>u-a</html>"), "mismatch"),
    (says('{"user_id": "u-a"}', 404), "mismatch"), (says('{"user_id": "u-a"}', 302, ("Location", "/login")), "mismatch"),
    (says('{"user_id": "u-a"}' + " " * sessions.MAX_WHOAMI), "mismatch"),
    (says('{"user_id": "u-a"}', 401), "unauthorized"), (says('{"user_id": "u-a"}', 403), "unauthorized")], ids=range(13))
def test_a_whoami_that_is_not_the_roles_is_asked_once_more(tmp_path, site, answer, reason):
    """An expired token is a 401: the session is not the role's, and its jobs are not run as somebody else."""
    site.answer = answer
    seen = checker(tmp_path).whoami(role_of(A), step_at(tmp_path, site))
    assert seen == SessionObservation(False, reason) and asked(site) == [("/api/me", f"Bearer {TOKEN_A}")] * 2


def test_a_whoami_that_is_the_roles_the_second_time(tmp_path, site):
    answers = [says("", 401), me]
    site.answer = lambda handler: answers.pop(0)(handler)
    assert checker(tmp_path).whoami(role_of(A), step_at(tmp_path, site)).ok is True and len(site.requests) == 2


def test_a_number_is_the_id_it_spells(tmp_path, site):
    site.answer = says('{"user_id": 42}')
    assert checker(tmp_path, **{CRED + A + "#user_id": "42"}).whoami(role_of(A), step_at(tmp_path, site)).ok is True


def test_true_is_no_id(tmp_path, site):
    site.answer = says('{"user_id": true}')
    assert checker(tmp_path, **{CRED + A + "#user_id": "True"}).whoami(role_of(A), step_at(tmp_path, site)).ok is False


@pytest.mark.parametrize("login", [{"method": "form"}, {"method": "oauth_password"}, {"method": "browser_recipe"}, {"idp": "saml"},
                                   {"idp": "oauth_third_party"}, {"mfa": "totp"}, {"mfa": "other"}, {"captcha_bypass": "blocked"},
                                   {"captcha_bypass": "staging_bypass_token"}], ids=lambda login: "-".join(login.values()))
def test_a_role_that_signs_in_another_way_gets_no_request(tmp_path, site, login):
    role = role_of(A, **login)
    seen = checker(tmp_path).whoami(role, step_at(tmp_path, site))
    assert seen == SessionObservation(False, "login_unavailable") and site.requests == []
    assert "only api_token" in checker(tmp_path).token_problem(role)


@pytest.mark.parametrize("answer", [says("oops", 500), says("", 503), says("", 429)], ids=["500", "503", "429"])
def test_a_target_that_is_down_says_nothing_of_the_role(tmp_path, site, answer):
    site.answer = answer
    with pytest.raises(CannotCheck, match="the whoami of tenantA_user answers"):
        checker(tmp_path).whoami(role_of(A), step_at(tmp_path, site))
    assert len(site.requests) == 1


def cannot(tmp_path, site, role=None, change=None, values=None, **changes):
    try:
        return checker(tmp_path, values, **changes).problem(role or role_of(A), step_at(tmp_path, site, change)) or ""
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        return f"raised {type(error).__name__}"


def raised(what, *args):
    try:
        return what(*args)
    except Exception as error:
        return error


def test_what_keeps_a_whoami_from_being_asked(tmp_path, site):
    assert cannot(tmp_path, site) == ""
    assert "does not have " + CRED + A in cannot(tmp_path, site, **{CRED + A: None})
    assert "does not have " + CRED + A + "#user_id" in cannot(tmp_path, site, **{CRED + A + "#user_id": None})
    assert "cannot be sent in a header" in cannot(tmp_path, site, **{CRED + A: "two words"})
    assert "cannot be sent in a header" in cannot(tmp_path, site, **{CRED + A: "line\nbreak"})
    assert "has no whoami" in cannot(tmp_path, site, {**role_of(A), "whoami": None})
    for path in ("/api/me?as=admin", "/api/me#x", "/api me", "/api/mé"):
        assert "cannot be sent" in cannot(tmp_path, site, {**role_of(A), "whoami": {**role_of(A)["whoami"], "path": path}}), path
    excluded = step_at(tmp_path, site)
    excluded.roe["exclusions"]["paths"] = ["/api/me"]
    assert "exclusions.paths" in str(raised(checker(tmp_path).problem, role_of(A), excluded))
    elsewhere = role_of(A, target_id="tgt-staging-api")             # not a target that can be reached from here
    assert cannot(tmp_path, site, elsewhere) != ""
    assert isinstance(raised(checker(tmp_path, **{CRED + A: None}).whoami, role_of(A), step_at(tmp_path, site)), CannotCheck)
    assert site.requests == [] and TOKEN_A not in cannot(tmp_path, site, **{CRED + A + "#user_id": None})


def test_nothing_is_asked_of_a_run_that_was_stopped(tmp_path, site):
    step = step_at(tmp_path, site)
    step.stop_file.write_text("{}", encoding="utf-8")
    with pytest.raises(CannotCheck, match="stopped"):
        checker(tmp_path).whoami(role_of(A), step)
    assert site.requests == []


# ================================================================ the batch is recorded
class Whoami:
    """Finds every role its own, except what `answers` says (an observation, or an exception to raise)."""

    def __init__(self, cannot=None, **answers):
        self.answers, self.asked, self.cannot = answers, [], cannot or {}

    def problem(self, role, step):
        return self.cannot.get(role["role"])

    def whoami(self, role, step):
        self.asked.append(role["role"])
        answer = self.answers.get(role["role"], SessionObservation(True))
        if isinstance(answer, Exception):
            raise answer
        return answer


def check(run, checker=None, *, batch="ses-1", at=SESSION_AT, **options):
    return attempt(checks.check_sessions, run, **{"checker": checker or Whoami(), "batch_id": batch, "at": at,
                                                  "out": out_of(run, batch), "roles": [A, B], **options})


def owned(tmp_path):
    run = verified(tmp_path)
    done(own(run))
    return run


def test_a_batch_is_signed_logged_and_accepted_by_the_validator(tmp_path):
    run = owned(tmp_path)
    rows = done(check(run, Whoami(tenantB_user=SessionObservation(False, "mismatch"))))
    [event] = events(run, "session_login")
    assert (event["zone"], event["node"], event["actor"]) == ("Z3", "B4", checks.Z3_EXECUTOR)
    assert event["payload"] == {"batch_id": "ses-1", "ok": False, "results": [{"role": A, "ok": True, "reason": None},
                                                                             {"role": B, "ok": False, "reason": "mismatch"}]}
    kept = json.loads(out_of(run, "ses-1").read_text(encoding="utf-8"))["results"]
    assert all(checks._is_signed(r, checks.crypto.load_private_pem(Z3_KEY)) for r in kept) and kept[0]["domain"] == checks.SESSION_DOMAIN
    assert [checks.result_ref(r) for r in kept] == event["payload_refs"] and said(run) == []
    assert [(r["role"], r["ok"], r.get("reason")) for r in rows] == [(A, True, None), (B, False, "mismatch")]


def test_every_role_with_a_whoami_is_asked_unless_some_are_named(tmp_path, monkeypatch):
    run, whoami, real = owned(tmp_path), Whoami(), checks._roe_in_force

    def without_one(*args):
        roe = copy.deepcopy(real(*args))
        roe["test_roles"][2]["whoami"] = None
        return roe
    monkeypatch.setattr(checks, "_roe_in_force", without_one)
    done(check(run, whoami, roles=[]))
    assert whoami.asked == [A, B] and len(ROE["test_roles"]) == 3
    done(check(run, whoami, batch="ses-2", roles=[B, B], at=t(MON, "21:13:00")))
    assert whoami.asked[2:] == [B]


def lost(run):
    done(own(run, Verifier(tgt_staging_api=OwnershipObservation(False, "no")), batch="own-2", at=t(MON, "21:11:00")))


@pytest.mark.parametrize("prepare, options, why", [
    (None, {"roles": ["nobody"]}, "not a test role of the ROE: ['nobody']"),
    (None, {"batch": "a/b"}, "batch id"),
    (None, {"at": t(MON, "23:30:00")}, "E-RUN-WINDOW"),
    (lost, {}, "['tgt-staging-api']: the last ownership check since G0b does not show them to be ours"),
    (None, {"checker": Whoami({A: "its token is missing"})}, "no role was checked, and nothing is recorded: tenantA_user: its token is missing"),
    (None, {"checker": Whoami(tenantA_user=CannotCheck("no answer"))}, "tenantA_user: no answer; nothing is recorded"),
    (None, {"checker": Whoami(tenantA_user=OSError("tok-secret"))}, "tenantA_user: OSError; nothing is recorded"),
    (None, {"checker": Whoami(tenantA_user=SessionObservation(False, None))}, "not an observation"),
    (None, {"checker": Whoami(tenantA_user=SessionObservation(True, "mismatch"))}, "not an observation"),
    (None, {"checker": Whoami(tenantA_user=SessionObservation(False, "tok-secret"))}, "not an observation"),
    (None, {"checker": Whoami(tenantA_user="ok")}, "not an observation")], ids=range(11))
def test_a_check_that_is_refused_records_nothing(tmp_path, prepare, options, why):
    run = owned(tmp_path)
    if prepare:
        prepare(run)
    before = state(run)
    refusal = check(run, **options)
    assert isinstance(refusal, ValueError) and why in str(refusal) and "tok-secret" not in str(refusal), refusal
    assert state(run) == before and events(run, "session_login") == []
    if "checker" in options:                # it can be asked again under the same name: nothing was left behind
        done(check(run))


def test_no_token_is_sent_to_a_target_that_was_never_shown_to_be_ours(tmp_path):
    run, whoami = verified(tmp_path), Whoami()
    refusal = check(run, whoami)
    assert isinstance(refusal, ValueError) and "run ownership-check first" in str(refusal) and whoami.asked == []


def test_a_batch_that_stopped_after_its_results_is_finished_without_asking_again(tmp_path):
    run, whoami = owned(tmp_path), Whoami()

    class Down:
        def __getattr__(self, name):
            return getattr(z3(run.root), name)

        def countersign(self, *args, **options):
            raise checks.AuditUnavailable("Z3 is down")
    with pytest.raises(Exception, match="Z3 is down"):
        checks.check_sessions(run.root, run.writer, run.record, checker=whoami, batch_id="ses-1", at=SESSION_AT, out=out_of(run, "ses-1"),
                              roles=[A], z3_key=checks.crypto.load_private_pem(Z3_KEY), countersigner=Down(), allow_test_keys=True)
    assert whoami.asked == [A] and events(run, "session_login") == []
    rows = done(check(run, whoami, roles=[A]))
    assert whoami.asked == [A] and rows[0]["ok"] is True and len(events(run, "session_login")) == 1
    other = check(run, whoami, roles=[B])
    assert isinstance(other, ValueError) and "holds batch ses-1 of ['tenantA_user'], not of ['tenantB_user']" in str(other)


def test_the_validator_accepts_a_batch_that_is_finished_after_a_later_ownership_check_failed(tmp_path):
    """#335: the whoami was asked while the target was ours; it is logged after the check that says it no longer is."""
    run, whoami = owned(tmp_path), Whoami()

    class Down:
        def __getattr__(self, name):
            return getattr(z3(run.root), name)

        def countersign(self, *args, **options):
            raise checks.AuditUnavailable("Z3 is down")
    with pytest.raises(Exception, match="Z3 is down"):
        checks.check_sessions(run.root, run.writer, run.record, checker=whoami, batch_id="ses-1", at=SESSION_AT, out=out_of(run, "ses-1"),
                              roles=[A], z3_key=checks.crypto.load_private_pem(Z3_KEY), countersigner=Down(), allow_test_keys=True)
    no = OwnershipObservation(False, "no")
    done(own(run, Verifier(tgt_staging_api=no, tgt_staging_app=no, tgt_canary=no, tgt_staging_db=no), batch="own-2", at=t(MON, "21:30:00")))
    rows = done(check(run, whoami, roles=[A], at=t(MON, "21:35:00")))
    logged = [e["event_type"] for e in run.writer.events() if e["event_type"] in ("ownership_check", "session_login")]
    assert rows[0]["ok"] is True and whoami.asked == [A] and logged == ["ownership_check", "ownership_check", "session_login"]
    assert [p for p in problems(run) if p[0] == "E-RUN-SESSION"] == []


def test_a_check_made_before_a_resume_is_not_recorded_after_it(tmp_path):
    """The run was suspended meanwhile: what the roles are since is not known."""
    run = verified(tmp_path)
    done(own(run, at=t(MON, "21:01:00")))
    assert isinstance(check(run, at=t(MON, "21:02:00"), countersigner=DownZ3(z3(run.root))), Z3Unavailable)
    resumed(run)
    run.g0a_again(t(MON, "21:06:00"))
    run.g0b(at=t(MON, "21:07:00"), gate_record_id="GR-G0b-again")
    refusal = check(run)
    assert isinstance(refusal, ValueError) and "was resumed after batch ses-1" in str(refusal) and events(run, "session_login") == []
    done(own(run, batch="own-2"))
    done(check(run, batch="ses-2", at=t(MON, "21:13:00")))


def test_results_that_were_changed_are_not_used(tmp_path):
    run = owned(tmp_path)
    done(check(run, Whoami(tenantA_user=SessionObservation(False, "mismatch")), roles=[A]))
    out = out_of(run, "ses-2")
    doc = json.loads(out_of(run, "ses-1").read_text(encoding="utf-8"))
    doc["results"][0].update(ok=True, reason=None, batch_id="ses-2")
    out.write_text(json.dumps(doc), encoding="utf-8")
    refusal = check(run, batch="ses-2", roles=[A], at=t(MON, "21:13:00"))
    assert isinstance(refusal, ValueError) and "does not hold results signed with this Z3 key" in str(refusal)
    assert len(events(run, "session_login")) == 1


def test_an_ownership_result_is_no_session_result(tmp_path):
    run = owned(tmp_path)
    done(own(run, batch="ses-1", at=t(MON, "21:11:00")))          # an ownership batch of that name, in the file of that name
    refusal = check(run)
    assert isinstance(refusal, ValueError) and "holds the results of another step" in str(refusal)


# ================================================================ a job runs when the sessions of its roles are theirs
def line(kind, at, zone="Z3", **payload):
    return {"event_type": kind, "ts": t(MON, at), "zone": zone, "payload": payload}


def sessions_of(at, *results, zone="Z3"):
    return line("session_login", at, zone, results=[{"role": role, "ok": reason is None, "reason": reason} for role, reason in results])


G0B = {"event_type": "gate_decision", "ts": t(MON, "21:05:00"), "zone": "Z1", "payload": {"gate": "G0b", "outcome": "VERIFIED"}}
BOTH = sessions_of("21:12:00", (A, None), (B, None))
STARTED = line("sandbox_job_start", "21:20:00", job_id="j1")
BATCH = {"max_jobs": 2, "max_minutes": 30}


def skipped(lines, roles=(A, B), s2=False, at="21:40:00", batch=BATCH):
    try:
        return ex._sessions(lines, list(roles), s2=s2, batch=batch, at=t(MON, at))
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        return f"{type(error).__name__}: {error}"


@pytest.mark.parametrize("lines, options, outcome", [
    ([BOTH], {}, None),
    ([sessions_of("21:12:00", (A, None))], {"roles": [A]}, None),
    ([], {}, "['tenantA_user', 'tenantB_user']: no session check since the last G0b: run session-check first"),
    ([sessions_of("21:12:00", (A, None))], {}, "['tenantB_user']: no session check since the last G0b"),
    ([BOTH, G0B], {}, "no session check since the last G0b"),                           # the roles of another ROE, maybe
    ([sessions_of("21:12:00", (A, None), (B, None), zone="Z1")], {}, "no session check"),       # not Z3's line
    ([sessions_of("21:12:00", (A, None), (B, "mismatch"))], {}, ("session_unavailable", "the whoami of ['tenantB_user'] was not theirs (mismatch)")),
    ([sessions_of("21:12:00", (A, "unauthorized"), (B, "mismatch"))], {},
     ("session_unavailable", "the whoami of ['tenantA_user', 'tenantB_user'] was not theirs (mismatch, unauthorized)")),
    ([sessions_of("21:12:00", (A, "login_unavailable"), (B, "mismatch"))], {}, ("login_unavailable", "nothing can sign in as ['tenantA_user']")),
    ([sessions_of("21:12:00", (A, None), (B, "mismatch"))], {"roles": [A]}, None),      # not a role of this job
    ([sessions_of("21:10:00", (A, None), (B, "mismatch")), sessions_of("21:12:00", (B, None))], {}, None),      # the last one counts
    ([BOTH, sessions_of("21:13:00", (B, "unauthorized"))], {}, ("session_unavailable", "the whoami of ['tenantB_user'] was not theirs (unauthorized)")),
    ([BOTH, STARTED], {}, None),
    ([BOTH, STARTED, STARTED], {}, "is over (2 jobs; at most 2 jobs and 30 minutes): check the roles again"),
    ([STARTED, STARTED, BOTH], {}, None),                                               # they ran before the check
    ([BOTH], {"at": "21:42:00"}, None), ([BOTH], {"at": "21:42:01"}, "is over (0 jobs"),
    ([sessions_of("21:00:00", (A, None)), STARTED, STARTED, sessions_of("21:30:00", (B, None))], {}, "is over (2 jobs"),    # the older check counts
    ([BOTH, STARTED], {"s2": True}, "an S2 job is a batch of its own: check the roles again"),
    ([BOTH, line("snapshot_created", "21:19:00", job_id="j1"), STARTED], {}, "an S2 job is a batch of its own"),
    ([BOTH], {"s2": True}, None)], ids=range(21))
def test_the_sessions_a_job_needs(lines, options, outcome):
    seen = skipped(lines, **options)
    assert seen == outcome if not isinstance(outcome, str) else isinstance(seen, str) and outcome in seen, seen


def with_roles(case):
    case["tool_binding"] = copy.deepcopy(ROLES_CASE["tool_binding"])
    case["data_needed"] = copy.deepcopy(ROLES_CASE["data_needed"])


def test_the_executor_signs_each_request_in_as_its_role(tmp_path, site):
    job = Job(tmp_path, site)
    with_roles(job.tc)
    job.tc["artifact_sha256"] = content_hash(job.tc["tool_binding"]["params"])
    job.roe["test_roles"] = roe_of()["test_roles"]
    assert f"sent as the test roles ['{A}', '{B}']" in job.problem_text() and "VIBECHECK_Z3_SECRET_STORE" in job.problem_text()
    job.executor = HttpExecutor(PYTHON, sessions=checker(tmp_path, **{CRED + B: None}))
    assert job.problem_text() == f"{B}: the secret store does not have {CRED + B}"
    job.executor = HttpExecutor(PYTHON, sessions=checker(tmp_path))
    seen = job.run()
    assert (seen.outcome, seen.k) == ("FAIL", 1)
    assert asked(site) == [("/api/invoices/inv-a", f"Bearer {TOKEN_A}"), ("/api/invoices/inv-b", f"Bearer {TOKEN_B}"),
                           ("/api/invoices/inv-b", f"Bearer {TOKEN_A}")]
    written = [p.read_bytes() for p in tmp_path.rglob("*") if p.is_file() and p.name != "secrets.json"]
    assert written and not any(token.encode() in data for data in written for token in (TOKEN_A, TOKEN_B))
    assert "tok-" not in str(seen) and "Bearer" not in str(seen)


def test_the_latency_baseline_is_read_as_the_role_too(tmp_path, site):
    """Before, the reads that measure how fast the target answers would have been 401s: another answer than the job's."""
    job = Job(tmp_path, site, n=20, stop={"min_window_requests": 5})
    with_roles(job.tc)
    job.tc["artifact_sha256"] = content_hash(job.tc["tool_binding"]["params"])
    job.roe["test_roles"] = roe_of()["test_roles"]
    job.executor = HttpExecutor(PYTHON, sessions=checker(tmp_path))
    assert job.run().outcome == "FAIL" and len(site.requests) > 22
    assert all(sent in (f"Bearer {TOKEN_A}", f"Bearer {TOKEN_B}") for path, sent in asked(site) if path.startswith("/api/"))


def test_a_role_that_signs_in_elsewhere_is_never_sent_here(tmp_path, site):
    job = Job(tmp_path, site)
    request = programs.Request("r1", APP, "GET", "/x", (), None, A)
    job.roe["test_roles"] = [role_of(A, target_id="tgt-staging-api")]
    with pytest.raises(ValueError, match="request r1 cannot be sent as tenantA_user"):
        HttpExecutor(PYTHON, sessions=checker(tmp_path)).headers(request, job.step)
    with pytest.raises(ValueError, match="cannot be sent as"):
        HttpExecutor(PYTHON).headers(request, job.step)
    assert HttpExecutor(PYTHON).headers(programs.Request("r1", APP, "GET", "/x", (("X-A", "1"),), None), job.step) == (("X-A", "1"),)


# ================================================================ the commands
def session_command(run, batch, *more, at=t(MON, "21:25:00")):
    path = run.root / "run.json"
    write_run(path, run.record)
    code = cli.main(["run", "session-check", "--root", str(run.root), "--run", str(path), "--audit-log", str(run.log), "--z3-key", str(Z3_KEY),
                     "--anchor-state", str(z3(run.root)._path), "--batch-id", batch, "--out", str(out_of(run, batch)), "--at", at,
                     "--allow-test-keys", *more])
    run.record = json.loads(path.read_text(encoding="utf-8"))
    return code


def own_command(run, batch, at):
    from test_issue_302_target_checks import command as check_command
    return check_command(run, "ownership-check", batch, "--at", at, "--target", APP)


class Served:
    """The example app with its tokens, a run on it whose G4 approved the testcase with roles, and the secrets of Z3."""

    def __init__(self, tmp_path, monkeypatch, mode="vulnerable", people=None, **secrets):
        from app import InvoicesTwinServer

        served = tmp_path / "served"
        served.mkdir()
        (served / PATH.rpartition("/")[2]).write_text(TOKEN, encoding="utf-8")
        shifted(monkeypatch)
        monkeypatch.setenv(STORE_ENV, str(store(tmp_path, **secrets)))
        monkeypatch.setattr(ex, "configured_executor", lambda: HttpExecutor(
            PYTHON, now=lambda: datetime.fromisoformat(JOB_AT),
            sessions=ApiTokenSessions(SecretStore(tmp_path / "secrets.json"), PYTHON)))
        self.app = InvoicesTwinServer(mode=mode, well_known=served, build_id=COMMIT, tokens=PEOPLE if people is None else people)
        self.app.start()
        self.run = local(tmp_path, self.app.base_url.replace("127.0.0.1", "localhost"), change=at_app, tc=with_roles)
        assert own_command(self.run, "own-1", OWN_AT) == 0
        approved(self.run, monkeypatch)

    def close(self):
        self.app.stop()

    def everything(self, capfd):
        out = capfd.readouterr()
        return [out.out.encode(), out.err.encode(),
                *(p.read_bytes() for p in self.run.root.parent.rglob("*") if p.is_file() and p.name != "secrets.json")]


@pytest.fixture
def served(tmp_path, monkeypatch, request):
    made = Served(tmp_path, monkeypatch, **getattr(request, "param", {}))
    yield made
    made.close()


@pytest.mark.parametrize("served, outcome", [({"mode": "vulnerable"}, "FAIL"), ({"mode": "fixed"}, "PASS")], indirect=["served"])
def test_the_example_app_with_two_roles_from_the_whoami_to_the_result(served, monkeypatch, capfd, outcome):
    run = served.run
    assert session_command(run, "ses-1", "--role", A, "--role", B) == 0, capfd.readouterr().err
    assert command(run, monkeypatch) == 0, capfd.readouterr().err
    tr = result(run, JOB_ID)
    assert (tr["outcome"], tr["trials"]["k"], tr["request_count"]) == (outcome, int(outcome == "FAIL"), 3)
    assert tr["precondition_reached"]["value"] is True and run.record["jobs"][JOB_ID]["status"] == "EXECUTED" and problems(run) == []
    assert [r["role"] for r in events(run, "session_login")[0]["payload"]["results"]] == [A, B]
    found = [(str(p), token) for p in run.root.parent.rglob("*") if p.is_file() and p.name != "secrets.json"
             for token in (TOKEN_A, TOKEN_B) if token.encode() in p.read_bytes()]
    out = capfd.readouterr()
    assert found == [] and not any(token in out.out + out.err for token in (TOKEN_A, TOKEN_B))
    ours = [run.log, job_out(run, JOB_ID), out_of(run, "ses-1"), run.root / "run.json", *(run.log.parent / "request-logs").iterdir()]
    assert len(ours) >= 6 and not any(b"Bearer" in p.read_bytes() or b"u-a" in p.read_bytes() for p in ours)


@pytest.mark.parametrize("served, code, reason, skip", [
    ({"people": {TOKEN_A: PEOPLE[TOKEN_B], TOKEN_B: PEOPLE[TOKEN_B]}}, 4, "mismatch", "session_unavailable"),      # A's token is B's account
    ({"people": {TOKEN_B: PEOPLE[TOKEN_B]}}, 4, "unauthorized", "session_unavailable"),                         # A's token has expired
], indirect=["served"], ids=["mismatch", "expired"])
def test_a_job_is_not_run_as_somebody_else(served, monkeypatch, capfd, code, reason, skip):
    run = served.run
    assert session_command(run, "ses-1", "--role", A, "--role", B) == code
    assert [(r["role"], r["ok"], r["reason"]) for r in json.loads(capfd.readouterr().out.splitlines()[-1])] == [(A, False, reason), (B, True, None)]
    command(run, monkeypatch)
    job = run.record["jobs"][JOB_ID]
    assert (job["status"], job["skip_reason"]) == ("SKIPPED", skip) and not job_out(run, JOB_ID).exists()
    [skipped_event] = events(run, "job_skipped")
    assert skipped_event["payload"]["reason"] == skip and A in skipped_event["payload"]["detail"]
    assert {"kind": skip, "ref": job["testcase_id"]}.items() <= run.record["gaps"][-1].items() and problems(run) == []
    assert events(run, "sandbox_job_start") == []
    assert not any(token.encode() in data for data in served.everything(capfd) for token in (TOKEN_A, TOKEN_B))


def test_a_role_that_cannot_sign_in_skips_its_jobs(tmp_path, monkeypatch, capfd, site):
    shifted(monkeypatch)
    monkeypatch.setenv(STORE_ENV, str(store(tmp_path)))

    def form(doc):
        at_app(doc)
        next(r for r in doc["test_roles"] if r["role"] == A)["login"].update(method="form", login_path="/login")
    run = local(tmp_path, site.url, change=form, tc=with_roles)
    done(own(run))
    approved(run, monkeypatch)
    assert session_command(run, "ses-1", "--role", A, "--role", B) == 4, capfd.readouterr().err
    assert asked(site) == [("/api/me", f"Bearer {TOKEN_B}")]
    command(run, monkeypatch)
    assert (run.record["jobs"][JOB_ID]["status"], run.record["jobs"][JOB_ID]["skip_reason"]) == ("SKIPPED", "login_unavailable")
    assert len(site.requests) == 1 and problems(run) == []


def test_no_job_is_sent_as_a_role_before_its_whoami(tmp_path, monkeypatch, capfd, site):
    shifted(monkeypatch)
    monkeypatch.setenv(STORE_ENV, str(store(tmp_path)))
    run = local(tmp_path, site.url, change=at_app, tc=with_roles)
    done(own(run))
    approved(run, monkeypatch)
    before = state(run)
    assert command(run, monkeypatch) == 3 and "run session-check first" in capfd.readouterr().err
    assert state(run) == before and site.requests == [] and run.record["jobs"][JOB_ID]["status"] == "PENDING"
    done(check(run, at=t(MON, "21:25:00")))
    monkeypatch.delenv(STORE_ENV)
    assert command(run, monkeypatch) == 3 and "VIBECHECK_Z3_SECRET_STORE" in capfd.readouterr().err and site.requests == []


@pytest.mark.parametrize("missing", [STORE_ENV, job_proxy.PYTHON_ENV])
def test_the_command_refuses_without_its_settings(tmp_path, monkeypatch, capsys, missing):
    monkeypatch.setenv(STORE_ENV, str(store(tmp_path)))
    monkeypatch.delenv(missing)
    run = owned(tmp_path)
    before = state(run)
    assert session_command(run, "ses-1") == 3 and missing in capsys.readouterr().err and state(run) == before
