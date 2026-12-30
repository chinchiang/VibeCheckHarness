# SPDX-License-Identifier: Apache-2.0
"""#315, first part: a job may make an object and go on with it ({created:step}, BL-35).

Before: a testcase whose allow-list had a {created:} was refused by the executor, and the proxy of a job knew the ids of the
seeds alone. Now the proxy reads the id of the new object from the answer to the create request itself; the executor reads it
by the same rule to write the requests that follow. GraphQL is the second part."""

import copy
import dataclasses
import json
import pathlib
import time
from datetime import UTC, datetime, timedelta

import pytest
from pgtest import postgres  # noqa: F401 -- a fixture (db)
from test_issue_303_execute_job import problems, result
from test_issue_310_job_proxy import PYTHON, pytestmark  # noqa: F401 -- the mark skips this file without a proxy
from test_issue_310_job_rules import JSON, NOW, basic
from test_issue_310_job_rules import scope as scope_of_310
from test_issue_312_ownership import APP, Site, _Handler, says
from test_issue_314_http_executor import JOB_ID, READS, Job, command
from test_issue_314_writing_job import twin
from vchlib import safety as reference

from vibecheck import safety
from vibecheck.executor import SendPermit
from vibecheck.executor import http_program as programs
from vibecheck.keys.canonical import content_hash
from vibecheck.runs.target_checks import CannotCheck
from vibecheck.scope_proxy.client import AnswerRefused, JobClient, NotSent
from vibecheck.scope_proxy.job_proxy import JobProxies
from vibecheck.scope_proxy.job_rules import Creating, JobGate, Refused, Target, created_from

ROOT = pathlib.Path(__file__).resolve().parents[1]
CASE = json.loads((ROOT / "examples/invoices-app/testcase.cross-tenant-created.json").read_text(encoding="utf-8"))
CHAT = {"target_id": APP, "method": "POST", "path_template": "/api/chat/sessions", "side_effects": "none", "contained": True,
        "created_resource": {"type": "chat_session", "id_pointer": "/id",
                             "path_templates": ["/api/chat/sessions/{created_id}", "/api/chat/sessions/{created_id}/messages"]}}
MANIFEST = {
    "reseed_per_trial": False, "create_only_endpoints": [CHAT], "state_changing_reads": [],
    "read_only_endpoints": [{"target_id": APP, "method": "GET", "path_template": "/api/chat/sessions/{session}/messages"}],
    "seeds": {"theirs": {"id": "chat-seed", "path_templates": ["/api/chat/sessions/{id}/messages"]}},
}
MESSAGES = "/api/chat/sessions/{created:open_session}/messages"


# ================================================================ the rule: which value of an answer is an id
@pytest.mark.parametrize("module", [safety, reference], ids=["runtime", "reference"])
@pytest.mark.parametrize("value, found", [("chat-0001", "chat-0001"), (17, "17"), (0, "0"), ("A.b_c~d:e@f", "A.b_c~d:e@f"), ("x" * 128, "x" * 128),
                                          ("...", "..."), (-3, "-3")])
def test_an_id_is_one_string_or_integer(module, value, found):
    assert module.created_id({"id": value}, CHAT) == (found, None)


BAD = {
    "slash": "a/b", "backslash": "a\\b", "percent": "a%2Fb", "query": "a?b=1", "fragment": "a#b", "space": "a b", "tab": "a\tb",
    "newline": "a\nb", "nul": "a\x00b", "dot": ".", "dots": "..", "url": "http://other.example/x", "placeholder": "{seed:theirs}",
    "semicolon": "a;b", "empty": "", "long": "x" * 129, "wide": "ａ", "other_script": "é",
}


@pytest.mark.parametrize("module", [safety, reference], ids=["runtime", "reference"])
@pytest.mark.parametrize("name", sorted(BAD))
def test_a_value_that_means_something_in_a_path_is_no_id(module, name):
    assert module.created_id({"id": BAD[name]}, CHAT) == (None, "format")
    assert module.created_id({"id": "chat-1"}, CHAT) == ("chat-1", None)


@pytest.mark.parametrize("module", [safety, reference], ids=["runtime", "reference"])
@pytest.mark.parametrize("value", [True, False, None, 1.5, ["chat-1"], {"id": "chat-1"}], ids=repr)
def test_a_value_of_another_kind_is_no_id(module, value):
    assert module.created_id({"id": value}, CHAT) == (None, "type")


@pytest.mark.parametrize("module", [safety, reference], ids=["runtime", "reference"])
def test_the_id_is_where_the_seed_manifest_says(module):
    nested = {**CHAT, "created_resource": {**CHAT["created_resource"], "id_pointer": "/data/0/a~1b"}}
    assert module.created_id({"data": [{"a/b": "chat-7"}], "id": "elsewhere"}, nested) == ("chat-7", None)
    for document in ({"data": []}, {"data": {"0": {}}}, {"data": [{"a~1b": "x"}]}, [], "chat-7", None):
        assert module.created_id(document, nested) == (None, "pointer"), document
    assert module.created_id({"Id": "chat-7"}, CHAT) == (None, "pointer")


@pytest.mark.parametrize("module", [safety, reference], ids=["runtime", "reference"])
def test_a_new_object_has_no_id_that_is_taken(module):
    assert module.created_id({"id": "chat-seed"}, CHAT, {"chat-seed", "other"}) == (None, "taken")
    assert module.created_id({"id": "chat-seed"}, CHAT, {"other"}) == ("chat-seed", None)


@pytest.mark.parametrize("module", [safety, reference], ids=["runtime", "reference"])
def test_an_endpoint_that_declares_nothing_makes_no_object(module):
    for endpoint in ({k: v for k, v in CHAT.items() if k != "created_resource"},
                     {**CHAT, "created_resource": {**CHAT["created_resource"], "id_pointer": "id"}}):
        assert module.created_id({"id": "chat-1"}, endpoint) == (None, "declaration")


ANSWERS = {
    "status_200": (200, [JSON], b'{"id": "c"}', "c"), "status_299": (299, [JSON], b'{"id": "c"}', "c"),
    "plus_json": (201, [("Content-Type", "application/problem+json; charset=utf-8")], b'{"id": "c"}', "c"),
    "status_199": (199, [JSON], b'{"id": "c"}', "status"), "status_300": (300, [JSON], b'{"id": "c"}', "status"),
    "status_404": (404, [JSON], b'{"id": "c"}', "status"), "status_500": (500, [JSON], b'{"id": "c"}', "status"),
    "text": (201, [("Content-Type", "text/plain")], b'{"id": "c"}', "content"), "no_type": (201, [], b'{"id": "c"}', "content"),
    "two_types": (201, [JSON, JSON], b'{"id": "c"}', "content"),
    "compressed": (201, [JSON, ("Content-Encoding", "gzip")], b'{"id": "c"}', "content"),
    "no_body": (201, [JSON], None, "size"), "too_long": (201, [JSON], b'{"id": "c", "x": "' + b"x" * 2 ** 20 + b'"}', "size"),
    "not_json": (201, [JSON], b"id=c", "json"), "not_utf8": (201, [JSON], b'{"id": "\xff"}', "json"),
    "a_key_twice": (201, [JSON], b'{"id": "c", "id": "chat-seed"}', "json"), "empty": (201, [JSON], b"", "json"),
}


@pytest.mark.parametrize("name", sorted(ANSWERS))
def test_an_answer_names_an_object_when_it_says_so_in_json(name):
    status, headers, data, expected = ANSWERS[name]
    found = created_from(status, headers, data, CHAT, set())
    assert found == (("c", None) if expected == "c" else (None, expected))


# ================================================================ the gate: what a step stands for
def entry(method, path, target=APP, **more):
    return {"target_id": target, "method": method, "path": path, "step_id": None, "graphql_operation": None, "object_refs": [],
            "server_action": None, **more}


OPEN, READ = entry("POST", "/api/chat/sessions", step_id="open_session"), entry("GET", MESSAGES)
TARGET = Target(APP, "localhost", 3000, "127.0.0.1")


def gate(*entries, **changes):
    given = dict(targets=(TARGET,), allowlist=entries or (OPEN, READ), resolve={"{seed:theirs}": "chat-seed"}, excluded_paths=(),
                 graphql_paths={}, seed_manifest=MANIFEST)
    return JobGate(scope_of_310(**{**given, **changes}), lambda: NOW)


def ask(it, method, target, body=b"", port=3000):
    """Creating or None when it may go out, else the rule that refuses it."""
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    head = [("Host", f"localhost:{port}"), ("Proxy-Authorization", basic("job-1:secret")), *([JSON, ("Content-Length", str(len(data)))] if data else [])]
    try:
        return it.check_body(it.check_head(method, "http", "localhost", port, target, head), data)
    except Refused as refused:
        return refused.rule


def made(it, answer='{"id": "chat-0001"}', status=201):
    creating = ask(it, "POST", "/api/chat/sessions", {})
    assert isinstance(creating, Creating), creating
    return it.bind(creating, status, [JSON], answer.encode())


def test_a_step_stands_for_the_object_its_answer_names():
    it = gate()
    assert ask(it, "GET", "/api/chat/sessions/chat-0001/messages") == "allowlist"        # nothing is made yet
    line = made(it)
    assert ask(it, "GET", "/api/chat/sessions/chat-0001/messages") is None
    for other in ("chat-0002", "chat-seed", "{created:open_session}", "CHAT-0001", ""):
        assert ask(it, "GET", f"/api/chat/sessions/{other}/messages") == "allowlist", other
    assert line == {"event": "created", "step": "open_session", "target_id": APP,
                    "id_sha256": "sha256:" + safety_hash("chat-0001"), "declaration_sha256": content_hash(CHAT)}
    assert "chat-0001" not in json.dumps(line)


def safety_hash(text):
    import hashlib
    return hashlib.sha256(text.encode()).hexdigest()


def test_a_step_is_asked_for_once():
    it = gate()
    made(it)
    assert ask(it, "POST", "/api/chat/sessions", {}) == "created_twice"
    assert ask(it, "GET", "/api/chat/sessions/chat-0001/messages") is None                # and the first object is still meant


@pytest.mark.parametrize("answer, status, why", [('{"id": "a/b"}', 201, "format"), ('{"id": "chat-seed"}', 201, "taken"),
                                                 ('{"id": "chat-0001"}', 500, "status"), ('{"ID": "chat-0001"}', 201, "pointer")])
def test_an_answer_that_names_no_object_binds_nothing_and_is_not_asked_again(answer, status, why):
    it = gate()
    assert made(it, answer, status) == {"event": "not_created", "step": "open_session", "target_id": APP, "why": why}
    for path in ("/api/chat/sessions/chat-0001/messages", "/api/chat/sessions/chat-seed/messages", "/api/chat/sessions/a/b/messages"):
        assert ask(it, "GET", path) == "allowlist", path
    assert ask(it, "POST", "/api/chat/sessions", {}) == "created_twice"                   # the object may be there all the same


def test_a_step_nothing_refers_to_may_be_sent_again():
    it = gate(OPEN)
    assert ask(it, "POST", "/api/chat/sessions", {}) is None and ask(it, "POST", "/api/chat/sessions", {}) is None
    named = gate(OPEN, entry("POST", "/rpc/close", object_refs=["{created:open_session}"]))
    assert isinstance(ask(named, "POST", "/api/chat/sessions", {}), Creating)             # referred to outside a path


def test_a_request_that_was_refused_has_not_asked_for_the_step():
    it = gate(max_requests=0)
    assert ask(it, "POST", "/api/chat/sessions", {}) == "max_requests"
    it.scope = scope_of_310(targets=(TARGET,), allowlist=(OPEN, READ), resolve={}, excluded_paths=(), graphql_paths={}, seed_manifest=MANIFEST)
    assert isinstance(ask(it, "POST", "/api/chat/sessions", {}), Creating)


def test_two_requests_of_one_endpoint_make_the_objects_of_two_steps():
    """Before, both were read as the first step of the allow-list, and the second was refused: no job could have two objects
    of one kind (one of each tenant, say)."""
    second = entry("POST", "/api/chat/sessions", step_id="again")
    it = gate(OPEN, READ, second, entry("GET", "/api/chat/sessions/{created:again}/messages"))
    first = ask(it, "POST", "/api/chat/sessions", {})
    assert first.step == "open_session" and it.bind(first, 201, [JSON], b'{"id": "chat-1"}')["event"] == "created"
    then = ask(it, "POST", "/api/chat/sessions", {})
    assert isinstance(then, Creating) and then.step == "again"                # in the order of the allow-list
    assert it.bind(then, 201, [JSON], b'{"id": "chat-1"}') == {"event": "not_created", "step": "again", "target_id": APP, "why": "taken"}
    assert ask(it, "POST", "/api/chat/sessions", {}) == "created_twice"       # each of them once
    assert ask(it, "GET", "/api/chat/sessions/chat-1/messages") is None and it.resolve(APP)["{created:open_session}"] == "chat-1"
    assert "{created:again}" not in it.resolve(APP)


def test_each_of_two_steps_means_its_own_object():
    second = entry("POST", "/api/chat/sessions", step_id="again")
    it = gate(OPEN, READ, second, entry("GET", "/api/chat/sessions/{created:again}/messages"))
    for found in ("chat-1", "chat-2"):
        it.bind(ask(it, "POST", "/api/chat/sessions", {}), 201, [JSON], json.dumps({"id": found}).encode())
    assert it.resolve(APP) == {"{seed:theirs}": "chat-seed", "{created:open_session}": "chat-1", "{created:again}": "chat-2"}
    assert ask(it, "GET", "/api/chat/sessions/chat-2/messages") is None and ask(it, "GET", "/api/chat/sessions/chat-3/messages") == "allowlist"


def test_the_object_of_a_step_is_at_the_target_that_made_it():
    other = Target("tgt-other", "localhost", 3001, "127.0.0.1")
    it = gate(OPEN, READ, entry("GET", MESSAGES, "tgt-other"), targets=(TARGET, other),
              seed_manifest={**MANIFEST, "read_only_endpoints": [*MANIFEST["read_only_endpoints"],
                                                                 {"target_id": "tgt-other", "method": "GET", "path_template": "/api/chat/sessions/{s}/messages"}]})
    made(it)
    assert ask(it, "GET", "/api/chat/sessions/chat-0001/messages") is None
    assert ask(it, "GET", "/api/chat/sessions/chat-0001/messages", port=3001) == "allowlist"
    assert it.resolve("tgt-other") == {"{seed:theirs}": "chat-seed"}


def test_a_write_names_the_new_object_in_its_body_too():
    change = entry("POST", "/rpc/close", object_refs=["{created:open_session}"])
    it = gate(OPEN, change)
    assert ask(it, "POST", "/rpc/close", {"session_id": "chat-0001"}) == "binding"
    made(it)
    assert ask(it, "POST", "/rpc/close", {"session_id": "chat-0001"}) is None
    assert ask(it, "POST", "/rpc/close", {"session_id": "chat-0002"}) == "binding"


# ================================================================ the real proxy
def chat(made='{"id": "chat-0001"}', status=201, kind="application/json", owner="tenant-a", readers=("tenant-a", "tenant-b")):
    """A target with chat sessions: the answer to a create request is `made`; `readers` get the messages of any session."""
    def serve(handler):
        if handler.command == "POST":
            says(made, status, ("Content-Type", kind))(handler)
        elif handler.headers.get("X-Tenant") in readers:
            says(json.dumps({"owner": owner, "messages": []}), 200, ("Content-Type", "application/json"))(handler)
        else:
            says('{"error": "forbidden"}', 403, ("Content-Type", "application/json"))(handler)
    return serve


class _Writes(_Handler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.requests.append((f"POST {self.path}", {k.lower(): v for k, v in self.headers.items()}))
        self.server.answer(self)


@pytest.fixture
def site():
    it = Site(chat())
    it.RequestHandlerClass = _Writes
    yield it
    it.shutdown()
    it.server_close()


def job_of(tmp_path, site, *, n=1, manifest=MANIFEST, change=None, **options):
    """A job of the example testcase that makes a chat session, on `site`."""
    case = copy.deepcopy(CASE)
    if change:
        change(case, case["tool_binding"]["params"])
        case["artifact_sha256"] = content_hash(case["tool_binding"]["params"])
    fields = {k: case[k] for k in ("tool_binding", "request_allowlist", "controls", "oracle", "artifact_sha256", "data_needed")}
    job = Job(tmp_path, site, n=n, seeds=manifest, **fields, **options)
    job.tc["rate_limit"]["max_requests"] = n + 3
    return job


def ran(job):
    """What the job saw. That the proxy stops what the executor should not have sent is no result of a job: it fails the test."""
    try:
        return job.run()
    except (NotSent, CannotCheck) as refused:
        pytest.fail(f"the executor sent what the proxy does not let out: {refused}")


class Through:
    """A client of our own at the proxy of a job: what it lets out is not what the executor happens to ask for."""

    def __init__(self, job, job_id="job-9", seed_manifest=MANIFEST):
        self.job, self.proxies = job, JobProxies(job.dir / f"direct-{job_id}", python=PYTHON)
        permit = SendPermit(str(job.dir / "ledger.sqlite"), job.ledger.claim("run-1", job_id, "z3-executor", None), str(job.stop_file))
        end = self.proxies.open_job("run-1", job_id, job.tc, job.roe, expires_at=(datetime.now(UTC) + timedelta(minutes=5)).isoformat(),
                                    permit=permit, seed_manifest=seed_manifest, proven_reads=READS)
        self.log = self.proxies.request_log("run-1", job_id)
        self.client = JobClient(end, self.log)

    def send(self, method, path, tenant="tenant-a", body=None):
        """The status, or the rule by which the proxy refused the request or its answer."""
        data = None if body is None else json.dumps(body).encode()
        try:
            return self.client.send(method, self.job.site.url + path, seconds=10, limit=10 ** 6, body=data,
                                    headers=[("X-Tenant", tenant), *([("Content-Type", "application/json")] if data is not None else [])]).status
        except (NotSent, AnswerRefused) as refused:
            return str(refused).rpartition("(")[2].rstrip(")")

    def lines(self, *events):
        return [line for line in map(json.loads, self.log.read_text(encoding="utf-8").splitlines()) if line["event"] in events]

    def close(self):
        self.proxies.close_all("run-1")


@pytest.fixture
def through(tmp_path, site):
    it = Through(job_of(tmp_path, site))
    yield it
    it.close()


def test_the_proxy_lets_out_what_means_the_object_it_saw_made(through, site):
    assert through.send("GET", "/api/chat/sessions/chat-0001/messages") == "allowlist" and site.requests == []
    assert through.send("POST", "/api/chat/sessions", body={}) == 201
    assert through.send("GET", "/api/chat/sessions/chat-0001/messages") == 200
    assert through.send("GET", "/api/chat/sessions/chat-0002/messages") == "allowlist"
    assert through.send("GET", "/api/chat/sessions/chat-seed/messages") == "allowlist"
    assert [p for p, _ in site.requests] == ["POST /api/chat/sessions", "/api/chat/sessions/chat-0001/messages"]
    created = through.lines("created", "not_created")
    assert [(e["event"], e["step"], e["target_id"], e["declaration_sha256"]) for e in created] == [("created", "open_session", APP, content_hash(CHAT))]
    assert created[0]["id_sha256"] == "sha256:" + safety_hash("chat-0001") and created[0]["id"] == through.lines("sent")[0]["id"]
    assert "chat-0001" not in through.log.read_text(encoding="utf-8")


def test_the_proxy_makes_a_step_once(through, site):
    assert through.send("POST", "/api/chat/sessions", body={}) == 201
    site.answer = chat('{"id": "chat-0002"}')
    assert through.send("POST", "/api/chat/sessions", body={}) == "created_twice"
    assert through.send("GET", "/api/chat/sessions/chat-0002/messages") == "allowlist"
    assert [p for p, _ in site.requests] == ["POST /api/chat/sessions"]


HOSTILE = {
    "path": ('{"id": "chat-seed/../../admin"}', 201, "application/json", "format"),
    "url": ('{"id": "http://localhost:1/x"}', 201, "application/json", "format"),
    "encoded": ('{"id": "..%2f..%2fadmin"}', 201, "application/json", "format"),
    "long": (json.dumps({"id": "x" * 129}), 201, "application/json", "format"),
    "a_seed": ('{"id": "chat-seed"}', 201, "application/json", "taken"),
    "a_list": ('{"id": ["chat-seed"]}', 201, "application/json", "type"),
    "no_id": ('{"session": "chat-0001"}', 201, "application/json", "pointer"),
    "an_error": ('{"id": "chat-0001"}', 500, "application/json", "status"),
    "a_page": ('{"id": "chat-0001"}', 201, "text/html", "content"),
    "twice": ('{"id": "chat-0001", "id": "chat-seed"}', 201, "application/json", "json"),
}


@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_what_a_target_answers_does_not_choose_where_the_job_goes(tmp_path, site, name):
    answer, status, kind, why = HOSTILE[name]
    site.answer = chat(answer, status, kind)
    through = Through(job_of(tmp_path, site))
    try:
        assert through.send("POST", "/api/chat/sessions", body={}) == status          # the client gets the answer as it is
        assert [(e["step"], e["why"]) for e in through.lines("created", "not_created")] == [("open_session", why)]
        for path in ("chat-0001", "chat-seed", "x" * 129, "chat-seed/../../admin"):
            assert through.send("GET", f"/api/chat/sessions/{path}/messages") in ("allowlist", "path"), path
        assert through.send("POST", "/api/chat/sessions", body={}) == "created_twice"
        assert [p for p, _ in site.requests] == ["POST /api/chat/sessions"]
    finally:
        through.close()


def test_the_proxy_of_another_job_does_not_know_the_object(tmp_path, site):
    job = job_of(tmp_path, site)
    one, other = Through(job, "job-8"), Through(job, "job-9")
    try:
        assert one.send("POST", "/api/chat/sessions", body={}) == 201 and one.send("GET", "/api/chat/sessions/chat-0001/messages") == 200
        assert other.send("GET", "/api/chat/sessions/chat-0001/messages") == "allowlist"
        assert other.lines("created") == [] and len(one.lines("created")) == 1
    finally:
        one.close()
        other.close()


# ================================================================ the executor
def test_a_job_goes_on_with_the_object_it_made(tmp_path, site):
    seen = job_of(tmp_path, site).run()
    assert (seen.outcome, seen.k, seen.request_count, seen.controls) == ("FAIL", 1, 4, {"CTL-01": "PASS", "CTL-02": "PASS"})
    sent = [(p, h["x-tenant"]) for p, h in site.requests if "chat" in p]
    assert sent[0] == ("POST /api/chat/sessions", "tenant-a") and sent[-1] == ("/api/chat/sessions/chat-0001/messages", "tenant-b")
    assert [p for p, _ in sent].count("POST /api/chat/sessions") == 1
    assert seen.observations[0] == "setup open_session (open_session): status 201 -> created"
    assert not any("chat-0001" in said for said in seen.observations)


def test_a_target_that_refuses_the_other_tenant_passes(tmp_path, site):
    site.answer = chat(readers=("tenant-a",))
    seen = job_of(tmp_path, site).run()
    assert (seen.outcome, seen.k, seen.request_count) == ("PASS", 0, 4)


def test_every_trial_means_the_same_object(tmp_path, site):
    site.answer = chat(readers=("tenant-a",))
    seen = job_of(tmp_path, site, n=3).run()
    paths = [p for p, _ in site.requests if "chat" in p]
    assert (seen.outcome, seen.request_count) == ("PASS", 6) and paths.count("POST /api/chat/sessions") == 1
    assert paths[-3:] == ["/api/chat/sessions/chat-0001/messages"] * 3


@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_without_an_object_nothing_more_is_sent_and_the_job_has_no_result(tmp_path, site, name):
    answer, status, kind, why = HOSTILE[name]
    site.answer = chat(answer, status, kind)
    job = job_of(tmp_path, site)
    seen = ran(job)
    assert (seen.outcome, seen.k, seen.n_effective, seen.request_count) == ("ERROR", 0, 0, 1)
    assert seen.controls == {"CTL-01": "NOT_RUN", "CTL-02": "NOT_RUN"} and seen.fail_oracles == ()
    assert [p for p, _ in site.requests if "chat" in p] == ["POST /api/chat/sessions"]
    assert seen.observations == (f"setup open_session (open_session): status {status} -> no object that can be named ({why}); nothing more is sent",)
    tr = job.testresult(seen)                 # no control was run, so by the rule of the controls it is INVALID: no verdict either
    assert (tr["outcome"], tr["precondition_reached"]["value"], tr["fail_oracles"]) == ("INVALID", False, [])


def test_a_create_request_without_an_answer(tmp_path, site):
    def serve(handler):
        if handler.command == "POST":
            handler.connection.close()
        else:
            chat()(handler)
    site.answer = serve
    seen = job_of(tmp_path, site).run()
    assert seen.outcome == "ERROR" and seen.observations[-1].endswith("-> no object that can be named (answer); nothing more is sent")
    assert [p for p, _ in site.requests if "messages" in p] == []


def test_the_baseline_is_not_read_from_an_object_that_is_not_made_yet(tmp_path, site):
    """A job of this size measures the latency of its target with the reads of its controls, before anything else is sent."""
    job = job_of(tmp_path, site, n=30)
    seen = ran(job)
    paths = [p for p, _ in site.requests]
    assert seen.outcome == "FAIL" and not any("{created" in p or "%7B" in p for p in paths)
    assert paths.index("POST /api/chat/sessions") < min(i for i, p in enumerate(paths) if "messages" in p)


def params(path, value):
    def change(tc, p):
        *way, last = path.split(".")
        for key in way:
            p = p[int(key)] if isinstance(p, list) else p[key]
        p[int(last) if isinstance(p, list) else last] = value
    return change


def allowlist(index, **fields):
    return lambda tc, p: tc["request_allowlist"][index].update(fields)


def second_step(tc, p):
    """A request that is to make the object of `later`, after the one that reads it."""
    tc["request_allowlist"] += [entry("POST", "/api/chat/sessions", step_id="later"), entry("GET", "/api/chat/sessions/{created:later}/messages")]
    p["requests"] += [{"id": "reads_later", "target_id": APP, "method": "GET", "path": "/api/chat/sessions/{created:later}/messages"},
                      {"id": "opens_later", "target_id": APP, "method": "POST", "path": "/api/chat/sessions", "body": {}}]


NOT_A_PROGRAM = {
    "no_setup": (params("setup", []), "not, each once, those the controls and the test use"),
    "setup_twice": (params("setup", ["open_session", "open_session"]), "a create request is sent once"),
    "setup_is_the_test": (params("setup", ["open_session", "cross_tenant"]), "is neither a control nor the test"),
    "setup_unknown": (params("setup", ["open_session", "nowhere"]), "not, each once, those the setup, the controls and the test use"),
    "setup_is_a_control": (params("setup", ["open_session", "owner_reads"]), "is neither a control nor the test"),
    "no_step_id": (allowlist(0, step_id=None), "setup open_session: no create request of the allow-list with a step_id"),
    "not_a_create_endpoint": (lambda tc, p: (tc["request_allowlist"][0].update(path="/api/other"), p["requests"][0].update(path="/api/other")),
                              "setup open_session: no create request of the allow-list with a step_id"),
    "another_step": (allowlist(0, step_id="other"), "{created:open_session}, which no setup request makes"),
    "made_by_nobody": (params("requests.2.path", "/api/chat/sessions/{created:nobody}/messages"), "request cross_tenant: {created:nobody} is made by no setup request"),
    "in_a_body": (params("requests.2.body", {"session_id": "{created:nobody}"}), "request cross_tenant: {created:nobody} is made by no setup request"),
    "in_a_condition": (params("test.pass_when", [{"status_in": [403]}, {"json_equals": {"pointer": "/id", "value": "{created:nobody}"}}]),
                       "'{created:nobody}': no setup request before it makes that object"),
    "part_of_a_text": (params("requests.2.path", "/api/chat/sessions/x{created:open_session}/messages"), "is not a seed of the manifest, nor the object of a setup step"),
    "too_many": (lambda tc, p: tc["rate_limit"].update(max_requests=3), "sends 4 requests (1 of the setup, 2 controls, 1 trials), max_requests is 3"),
    "graphql": (allowlist(1, graphql_operation="query"), "the Scope Proxy would refuse it (graphql)"),
    "action": (allowlist(1, server_action={"action_id": "abcdefgh", "args": []}), "Server Actions are not supported yet"),
}


@pytest.mark.parametrize("name", sorted(NOT_A_PROGRAM))
def test_what_is_wrong_with_a_setup_is_said_before_anything_is_sent(name):
    change, says_ = NOT_A_PROGRAM[name]
    case = copy.deepcopy(CASE)
    assert programs.problems(case, ROE, MANIFEST, READS) == []
    change(case, case["tool_binding"]["params"])
    case["artifact_sha256"] = content_hash(case["tool_binding"]["params"])
    assert says_ in "; ".join(programs.problems(case, ROE, MANIFEST, READS))


ROE = {"targets": [{"id": APP, "kind": "http", "base_url": "http://localhost:3000"}], "exclusions": {"paths": [], "hosts": []}, "test_roles": []}


def test_a_step_is_made_before_what_refers_to_it():
    case = copy.deepcopy(CASE)
    second_step(case, case["tool_binding"]["params"])
    p = case["tool_binding"]["params"]
    p["setup"] = ["open_session", "reads_later", "opens_later"]
    case["artifact_sha256"] = content_hash(p)
    said = "; ".join(programs.problems(case, ROE, MANIFEST, READS))
    assert "setup reads_later: no create request of the allow-list with a step_id" in said


def test_a_create_request_that_is_referred_to_belongs_in_setup():
    case = copy.deepcopy(CASE)
    p = case["tool_binding"]["params"]
    case["request_allowlist"].append(entry("POST", "/api/chat/sessions", step_id="again"))
    case["request_allowlist"].append(entry("GET", "/api/chat/sessions/{created:again}/messages"))
    p["requests"].append({"id": "opens_again", "target_id": APP, "method": "POST", "path": "/api/chat/sessions", "body": {}})
    p["controls"].append({"control_id": "CTL-03", "request": "opens_again", "conditions": [{"status_in": [201]}]})
    case["controls"].append({**case["controls"][0], "control_id": "CTL-03"})
    case["artifact_sha256"] = content_hash(p)
    assert "the steps ['again', 'open_session'] make objects that requests refer to" in "; ".join(programs.problems(case, ROE, MANIFEST, READS))


def two_sessions(tc, p):
    """tenant-b opens a session of its own, and tenant-a asks for that one."""
    tc["request_allowlist"] += [entry("POST", "/api/chat/sessions", step_id="second"), entry("GET", "/api/chat/sessions/{created:second}/messages")]
    p["requests"].append({"id": "open_second", "target_id": APP, "method": "POST", "path": "/api/chat/sessions", "headers": {"X-Tenant": "tenant-b"}, "body": {}})
    p["requests"][2].update(path="/api/chat/sessions/{created:second}/messages", headers={"X-Tenant": "tenant-a"})
    p["setup"] = ["open_session", "open_second"]
    tc["rate_limit"]["max_requests"] = 9


def test_a_program_makes_two_objects_at_one_endpoint():
    case = copy.deepcopy(CASE)
    two_sessions(case, case["tool_binding"]["params"])
    case["artifact_sha256"] = content_hash(case["tool_binding"]["params"])
    assert programs.problems(case, ROE, MANIFEST, READS) == []
    draft = programs.Draft(case, MANIFEST)
    assert [(s.step, s.request) for s in draft.setup] == [("open_session", "open_session"), ("second", "open_second")]
    assert draft.program({"open_session": "chat-1", "second": "chat-2"}).test.path == "/api/chat/sessions/chat-2/messages"
    p = case["tool_binding"]["params"]
    p["requests"].append({**p["requests"][-1], "id": "open_third"})
    p["setup"].append("open_third")
    case["artifact_sha256"] = content_hash(p)
    said = "; ".join(programs.problems(case, ROE, MANIFEST, READS))
    assert "setup open_third: the requests before it have made every step of the allow-list that it can be written from" in said


def test_a_job_with_two_objects_of_one_endpoint(tmp_path, site):
    made = []

    def serve(handler):
        if handler.command == "POST":
            made.append(handler.headers.get("X-Tenant"))
            says(json.dumps({"id": f"chat-000{len(made)}"}), 201, ("Content-Type", "application/json"))(handler)
        else:
            chat()(handler)
    site.answer = serve
    job = job_of(tmp_path, site, change=two_sessions)
    job.tc["rate_limit"]["max_requests"] = 9
    seen = ran(job)
    assert (seen.outcome, seen.request_count, made) == ("FAIL", 5, ["tenant-a", "tenant-b"])
    reads = [(p, h["x-tenant"]) for p, h in site.requests if "messages" in p]
    assert reads == [("/api/chat/sessions/chat-0001/messages", "tenant-a")] * 2 + [("/api/chat/sessions/chat-0002/messages", "tenant-a")]


def test_the_program_is_written_out_once_the_objects_are_made():
    draft = programs.Draft(CASE, MANIFEST)
    assert [(s.step, s.request, s.endpoint) for s in draft.setup] == [("open_session", "open_session", CHAT)]
    assert draft.request("open_session", {}).path == "/api/chat/sessions"
    with pytest.raises(programs.Unbound):
        draft.request("cross_tenant", {})
    with pytest.raises(programs.Unbound):
        programs.load(CASE, MANIFEST)
    program = draft.program({"open_session": "chat-7"})
    assert (program.test.path, program.controls[0].request.path) == ("/api/chat/sessions/chat-7/messages",) * 2
    assert programs.load(CASE, MANIFEST, {"open_session": "chat-7"}) == program


def test_what_a_reset_before_each_trial_takes_away_is_not_tested(tmp_path, site):
    """The seeds are put back by a script or by a restore of the database: the new object may be gone, and a 404 for it would
    read like a refusal."""
    job = job_of(tmp_path, site, n=3, manifest={**MANIFEST, "reseed_per_trial": True})
    assert "so such a job has one trial, not 3" in job.problem_text() and site.requests == []
    (tmp_path / "other").mkdir()
    assert job_of(tmp_path / "other", site, n=3).problem() is None


def test_one_trial_after_a_setup_is_run_without_a_reset_before_it(tmp_path, site):
    """Before, a seed manifest that puts the seeds back before each trial (one for the whole engagement) kept every testcase
    with a setup from running."""
    site.answer = chat(readers=("tenant-a",))
    job, asked = job_of(tmp_path, site, manifest={**MANIFEST, "reseed_per_trial": True}), []
    job.step = dataclasses.replace(job.step, reseed=lambda: asked.append(1))
    seen = ran(job)
    assert (seen.outcome, seen.request_count, asked) == ("PASS", 4, [])       # the object is still there for the trial


def test_controls_that_may_write_need_the_reset_a_setup_cannot_have():
    manifest = {**MANIFEST, "reseed_per_trial": True}
    assert programs.reset_takes_the_setup_away(CASE, ROE, manifest, READS) is None
    unproven = {**manifest, "read_only_endpoints": []}
    said = programs.reset_takes_the_setup_away(CASE, ROE, unproven, set())
    assert "the controls ['CTL-01', 'CTL-02'] are not proven reads: the trial would see what they changed" in str(said)
    assert programs.reset_takes_the_setup_away(CASE, ROE, {**unproven, "reseed_per_trial": False}, set()) is None
    assert programs.reset_takes_the_setup_away(CASE, ROE, unproven, {("GET", "/api/chat/sessions/{}/messages")}) is None


def test_the_baseline_of_a_made_object_is_measured_once_it_is_there(tmp_path, site):
    """Before, a target whose controls read the new object had no baseline: three times slower stopped nothing."""
    def serve(handler):
        if handler.headers.get("X-Tenant") == "tenant-b":           # the trials
            time.sleep(0.35)
        chat()(handler)
    site.answer = serve
    job = job_of(tmp_path, site, n=30)
    seen = ran(job)
    assert seen.stop is not None and seen.stop["condition"] == "p95_latency" and seen.outcome == "FAIL"
    paths = [(p, h["x-tenant"]) for p, h in site.requests]
    assert paths[0][0] == "POST /api/chat/sessions" and paths[1:6] == [("/api/chat/sessions/chat-0001/messages", "tenant-a")] * 5
    assert seen.request_count == 20                                 # the reads of the baseline are not those of the testcase
    logs = [f for f in job.dir.rglob("*") if f.is_file()]
    assert logs and not any(b"chat-0001" in f.read_bytes() for f in logs)


def test_a_program_without_a_setup_is_run_as_before(tmp_path, site):
    def no_setup(tc, p):
        p["setup"] = []
        p["requests"] = [{"id": "owner_reads", "target_id": APP, "method": "GET", "path": "/api/chat/sessions/{seed:theirs}/messages", "headers": {"X-Tenant": "tenant-a"}},
                         {"id": "cross_tenant", "target_id": APP, "method": "GET", "path": "/api/chat/sessions/{seed:theirs}/messages", "headers": {"X-Tenant": "tenant-b"}}]
        tc["request_allowlist"] = [entry("GET", "/api/chat/sessions/{seed:theirs}/messages")]
    seen = job_of(tmp_path, site, change=no_setup).run()
    assert (seen.outcome, seen.request_count) == ("FAIL", 3) and [p for p, _ in site.requests if "chat" in p] == ["/api/chat/sessions/chat-seed/messages"] * 3


# ================================================================ the example app, from the command to the result
def test_the_example_app_opens_a_chat_session():
    from app import InvoicesTwinServer

    import urllib.error
    import urllib.request

    def call(app, method, path, tenant):
        request = urllib.request.Request(app.base_url + path, method=method, headers={"X-Tenant": tenant}, data=b"{}" if method == "POST" else None)
        try:
            with urllib.request.urlopen(request, timeout=5) as answer:      # noqa: S310 -- a local test server
                return answer.status, json.loads(answer.read())
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read())
    for mode, cross in (("vulnerable", 200), ("fixed", 403)):
        with InvoicesTwinServer(mode=mode) as app:
            assert call(app, "POST", "/api/chat/sessions", "tenant-a") == (201, {"id": "chat-0001", "owner": "tenant-a"})
            assert call(app, "POST", "/api/chat/sessions", "tenant-b")[1]["id"] == "chat-0002"
            assert call(app, "GET", "/api/chat/sessions/chat-0001/messages", "tenant-a") == (200, {"session_id": "chat-0001", "owner": "tenant-a", "messages": []})
            assert call(app, "GET", "/api/chat/sessions/chat-0001/messages", "tenant-b")[0] == cross
            assert call(app, "GET", "/api/chat/sessions/chat-0009/messages", "tenant-a")[0] == 404
            assert call(app, "POST", "/api/other", "tenant-a")[0] == 404


@pytest.mark.parametrize("mode, outcome", [("vulnerable", "FAIL"), ("fixed", "PASS")])
def test_the_example_app_from_the_command_to_the_result(tmp_path, monkeypatch, capfd, db, mode, outcome):  # noqa: F811
    run, app = twin(tmp_path, monkeypatch, db, mode, testcase=CASE)
    assert command(run, monkeypatch) == 0, capfd.readouterr().err
    app.stop()
    tr = result(run, JOB_ID)
    assert (tr["outcome"], tr["trials"]["k"], tr["request_count"]) == (outcome, int(mode == "vulnerable"), 4)
    assert tr["precondition_reached"]["value"] is True and tr["positive_control"]["value"] is True
    # a replay is the whole job once more, its setup too (#361): each makes its own session
    made = ["chat-0001", "chat-0002", "chat-0003"] if mode == "vulnerable" else ["chat-0001"]
    assert list(app.sessions) == made and (tr["replays"], tr["replay_k"]) == ((2, 2) if mode == "vulnerable" else (0, 0))
    assert run.record["jobs"][JOB_ID]["status"] == "EXECUTED" and problems(run) == []
    logs = [json.loads(line) for p in (run.log.parent / "request-logs").iterdir() for line in p.read_text(encoding="utf-8").splitlines()]
    assert [e["step"] for e in logs if e["event"] == "created"] == ["open_session"] * len(made)
    out = capfd.readouterr()
    everything = [out.out.encode(), out.err.encode(), *(p.read_bytes() for p in run.root.rglob("*") if p.is_file())]
    assert not any(b"chat-0001" in data for data in everything)
