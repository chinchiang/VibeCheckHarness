# SPDX-License-Identifier: Apache-2.0
"""#310: what one B4 job may send through the Scope Proxy, decided without a proxy (docs/08 section 11.7, BL-38).

There was no per-job proxy: no token, the body was dropped, the allow-list and the object binding had no runtime use.
Each refusal is checked against the same request in its allowed form, so a rule that refuses everything fails here too.
The real proxy process is in test_issue_310_job_proxy.py."""
import base64
import hashlib
import json
import os
import pathlib
import socket
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from vchlib import safety as reference

from vibecheck import safety
from vibecheck.errors import ConfigInvalid, SandboxInfraError, ScopeViolation
from vibecheck.executor import JobLease, SendPermit
from vibecheck.scope_proxy import B1CrawlRule, JobProxies, ScopeProxy, ScopeProxyHttpServer
from vibecheck.scope_proxy.job_proxy import Endpoint, pin, scope_of
from vibecheck.scope_proxy.job_rules import JobGate, JobScope, Refused, RequestLog, Target, stays_inside

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
T, OTHER = "tgt-app", "tgt-canary"
JSON = ("Content-Type", "application/json")
FORM = ("Content-Type", "application/x-www-form-urlencoded")
MANIFEST = {
    "create_only_endpoints": [{"target_id": T, "method": "POST", "path_template": "/api/notes"}],
    "state_changing_reads": [],
    "read_only_endpoints": [{"target_id": T, "method": "GET", "path_template": p} for p in
                            ("/api/orders/{id}", "/api/search", "/admin/billing/{x}", "/Admin/billing/{x}")]
    + [{"target_id": T, "method": "POST", "path_template": "/rpc/find"},
       {"target_id": OTHER, "method": "GET", "path_template": "/api/orders/{id}"}],
    "seeds": {"mine": {"id": "ord-1"}, "theirs": {"id": "ord-2"}, "unmade": {"id": None}},
}
ACTION = {"action_id": "action-0001", "args": ["{seed:mine}", True]}


def entry(method, path, target=T, **more):
    return {"target_id": target, "method": method, "path": path, "step_id": None, "graphql_operation": None, "object_refs": [],
            "server_action": None, **more}


ALLOWLIST = [
    entry("GET", "/api/orders/{id}"), entry("GET", "/api/search"), entry("GET", "/api/search", object_refs=["{seed:mine}"]),
    entry("PATCH", "/api/orders/{seed:mine}"), entry("POST", "/api/notes"), entry("PATCH", "/rest/orders", object_refs=["{seed:mine}"]),
    entry("POST", "/rpc/close", object_refs=["{seed:mine}"]), entry("POST", "/rpc/find"),
    entry("POST", "/act", object_refs=["{seed:mine}"], server_action=ACTION),
    entry("POST", "/gql", graphql_operation="mutation", object_refs=["{seed:mine}"]), entry("POST", "/declared", object_refs=["{seed:mine}"]),
    entry("DELETE", "/api/notes/{created:made}"), entry("DELETE", "/api/orders/{seed:unmade}"),
    entry("GET", "/admin/billing/{x}"), entry("GET", "/Admin/billing/{x}"), entry("GET", "/unproven/{id}"), entry("GET", "/api/orders/{id}", OTHER),
]

PERMIT = SendPermit("/z3/ledger.sqlite", JobLease("run-1", "job-1", "z3-executor", 1, "2026-12-24T12:00:00Z"), "/run/kill_switch.json")


def scope(**changes):
    given = dict(run_id="run-1", job_id="job-1", token_sha256=hashlib.sha256(b"secret").hexdigest(),
                 targets=(Target(T, "localhost", 3000, "127.0.0.1"),), allowlist=tuple(ALLOWLIST),
                 resolve={"{seed:mine}": "ord-1", "{seed:theirs}": "ord-2"}, excluded_paths=("/admin/billing/*",),
                 graphql_paths={T: ["/declared"]}, seed_manifest=MANIFEST, proven_reads=(), max_requests=100,
                 expires_at=(NOW + timedelta(minutes=5)).isoformat(), permit=PERMIT)
    return JobScope(**{**given, **changes})


def basic(text):
    return "Basic " + base64.b64encode(text.encode()).decode()


def ask(method="GET", target="/api/orders/ord-9", *headers, body=b"", gate=None, scheme="http", host="localhost", port=3000,
        token=basic("job-1:secret"), hosts=("localhost:3000",)):
    """The rule that refuses the request, or None."""
    gate = gate or JobGate(scope(), lambda: NOW)
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    given = [*(("Host", h) for h in hosts), *([("Proxy-Authorization", token)] if token else []),
             *([("Content-Length", str(len(data)))] if data else []), *headers]
    try:
        gate.check_body(gate.check_head(method, scheme, host, port, target, given), data)
    except Refused as refused:
        return refused.rule
    return None


# ================================================================ identity, protocol, framing, host
def test_the_token_of_the_job_and_nothing_else_opens_the_proxy():
    assert ask() is None
    for token in (None, basic("job-1:other"), basic("job-2:secret"), "Bearer secret", "Basic !!", basic("job-1:secret") + "x"):
        assert ask(token=token) == "token", token
    assert ask("GET", "/api/orders/x", ("Proxy-Authorization", basic("job-1:secret"))) == "token"          # given twice


def test_the_token_ends_with_the_job():
    assert ask(gate=JobGate(scope(), lambda: NOW + timedelta(minutes=4, seconds=59))) is None
    assert ask(gate=JobGate(scope(), lambda: NOW + timedelta(minutes=5))) == "expired"


def test_a_body_that_arrives_after_the_end_of_the_job():
    times = [NOW, NOW + timedelta(minutes=5)]
    assert ask("POST", "/api/notes", JSON, body={}, gate=JobGate(scope(), lambda: times.pop(0))) == "expired" and times == []


@pytest.mark.parametrize("name", ["X_HTTP_Method_Override", "X_Original_URL", "Next_Action", "X-Original_URL", "user_id"])
def test_a_header_name_with_an_underscore(name):
    """CGI and WSGI turn both spellings into one variable."""
    assert ask("GET", "/api/orders/1", (name, "x")) == "header"


@pytest.mark.parametrize("header", [("Upgrade", "h2c"), ("upgrade", "websocket"), ("HTTP2-Settings", "x")])
def test_no_protocol_switch(header):
    assert ask("GET", "/api/orders/x", header) == "protocol"


def test_no_tunnel():
    assert ask("CONNECT", "localhost:3000") == "protocol"


@pytest.mark.parametrize("headers", [
    [("Transfer-Encoding", "chunked")], [("Content-Length", "3"), ("Transfer-Encoding", "chunked")], [("Content-Length", "3"), ("content-length", "3")],
    [("Content-Length", "+3")], [("Content-Length", "3, 3")], [("Content-Length", "")], [("Content-Length", "٣")]])
def test_a_length_that_two_parsers_may_read_differently(headers):
    assert ask("POST", "/api/notes", *headers) == "framing"


def test_the_host_is_the_target_of_the_job():
    assert ask(hosts=("LOCALHOST:3000",)) is None
    for changes in ({"hosts": ()}, {"hosts": ("localhost",)}, {"hosts": ("localhost:3000", "localhost:3000")}, {"hosts": ("evil.test:3000",)},
                    {"host": "evil.test"}, {"host": "127.0.0.1"}, {"port": 3001}, {"scheme": "https"}):
        assert ask(**changes) == "host", changes


def test_port_80_may_be_left_out_and_ipv6_has_brackets():
    gate = JobGate(scope(targets=(Target(T, "localhost", 80, "127.0.0.1"), Target(OTHER, "::1", 80, "::1"))), lambda: NOW)
    assert ask(gate=gate, port=80, hosts=("localhost",)) is None and ask(gate=gate, port=80, hosts=("localhost:80",)) is None
    assert ask(gate=gate, host="[::1]", port=80, hosts=("[::1]",)) is None
    assert ask(gate=gate, host="::1", port=80, hosts=("::1",)) == "host"


def test_each_target_has_its_own_entries():
    gate = JobGate(scope(targets=(Target(T, "localhost", 3000, "127.0.0.1"), Target(OTHER, "localhost", 4000, "127.0.0.1"))), lambda: NOW)
    assert ask(gate=gate, port=4000, hosts=("localhost:4000",)) is None
    assert ask("GET", "/api/search", gate=gate, port=4000, hosts=("localhost:4000",)) == "allowlist"


# ================================================================ path
@pytest.mark.parametrize("path", ["/admin/billing/x", "/Admin/billing/x", "/admin;jsessionid=1/billing/x", "/admin/%62illing/x", "/admin%5Cbilling/x",
                                  "//admin//billing/x", "/api/../admin/billing/x"])
def test_an_excluded_path_in_any_spelling(path):
    """docs/08 N-32. The allow-list names two of them, so the exclusion itself refuses."""
    assert ask("GET", path) == "excluded"


@pytest.mark.parametrize("path", ["/admin/%2562illing/x", "/api/orders/%6Frd-1", "/api/./orders/1", "/api//orders/1", "/api/orders/1/", "/api/orders/",
                                  "/API/orders/1", "/api/orders/1;a=b", "/api/orders/1\\x", "/api/other", "/api/orders/1/2", "*", ""])
def test_a_path_the_allow_list_does_not_hold(path):
    assert ask("GET", path) == "allowlist"


def test_the_method_is_part_of_the_entry():
    assert ask("PUT", "/api/orders/ord-1") == "allowlist" and ask("get") == "allowlist"


@pytest.mark.parametrize("target, headers", [("/api/orders/1#x", []), ("/api/orders/é", []), ("/api/orders/1", [("X-Original-URL", "/admin")]),
                                             ("/api/orders/1", [("x-rewrite-url", "/admin")])])
def test_a_path_that_may_be_read_from_elsewhere(target, headers):
    assert ask("GET", target, *headers) == "path"


def test_a_write_names_the_seed_and_an_unproven_get_is_a_write():
    assert ask("PATCH", "/api/orders/ord-1", JSON, body={"note": "x"}) is None
    assert ask("PATCH", "/api/orders/ord-2", JSON, body={"note": "x"}) == "allowlist"
    assert ask("GET", "/unproven/1") == "allowlist"
    proven = JobGate(scope(proven_reads=(("GET", "/unproven/{}"),)), lambda: NOW)
    assert safety.path_shape("/unproven/{id}") == "/unproven/{}" and ask("GET", "/unproven/1", gate=proven) is None


@pytest.mark.parametrize("path", ["/api/notes/{created:made}", "/api/notes/1", "/api/orders/None", "/api/orders/{seed:unmade}"])
def test_an_object_that_is_not_known_yet(path):
    assert ask("DELETE", path) == "allowlist"


# ================================================================ body and query
def test_the_objects_in_a_body_are_bound():
    assert ask("PATCH", "/api/orders/ord-1", JSON, body={"id": "ord-1"}) is None
    for body in ({"id": "ord-2"}, {"a": {"order_id": "ord-2"}}, {"ids": ["ord-1"]}, {"id": ["ord-1"]}, ["ord-1"]):
        assert ask("PATCH", "/api/orders/ord-1", JSON, body=body) == "binding", body
    assert ask("PATCH", "/api/orders/ord-1", FORM, body=b"id=ord-1") is None
    for body in (b"id=ord-2", b"id=ord-1&id=ord-2", b"id=ord-2&id=ord-1", b"id=ord-1&id=ord-1&id=ord-2", b"order[id]=ord-2"):
        assert ask("PATCH", "/api/orders/ord-1", FORM, body=body) == "binding", body


def test_a_write_to_a_collection_names_its_object():
    assert ask("PATCH", "/rest/orders?id=eq.ord-1", JSON, body={"n": 1}) is None
    for query in ("", "?id=eq.ord-2", "?id=neq.ord-1", "?or=(id.eq.1)", "?id=eq.ord-1&id=eq.ord-2", "?x[id]=ord-1&id=eq.ord-1"):
        assert ask("PATCH", "/rest/orders" + query, JSON, body={"n": 1}) == "binding", query
    assert ask("PATCH", "/rest/orders", JSON, body={"id": "ord-1"}) == "binding"         # new content, not a filter
    assert ask("POST", "/rpc/close", JSON, body={"id": "ord-1"}) is None                 # the method reaches the reference rule
    assert ask("POST", "/rpc/close", JSON, body={}) == "binding"


def test_brackets_in_a_query():
    assert ask("PATCH", "/api/orders/ord-1?order[id]=ord-2", JSON, body={}) == "binding"
    assert ask("POST", "/api/notes?order[id]=ord-2", JSON, body={}) == "binding"


@pytest.mark.parametrize("name", ["user%20id", "user+id", "id%20", "%20id", "id%09", "id%00", "id%C2%A0", "%0Aid"])
def test_a_parameter_name_that_a_framework_may_rewrite(name):
    assert ask("POST", "/api/notes", FORM, body=f"{name}=ord-2".encode()) == "binding"
    assert ask("PATCH", f"/api/orders/ord-1?{name}=ord-2", JSON, body={}) == "binding"
    bound = JobGate(scope(allowlist=(entry("GET", "/api/search", object_refs=["{seed:mine}"]),)), lambda: NOW)
    assert ask("GET", f"/api/search?{name}=ord-2", gate=bound) == "binding"
    assert ask("GET", f"/api/search?{name}=ord-2") is None                              # a read that declares no object


def test_a_creation_needs_no_object_but_may_not_name_another():
    assert ask("POST", "/api/notes", JSON, body={"text": "x"}) is None
    assert ask("POST", "/api/notes", JSON, body={"owner_id": "ord-2"}) == "binding"


def test_a_read_is_bound_only_where_it_declares_its_objects():
    assert ask("GET", "/api/search?order_id=ord-2&f[x]=1") is None                       # the entry without object_refs
    bound = JobGate(scope(allowlist=(entry("GET", "/api/search", object_refs=["{seed:mine}"]),)), lambda: NOW)
    assert ask("GET", "/api/search?order_id=ord-1", gate=bound) is None
    assert ask("GET", "/api/search?order_id=ord-2", gate=bound) == "binding"
    assert ask("GET", "/api/search?f[id]=ord-2", gate=bound) == "binding"


@pytest.mark.parametrize("headers, body", [
    ([JSON], b'{"id": "ord-2", "id": "ord-1"}'), ([JSON], b"{"), ([JSON], b"\xff"), ([JSON], b'{"a": NaN}'), ([], b"{}"), ([JSON, JSON], b"{}"),
    ([JSON, ("Content-Encoding", "gzip")], b"{}"), ([("Content-Type", "application/json; charset=utf-7")], b"{}"),
    ([("Content-Type", "multipart/form-data; boundary=x")], b"--x--"), ([("Content-Type", "text/plain")], b"{}"),
    ([FORM], b"a=1;id=ord-2"), ([FORM], b"a=%ff")])
def test_a_body_that_cannot_be_read_for_certain(headers, body):
    assert ask("POST", "/api/notes", *headers, body=body) == "unreadable"


def test_known_body_types():
    for kind in ("application/json; charset=UTF-8", "application/vnd.api+json"):
        assert ask("POST", "/api/notes", ("Content-Type", kind), body=b"{}") is None
    assert ask("POST", "/api/notes") is None


def test_a_query_that_cannot_be_read_for_certain():
    assert ask("GET", "/api/search?a=1;b=2") == "unreadable" and ask("GET", "/api/search?a=%ff") == "unreadable"


def test_a_read_carries_no_body_unless_it_is_a_post():
    assert ask("GET", "/api/search", JSON, body={"a": 1}) == "body_on_read"
    assert ask("POST", "/rpc/find", JSON, body={"order_id": "ord-2"}) is None


def test_the_method_cannot_be_changed_on_the_way():
    assert ask("GET", "/api/search?_method=DELETE") == "method_override"
    assert ask("POST", "/api/notes", FORM, body=b"_METHOD=DELETE") == "method_override"
    for name in ("+_method", ".method", "%5Bmethod", "_method+"):                        # as PHP reads it
        assert ask("GET", f"/api/search?{name}=DELETE") == "method_override", name
    assert ask("POST", "/api/notes", JSON, body={"_method": "DELETE"}) == "method_override"


def test_a_server_action_is_the_declared_one():
    name, text = ("Next-Action", "action-0001"), ("Content-Type", "text/plain;charset=UTF-8")
    assert ask("POST", "/act", name, text, body=["ord-1", True]) is None
    for headers, body in (([name, text], ["ord-2", True]), ([name, text], ["ord-1", 1]), ([text], ["ord-1", True]),
                          ([("Next-Action", "action-0002"), text], ["ord-1", True]), ([name, name, text], ["ord-1", True])):
        assert ask("POST", "/act", *headers, body=body) == "server_action", (headers, body)
    assert ask("POST", "/act?id=ord-2", name, text, body=["ord-1", True]) == "binding"
    assert ask("POST", "/api/notes", name, JSON, body={}) == "server_action"             # an action nobody declared


def test_two_actions_on_one_path_are_both_reachable():
    second = {"action_id": "action-0002", "args": []}
    gate = JobGate(scope(allowlist=(ALLOWLIST[8], entry("POST", "/act", object_refs=["{seed:mine}"], server_action=second))), lambda: NOW)
    assert ask("POST", "/act", ("Next-Action", "action-0002"), JSON, body=[], gate=gate) is None


@pytest.mark.parametrize("path", ["/gql", "/declared"])
def test_graphql_is_declared_by_the_roe_and_by_the_entry(path):
    """/gql: an entry says mutation, on a path the ROE does not declare. /declared: the ROE declares it, and no entry says what
    may be asked there. What a declared request may ask: tests/test_issue_315_graphql.py."""
    assert ask("POST", path, JSON, body={"query": "mutation { x }", "id": "ord-1"}) == "graphql"


def test_the_number_of_requests_is_limited_and_a_refused_one_does_not_count():
    gate = JobGate(scope(max_requests=2), lambda: NOW)
    assert [ask(gate=gate), ask("GET", "/api/search?_method=x", gate=gate), ask(gate=gate), ask(gate=gate)] == [
        None, "method_override", None, "max_requests"]


# ================================================================ answers and the log
@pytest.mark.parametrize("to, inside", [
    ("/a?b=c", True), ("http://localhost:3000/a", True), ("HTTP://LOCALHOST:3000/a", True), ("https://localhost:3000/a", False),
    ("http://localhost/a", False), ("//evil.test/", False), ("/\\evil.test", False), ("\\\\evil.test", False), ("///evil.test", False),
    ("http:///evil.test", False), ("http://localhost:3000@evil.test/", False), ("http://169.254.169.254/", False), ("http://10.0.0.1/", False),
    ("a", False), ("", False), ("/a b", False), ("/a\tb", False), ("http://localhost:x/", False)])
def test_where_a_redirect_may_lead(to, inside):
    assert stays_inside(to, "localhost", 3000) is inside
    gate, target = JobGate(scope(), lambda: NOW), Target(T, "localhost", 3000, "127.0.0.1")
    if inside:
        gate.check_answer(target, 302, [to])
        with pytest.raises(Refused, match="redirect"):
            gate.check_answer(target, 302, [to, to])
    else:
        with pytest.raises(Refused, match="redirect"):
            gate.check_answer(target, 302, [to])
    gate.check_answer(target, 200, [to])
    for status in (100, 101, 103, 199):
        with pytest.raises(Refused, match="protocol"):
            gate.check_answer(target, status, [])


def test_a_place_with_userinfo():
    assert not stays_inside("http://u@localhost:3000/", "localhost", 3000)


def test_the_log_shows_no_value_of_a_path():
    shown = JobGate(scope()).shown_path("/api/orders/alice@example.com?token=x")
    assert shown == "/api/orders/~" + hashlib.sha256(b"alice@example.com").hexdigest()[:12]


def test_a_log_that_failed_once_stays_shut(tmp_path, monkeypatch):
    path = tmp_path / "log"
    path.touch()
    log = RequestLog(path)
    log.write({"event": "sent"})
    real = __import__("os").write
    monkeypatch.setattr("vibecheck.scope_proxy.job_rules.os.write", lambda fd, data: real(fd, data[:5]))
    with pytest.raises(OSError, match="cut"):
        log.write({"event": "sent"})
    monkeypatch.undo()
    with pytest.raises(OSError, match="broken"):
        log.write({"event": "sent"})
    with pytest.raises(OSError):
        RequestLog(tmp_path / "missing")


# ================================================================ parity with the reference
def test_the_decisions_are_those_of_the_reference():
    """docs/08 section 11.7: the reference in tools/vchlib decides. The same writes go through both."""
    resolve = {"{seed:mine}": "ord-1", "{seed:theirs}": "ord-2"}
    seen = set()
    for path in ("/api/orders/ord-1", "/api/orders/ord-2", "/rest/orders", "/api/%6Frders/ord-1"):
        for query in ("", "id=eq.ord-1", "id=eq.ord-2", "id=in.(1)", "or=(a)", "ids=1"):
            for body in ({}, {"id": "ord-1"}, {"id": "ord-2"}, {"where": {"id": {"eq": 1}}}, {"ids": []}, ["ord-1"]):
                match = reference.allowlist_match(T, "PATCH", path, ALLOWLIST, resolve, {T: {"/declared"}}, MANIFEST, set())
                key, _, value = query.partition("=")
                want = match is not None and reference.request_binding_problem(
                    {key: value} if query else {}, body, {"ord-1"}, not any(s.startswith("{") for s in match["path"].split("/")), "PATCH") is None
                got = ask("PATCH", path + ("?" + query if query else ""), JSON, body=body) is None
                assert got == want, (path, query, body)
                seen.add(want)
    assert seen == {True, False}


# ================================================================ opening a job
def roe(port=3000, **changes):
    target = {"id": T, "kind": "http", "base_url": f"http://localhost:{port}", "environment": "staging", **changes}
    return {"targets": [target], "exclusions": {"paths": ["/admin/billing/*"], "hosts": []}}


TESTCASE = {"request_allowlist": [entry("GET", "/api/orders/{id}")], "rate_limit": {"max_requests": 5}}


@pytest.fixture
def listening():
    with socket.create_server(("127.0.0.1", 0)) as s:
        yield s.getsockname()[1]


def made(port, *, bounds=None, resolver=lambda host, port: ["127.0.0.1"], testcase=TESTCASE):
    return scope_of("run-1", "job-1", testcase, bounds or roe(port), MANIFEST, {("GET", "/x")}, "2026-12-24T12:00:00+00:00", "sha", PERMIT, resolver)


def test_the_scope_comes_from_the_signed_documents(listening):
    got = made(listening)
    assert got.targets == (Target(T, "localhost", listening, "127.0.0.1"),) and got.max_requests == 5
    assert got.resolve == {"{seed:mine}": "ord-1", "{seed:theirs}": "ord-2"} and got.excluded_paths == ("/admin/billing/*",)
    assert JobScope.from_dict(json.loads(json.dumps(got.to_dict()))) == got


@pytest.mark.parametrize("changes", [
    {"base_url": "https://localhost:{p}"}, {"base_url": "http://app.example.com:{p}"}, {"base_url": "http://localhost:{p}/v1"},
    {"base_url": "http://u@localhost:{p}"}, {"kind": "database"}, {"kind": "mail"}, {"id": "tgt-else"}])
def test_a_target_that_is_not_a_plain_local_one(listening, changes):
    with pytest.raises(ScopeViolation):
        made(listening, bounds=roe(listening, **{k: v.replace("{p}", str(listening)) for k, v in changes.items()}))


@pytest.mark.parametrize("environment", ["staging", "tester_controlled"])
def test_a_local_target_of_every_environment_the_schema_has(listening, environment):
    """#312: the proxy wanted "local", which no ROE that passes G0b can say. The host is what makes a target local."""
    try:
        got = made(listening, bounds=roe(listening, environment=environment)).targets
    except ScopeViolation as refusal:
        got = refusal
    assert got == (Target(T, "localhost", listening, "127.0.0.1"),)


def test_an_excluded_host_is_not_opened(listening):
    bounds = roe(listening)
    bounds["exclusions"]["hosts"] = ["localhost"]
    with pytest.raises(ScopeViolation, match="exclusions"):
        made(listening, bounds=bounds)


def test_the_name_is_resolved_once_and_every_address_must_be_allowed(listening):
    asked = []

    def resolver(host, port):
        asked.append(host)
        return ["::1", "127.0.0.1"]
    assert made(listening, resolver=resolver).targets[0].ip == "127.0.0.1" and asked == ["localhost"]     # the one that answers
    for bad in ("10.0.0.1", "169.254.169.254", "93.184.216.34"):
        with pytest.raises(ScopeViolation):
            made(listening, resolver=lambda host, port, bad=bad: ["127.0.0.1", bad])


def test_loopback_is_only_for_a_local_target():
    assert pin("app.example.com", 443, local=False, resolver=lambda h, p: ["93.184.216.34"]) == ["93.184.216.34"]
    for bad in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "64:ff9b::a9fe:a9fe"):
        with pytest.raises(ScopeViolation):
            pin("app.example.com", 443, local=False, resolver=lambda h, p, bad=bad: ["93.184.216.34", bad])
    with pytest.raises(ScopeViolation, match="edge_ip_ranges"):
        pin("app.example.com", 443, local=False, edge_ip_ranges=["104.16.0.0/13"], resolver=lambda h, p: ["93.184.216.34"])


def test_a_name_without_an_address_and_a_target_that_is_down():
    def fails(host, port):
        raise socket.gaierror("no such name")
    for resolver in (fails, lambda host, port: []):
        with pytest.raises(SandboxInfraError):
            pin("localhost", 1, local=True, resolver=resolver)
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    with pytest.raises(SandboxInfraError, match="nothing answers"):
        made(port)


def test_without_its_own_python_no_job_is_opened(tmp_path, monkeypatch, listening):
    monkeypatch.delenv("VIBECHECK_SCOPE_PROXY_PYTHON", raising=False)
    with pytest.raises(Exception) as error:
        JobProxies(tmp_path / "log").open_job("run-1", "job-1", TESTCASE, roe(listening), expires_at="2099-01-01T00:00:00+00:00", permit=PERMIT)
    assert isinstance(error.value, ConfigInvalid) and "VIBECHECK_SCOPE_PROXY_PYTHON" in str(error.value)
    assert not (tmp_path / "log").exists()


def test_an_id_that_leaves_the_log_directory(tmp_path, listening):
    for run_id, job_id in (("../x", "job-1"), ("run-1", "a/b"), ("", "job-1"), ("run-1", "..")):
        with pytest.raises(Exception) as error:
            JobProxies(tmp_path, python="python").open_job(run_id, job_id, TESTCASE, roe(listening), expires_at="2099-01-01T00:00:00+00:00", permit=PERMIT)
        assert "cannot name a file" in str(error.value)


def test_the_token_is_not_printed():
    endpoint = Endpoint("http://127.0.0.1:1", "job-1", "secret")
    assert "secret" not in repr(endpoint) and endpoint.authorization == basic("job-1:secret")


# ================================================================ the B1 proxy and redirects (N-17)
class _Redirects(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.server.seen.append(self.path)
        self.send_response(302 if self.path in self.server.to else 200)
        for to in self.server.to.get(self.path, []):
            self.send_header("Location", to)
        self.send_header("Content-Length", "0")
        self.end_headers()


@pytest.fixture
def servers():
    out = []
    for _ in range(2):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _Redirects)
        server.seen, server.to = [], {}
        threading.Thread(target=server.serve_forever, daemon=True).start()
        out.append(server)
    yield out
    for server in out:
        server.shutdown()
        server.server_close()


class _Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


def test_the_b1_proxy_follows_no_redirect(servers, monkeypatch):
    for name in ("no_proxy", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
    target, outside = servers
    base = f"http://127.0.0.1:{target.server_address[1]}"
    away = f"http://127.0.0.1:{outside.server_address[1]}/x"
    target.to = {"/in": ["/b"], "/full": [f"{base}/b"], "/out": [away], "/two": ["/b", away]}
    engine = ScopeProxy(B1CrawlRule(target_id=T, base_url=base))
    got = {}
    with ScopeProxyHttpServer(engine) as server:
        opener = urllib.request.build_opener(_Stay, urllib.request.ProxyHandler({"http": server.proxy_url}))
        for path in target.to:
            with pytest.raises(urllib.error.HTTPError) as error:
                opener.open(base + path, timeout=5)
            got[path] = error.value.code, error.value.headers.get("Location")
            error.value.close()
    assert got == {"/in": (302, "/b"), "/full": (302, f"{base}/b"), "/out": (403, None), "/two": (403, None)}
    assert target.seen == ["/in", "/full", "/out", "/two"] and outside.seen == []
    assert [e["reason"] for e in engine.events] == ["redirect out of the scope"] * 2 and engine.stats.out_of_scope_blocked == 2


def test_the_b1_proxy_ignores_a_proxy_of_the_environment(servers):
    """HTTP_PROXY is read when the module is loaded, so this needs a process of its own."""
    target, elsewhere = servers
    base = f"http://127.0.0.1:{target.server_address[1]}"
    program = ("import sys, urllib.request as u; from vibecheck.scope_proxy import B1CrawlRule, ScopeProxy, ScopeProxyHttpServer\n"
               "with ScopeProxyHttpServer(ScopeProxy(B1CrawlRule(target_id='T', base_url=sys.argv[1]))) as s:\n"
               "    print(u.build_opener(u.ProxyHandler({'http': s.proxy_url})).open(sys.argv[1] + '/x', timeout=5).status)")
    environment = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
    environment |= {"http_proxy": f"http://127.0.0.1:{elsewhere.server_address[1]}", "PYTHONPATH": str(pathlib.Path(__file__).resolve().parents[1] / "src")}
    done = subprocess.run([sys.executable, "-c", program, base], env=environment, capture_output=True, text=True, timeout=60)
    assert done.stdout.strip() == "200", done.stderr
    assert target.seen == ["/x"] and elsewhere.seen == []
