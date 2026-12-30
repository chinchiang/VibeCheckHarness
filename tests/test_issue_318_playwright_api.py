# SPDX-License-Identifier: Apache-2.0
"""#318, part 2: a `playwright:api` job is the program of an http:request job, sent by Playwright in a tool container.

Before: no executor ran playwright:api. Now the executor does, and what it decides (the rate, the stop conditions, the
verdict) is what it decides of an http:request job: the tests of those jobs are run here once more, as playwright:api.

The tests that start a container need what tests/test_issue_318_tool_container.py needs (CI job tool-container)."""
import base64
import copy
import dataclasses
import functools
import importlib
import inspect
import json
import pathlib
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta

import pytest
import test_issue_314_http_executor as http_tests
import yaml
from test_issue_310_job_proxy import PYTHON
from test_issue_314_http_executor import FORBIDDEN, Job, cross_tenant, vulnerable
from test_issue_314_http_executor import site  # noqa: F401 -- a fixture
from test_issue_314_http_program import ROE, SEEDS, b3, case, inside, params
from test_issue_318_tool_container import container_test

from vibecheck.errors import SandboxInfraError
from vibecheck.executor import http_executor, playwright_api
from vibecheck.executor import http_program as programs
from vibecheck.executor.http_executor import HttpExecutor
from vibecheck.executor.playwright_api import PlaywrightClient
from vibecheck.keys.canonical import content_hash
from vibecheck.nodes import validate_b3_artifact
from vibecheck.runs.artifacts import PinnedSeedManifest
from vibecheck.sandbox import tool_container as tools
from vibecheck.sandbox.tool_container import ToolContainers, ToolEnded, ToolSession, ToolStarted
from vibecheck.scope_proxy import job_proxy
from vibecheck.scope_proxy.client import Answer, JobClient, NotSent

ROOT = pathlib.Path(__file__).resolve().parents[1]
MODULES = ("test_issue_314_http_executor", "test_issue_315_created_ids", "test_issue_313_sessions", "test_issue_315_graphql")
# what is not the same, and where it is tested here instead
NOT_THE_SAME = {
    "test_a_connection_that_is_not_ours_does_not_count": "the entry of a tool job has no port on this host (test_issue_318_tool_container)",
    "test_a_proxy_that_dies": "it ends the process that was started last, which is the container here: test_a_proxy_that_dies_under_a_tool",
    "test_no_proxy_is_left": "it counts the processes of an http:request job: test_nothing_is_left_of_a_job_that_did_not_finish",
}


def by_tool(tc):
    tc["tool_binding"] = {**copy.deepcopy(tc["tool_binding"]), "adapter": "playwright:api"}
    return tc


class ToolJob(Job):
    """The job of the tests of http:request, as playwright:api."""

    def __init__(self, *args, **options):
        super().__init__(*args, **options)
        by_tool(self.tc)


# ================================================================ the program: one for both adapters
def test_the_program_of_a_tool_job_is_the_one_of_an_http_job():
    assert programs.ADAPTERS == ("http:request", "playwright:api") and playwright_api.ADAPTER == programs.TOOL_ADAPTER == "playwright:api"
    assert programs.problems(by_tool(case()), ROE, SEEDS, http_tests.READS) == []
    said = "; ".join(programs.problems(case(inside("tool_binding", adapter="zap:baseline")), ROE, SEEDS, http_tests.READS))
    assert "no executor runs zap:baseline: only http:request and playwright:api" in said
    assert "playwright:api is a GENERATED_SCRIPT, not BUILTIN_CHECK" in "; ".join(programs.problems(
        by_tool(case(inside("tool_binding", kind="BUILTIN_CHECK"))), ROE, SEEDS, http_tests.READS))


@pytest.mark.parametrize("change, says", [
    (params("test.request", "nothing"), "nothing"), (params("requests.2.path", "/api/users/inv-b"), "would refuse it (allowlist)"),
    (params("script", "rm -rf"), "script: Extra inputs"), (inside("tool_binding", params={}), "requests: Field required"),
], ids=["no_such_request", "not_allowed", "a_script", "empty"])
def test_what_a_tool_job_may_not_be_is_what_an_http_job_may_not_be(change, says):
    for adapter in (case, lambda change: by_tool(case(change))):
        assert says in "; ".join(programs.problems(adapter(change), ROE, SEEDS, http_tests.READS))


def test_the_artifact_of_a_tool_job_is_its_requests():
    """What G4 approved is what runs: the hash is the one of params, for this adapter too."""
    changed = by_tool(case(params("requests.2.path", "/api/invoices/inv-a"), rehash=False))
    assert "artifact_sha256 is not the hash of tool_binding.params" in "; ".join(programs.problems(changed, ROE, SEEDS, http_tests.READS))


def test_which_testcase_is_a_program():
    assert programs.declared(case()) and programs.declared(by_tool(case()))
    # playwright:api has this one form (#346): what has no requests, a script of old, is judged as a program too, and refused
    script = by_tool(case(inside("tool_binding", params={"spec": "tests/idor.spec.ts"})))
    assert programs.declared(script) and programs.declared({"tool_binding": {"adapter": "playwright:api", "params": None}})
    assert programs.declared(by_tool(case(inside("tool_binding", params={"requests": 5}))))
    assert not programs.declared({}) and not programs.declared({"tool_binding": {"adapter": "zap:baseline", "params": {"requests": []}}})


def test_b3_reads_the_program_of_a_tool_job():
    roe = copy.deepcopy(ROE)
    assert b3(by_tool(case()), roe).violations == ()
    seen = b3(by_tool(case(params("requests.2.path", "/api/users/inv-b"))), roe)
    assert not seen.ok and "would refuse it (allowlist)" in "; ".join(seen.violations)
    # a script, the form playwright:api had before, does not pass B3 (#346): it went on to G4 and no executor ran it
    script = by_tool(case(inside("tool_binding", params={"spec": "tests/idor.spec.ts"})))
    seen = b3(script, roe)
    assert not seen.ok and "requests: Field required" in "; ".join(seen.violations)
    assert "requests: Field required" in "; ".join(programs.problems(script, ROE, SEEDS, http_tests.READS))


@pytest.mark.parametrize("name, level", [("idor", "S0"), ("bola-list", "S0")])
def test_the_main_examples_are_programs_that_pass_b3(name, level):
    """#346: TC-012-01 and TC-033-01 were scripts (params without requests): they passed B3 and no executor ran them."""
    docs = ROOT / "docs"
    roe, seeds, registry = (yaml.safe_load((docs / "examples" / f).read_text(encoding="utf-8")) for f in ("roe.yaml", "seed-manifest.yaml", "tools.yaml"))
    tc, inventory = (json.loads((docs / "schemas" / "examples" / f).read_text(encoding="utf-8")) for f in (f"testcase.{name}.example.json", "inventory.example.json"))
    b3_says = functools.partial(validate_b3_artifact, roe=roe, tools=registry, manifest=PinnedSeedManifest.unverified_for_test(seeds), inventory=inventory)
    assert tc["tool_binding"]["adapter"] == "playwright:api" and programs.declared(tc) and programs.state_query(tc) is None
    seen = b3_says(testcase=tc)                                   # the inventory: the list of invoices is a read that was shown
    assert seen.ok and seen.violations == () and seen.safety_class == level
    del tc["tool_binding"]["params"]["requests"]                  # what it was before: refused now
    refused = b3_says(testcase=tc)
    assert not refused.ok and "requests: Field required" in "; ".join(refused.violations)


def test_no_example_is_a_script():
    found = [p for d in ("docs/schemas/examples", "examples/invoices-app") for p in sorted((ROOT / d).glob("testcase*.json"))]
    tools_jobs = [p.name for p in found if json.loads(p.read_text(encoding="utf-8"))["tool_binding"]["adapter"] == "playwright:api"]
    assert {"testcase.idor.example.json", "testcase.bola-list.example.json"} <= set(tools_jobs)
    for p in found:
        tc = json.loads(p.read_text(encoding="utf-8"))
        assert not programs.declared(tc) or tc["tool_binding"]["params"]["requests"], p.name


@pytest.mark.parametrize("change, rehash, says", [
    (None, True, None), (params("test.request", "own_invoice"), False, "content hash"), (inside("tool_binding", kind="BUILTIN_CHECK"), True, "GENERATED_SCRIPT"),
    (params("requests.0.path", "/api/users/1"), True, "['own_invoice']"), (inside("tool_binding", params={"requests": 5}), True, "no requests"),
    (inside("tool_binding", params={"spec": "x"}), True, "no requests"),
], ids=["as_it_is", "another_hash", "another_kind", "not_allowed", "no_requests", "a_script"])
def test_the_reference_validator_reads_the_program_of_a_tool_job(change, rehash, says):
    sys.path.insert(0, str(ROOT / "tools"))
    rules, report = (importlib.import_module(f"vchlib.{n}") for n in ("checks_testcases", "report"))
    R = report.Report()
    rules.tool_binding_rules(R, by_tool(case(change, rehash=rehash)), "tc")
    found = [str(e) for e in R.errors]
    assert found == [] if says is None else len(found) == 1 and "E-TC-TOOL" in found[0] and says in found[0] and "playwright:api" in found[0], found


# ================================================================ the client: what the tool says of a request
class FakeTool:
    """A session that answers with these lines."""

    def __init__(self, *answers):
        self.answers, self.asked, self.closed = list(answers), [], 0

    def ask(self, line, seconds):
        self.asked.append((json.loads(line), seconds))
        said = self.answers.pop(0)
        if isinstance(said, Exception):
            raise said
        return said if isinstance(said, bytes) else json.dumps(said).encode()

    def close(self):
        self.closed += 1


def client_of(tmp_path, *answers):
    log = tmp_path / "log.jsonl"
    log.write_text("")
    times = []
    return PlaywrightClient(FakeTool(*answers), log, lambda: times.append(1)), times


def fetch(client, **given):
    asked = {"seconds": 10.0, "limit": 100, "headers": (("X-Tenant", "tenant-a"),), "body": None, **given}
    return client._fetch("GET", "http://localhost:3000/api/x", **asked)


def answer(**fields):
    return {"status": 200, "headers": [["content-type", "application/json"]], "body": base64.b64encode(b'{"a": 1}').decode(), "ms": 12.5, **fields}


def test_a_request_is_one_line_and_its_answer_is_the_targets(tmp_path):
    client, times = client_of(tmp_path, answer(), answer(status=302, headers=[["Location", "http://evil.example/"]], body=""))
    assert fetch(client) == Answer(200, (("content-type", "application/json"),), b'{"a": 1}', 0.0125)
    asked, seconds = client._tool.asked[0]
    assert asked == {"method": "GET", "url": "http://localhost:3000/api/x", "headers": {"X-Tenant": "tenant-a"}, "ms": 10000, "limit": 100, "body": None}
    assert seconds == 10.0 + playwright_api.SLACK_SECONDS and times == [1]
    moved = fetch(client, body=b"\x00\xff\n", seconds=2.5)
    assert (moved.status, moved.header("location"), moved.body) == (302, "http://evil.example/", b"")
    assert client._tool.asked[1][0]["body"] == "AP8K" and client._tool.asked[1][0]["ms"] == 2500 and times == [1, 1]


def test_a_request_line_is_a_line_whatever_is_asked(tmp_path, monkeypatch):
    sent = []
    client, _ = client_of(tmp_path, answer())
    monkeypatch.setattr(client._tool, "ask", lambda line, seconds: sent.append(line) or json.dumps(answer()).encode())
    client._fetch("POST", "http://localhost:3000/a\nb", seconds=1, limit=100, headers=(("X-A", "é\r\n"),), body=b"\n")
    assert b"\n" not in sent[0] and b"\r" not in sent[0] and sent[0].isascii()


@pytest.mark.parametrize("said, raised, text", [
    ({"error": "timeout", "ms": 10000}, TimeoutError, "no answer within 10 seconds"), ({"error": "failed", "ms": 3}, OSError, "no answer that can be read"),
    ({"error": "whatever the tool says", "ms": 3}, OSError, "no answer that can be read"),
], ids=["timeout", "failed", "other"])
def test_a_request_without_an_answer_is_the_targets_doing(tmp_path, said, raised, text):
    client, times = client_of(tmp_path, said)
    with pytest.raises(OSError) as error:
        fetch(client)
    assert type(error.value) is raised and str(error.value) == text and client._tool.closed == 0 and times == [1]


@pytest.mark.parametrize("said", [
    b"not json", b"[]", b"null", answer(status="200"), answer(status=99), answer(status=600), answer(status=True), answer(body="*"), answer(body=None),
    answer(headers=[["a"]]), answer(headers=5), answer(ms="soon"), answer(ms=-1), answer(body=base64.b64encode(b"x" * 102).decode()),
    {"status": 200, "headers": [], "ms": 1}, {"status": 200, "headers": [], "body": ""}, {"error": "timeout"},
], ids=["text", "a_list", "null", "status_text", "status_99", "status_600", "status_true", "body_text", "no_body_value", "a_header_of_one", "headers_number",
        "ms_text", "ms_negative", "too_long", "no_body", "no_ms", "error_without_ms"])
def test_a_tool_that_says_what_cannot_be_read_ends_the_job(tmp_path, said):
    client, times = client_of(tmp_path, said)
    with pytest.raises(ToolEnded, match="said what cannot be read"):
        fetch(client)
    assert client._tool.closed == 1 and times == [1]


def test_an_answer_may_be_one_byte_longer_than_the_limit(tmp_path):
    """So that the client sees that it is too long (JobClient.send)."""
    client, _ = client_of(tmp_path, answer(body=base64.b64encode(b"x" * 101).decode()))
    got = said(fetch, client)
    assert isinstance(got, Answer) and len(got.body) == 101


def test_a_tool_that_ended_is_no_answer_of_the_target(tmp_path):
    client, times = client_of(tmp_path, ToolEnded("the tool container gave no answer"))
    with pytest.raises(SandboxInfraError, match="gave no answer") as error:
        client.send("GET", "http://localhost:3000/api/x", seconds=1, limit=10)
    assert not isinstance(error.value, OSError) and times == [1]         # the rate counts from then all the same


def test_the_driver_follows_nothing_and_keeps_nothing():
    for wanted in ("maxRedirects: 0", "maxRetries: 0", "failOnStatusCode: false", "'accept-encoding': 'identity'", "r.limit + 1", "timeout: r.ms"):
        assert wanted in playwright_api.DRIVER, wanted
    assert "storageState" not in playwright_api.DRIVER
    assert "console." not in playwright_api.DRIVER and "process.stderr" not in playwright_api.DRIVER      # it says answers, and nothing else


# ================================================================ what is sent is what was approved
proxy_test = pytest.mark.skipif(not PYTHON, reason="the Python that has mitmproxy is not named")


def in_place(job_or_case, place):
    """The testcase with `place` where its paths have `invoices`."""
    tc = getattr(job_or_case, "tc", job_or_case)
    tc["request_allowlist"][0]["path"] = f"/api/{place}/{{id}}"
    for r in tc["tool_binding"]["params"]["requests"]:
        r["path"] = r["path"].replace("/api/invoices/", f"/api/{place}/")
    tc["artifact_sha256"] = content_hash(tc["tool_binding"]["params"])
    return tc, {("GET", f"/api/{place}/{{}}")}


@pytest.mark.parametrize("path, rewritten", [
    ("/api/invoices/inv-b", False), ("/", False), ("/a'b/(c)*d;e=f,g:h@i!j$k&l+m~n_o-p.q|r^s[t]", False), ("/a/..b/.c/d../e.", False),
    ("/a%20b/%2F/%zz?q=a+b&r=%27%22&s=~", False), ('/a"b', True), ("/a<b", True), ("/a>b", True), ("/a`b", True), ("/a{b", True), ("/a}b", True),
    ("/a\\b", True), ("/a/./b", True), ("/a/../b", True), ("/a/..", True), ("/.", True), ("/a/%2e/b", True), ("/a/%2E%2e/b", True), ("/a/.%2E", True),
    ("/a b", True), ("/a\tb", True), ("/a\u00e9", True), ("/a\x7fb", True), ("/a?q='", True), ('/a?q="', True), ("/a?q=<", True), ("/a?q=>", True),
    ("/a?q=b#c", True), ("/a?q=./..&r={}`", False),
])
def test_what_a_url_parser_would_rewrite(path, rewritten):
    assert programs.parser_rewrites(path) is rewritten


@container_test
def test_the_parser_of_the_tool_rewrites_what_is_said_and_nothing_else(tmp_path):
    """Every printable character in a path and in a query, and the segments of dots, as the Node.js of the image parses them."""
    (tmp_path / "in").mkdir()
    marks = [chr(c) for c in range(0x21, 0x7f) if chr(c) not in "?#%"]
    cases = ([f"/a{c}b" for c in marks] + [f"/a?q={c}" for c in marks] + ["/a%41b", "/a?q=%41%2e"]
             + [f"/a/{dots}{tail}" for dots in (".", "..", "%2e", "%2E.", ".%2e", "%2e%2E", "...", ".a", "%2ea") for tail in ("", "/b")])
    script = ("const base = 'http://localhost:3000';\n"
              "console.log(JSON.stringify(JSON.parse(process.argv[2]).map((p) => new URL(base + p).href !== base + p)));\n")
    ran = ToolContainers().run(tools.ToolSpec("job-parser", tools.NODE, ("node", "/opt/vch/parse.js", json.dumps(cases)), tmp_path / "in", {"parse.js": script}))
    assert ran.exit_code == 0, ran.stderr
    said = dict(zip(cases, json.loads(ran.stdout)))
    assert said == {case: programs.parser_rewrites(case) for case in cases} and sum(said.values()) > 20


def test_a_path_the_tool_would_rewrite_is_refused_before_it_is_approved():
    """An http:request job sends it as it is; a playwright:api job would ask for another path, which the proxy refuses."""
    tc, reads = in_place(case(), 'in"voices')
    assert programs.problems(tc, ROE, SEEDS, reads) == []
    said = programs.problems(by_tool(tc), ROE, SEEDS, reads)
    assert len(said) == 3 and all("playwright:api would send another path than '/api/in\"voices/" in line for line in said), said
    assert b3(tc, copy.deepcopy(ROE)).ok is False
    fine, reads = in_place(by_tool(case()), "in'voi|ces")
    assert programs.problems(fine, ROE, SEEDS, reads) == []


@proxy_test
def test_a_read_the_tool_would_rewrite_keeps_the_job_from_running(tmp_path, site, anywhere, monkeypatch):  # noqa: F811
    monkeypatch.setattr(ToolContainers, "problem", lambda self, image: None)
    for name in "abc":
        (tmp_path / name).mkdir()
    assert ToolJob(tmp_path / "a", site, stop={"health_url": site.url + "/health"}).problem() is None
    said = ToolJob(tmp_path / "b", site, stop={"health_url": site.url + "/he<alth"}).problem_text()
    assert "'/he<alth' is read for the build id or the health of the target, and playwright:api would send another path" in said
    assert Job(tmp_path / "c", site, stop={"health_url": site.url + "/he<alth"}).problem() is None


@pytest.mark.parametrize("base", ["http://localhost:80", "http://LOCALHOST:3000", "http://localhost:3000/app", "http://localhost:03000", "http://u@localhost:3000",
                                  "http://localhost:3000?x", "https://localhost:3000"])
def test_a_base_url_the_tool_would_rewrite(anywhere, base):
    said = str(REAL([{"id": "app", "base_url": base}], OK_HERE))
    assert f"app: playwright:api would send another URL than {base!r} says" in said, said


@pytest.mark.parametrize("base", ["http://localhost:3000", "http://127.0.0.1:8080/", "http://localhost", "http://localhost:8", "http://localhost:65535", "http://localhost:800"])
def test_a_base_url_the_tool_leaves_as_it_is(anywhere, base):
    assert REAL([{"id": "app", "base_url": base}], OK_HERE) is None


def test_a_tool_that_would_have_sent_another_url_ends_the_job(tmp_path):
    client, times = client_of(tmp_path, {"error": "rewritten", "ms": 0.1})
    try:
        error = fetch(client)
    except Exception as raised:      # noqa: BLE001 -- looked at below
        error = raised
    assert isinstance(error, ToolEnded) and "sent nothing: its URL parser would have asked for another URL" in str(error), error
    assert client._tool.closed == 1 and times == [1]


@container_test
def test_the_tool_sends_nothing_rather_than_another_url(tmp_path, site, monkeypatch, started):  # noqa: F811
    """Should the check before G4 miss a path: the driver compares what its parser makes of the URL with what it was given."""
    monkeypatch.setattr(programs, "parser_rewrites", lambda path: False)
    job = ToolJob(tmp_path, site)
    _, reads = in_place(job, 'in"voices')
    job.step = dataclasses.replace(job.step, proven_reads=reads)
    error = job.failed()
    assert isinstance(error, ToolEnded) and "would have asked for another URL" in str(error), error
    assert [p for p in job.paths() if "voices" in p and "invoices" not in p] == [] and names_left(started) == []


@proxy_test
def test_a_request_that_gets_to_the_proxy_after_the_window_is_the_end_of_the_window(tmp_path, site, monkeypatch):  # noqa: F811
    """What a tool sends is on its way for a while. The proxy says `expired` then, and the job says what an http:request job
    says when its window ends: here with the executor's own client, and a clock of the executor that is late."""
    late, real = [timedelta(seconds=30)], JobClient.send

    def send(self, *args, **given):
        try:
            return real(self, *args, **given)
        except NotSent:
            late[0] = timedelta(0)
            raise
    monkeypatch.setattr(JobClient, "send", send)
    job = Job(tmp_path, site, deadline=(datetime.now(UTC) + timedelta(seconds=2)).isoformat())
    job.executor = HttpExecutor(PYTHON, now=lambda: datetime.now(UTC) - late[0])
    assert job.problem() is None
    time.sleep(2.1)
    error = job.failed()
    assert isinstance(error, ValueError) and "the testing window ended" in str(error) and site.requests == [], error


# ================================================================ a session: lines of a process
def session_of(tmp_path, code, max_line=1000):
    files = tmp_path / "files"
    files.mkdir()
    process = subprocess.Popen([sys.executable, "-u", "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    killed = []
    session = ToolSession(process, lambda: killed.append(1) or process.kill(), files, max_line, ToolStarted("sha256:" + "0" * 64, {}, {}, ("x",)))
    return session, process, killed, files


# bytes, as the driver writes them: a line of text ends with \r\n on Windows
SAY = "import sys, time\ndef say(text):\n    sys.stdout.buffer.write(text)\n    sys.stdout.buffer.flush()\n"
ECHO = "for line in sys.stdin.buffer:\n    say(b'got ' + line.strip() + b'\\n')\n"


def test_a_session_answers_line_by_line_until_it_is_closed(tmp_path):
    session, process, killed, files = session_of(tmp_path, SAY + "say(b'ready\\n')\n" + ECHO)
    assert session.ask(None, 10) == b"ready" and session.ask(b"one", 10) == b"got one" and session.ask(b"two", 10) == b"got two"
    assert process.poll() is None and files.exists() and killed == []
    session.close()
    session.close()
    assert process.poll() is not None and not files.exists() and killed == [1]
    with pytest.raises(ToolEnded):
        session.ask(b"three", 10)


@pytest.mark.parametrize("code, line", [
    ("time.sleep(60)\n", b"x"), ("say(b'x' * 1001 + b'\\n')\ntime.sleep(60)\n", None), ("raise SystemExit(3)\n", b"x"),
    ("say(b'x' * 500)\ntime.sleep(60)\n", None),
], ids=["no_answer_in_time", "a_line_that_is_too_long", "ended", "half_a_line"])
def test_a_session_without_an_answer_is_over(tmp_path, code, line):
    session, process, killed, files = session_of(tmp_path, SAY + code)
    started = time.monotonic()
    with pytest.raises(ToolEnded, match="gave no answer"):
        session.ask(line, 1.5)
    assert killed == [1] and process.poll() is not None and not files.exists() and time.monotonic() - started < 20
    with pytest.raises(ToolEnded):
        session.ask(b"again", 10)
    assert killed == [1]


def said(ask, *args):
    """What it answered, or what it raised."""
    try:
        return ask(*args)
    except Exception as error:      # noqa: BLE001 -- looked at by the caller
        return error


def test_a_line_of_the_longest_length_is_an_answer(tmp_path):
    session, *_ = session_of(tmp_path, SAY + "say(b'x' * 1000 + b'\\n')\nsay(b'y\\n')\ntime.sleep(60)\n")
    try:
        assert said(session.ask, None, 10) == b"x" * 1000 and said(session.ask, None, 10) == b"y"
    finally:
        session.close()


def test_a_line_that_does_not_end_is_not_waited_for(tmp_path):
    """Longer than a line may be, and no end of it yet: the session is over at once, not when the time is up."""
    session, process, killed, _ = session_of(tmp_path, SAY + "say(b'x' * 1500)\ntime.sleep(60)\n")
    started = time.monotonic()
    assert isinstance(said(session.ask, None, 30), ToolEnded) and time.monotonic() - started < 15 and killed == [1]


# ================================================================ where no tool job can be run
class NoProblem(ToolContainers):
    def problem(self, image):
        return None


REAL, OK_HERE = playwright_api.problem, NoProblem()


@pytest.fixture
def anywhere(monkeypatch, tmp_path):
    """As if this were a host that can run a tool job, wherever the test runs."""
    package, file = tools.ToolPackage("some", "1.0.0", "0" * 128), tmp_path / "p.tgz"
    monkeypatch.setattr(job_proxy, "_own_network", lambda: ["unshare", "--net"])
    monkeypatch.setattr(tools, "playwright_core", lambda: (package, file))
    monkeypatch.setattr(tools, "checked", lambda package, file: b"")


def target(port, host="localhost", name="app"):
    return {"id": name, "base_url": f"http://{host}:{port}"}


def test_a_host_that_can_run_a_tool_job(anywhere):
    assert REAL([target(3000), target(3001, "127.0.0.1", "api")], OK_HERE) is None


@pytest.mark.parametrize("host", ["app.localhost", "127.0.0.2", "[::1]", "example.com"])
def test_a_target_the_container_cannot_name(anywhere, host):
    name = host.strip("[]")
    assert REAL([target(3000, host)], OK_HERE) == f"app: playwright:api reaches a target by localhost or 127.0.0.1 only, not {name}"


def test_two_targets_on_one_port_are_one_to_the_container(anywhere):
    assert "cannot tell two targets of a job on one port apart" in str(REAL([target(3000), target(3000, "127.0.0.1", "api")], OK_HERE))
    assert "cannot tell" in str(REAL([{"id": "a", "base_url": "http://localhost"}, target(80, name="b")], OK_HERE))


def test_what_keeps_a_tool_job_from_running_is_said(anywhere, monkeypatch):
    assert REAL([target(3000)], ToolContainers(engine="no-such-engine-318")) in ("no-such-engine-318 is not installed", "a tool container needs Linux")
    monkeypatch.setattr(job_proxy, "_own_network", lambda: (_ for _ in ()).throw(job_proxy.ProxyNotStarted("needs unshare")))
    assert REAL([target(3000)], OK_HERE) == "needs unshare"
    monkeypatch.setattr(job_proxy, "_own_network", lambda: [])
    monkeypatch.setattr(tools, "checked", lambda package, file: (_ for _ in ()).throw(tools.ToolUnavailable("another sha512")))
    assert REAL([target(3000, "elsewhere")], OK_HERE) == "app: playwright:api reaches a target by localhost or 127.0.0.1 only, not elsewhere; another sha512"


def test_the_package_is_checked_before_a_job_is_started(monkeypatch, tmp_path):
    monkeypatch.setattr(job_proxy, "_own_network", lambda: [])
    monkeypatch.delenv(tools.PLAYWRIGHT_CORE_ENV, raising=False)
    assert "VIBECHECK_PLAYWRIGHT_CORE_TGZ does not name" in REAL([target(3000)], OK_HERE)
    other = tmp_path / "other.tgz"
    other.write_bytes(b"not the package")
    monkeypatch.setenv(tools.PLAYWRIGHT_CORE_ENV, str(other))
    assert "another sha512 than the pinned one" in REAL([target(3000)], OK_HERE)


def test_an_http_job_asks_for_no_container(tmp_path, monkeypatch):
    asked = []
    monkeypatch.setattr(playwright_api, "problem", lambda *a: asked.append(a) or "no container here")
    executor, tc = HttpExecutor("python"), case()
    step = type("Step", (), {"manifest": None, "roe": {**ROE, "stop_conditions": {}}, "proven_reads": http_tests.READS, "verified": frozenset()})()
    assert "no container here" not in str(executor.problem({"job_id": "j"}, tc, [], step)) and asked == []
    assert "no container here" in str(executor.problem({"job_id": "j"}, by_tool(tc), [], step)) and len(asked) == 1


# ================================================================ the job, as it runs (Docker, the pinned image and package)
def cases():
    for name in MODULES:
        module = importlib.import_module(name)
        for test, f in vars(module).items():
            wanted = list(inspect.signature(f).parameters) if test.startswith("test_") and callable(f) else []
            marks = [m for m in getattr(f, "pytestmark", []) if m.name == "parametrize"]
            if "site" not in wanted or len(marks) > 1 or test in NOT_THE_SAME:
                continue
            if not marks:
                if set(wanted) <= {"tmp_path", "site", "monkeypatch"}:
                    yield pytest.param(module, f, {}, id=f"{name[5:]}::{test}")
                continue
            names = [n.strip() for n in marks[0].args[0].split(",")] if isinstance(marks[0].args[0], str) else list(marks[0].args[0])
            if not set(wanted) <= {"tmp_path", "site", "monkeypatch", *names}:
                continue
            ids = marks[0].kwargs.get("ids")
            for i, values in enumerate(marks[0].args[1]):
                values = values if len(names) > 1 else (values,)
                yield pytest.param(module, f, dict(zip(names, values)), id=f"{name[5:]}::{test}[{ids[i] if isinstance(ids, (list, tuple)) else i}]")


CASES = list(cases())


def test_the_tests_of_an_http_job_are_run_as_a_tool_job():
    """Most of them; a file that is renamed, or tests that no longer take a site, would leave nothing to run."""
    assert len(CASES) >= 130 and {str(c.id).partition("::")[0] for c in CASES} == {m[5:] for m in MODULES}
    assert all(hasattr(http_tests, name) for name in NOT_THE_SAME)


@container_test
@pytest.mark.parametrize("module, test, given", CASES)
def test_a_tool_job_is_judged_as_an_http_job_is(tmp_path, monkeypatch, module, test, given):
    monkeypatch.setattr(module, "Job", ToolJob)
    made = module.site.__wrapped__()
    fixtures = {"tmp_path": tmp_path, "monkeypatch": monkeypatch, "site": next(made)}
    try:
        test(**{k: fixtures[k] for k in inspect.signature(test).parameters if k in fixtures}, **given)
    finally:
        next(made, None)


@pytest.fixture
def started(monkeypatch):
    """Every process a job starts: [0] the engine of the reads' container, and so on."""
    seen, real = [], subprocess.Popen
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: seen.append(real(*a, **k)) or seen[-1])
    return seen


def containers(started):  # noqa: F811
    return [p for p in started if "run" in p.args and any(a.startswith("--name=vch-") for a in p.args)]


def names_left(started):  # noqa: F811
    names = [a.removeprefix("--name=") for p in containers(started) for a in p.args if a.startswith("--name=")]
    for _ in range(40):
        left = subprocess.run(["docker", "ps", "--all", "--format", "{{.Names}}"], capture_output=True, text=True, check=True).stdout.split()
        if not set(names) & set(left):
            break
        time.sleep(0.25)
    return sorted(set(names) & set(left))


@container_test
def test_the_requests_of_a_tool_job_are_sent_by_playwright_in_its_container(tmp_path, site, started):  # noqa: F811
    site.answer = lambda handler: http_tests.says(json.dumps({"invoice_id": handler.path.rpartition("/")[2]}), 200, ("Content-Type", "application/json"),
                                                  ("Set-Cookie", "sid=of-the-request-before; Path=/"), ("x-build-sha", http_tests.COMMIT))(handler)
    seen = ToolJob(tmp_path, site).run()
    assert (seen.outcome, seen.k, seen.request_count) == ("FAIL", 1, 3) and len(site.requests) == 3
    for _, headers in site.requests:
        assert headers.get("user-agent", "").startswith("Playwright/1.63.0") and headers["host"] == site.url.removeprefix("http://")
        assert headers.get("accept-encoding") == "identity" and not any(k.startswith("proxy-") for k in headers)
        assert "cookie" not in headers                 # what one request was answered is not sent with the next
    engines = containers(started)
    assert len(engines) == 1
    engine = engines[0]
    assert "--network=none" in engine.args and tools.NODE.reference in engine.args and engine.args[-2:] == ["node", "/opt/vch/driver.js"]
    assert names_left(started) == [] and all(p.poll() is not None for p in started)


@container_test
def test_an_http_job_starts_no_container(tmp_path, site, started):  # noqa: F811
    assert Job(tmp_path, site).run().outcome == "FAIL" and containers(started) == []


@container_test
def test_the_verdict_of_a_tool_job_is_the_one_of_the_http_job(tmp_path, site):  # noqa: F811
    for name, answers, outcome in (("a", vulnerable, "FAIL"), ("b", cross_tenant(FORBIDDEN), "PASS")):
        site.answer = answers
        seen = []
        for kind in (Job, ToolJob):
            (tmp_path / name / kind.__name__).mkdir(parents=True)
            del site.requests[:]
            got = kind(tmp_path / name / kind.__name__, site, n=3).run()
            seen.append((got.outcome, got.k, got.n_effective, dict(got.controls), got.observations, got.request_count,
                         [(p, h["x-tenant"]) for p, h in site.requests]))
        assert seen[0] == seen[1] and seen[0][0] == outcome


@container_test
def test_a_body_gets_to_the_target_as_it_is(tmp_path, site):  # noqa: F811
    from test_issue_315_created_ids import job_of
    from test_issue_315_created_ids import site as chat_site
    made = chat_site.__wrapped__()
    chat = next(made)
    try:
        job = by_tool_job(job_of(tmp_path, chat))
        seen = job.run()
        assert seen.outcome in ("PASS", "FAIL") and seen.request_count == len(chat.requests) >= 3
        first = chat.requests[0]
        assert first[0].startswith("POST ") and first[1]["content-type"].startswith("application/json")
    finally:
        next(made, None)


def by_tool_job(job):
    by_tool(job.tc)
    return job


@container_test
def test_the_target_sees_no_two_requests_closer_than_the_rate(tmp_path, site):  # noqa: F811
    """What a tool sends arrives some time after it was handed over, and not always the same time."""
    for name, rates in (("of_the_testcase", {"rps": 5}), ("of_the_roe", {"host_rps": 5})):
        times = []

        def slow_then_fast(handler, times=times):
            times.append(time.monotonic())
            if len(times) % 2:
                time.sleep(0.15)
            vulnerable(handler)
        site.answer = slow_then_fast
        (tmp_path / name).mkdir()
        ToolJob(tmp_path / name, site, n=4, stop={"min_window_requests": 100}, **rates).run()
        assert len(times) == 6 and all(b - a >= 0.2 for a, b in zip(times, times[1:])), (name, times)


@container_test
def test_a_container_that_ends_ends_the_job(tmp_path, site, started):  # noqa: F811
    job = ToolJob(tmp_path, site, n=5)

    def ended(handler):
        name = next(a for a in containers(started)[-1].args if a.startswith("--name=")).removeprefix("--name=")
        subprocess.run(["docker", "rm", "--force", name], capture_output=True, check=True)
        FORBIDDEN(handler)
    site.answer = cross_tenant(ended)
    error = job.failed()
    assert isinstance(error, ToolEnded) and "gave no answer" in str(error)
    assert len(site.requests) == 3                                        # the controls, and the trial during which it ended: nothing after
    assert names_left(started) == [] and all(p.poll() is not None for p in started)


@container_test
def test_a_proxy_that_dies_under_a_tool(tmp_path, site, started):  # noqa: F811
    def die(handler):
        proxy = [p for p in started if any("mitm_process" in str(a) for a in p.args)][-1]
        proxy.kill()
        proxy.wait()
    site.answer = cross_tenant(die)
    assert "ended by itself" in str(ToolJob(tmp_path, site).failed())
    assert names_left(started) == []


@container_test
def test_nothing_is_left_of_a_job_that_did_not_finish(tmp_path, site, started, monkeypatch):  # noqa: F811
    made, real = [], job_proxy.tempfile.mkdtemp
    monkeypatch.setattr(job_proxy.tempfile, "mkdtemp", lambda **given: made.append(real(**given)) or made[-1])
    monkeypatch.setattr(http_executor._Run, "_requests", lambda self: (_ for _ in ()).throw(RuntimeError("x")))
    job = ToolJob(tmp_path, site, stop={"health_url": site.url + "/health"})
    assert isinstance(job.failed(), RuntimeError)
    assert len(containers(started)) == 2 and names_left(started) == [] and all(p.poll() is not None for p in started)
    assert len(made) == 4 and not any(pathlib.Path(d).exists() for d in made)       # two entries, the files of two containers


@container_test
def test_a_container_that_does_not_start_leaves_no_proxy(tmp_path, site, started, monkeypatch):  # noqa: F811
    monkeypatch.setattr(playwright_api, "DRIVER", "process.exit(3);")
    job = ToolJob(tmp_path, site, stop={"min_window_requests": 100})
    error = job.failed()
    assert isinstance(error, tools.ToolUnavailable) and "did not start" in str(error) and site.requests == []
    assert names_left(started) == [] and all(p.poll() is not None for p in started)
    with pytest.raises(KeyError):
        job_proxy.JobProxies(job.step.log_dir, python=PYTHON).request_log("run-1", "job-1")


@container_test
def test_an_answer_that_is_too_long_is_no_answer(tmp_path, site, monkeypatch):  # noqa: F811
    monkeypatch.setattr(http_executor, "ANSWER_LIMIT", 2000)
    site.answer = cross_tenant(http_tests.says(json.dumps({"invoice_id": "inv-b", "pad": "x" * 5000}), 200, ("Content-Type", "application/json")))
    seen = ToolJob(tmp_path, site).run()
    assert seen.outcome == "ERROR" and "no answer (OSError)" in seen.observations[-1]


def shift_the_entry(monkeypatch):
    """As http_tests.shifted does for open_job: the run is in October 2026, the proxy has the time of this host."""
    real = job_proxy.JobProxies.open_tool_job

    def open_tool_job(self, run_id, job_id, testcase, roe, *, expires_at, **options):
        left = datetime.fromisoformat(expires_at) - datetime.fromisoformat(http_tests.JOB_AT)
        return real(self, run_id, job_id, testcase, roe, expires_at=(datetime.now(UTC) + left).isoformat(), **options)
    monkeypatch.setattr(job_proxy.JobProxies, "open_tool_job", open_tool_job)


@container_test
@pytest.mark.parametrize("mode, outcome", [("vulnerable", "FAIL"), ("fixed", "PASS")])
def test_the_example_app_from_g0b_to_its_result_by_playwright(tmp_path, monkeypatch, capfd, started, mode, outcome):
    """`run execute-job`, as a person types it, on the testcase of the example that names playwright:api."""
    example = json.loads((ROOT / "examples/invoices-app/testcase.cross-tenant-read-playwright.json").read_text(encoding="utf-8"))
    local = http_tests.local
    monkeypatch.setattr(http_tests, "local", lambda *a, **k: local(*a, **k, tc=lambda tc: (tc.clear(), tc.update(copy.deepcopy(example)))))
    shift_the_entry(monkeypatch)
    http_tests.test_the_example_app_from_g0b_to_its_result(tmp_path, monkeypatch, capfd, mode, outcome)
    # the reads of the baseline and the health, the job, and each of its two replays (#361) in a container of its own
    assert len(containers(started)) == (4 if mode == "vulnerable" else 2) and names_left(started) == []


def test_the_example_of_a_tool_job_is_the_example_of_the_http_job():
    example = json.loads((ROOT / "examples/invoices-app/testcase.cross-tenant-read-playwright.json").read_text(encoding="utf-8"))
    assert example["tool_binding"]["adapter"] == "playwright:api" and example["artifact_sha256"] == content_hash(example["tool_binding"]["params"])
    same = json.loads((ROOT / "examples/invoices-app/testcase.cross-tenant-read.json").read_text(encoding="utf-8"))
    assert example["tool_binding"]["params"] == same["tool_binding"]["params"] and example["testcase_id"] != same["testcase_id"]
