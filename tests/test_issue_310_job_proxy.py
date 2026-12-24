# SPDX-License-Identifier: Apache-2.0
"""#310: the per-job Scope Proxy as it runs, mitmproxy included (docs/08 section 11.7: SP-01, SP-03 to SP-06; section 8.2:
N-17, N-32). A throwaway target and an out-of-scope receiver count every connection.

Needs VIBECHECK_SCOPE_PROXY_PYTHON, a Python with requirements-mitmproxy.txt; skipped without it, and a failure where
VCH_REQUIRE_SCOPE_PROXY=1 (CI job scope-proxy)."""
import http.client
import json
import os
import pathlib
import signal
import socket
import stat
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vibecheck.errors import SandboxInfraError, ScopeViolation
from vibecheck.executor import SendPermit, SqliteJobLedger
from vibecheck.scope_proxy import JobProxies, job_proxy

PYTHON = os.environ.get(job_proxy.PYTHON_ENV)
if not PYTHON and os.environ.get("VCH_REQUIRE_SCOPE_PROXY") == "1":
    pytest.fail(f"{job_proxy.PYTHON_ENV} is not set", pytrace=False)
pytestmark = pytest.mark.skipif(not PYTHON, reason=f"{job_proxy.PYTHON_ENV} is not set")

T, LATER = "tgt-app", "2099-01-01T00:00:00+00:00"
ROOT = pathlib.Path(__file__).resolve().parents[1]
READS = ("/api/orders/{id}", "/go", "/slow", "/gone", "/switch", "/big")
MANIFEST = {"seeds": {"mine": {"id": "ord-1"}}, "create_only_endpoints": [{"target_id": T, "method": "POST", "path_template": "/api/notes"}],
            "read_only_endpoints": [{"target_id": T, "method": "GET", "path_template": p} for p in (*READS, "/admin/billing/{x}")]}


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def _serve(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.requests.append((self.requestline, {k.lower(): v for k, v in self.headers.items()}, body))
        path = self.path.partition("?")[0]
        if self.server.arrived(self):        # a test looks at the moment a request is here; True: it gets no answer
            self.close_connection = True
            return
        if path == "/slow":
            time.sleep(3)
        if path == "/gone":
            self.close_connection = True
            return
        answer = b"x" * (11 * 1024 * 1024) if path == "/big" else b"hello"
        self.send_response({"/go": 302, "/switch": 101}.get(path, 200))
        for to in self.server.locations if path == "/go" else ():
            self.send_header("Location", to)
        self.send_header("Alt-Svc", 'h3=":443"')
        if path != "/switch":
            self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        if path != "/switch":
            self.wfile.write(answer)

    do_GET = do_POST = do_PATCH = do_DELETE = do_CONNECT = _serve


class Receiver(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.requests, self.connections, self.locations, self.arrived = [], 0, [], lambda handler: False
        self.port = self.server_address[1]
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def verify_request(self, *_):
        self.connections += 1
        return True

    def handle_error(self, *_):
        pass


def entry(method, path, **more):
    return {"target_id": T, "method": method, "path": path, "step_id": None, "graphql_operation": None, "object_refs": [], "server_action": None, **more}


ENTRIES = [*(entry("GET", p) for p in READS), entry("GET", "/admin/billing/{x}"), entry("POST", "/api/notes"), entry("PATCH", "/api/orders/{seed:mine}")]


class Lab:
    def __init__(self, tmp_path):
        self.target, self.outside = Receiver(), Receiver()
        self.host = f"localhost:{self.target.port}"
        self.log_dir = tmp_path / "log"
        self.ledger, self.leases = SqliteJobLedger(tmp_path / "ledger.sqlite", lease_seconds=600), {}
        self.stop_file = tmp_path / "run" / "kill_switch.json"
        self.stop_file.parent.mkdir()
        self.proxies = JobProxies(self.log_dir, resolver=lambda host, port: ["127.0.0.1"])
        self.end = self.open("job-1")

    def permit(self, job):
        if job not in self.leases:
            self.leases[job] = self.ledger.claim("run-1", job, "z3-executor", None)
        return SendPermit(str(self.ledger._path), self.leases[job], str(self.stop_file))

    def open(self, job, entries=ENTRIES, max_requests=100, expires_at=LATER, proxies=None, permit=None):
        roe = {"targets": [{"id": T, "kind": "http", "base_url": f"http://{self.host}", "environment": "staging"}],
               "exclusions": {"paths": ["/admin/billing/*"], "hosts": []}}
        return (proxies or self.proxies).open_job("run-1", job, {"request_allowlist": entries, "rate_limit": {"max_requests": max_requests}}, roe,
                                                  expires_at=expires_at, seed_manifest=MANIFEST, permit=permit or self.permit(job))

    def raw(self, line, *headers, body=b"", host=None, end=None, token=None, more=b""):
        """The status of the answer to exactly these bytes; "closed" without one."""
        end = end or self.end
        fields = [*([f"Host: {self.host if host is None else host}"] if host != "" else []), *headers,
                  *([f"Proxy-Authorization: {token or end.authorization}"] if token != "" else [])]
        data = "\r\n".join([line.replace("{host}", self.host).replace("{out}", f"127.0.0.1:{self.outside.port}"), *fields, "", ""]).encode("latin-1")
        got = b""
        with socket.create_connection(("127.0.0.1", int(end.url.rpartition(":")[2])), 5) as s:
            s.settimeout(5)
            try:
                s.sendall(data + body + more)
                while chunk := s.recv(65536):
                    got += chunk
            except OSError:
                pass
        self.answer = got
        return int(got.split()[1]) if got else "closed"

    def get(self, path, *headers, **kwargs):
        return self.raw(f"GET http://{{host}}{path} HTTP/1.1", *headers, **kwargs)

    def post(self, path, body, *headers, method="POST"):
        return self.raw(f"{method} http://{{host}}{path} HTTP/1.1", "Content-Type: application/json", *(headers or (f"Content-Length: {len(body)}",)), body=body)

    def log(self, job="job-1"):
        time.sleep(0.05)                     # a refusal without an answer is logged when the connection ends
        return [json.loads(line) for path in sorted(self.log_dir.glob(f"run-1.{job}.*")) for line in path.read_text().splitlines()]

    def refused(self, send, rule, *, target=0, job="job-1"):
        """No success, `target` requests at the target, nothing outside, and one refusal with this rule in the log."""
        before = len(self.target.requests), self.target.connections, self.outside.connections, len(self.log(job))
        answer = send()
        new = [e for e in self.log(job)[before[3]:] if e["event"] == "refused"]
        assert answer != 200 and b"hello" not in self.answer, answer
        assert (len(self.target.requests) - before[0], self.outside.connections - before[2]) == (target, 0)
        assert self.target.connections - before[1] <= target
        assert [e["rule"] for e in new] == [rule], new

    def close(self):
        self.proxies.close_all("run-1")
        for server in (self.target, self.outside):
            server.shutdown()
            server.server_close()


@pytest.fixture(scope="module")
def shared(tmp_path_factory):
    lab = Lab(tmp_path_factory.mktemp("lab"))
    yield lab
    lab.close()


@pytest.fixture
def lab(tmp_path):
    lab = Lab(tmp_path)
    yield lab
    lab.close()


# ================================================================ SP-01: the token
def test_an_allowed_request_arrives_as_it_was_written(shared):
    before = len(shared.target.requests)
    assert shared.get("/api/orders/A-1?b=%2F&a=1&a=%C3%A9", "X-Test: 1", "Proxy-Connection: keep-alive") == 200
    line, headers, _ = shared.target.requests[before]
    assert line == "GET /api/orders/A-1?b=%2F&a=1&a=%C3%A9 HTTP/1.1" and headers["host"] == shared.host and headers["x-test"] == "1"
    assert not {k for k in headers if k.startswith("proxy-")} and len(shared.target.requests) == before + 1
    assert b"alt-svc" not in shared.answer.lower() and b"hello" in shared.answer


def test_a_body_arrives(shared):
    assert shared.post("/api/notes", b'{"text": "x"}') == 200 and shared.target.requests[-1][2] == b'{"text": "x"}'


def test_no_token_or_another_one(shared):
    shared.refused(lambda: shared.get("/api/orders/A-1", token=""), "token")
    shared.refused(lambda: shared.get("/api/orders/A-1", token="Basic am9iLTE6eA=="), "token")


def test_the_token_of_another_job_is_worth_nothing(lab):
    other = lab.open("job-2", [entry("GET", "/slow")])
    lab.refused(lambda: lab.get("/slow", token=other.authorization), "token")
    lab.refused(lambda: lab.get("/slow", end=other, token=lab.end.authorization), "token", job="job-2")
    lab.refused(lambda: lab.get("/api/orders/A-1", end=other), "allowlist", job="job-2")


def test_a_second_request_on_the_connection_is_not_read(shared):
    before = len(shared.target.requests)
    second = f"GET http://{shared.host}/api/orders/second HTTP/1.1\r\nHost: {shared.host}\r\n\r\n".encode()
    assert shared.get("/api/orders/first", more=second) == 200 and shared.answer.count(b"HTTP/1.1") == 1
    assert [r[0].split()[1] for r in shared.target.requests[before:]] == ["/api/orders/first"]


def test_an_expired_job_sends_nothing(lab):
    late = lab.open("job-2", expires_at="2020-01-01T00:00:00+00:00")
    lab.refused(lambda: lab.get("/api/orders/A-1", end=late), "expired", job="job-2")


# ================================================================ SP-03 to SP-05, N-32
@pytest.mark.parametrize("line, host, rule", [
    ("GET http://{host}/api/orders/1 HTTP/1.1", "evil.test", "host"), ("GET http://{host}/api/orders/1 HTTP/1.1", "localhost", "host"),
    ("GET http://{out}/api/orders/1 HTTP/1.1", None, "host"), ("GET http://{host}@{out}/api/orders/1 HTTP/1.1", None, "unreadable"),
    ("GET http://169.254.169.254/latest HTTP/1.1", "169.254.169.254", "host"), ("GET https://{host}/api/orders/1 HTTP/1.1", None, "host"),
    ("GET http://{host}/api/orders/1 HTTP/1.1", "", "host"), ("GET /api/orders/1 HTTP/1.1", "evil.test", "host"),
    ("GET /api/orders/1 HTTP/1.1", "", "unreadable"), ("CONNECT {host} HTTP/1.1", None, "protocol"), ("CONNECT {out} HTTP/1.1", None, "protocol"),
    ("NONSENSE", None, "unreadable"), ("PRI * HTTP/2.0", None, "allowlist")])
def test_another_host_or_no_request_at_all(shared, line, host, rule):
    shared.refused(lambda: shared.raw(line, host=host), rule)


def test_two_hosts_and_an_upgrade(shared):
    shared.refused(lambda: shared.get("/api/orders/1", "Host: evil.test"), "host")
    shared.refused(lambda: shared.get("/api/orders/1", "Connection: Upgrade", "Upgrade: h2c"), "protocol")


def test_tls_is_not_spoken(shared):
    def hello():
        shared.answer = b""
        with socket.create_connection(("127.0.0.1", int(shared.end.url.rpartition(":")[2])), 5) as s:
            s.sendall(b"\x16\x03\x01\x00\x05hello")
            time.sleep(0.2)
        time.sleep(0.2)
    shared.refused(hello, "unreadable")


@pytest.mark.parametrize("path, rule", [
    ("/admin/billing/x", "excluded"), ("/Admin/billing/x", "excluded"), ("/admin;jsessionid=1/billing/x", "excluded"),
    ("/admin/%62illing/x", "excluded"), ("/admin/%2562illing/x", "allowlist"), ("/admin%5Cbilling/x", "excluded"),
    ("//admin//billing/x", "excluded"), ("/api/../admin/billing/x", "excluded"), ("/api/orders/%41-1", "allowlist"), ("/api/other", "allowlist")])
def test_a_path_outside(shared, path, rule):
    shared.refused(lambda: shared.get(path), rule)


@pytest.mark.parametrize("headers, rule", [
    (["Content-Length: 2", "Transfer-Encoding: chunked"], "unreadable"), (["Transfer-Encoding: chunked", "Content-Length: 2"], "unreadable"),
    (["Content-Length: 2", "Content-Length: 3"], "unreadable"), (["Content-Length: 2", "Content-Length: 2"], "unreadable"),
    (["Content-Length: +2"], "unreadable"), (["Transfer-Encoding : chunked", "Content-Length: 2"], "unreadable"),
    (["Transfer-Encoding: xchunked"], "unreadable"), (["Transfer-Encoding: chunked"], "framing")])
def test_the_length_of_a_body(shared, headers, rule):
    chunked = any("chunked" in h for h in headers)
    shared.refused(lambda: shared.post("/api/notes", b"2\r\n{}\r\n0\r\n\r\n" if chunked else b"{}", *headers), rule)


def test_a_body_is_judged_before_anything_is_sent(shared):
    shared.refused(lambda: shared.post("/api/orders/ord-1", b'{"id": "ord-2"}', method="PATCH"), "binding")
    assert shared.post("/api/orders/ord-1", b'{"id": "ord-1"}', method="PATCH") == 200


def test_a_body_that_is_too_large(shared):
    shared.refused(lambda: shared.post("/api/notes", b"", "Content-Length: 20000000"), "unreadable")


def test_a_method_override_header_is_removed_and_logged(shared):
    assert shared.get("/api/orders/1", "X-HTTP-Method-Override: DELETE") == 200
    assert "x-http-method-override" not in shared.target.requests[-1][1]
    assert [e for e in shared.log() if e["event"] == "sent"][-1]["removed_headers"] == ["x-http-method-override"]


# ================================================================ SP-06, N-17: what comes back
def test_a_redirect_that_leads_out(shared):
    out = f"127.0.0.1:{shared.outside.port}/x"
    for locations in ([f"http://{out}"], [f"//{out}"], ["http://169.254.169.254/latest/"], ["http://10.0.0.1/"], [f"/\\{out}"], [f"///{out}"],
                      [f"http://{shared.host}@{out}"], ["/api/orders/1", f"http://{out}"]):
        shared.target.locations = locations
        shared.refused(lambda: shared.get("/go"), "redirect", target=1)
        assert b"ocation" not in shared.answer, locations
    shared.target.locations = ["/api/orders/1"]
    assert shared.get("/go") == 302 and b"/api/orders/1" in shared.answer


def test_a_protocol_switch_nobody_asked_for(shared):
    shared.refused(lambda: shared.get("/switch"), "protocol", target=1)


def test_a_target_that_does_not_answer(shared):
    assert shared.get("/gone") == 502 and shared.log()[-1]["event"] == "no_answer"
    assert shared.get("/big") != 200 and shared.log()[-1]["event"] == "no_answer"        # over the limit


# ================================================================ failing closed
def test_no_request_without_a_line_in_the_log(lab, monkeypatch):
    if not os.path.exists("/dev/full"):
        pytest.skip("needs /dev/full")
    real = json.dumps
    monkeypatch.setattr(job_proxy.json, "dumps", lambda v, **k: real({**v, "log": "/dev/full"} if isinstance(v, dict) and "log" in v else v, **k))
    end = lab.open("job-2")
    monkeypatch.undo()
    before = lab.target.connections                                          # opening a job looks whether the target answers
    assert lab.get("/api/orders/1", end=end) == 403 and b"check_failed" in lab.answer
    assert lab.target.connections == before and lab.target.requests == []
    traffic = lab.proxies.close_job("run-1", "job-2")                        # the refusal is missing in the log: not a clean end
    assert traffic.stopped_early and (traffic.sent, traffic.refused) == (0, 0)


def test_a_check_that_breaks_refuses(lab, monkeypatch):
    """An entry no signed testcase holds makes the rules raise; mitmproxy alone would let the request go."""
    end = lab.open("job-2", [entry("GET", "/api/orders/{id}"), {**entry("GET", "/api/orders/{id}"), "path": None}])
    lab.refused(lambda: lab.get("/api/orders/1", end=end), "check_failed", job="job-2")


def test_every_hook_is_guarded():
    source = (ROOT / "src/vibecheck/scope_proxy/mitm_process.py").read_text(encoding="utf-8")
    for hook in ("http_connect", "requestheaders", "request", "response"):
        assert f"    @_fail_closed\n    def {hook}(self, flow" in source, hook


def test_a_proxy_that_died_sends_nothing_and_is_told(lab):
    assert lab.get("/api/orders/1") == 200
    os.kill(lab.proxies._jobs["run-1", "job-1"].process.pid, signal.SIGKILL)
    lab.proxies._jobs["run-1", "job-1"].process.wait()
    with pytest.raises(OSError):
        lab.get("/api/orders/1")
    traffic = lab.proxies.close_job("run-1", "job-1")
    assert traffic.stopped_early and traffic.sent == 1 and len(lab.target.requests) == 1


# ================================================================ opening and closing
def test_the_end_of_a_job(lab):
    import hashlib
    assert lab.get("/api/orders/1") == 200 and lab.get("/api/other") == 403
    port = int(lab.end.url.rpartition(":")[2])
    traffic = lab.proxies.close_job("run-1", "job-1")
    data = traffic.request_log.read_bytes()
    assert (traffic.sent, traffic.refused, traffic.stopped_early) == (1, 1, False)
    assert traffic.request_log_sha256 == "sha256:" + hashlib.sha256(data).hexdigest()
    events = [json.loads(line) for line in data.splitlines()]
    assert [e["event"] for e in events] == ["opened", "sent", "answered", "refused"] and events[0]["targets"][0]["ip"] == "127.0.0.1"
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), 1)
    assert lab.open("job-1").token != lab.end.token                          # a new token, a new log
    assert len(list(lab.log_dir.iterdir())) == 2


def test_a_connection_still_open_at_the_end_is_in_the_log(lab):
    with socket.create_connection(("127.0.0.1", int(lab.end.url.rpartition(":")[2])), 5) as s:
        s.sendall(b"GET http://")
        time.sleep(0.3)
        assert lab.proxies.close_job("run-1", "job-1").refused == 1


def test_the_log_holds_no_secret(lab):
    lab.get("/api/orders/alice@example.com?token=QUERYSECRET", "Cookie: s=COOKIESECRET")
    lab.post("/api/orders/ord-1", b'{"id": "BODYSECRET"}')
    lab.post("/api/notes", b'{"text": "BODYSECRET"}')
    text = lab.proxies.close_job("run-1", "job-1").request_log.read_text()
    for secret in ("alice", "QUERYSECRET", "COOKIESECRET", "BODYSECRET", lab.end.token, lab.end.authorization):
        assert secret not in text
    assert stat.S_IMODE(next(lab.log_dir.iterdir()).stat().st_mode) == 0o600


def test_the_token_and_our_environment_stay_here(lab, monkeypatch):
    monkeypatch.setenv("VIBECHECK_KEY_PASSPHRASE", "ENVSECRET")
    end = lab.open("job-2")
    proc = f"/proc/{lab.proxies._jobs['run-1', 'job-2'].process.pid}"
    if not os.path.exists(proc):
        pytest.skip("needs /proc")
    for name in ("cmdline", "environ"):
        data = pathlib.Path(proc, name).read_bytes()
        assert end.token.encode() not in data and b"ENVSECRET" not in data


def test_the_request_limit_holds_across_connections(lab):
    end = lab.open("job-2", max_requests=2)
    assert [lab.get("/api/orders/1", end=end) for _ in range(3)] == [200, 200, 403] and len(lab.target.requests) == 2


def test_one_proxy_for_a_job_and_close_all(lab):
    with pytest.raises(ScopeViolation, match="already has a proxy"):
        lab.open("job-1")
    lab.open("job-2")
    assert sorted(lab.proxies.close_all("run-1")) == ["job-1", "job-2"] and lab.proxies.close_all("run-1") == {}


def test_close_all_stops_every_proxy_before_it_complains(lab):
    ends = [lab.end, lab.open("job-2"), lab.open("job-3")]
    next(lab.log_dir.glob("run-1.job-1.*")).unlink()
    with pytest.raises(SandboxInfraError, match="every proxy of run-1 is stopped.*job-1"):
        lab.proxies.close_all("run-1")
    for end in ends:
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", int(end.url.rpartition(":")[2])), 1)


@pytest.mark.parametrize("close", ["close_all", "close_job"])
def test_a_job_that_is_starting_does_not_hold_up_the_end(lab, monkeypatch, close):
    """The start waits until the test lets it go on; the other job is closed meanwhile, and the starting one never opens."""
    starting, go_on, got, real = threading.Event(), threading.Event(), [], lab.proxies._start

    def slow(scope):
        starting.set()
        assert go_on.wait(20)
        got.append(real(scope))
        return got[0]

    def opening():
        try:
            lab.open("job-2")
        except Exception as error:
            got.append(error)
    monkeypatch.setattr(lab.proxies, "_start", slow)
    thread = threading.Thread(target=opening)
    thread.start()
    assert starting.wait(5)
    done = threading.Event()

    def closing():
        if close == "close_job":
            with pytest.raises(SandboxInfraError, match="still starting"):
                lab.proxies.close_job("run-1", "job-2")
        assert list(lab.proxies.close_all("run-1")) == ["job-1"]
        done.set()
    closer = threading.Thread(target=closing, daemon=True)
    closer.start()
    in_time = done.wait(5)
    go_on.set()
    thread.join(20)
    closer.join(20)
    assert in_time and len(got) == 2, got                                    # started, and then refused
    (running, port), error = got
    assert isinstance(error, SandboxInfraError) and "closed while" in str(error) and running.process.poll() is not None
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), 1)
    monkeypatch.undo()
    assert lab.get("/api/orders/1", end=lab.open("job-2")) == 200            # the name is free again


def test_a_start_that_failed_leaves_the_name_free(lab, monkeypatch):
    def fails(scope):
        raise SandboxInfraError("x")
    monkeypatch.setattr(lab.proxies, "_start", fails)
    with pytest.raises(SandboxInfraError):
        lab.open("job-2")
    monkeypatch.undo()
    assert lab.proxies._opening == {}
    assert lab.open("job-2").user == "job-2"


def test_a_body_that_arrives_after_the_end_of_the_job(lab):
    from datetime import UTC, datetime, timedelta
    end = lab.open("job-2", expires_at=(datetime.now(UTC) + timedelta(seconds=1.5)).isoformat())
    head = (f"POST http://{lab.host}/api/notes HTTP/1.1\r\nHost: {lab.host}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n"
            f"Proxy-Authorization: {end.authorization}\r\n\r\n").encode()

    def late():
        with socket.create_connection(("127.0.0.1", int(end.url.rpartition(":")[2])), 5) as s:
            s.sendall(head)
            time.sleep(2)
            s.sendall(b"{}")
            lab.answer = s.recv(65536)
        return int(lab.answer.split()[1])
    lab.refused(late, "expired", job="job-2")


def test_a_python_without_mitmproxy(lab, tmp_path):
    import sys
    with pytest.raises(SandboxInfraError, match="(?s)did not start.*mitmproxy"):
        lab.open("job-1", proxies=JobProxies(tmp_path / "x", python=sys.executable))


def test_http_client_of_the_standard_library(lab):
    connection = http.client.HTTPConnection("127.0.0.1", int(lab.end.url.rpartition(":")[2]), timeout=5)
    connection.request("GET", f"http://{lab.host}/api/orders/1", headers={"Host": lab.host, "Proxy-Authorization": lab.end.authorization})
    assert connection.getresponse().read() == b"hello"
    connection.close()
