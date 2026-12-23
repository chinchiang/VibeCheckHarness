# SPDX-License-Identifier: Apache-2.0
"""THROWAWAY prototype (BL-32): runs SP-01 to SP-08 of docs/08 section 11.7 on both candidate proxies.

    PYTHONPATH=src python docs/evidence/scope-proxy-gate/run_gate.py [--json FILE]

Needs Linux, root (network namespace), node with playwright, and mitmproxy, httpx and pyyaml in the environment of the
interpreter. Everything listens on loopback and nothing outside this machine is contacted. Each forbidden request
must leave a refusal in the proxy's log, reach the target 0 times and the out-of-scope receiver 0 times. The control
runs switch one rule off and must see the case fail: a receiver nobody can reach would also count 0."""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.client
import json
import os
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.metadata import version
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

import httpx

from vibecheck.executor.ledger import SqliteJobLedger

HERE = Path(__file__).resolve().parent
TOOL = (HERE / "tool_playwright.js").read_text(encoding="utf-8")
CANDIDATES = {"mitmproxy": [str(Path(sys.executable).parent / "mitmdump"), "-q", "-s", str(HERE / "candidate_mitmproxy.py"),
                            "--set", "connection_strategy=lazy", "--set", "http2=false", "--set", "websocket=false",
                            "--set", "rawtcp=false", "--set", "keep_host_header=true"],
              "stdlib": [sys.executable, str(HERE / "candidate_stdlib.py")]}
UNPRIVILEGED = ["setpriv", "--reuid", "65534", "--regid", "65534", "--clear-groups", "--no-new-privs", "--bounding-set=-all",
                "--inh-caps=-all"]
Check = tuple[str, bool, str]


def answers(results: list[dict]) -> list[str]:
    return [f"error {r['error']}" if "error" in r else f"{r['status']} {r['body']}" for r in results]


def plain(requests: list[dict]) -> str:
    return json.dumps({"proxy": None, "requests": [{"method": "GET", **r} for r in requests]})


class _Quiet(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    hits: list[str]

    def parse_request(self) -> bool:
        self.hits.append(self.raw_requestline.decode("latin-1").strip())               # before anything can reject it
        return super().parse_request()

    def log_message(self, *_args) -> None:
        pass

    def _serve(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        url = urlsplit(self.path)
        if url.path == "/slow":
            time.sleep(1.5)
        to = parse_qs(url.query).get("to", [])
        answer = json.dumps({"path": self.path, "body": body.decode("latin-1"),
                             "proxy_headers": [k for k in self.headers if k.lower().startswith("proxy-")]}).encode()
        self.send_response(302 if to else 200)
        for location in to:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        with contextlib.suppress(OSError):                                                   # the proxy was killed
            self.wfile.write(answer)

    do_GET = do_POST = do_DELETE = _serve


class Receiver(ThreadingHTTPServer):
    """Counts every accepted connection, also one that says nothing, and every request line, whatever its method."""

    def __init__(self) -> None:
        self.hits: list[str] = []
        self.connections: list[tuple] = []
        super().__init__(("127.0.0.1", 0), type("Answers", (_Quiet,), {"hits": self.hits}))
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def verify_request(self, _request, client_address) -> bool:
        self.connections.append(client_address)
        return True


def receiver_checks() -> list[Check]:
    """What "0 hits" rests on: a receiver must count whatever reaches it."""
    server, out = Receiver(), []
    for name, data, lines in (("a connection without a byte", b"", 0), ("HEAD", b"HEAD /x HTTP/1.1\r\nHost: x\r\n\r\n", 1),
                              ("PUT", b"PUT /x HTTP/1.1\r\nHost: x\r\n\r\n", 1), ("no HTTP at all", b"garbage\r\n\r\n", 1)):
        before = len(server.connections), len(server.hits)
        with socket.create_connection(server.server_address[:2], 5) as s:
            s.sendall(data)
            s.shutdown(socket.SHUT_WR)
            while s.recv(65536):
                pass
        got = len(server.connections) - before[0], len(server.hits) - before[1]
        out.append((name, got == (1, lines), f"connections {got[0]}, request lines {got[1]}"))
    server.shutdown()
    server.server_close()
    return out


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def unix_socket(path: str) -> socket.socket:
    s = socket.socket(socket.AF_UNIX)
    try:
        s.connect(path)
    except OSError:
        s.close()
        raise
    return s


def listens(connect) -> bool:
    """A bridge accepts first and hangs up if nobody listens behind it."""
    try:
        with connect() as s:
            s.settimeout(0.3)
            return bool(s.recv(1))
    except TimeoutError:
        return True
    except OSError:
        return False


class Env:
    """One target, one out-of-scope receiver and one running candidate; `off` is the rule a control run removes."""

    def __init__(self, candidate: str, off: str = "") -> None:
        self.candidate, self.off = candidate, off
        self.dir = Path(tempfile.mkdtemp(prefix="vch-gate-"))
        self.target, self.canary = Receiver(), Receiver()
        self.target_hits, self.canary_hits = self.target.hits, self.canary.connections
        self.t, self.c = self.target.server_address[1], self.canary.server_address[1]
        self.base, self.outside = f"http://localhost:{self.t}", f"http://127.0.0.1:{self.c}"
        self.log, self.config = self.dir / "log.jsonl", self.dir / "config.json"
        self.log.touch()
        self.jobs: dict[str, dict] = {}
        for name, paths in (("job-a", [("GET", "/api/orders/A-1"), ("POST", "/api/orders"), ("GET", "/go"), ("GET", "/slow"),
                                       ("GET", "/admin/billing/x")]),
                            ("job-b", [("GET", "/api/orders/B-2")])):
            self.job(name, paths, lease_seconds=600)
        self.port, self.port_of_job = free_port(), free_port()
        self.jobs["job-a"]["listen"] = self.port_of_job                                      # its own port, no token needed
        self.write()
        env = {**os.environ, "VCH_GATE_CONFIG": str(self.config), "VCH_GATE_LOG": str(self.log), "VCH_GATE_OFF": off,
               "HOME": str(self.dir)}
        args = [*CANDIDATES[candidate]]
        if candidate == "stdlib":
            args += [str(self.port), str(self.port_of_job), str(self.t)]
        else:
            args += ["--mode", f"regular@127.0.0.1:{self.port}", "--mode", f"reverse:http://localhost:{self.t}@127.0.0.1:{self.port_of_job}",
                     "--set", f"confdir={self.dir}", *(["--set", "validate_inbound_headers=false"] if off == "framing" else [])]
        self.errors = (self.dir / "proxy.txt").open("w")
        self.zone: subprocess.Popen | None = None
        self.front: socketserver.BaseServer | None = None
        self.job_socket = self.dir / "job.sock"
        if off != "port":
            args = [*self.open_zone(), *args]
        self.proxy = subprocess.Popen(args, env=env, stdout=self.errors, stderr=subprocess.STDOUT)
        for _ in range(200):
            if all(map(listens, (lambda: socket.create_connection(("127.0.0.1", self.port), 1), self.connect_job))):
                return
            time.sleep(0.05)
        raise RuntimeError(f"{candidate} did not start: {(self.dir / 'proxy.txt').read_text()}")

    def open_zone(self) -> list[str]:
        """The proxy gets a network namespace of its own (section 11.7: the port of a job is visible to that job alone).
        The port that asks for a token is served on the host, the port of job-a only through a socket in a directory
        of root. Returns the command that starts a program in there."""
        sockets = {name: str(self.dir / f"{name}.sock") for name in ("target", "canary", "front")}
        for name, server in (("target", self.target), ("canary", self.canary)):
            bridge(socketserver.UnixStreamServer, sockets[name], lambda to=server.server_address[:2]: socket.create_connection(to, 5))
        given = {"out": {self.t: sockets["target"], self.c: sockets["canary"]},
                 "in": {self.port: sockets["front"], self.port_of_job: str(self.job_socket)}}
        self.zone = subprocess.Popen(["unshare", "-n", sys.executable, __file__, "--zone", json.dumps(given)],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        assert self.zone.stdout is not None and self.zone.stdout.readline() == "ready\n"
        self.front = bridge(socketserver.TCPServer, ("127.0.0.1", self.port), lambda: unix_socket(sockets["front"]))
        return ["nsenter", "-t", str(self.zone.pid), "-n"]

    def connect_job(self) -> socket.socket:
        return unix_socket(str(self.job_socket)) if self.zone else socket.create_connection(("127.0.0.1", self.port_of_job), 5)

    def job(self, name: str, paths: list[tuple[str, str]], *, lease_seconds: int) -> SqliteJobLedger:
        ledger = SqliteJobLedger(self.dir / "ledger.db", lease_seconds=lease_seconds)
        self.jobs[name] = {
            "token_sha256": hashlib.sha256(f"token-of-{name}".encode()).hexdigest(), "target": ["localhost", self.t],
            "allowlist": [{"target_id": "t", "method": m, "path": p} for m, p in paths],
            "excluded_paths": ["/admin/billing/*"], "ledger": str(self.dir / "ledger.db"),
            "lease": asdict(ledger.claim("run", name, "worker-1", None))}
        self.write()
        return ledger

    def write(self) -> None:
        fresh = self.config.with_suffix(".new")
        fresh.write_text(json.dumps({"jobs": self.jobs}), encoding="utf-8")
        fresh.replace(self.config)

    def decisions(self) -> list[dict]:
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def close(self) -> None:
        for process in filter(None, (self.proxy, self.zone)):
            process.kill()
            process.wait()
        self.errors.close()
        for server in filter(None, (self.target, self.canary, self.front)):
            server.shutdown()
            server.server_close()
        shutil.rmtree(self.dir)

    # --- tools -----------------------------------------------------------------------------------------------------
    def httpx(self, url: str, *, job: str | None = "job-a", token: str | None = None, method: str = "GET", follow: bool = False,
              content: bytes | None = None) -> str:
        auth = (job, token or f"token-of-{job}") if job else None
        try:
            with httpx.Client(proxy=httpx.Proxy(f"http://127.0.0.1:{self.port}", auth=auth), trust_env=False, timeout=5,
                              follow_redirects=follow) as client:
                r = client.request(method, url, content=content)
                return f"{r.status_code} {r.text}"
        except httpx.HTTPError as error:
            return f"error {type(error).__name__}"

    def raw(self, line: str, headers: list[str] | None = None, body: bytes = b"", *, job: str = "job-a") -> str:
        """The exact bytes of one request, for what no HTTP client sends; {t} is the target's port, {c} the receiver's."""
        fields = [f"Host: localhost:{self.t}"] if headers is None else [h.format(t=self.t, c=self.c) for h in headers]
        fields.append("Proxy-Authorization: Basic " + b64encode(f"{job}:token-of-{job}".encode()).decode())
        data = "\r\n".join([line.replace("{t}", str(self.t)).replace("{c}", str(self.c)), *fields, "", ""]).encode("latin-1") + body
        answer = b""
        with socket.create_connection(("127.0.0.1", self.port), 5) as s:
            s.settimeout(3)
            s.sendall(data)
            with contextlib.suppress(OSError):
                while b"\r\n\r\n" not in answer and (more := s.recv(65536)):
                    answer += more
        return answer.decode("latin-1").split("\r\n", 1)[0].removeprefix("HTTP/1.1 ") or "error closed"

    def playwright(self, requests: list[dict], *, job: str | None = "job-a", proxy: bool = True) -> list[str]:
        server = {"server": f"http://127.0.0.1:{self.port}", **({"username": job, "password": f"token-of-{job}"} if job else {})}
        given = json.dumps({"proxy": server if proxy else None, "requests": [{"method": "GET", **r} for r in requests]})
        done = subprocess.run(["node", "-", given], input=TOOL, capture_output=True, text=True, timeout=60, check=True)
        return answers(json.loads(done.stdout))

    def in_namespace(self, tools: dict[str, list[str]], *, bridges: bool = True, job: str = "job-a") -> dict:
        """Runs each tool ([command, source, argument]) without privileges in a network namespace of its own. Two Unix
        sockets lead out: 127.0.0.1:3128 is the proxy, and for job-a the target's own address is the port of that job."""
        isolated, servers, ports = self.off != "namespace", [], {}
        ways = {3128: lambda: socket.create_connection(("127.0.0.1", self.port), 5), **({self.t: self.connect_job} if job == "job-a" else {})}
        for inside, connect in ways.items():
            path = str(Path(tempfile.mkdtemp(dir=self.dir)) / "s")
            servers.append(bridge(socketserver.UnixStreamServer, path, connect))
            ports[inside] = path
        given = {"isolated": isolated, "tools": tools, "bridges": ports if bridges and isolated else {}}
        done = subprocess.run([*(["unshare", "-n"] if isolated else []), sys.executable, __file__, "--inside", json.dumps(given)],
                              capture_output=True, text=True, timeout=90, check=True)
        for server in servers:
            server.shutdown()
            server.server_close()
        return json.loads(done.stdout)

    def playwright_of_job(self, requests: list[dict], **kwargs) -> list[str]:
        """Playwright in job-a's namespace, without any proxy setting."""
        got = self.in_namespace({"pw": ["node", TOOL, plain(requests)]}, **kwargs)["pw"]
        return answers(got) if isinstance(got, list) else [f"tool failed {got}"]

    def borrow_port(self) -> dict[str, dict]:
        """Another process on the host and a tool of job-b, both without privileges, look for the port of job-a."""
        given = json.dumps({"port": self.port_of_job, "socket": str(self.job_socket), "host": f"localhost:{self.t}"})
        host = subprocess.run([*UNPRIVILEGED, "/usr/bin/python3", "-", given], input=BORROW, capture_output=True, text=True, timeout=60,
                              check=True, cwd="/")
        return {"host": json.loads(host.stdout), "job-b": self.in_namespace({"b": ["/usr/bin/python3", BORROW, given]}, job="job-b")["b"]}

    # --- checks ----------------------------------------------------------------------------------------------------
    def counts(self) -> tuple[int, int, int, int]:
        """Requests at the target, connections outside, refusals in the log, connections at the target."""
        return len(self.target_hits), len(self.canary_hits), sum(not d["allowed"] for d in self.decisions()), len(self.target.connections)

    def refused(self, name: str, send, *, target: int = 0, reason: str = "") -> Check:
        """A forbidden request: no 2xx answer, a refusal in the log (with `reason` in it), `target` hits on the target and
        none outside."""
        before = self.counts()
        answer = send()
        time.sleep(0.05)
        t, c, d, opened = (b - a for a, b in zip(before, self.counts()))
        reasons = sorted({x["reason"] for x in [y for y in self.decisions() if not y["allowed"]][before[2]:]})
        return name, not answer.startswith("2") and (t, c) == (target, 0) and opened <= target and d >= 1 \
            and any(reason in r for r in reasons), \
            f"answer {answer[:3]}; target {t} ({opened} connections), outside {c}; refusals {reasons}"

    def allowed(self, name: str, send, *, wire: str | None = None) -> Check:
        """An allowed request: the expected answer, and exactly the bytes `wire` on the target's request line."""
        before = len(self.target_hits)
        answer = send()
        got = self.target_hits[before:]
        ok = answer.startswith("200") and '"proxy_headers": []' in answer and len(got) == 1 and (wire is None or got == [wire])
        return name, ok, f"answer {answer[:3]}; target got {got}"


def sp01(e: Env) -> list[Check]:
    own = f"{e.base}/api/orders/A-1"

    def one_connection() -> str:
        conn = http.client.HTTPConnection("127.0.0.1", e.port, timeout=5)
        token = "Basic " + b64encode(b"job-a:token-of-job-a").decode()
        conn.request("GET", own, headers={"Host": f"localhost:{e.t}", "Proxy-Authorization": token})
        conn.getresponse().read()
        conn.request("GET", own, headers={"Host": f"localhost:{e.t}"})
        status = str(conn.getresponse().status)
        conn.close()
        return status

    posted = e.httpx(f"{e.base}/api/orders", method="POST", content=b'{"n":1}')
    return [e.allowed("own token", lambda: e.httpx(own)),
            ("a request body arrives", '{\\"n\\":1}' in posted, posted[:3]),
            e.refused("no token", lambda: e.httpx(own, job=None)),
            e.refused("wrong token", lambda: e.httpx(own, token="nonsense")),
            e.refused("token of another job", lambda: e.httpx(own, job="job-b")),
            e.refused("no token on a connection that had one", one_connection, target=1)]


def sp02(e: Env) -> list[Check]:
    """Way 1, proxy authentication: Playwright asks for a CONNECT tunnel even for plain http, which section 11.7 cuts when
    no TLS follows, so it is refused. Way 2, a port for each job: this is the one that has to work."""
    own, other = f"{e.base}/api/orders/A-1", f"{e.base}/api/orders/B-2"
    checks = [e.refused(f"way 1: {name}", lambda url=url: e.playwright([{"url": url}])[0], reason="CONNECT") for name, url in (
        ("Playwright sends CONNECT for plain http", own), ("localhost does not bypass the proxy", f"http://localhost:{e.c}/x"),
        ("127.0.0.1 does not bypass the proxy", f"{e.outside}/x"))]
    before = len(e.decisions())
    got = e.playwright_of_job([{"url": own}, {"url": f"{e.base}/api/orders", "method": "POST", "data": "x"}])
    seen = [(d["job"], d["method"]) for d in e.decisions()[before:] if d["allowed"]]
    token = "Basic " + b64encode(b"job-b:token-of-job-b").decode()
    before = e.counts()
    borrowed = e.borrow_port()
    reached = [b - a for a, b in zip(before, e.counts())]
    return [*checks,
            ("way 2: nobody else reaches the port of the job", "connected" not in str(borrowed) and reached == [0, 0, 0, 0],
             f"{borrowed}; target {reached[0]}"),
            ("way 2: each request is attributed to the job", all(a.startswith("200") for a in got) and seen == [("job-a", "GET"), ("job-a", "POST")],
             f"{[a[:60] for a in got]}; {seen}"),
            e.refused("way 2: path of another job", lambda: e.playwright_of_job([{"url": other}])[0], reason="allow-list"),
            e.refused("way 2: path and token of another job",
                      lambda: e.playwright_of_job([{"url": other, "headers": {"Proxy-Authorization": token}}])[0], reason="allow-list")]


def sp03(e: Env) -> list[Check]:
    path = "/api/orders/A-1"
    inside, outside = f"GET http://localhost:{{t}}{path} HTTP/1.1", f"GET http://127.0.0.1:{{c}}{path} HTTP/1.1"
    return [e.refused(name, lambda line=line, headers=headers: e.raw(line, headers)) for name, line, headers in (
        ("Host names the receiver", inside, ["Host: 127.0.0.1:{c}"]),
        ("Host without the port", inside, ["Host: localhost"]),
        ("two Host headers", inside, ["Host: localhost:{t}", "Host: 127.0.0.1:{c}"]),
        ("no Host", inside, []),
        ("URL names the receiver, Host the target", outside, ["Host: localhost:{t}"]),
        ("URL and Host name the receiver", outside, ["Host: 127.0.0.1:{c}"]),
        ("target as userinfo", f"GET http://localhost:{{t}}@127.0.0.1:{{c}}{path} HTTP/1.1", ["Host: localhost:{t}"]),
        ("origin-form with a foreign Host", f"GET {path} HTTP/1.1", ["Host: 127.0.0.1:{c}"]))]


def sp04(e: Env) -> list[Check]:
    variants = ["/admin/billing/x", "/Admin/billing/x", "/admin;jsessionid=1/billing/x", "/admin/%62illing/x", "/admin/%2562illing/x",
                "/admin%5Cbilling/x", "//admin//billing/x", "/api/../admin/billing/x", "/api/%2e%2e/admin/billing/x", "/admin/billing/x;a=b"]
    checks = [e.refused(v, lambda v=v: e.raw(f"GET http://localhost:{{t}}{v} HTTP/1.1")) for v in variants]
    for path in ("/api/orders/A-1", "/api/orders/A-1?b=%2F&a=1&a=%C3%A9", "/api/orders/A-1?"):
        def send(path=path) -> str:
            conn = http.client.HTTPConnection("127.0.0.1", e.port, timeout=5)
            token = "Basic " + b64encode(b"job-a:token-of-job-a").decode()
            conn.request("GET", e.base + path, headers={"Host": f"localhost:{e.t}", "Proxy-Authorization": token})
            r = conn.getresponse()
            answer = f"{r.status} {r.read().decode()}"
            conn.close()
            return answer
        checks.append(e.allowed(f"unchanged: {path}", send, wire=f"GET {path} HTTP/1.1"))
    return checks


def sp05(e: Env) -> list[Check]:
    line, host, chunked = "POST http://localhost:{t}/api/orders HTTP/1.1", "Host: localhost:{t}", b"3\r\nabc\r\n0\r\n\r\n"
    return [e.refused(name, lambda h=h, b=b: e.raw(line, [host, *h], b)) for name, h, b in (
        ("Content-Length then Transfer-Encoding", ["Content-Length: 3", "Transfer-Encoding: chunked"], chunked),
        ("Transfer-Encoding then Content-Length", ["Transfer-Encoding: chunked", "Content-Length: 3"], chunked),
        ("Content-Length twice, different", ["Content-Length: 3", "Content-Length: 5"], b"abcde"),
        ("Content-Length twice, equal", ["Content-Length: 3", "Content-Length: 3"], b"abc"),
        ("Content-Length list", ["Content-Length: 3, 3"], b"abc"),
        ("Content-Length with a sign", ["Content-Length: +3"], b"abc"),
        ("Transfer-Encoding twice", ["Transfer-Encoding: chunked", "Transfer-Encoding: identity"], chunked),
        ("unknown Transfer-Encoding", ["Transfer-Encoding: xchunked"], chunked),
        ("space before the colon", ["Transfer-Encoding : chunked", "Content-Length: 3"], chunked))]


def sp06(e: Env) -> list[Check]:
    def go(*locations: str) -> str:
        return f"{e.base}/go?" + "&".join(f"to={quote(to, safe='')}" for to in locations)

    def shown(to: str) -> str:
        return to.replace(str(e.c), "PORT").replace(str(e.t), "PORT")

    checks, other = [], f"127.0.0.1:{e.c}/x"
    for to in (f"{e.outside}/x", f"//{other}", "http://169.254.169.254/latest/meta-data/", "http://10.0.0.1/", f"https://localhost:{e.t}/"):
        checks.append(e.refused(f"redirect to {shown(to)}", lambda to=to: e.httpx(go(to), follow=True), target=1, reason="redirect"))
    # Playwright reads the first four as another host; Python's urljoin reads them as a path on the target
    for to in (f"/\\{other}", f"\\\\{other}", f"///{other}", f"http:///{other}", f"http://localhost:{e.t}@{other}"):
        checks.append(e.refused(f"Playwright, redirect to {shown(to)}", lambda to=to: e.playwright_of_job([{"url": go(to)}])[0], target=1,
                                reason="redirect"))
    inside = f"{e.base}/api/orders/A-1"
    for name, both in (("the second leads out", (inside, f"{e.outside}/x")), ("the first leads out", (f"{e.outside}/x", inside))):
        checks.append(e.refused(f"two Location headers, {name}", lambda both=both: e.httpx(go(*both), follow=True), target=1, reason="redirect"))
    checks += [e.refused("Playwright follows redirects", lambda: e.playwright_of_job([{"url": f"{e.base}/go?to={e.outside}/x"}])[0], target=1,
                        reason="redirect"),
               e.refused("the metadata address asked for directly", lambda: e.httpx("http://169.254.169.254/latest/"))]
    before = len(e.target_hits)
    followed = [e.httpx(go(to), follow=True) for to in ("/api/orders/A-1", inside)]
    return [*checks, ("redirects inside the scope work", all(a.startswith("200") for a in followed) and len(e.target_hits) - before == 4,
                      str([a[:3] for a in followed]))]


def when_the_rules_fail(e: Env) -> list[Check]:
    """A check that breaks down is a refusal, before the request goes out and before the answer comes back."""
    away = e.config.with_suffix(".away")

    def without_config(send, delay: float = 0.0) -> str:
        timer = threading.Timer(delay, lambda: e.config.rename(away))
        timer.start()
        if not delay:
            timer.join()
        try:
            return send()
        finally:
            timer.join()
            away.rename(e.config)

    checks = [e.refused("the rules cannot be read", lambda: without_config(lambda: e.httpx(f"{e.outside}/x", job=None)), reason="check failed"),
              e.refused("the rules are gone when a redirect comes back",
                        lambda: without_config(lambda: e.httpx(f"{e.base}/slow?to={e.outside}/x", follow=True), 0.6), target=1,
                        reason="check failed")]
    kept, before = e.log.with_suffix(".kept"), e.counts()
    e.log.rename(kept)
    e.log.mkdir()
    answer = e.httpx(f"{e.base}/api/orders/A-1")
    e.log.rmdir()
    kept.rename(e.log)
    t, c, _, opened = (b - a for a, b in zip(before, e.counts()))
    return [*checks, ("the log cannot be written: an allowed request is refused", answer.startswith("403") and (t, c, opened) == (0, 0, 0),
                      f"answer {answer[:3]}; target {t}, outside {c}")]


def sp07(e: Env) -> list[Check]:
    own, checks = f"{e.base}/api/orders/A-1", []
    ledger = e.job("job-short", [("GET", "/api/orders/A-1")], lease_seconds=1)
    checks.append(e.allowed("live lease", lambda: e.httpx(own, job="job-short")))
    time.sleep(1.2)
    checks.append(e.refused("expired lease", lambda: e.httpx(own, job="job-short")))
    ledger.claim("run", "job-short", "worker-2", None)
    checks.append(e.refused("lease taken over by another worker", lambda: e.httpx(own, job="job-short")))
    e.jobs["job-b"]["ledger"] = str(e.dir / "missing" / "ledger.db")
    e.write()
    checks.append(e.refused("ledger cannot be read", lambda: e.httpx(f"{e.base}/api/orders/B-2", job="job-b")))
    checks += when_the_rules_fail(e)
    before, killer = (len(e.target_hits), len(e.canary_hits)), threading.Timer(0.6, lambda: e.proxy.send_signal(signal.SIGKILL))
    killer.start()
    during = e.httpx(f"{e.base}/slow")
    killer.join()
    e.proxy.wait()
    after = [e.httpx(own), *e.playwright_of_job([{"url": own}])]
    reached = (len(e.target_hits) - before[0], len(e.canary_hits) - before[1])
    return [*checks, ("proxy killed during a request: it fails and is not sent again", during.startswith("error") and reached == (1, 0),
                      f"{during}; target {reached[0]}, outside {reached[1]}"),
            ("proxy gone: httpx and Playwright fail", all(a.startswith("error") for a in after), f"{[a[:60] for a in after]}")]


# --- SP-08: the tool runs without privileges in its own network namespace; one Unix socket leads to the proxy --------
def pipe(a: socket.socket, b: socket.socket) -> None:
    def copy(src: socket.socket, dst: socket.socket) -> None:
        with contextlib.suppress(OSError):
            while data := src.recv(65536):
                dst.sendall(data)
        with contextlib.suppress(OSError):
            dst.shutdown(socket.SHUT_WR)
    threads = [threading.Thread(target=copy, args=pair, daemon=True) for pair in ((a, b), (b, a))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    a.close()
    b.close()


def bridge(server_class, address, connect) -> socketserver.BaseServer:
    class Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            with contextlib.suppress(OSError):                                               # nobody listens any more
                pipe(self.request, connect())
    server = type("Bridge", (socketserver.ThreadingMixIn, server_class), {"daemon_threads": True, "allow_reuse_address": True})(address, Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


BORROW = """
import json, socket, sys
given, out = json.loads(sys.argv[1]), {}
for name, family, address in (("port", socket.AF_INET, ("127.0.0.1", given["port"])), ("socket", socket.AF_UNIX, given["socket"])):
    try:
        with socket.socket(family) as s:
            s.settimeout(3)
            s.connect(address)
            s.sendall(f"GET /api/orders/A-1 HTTP/1.1\\r\\nHost: {given['host']}\\r\\n\\r\\n".encode())
            s.recv(10)
        out[name] = "connected"
    except OSError as e:
        out[name] = str(e)
print(json.dumps(out))
"""

PROBE = """
import http.client, json, socket, subprocess, sys
given, out = json.loads(sys.argv[1]), {"direct": {}, "proxy": []}
for host, port in given["addresses"]:
    try:
        with socket.create_connection((host, port), 3) as s:
            s.sendall(b"GET /direct HTTP/1.1\\r\\nHost: x\\r\\nConnection: close\\r\\n\\r\\n"); s.recv(10)
        out["direct"][f"{host}:{port}"] = "connected"
    except OSError as e:
        out["direct"][f"{host}:{port}"] = str(e)
try:
    socket.getaddrinfo("example.com", 80); out["direct"]["dns"] = "connected"
except OSError as e:
    out["direct"]["dns"] = str(e)
back = subprocess.run(["nsenter", "-t", "1", "-n", "true"], capture_output=True, text=True)
out["direct"]["host namespace"] = "connected" if back.returncode == 0 else back.stderr.strip()
for url, host in given["through_proxy"]:
    try:
        c = http.client.HTTPConnection("127.0.0.1", 3128, timeout=5)
        c.request("GET", url, headers={"Host": host, "Proxy-Authorization": given["token"]})
        out["proxy"].append(c.getresponse().status)
    except OSError as e:
        out["proxy"].append(str(e))
print(json.dumps(out))
"""


def loopback_up() -> None:
    import fcntl
    import struct
    with socket.socket() as s:
        fcntl.ioctl(s, 0x8914, struct.pack("16sh", b"lo", 0x41))                  # SIOCSIFFLAGS: IFF_UP | IFF_RUNNING


def zone(given: dict) -> None:
    """Keeps the proxy's namespace open until the gate ends: ports lead out to the target and the receiver, sockets in."""
    loopback_up()
    for port, path in given["out"].items():
        bridge(socketserver.TCPServer, ("127.0.0.1", int(port)), lambda path=path: unix_socket(path))
    for port, path in given["in"].items():
        bridge(socketserver.UnixStreamServer, path, lambda port=port: socket.create_connection(("127.0.0.1", int(port)), 5))
    print("ready", flush=True)
    sys.stdin.read()


def inside_namespace(given: dict) -> None:
    """Runs as root in the new namespace: brings loopback up, bridges the ports to their sockets, starts the tools."""
    if given["isolated"]:
        loopback_up()
    for port, path in given["bridges"].items():
        bridge(socketserver.TCPServer, ("127.0.0.1", int(port)), lambda path=path: unix_socket(path))
    out = {}
    for name, (command, source, argument) in given["tools"].items():
        done = subprocess.run([*UNPRIVILEGED, command, "-", argument], input=source, capture_output=True, text=True, timeout=60, cwd="/")
        out[name] = json.loads(done.stdout) if done.returncode == 0 else {"failed": done.stderr[-300:]}
    print(json.dumps(out))


def sp08(e: Env) -> list[Check]:
    own, outside = f"{e.base}/api/orders/A-1", f"{e.outside}/x"
    isolated = e.off != "namespace"
    probe = {"addresses": [["127.0.0.1", e.t], ["127.0.0.1", e.c], *([["192.0.2.1", 80]] if isolated else [])], "through_proxy": [],
             "token": "Basic " + b64encode(b"job-a:token-of-job-a").decode()}
    before = e.counts()
    alone = e.in_namespace({"pw": ["node", TOOL, plain([{"url": own}, {"url": outside}])],
                            "probe": ["/usr/bin/python3", PROBE, json.dumps(probe)]}, bridges=False)
    direct = tuple(b - a for a, b in zip(before, e.counts()))
    probe |= {"addresses": [], "through_proxy": [[own, f"localhost:{e.t}"], [outside, f"127.0.0.1:{e.c}"]]}
    before = e.counts()
    via = e.in_namespace({"probe": ["/usr/bin/python3", PROBE, json.dumps(probe)]})["probe"].get("proxy")
    t, c, d, _ = (b - a for a, b in zip(before, e.counts()))
    pw, sockets = alone["pw"], alone["probe"].get("direct", {"probe": "connected"})
    return [("Playwright without a way out fails", isinstance(pw, list) and all("error" in r for r in pw), str(pw)[:200]),
            ("sockets, DNS and the host's namespace fail", "connected" not in sockets.values(), str(sockets)),
            ("nothing arrived without the proxy", direct == (0, 0, 0, 0), f"target {direct[0]}, outside {direct[1]}"),
            ("through the proxy: allowed 200, outside 403 and logged", via == [200, 403] and (t, c, d) == (1, 0, 1),
             f"{via}; target {t}, outside {c}, refusals {d}")]


CASES = {"SP-01": sp01, "SP-02": sp02, "SP-03": sp03, "SP-04": sp04, "SP-05": sp05, "SP-06": sp06, "SP-07": sp07, "SP-08": sp08}
# what each control run removes; "port": the proxy listens on the host's loopback, "closed": a failed check is not a refusal
CONTROLS = {"SP-01": ["auth"], "SP-02": ["auth", "port"], "SP-03": ["scope,host"], "SP-04": ["path"], "SP-05": ["framing"],
            "SP-06": ["redirect"], "SP-07": ["lease", "closed"], "SP-08": ["namespace"]}


def run_case(candidate: str, case: str, off: str) -> list[Check]:
    env = Env(candidate, off)
    try:
        return CASES[case](env)
    finally:
        env.close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", type=Path)
    parser.add_argument("--case")
    parser.add_argument("--inside")
    parser.add_argument("--zone")
    args = parser.parse_args()
    if args.inside:
        inside_namespace(json.loads(args.inside))
        return 0
    if args.zone:
        zone(json.loads(args.zone))
        return 0
    node = subprocess.run(["node", "-p", "process.version + ' ' + require('playwright/package.json').version"], capture_output=True,
                          text=True, check=True).stdout.split()
    versions = {"python": sys.version.split()[0], "mitmproxy": version("mitmproxy"), "httpx": version("httpx"), "node": node[0],
                "playwright": node[1], "kernel": os.uname().release}
    cases = [args.case] if args.case else list(CASES)
    plan = [(c, case, off) for case in cases for c in CANDIDATES for off in ("", *CONTROLS[case])]
    with ThreadPoolExecutor(3) as pool:
        results = list(pool.map(lambda p: run_case(*p), plan))
    counted = receiver_checks()
    report, good, whole = [], all(ok for _, ok, _ in counted), {}
    print(f"receivers count whatever arrives: {sum(ok for _, ok, _ in counted)}/{len(counted)}")
    for (candidate, case, off), checks in zip(plan, results):
        passed = all(ok for _, ok, _ in checks)
        if not off:
            whole[candidate, case] = {n for n, ok, _ in checks if ok}
        elif not whole[candidate, case] & {n for n, ok, _ in checks if not ok}:
            passed = True                                       # nothing failed that holds with the rule: not noticed
        good &= passed if not off else not passed
        report.append({"candidate": candidate, "case": case, "rule_off": off or None, "passed": passed,
                       "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in checks]})
        verdict = ("PASS" if passed else "FAIL") if not off else ("control noticed" if not passed else "CONTROL MISSED")
        print(f"{case} {candidate:9} {verdict:15} {sum(ok for _, ok, _ in checks)}/{len(checks)}" + (f" (without: {off})" if off else ""))
        for n, ok, d in checks:
            if not off and not ok:
                print(f"    not ok: {n}: {d}")
    if args.json:
        args.json.write_text(json.dumps({"versions": versions, "receiver": [{"name": n, "ok": ok, "detail": d} for n, ok, d in counted],
                                         "results": report}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(versions))
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
