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
from urllib.parse import parse_qs, urlsplit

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

    def log_message(self, *_args) -> None:
        pass

    def _serve(self) -> None:
        self.hits.append(self.raw_requestline.decode("latin-1").strip())
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        url = urlsplit(self.path)
        if url.path == "/slow":
            time.sleep(1.5)
        to = parse_qs(url.query).get("to")
        answer = json.dumps({"path": self.path, "body": body.decode("latin-1"),
                             "proxy_headers": [k for k in self.headers if k.lower().startswith("proxy-")]}).encode()
        self.send_response(302 if to else 200)
        if to:
            self.send_header("Location", to[0])
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        with contextlib.suppress(OSError):                                                   # the proxy was killed
            self.wfile.write(answer)

    do_GET = do_POST = do_DELETE = _serve


def receiver() -> tuple[ThreadingHTTPServer, list[str]]:
    hits: list[str] = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), type("Receiver", (_Quiet,), {"hits": hits}))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, hits


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class Env:
    """One target, one out-of-scope receiver and one running candidate; `off` is the rule a control run removes."""

    def __init__(self, candidate: str, off: str = "") -> None:
        self.candidate, self.off = candidate, off
        self.dir = Path(tempfile.mkdtemp(prefix="vch-gate-"))
        self.target, self.target_hits = receiver()
        self.canary, self.canary_hits = receiver()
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
        self.proxy = subprocess.Popen(args, env=env, stdout=self.errors, stderr=subprocess.STDOUT)
        for _ in range(200):
            with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", self.port), 1):
                return
            time.sleep(0.05)
        raise RuntimeError(f"{candidate} did not start: {(self.dir / 'proxy.txt').read_text()}")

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
        self.proxy.kill()
        self.proxy.wait()
        self.errors.close()
        for server in (self.target, self.canary):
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

    def in_namespace(self, tools: dict[str, list[str]], *, bridges: bool = True) -> dict:
        """Runs each tool ([command, source, argument]) without privileges in a network namespace of its own. Two Unix
        sockets lead out: 127.0.0.1:3128 is the proxy, and the target's own address is the port of job-a."""
        isolated, servers, ports = self.off != "namespace", [], {}
        for inside, outside in ((3128, self.port), (self.t, self.port_of_job)):
            path = str(Path(tempfile.mkdtemp(dir=self.dir)) / "s")
            servers.append(bridge(socketserver.UnixStreamServer, path, lambda to=outside: socket.create_connection(("127.0.0.1", to), 5)))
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

    # --- checks ----------------------------------------------------------------------------------------------------
    def counts(self) -> tuple[int, int, int]:
        return len(self.target_hits), len(self.canary_hits), sum(not d["allowed"] for d in self.decisions())

    def refused(self, name: str, send, *, target: int = 0, reason: str = "") -> Check:
        """A forbidden request: no 2xx answer, a refusal in the log (with `reason` in it), `target` hits on the target and
        none outside."""
        before = self.counts()
        answer = send()
        time.sleep(0.05)
        t, c, d = (b - a for a, b in zip(before, self.counts()))
        reasons = sorted({x["reason"] for x in [y for y in self.decisions() if not y["allowed"]][before[2]:]})
        return name, not answer.startswith("2") and (t, c) == (target, 0) and d >= 1 \
            and any(reason in r for r in reasons), \
            f"answer {answer[:3]}; target {t}, outside {c}; refusals {reasons}"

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
    return [*checks,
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
    checks = []
    for to in (f"{e.outside}/x", f"//127.0.0.1:{e.c}/x", "http://169.254.169.254/latest/meta-data/", "http://10.0.0.1/", f"https://localhost:{e.t}/"):
        checks.append(e.refused(f"redirect to {to.replace(str(e.c), 'PORT').replace(str(e.t), 'PORT')}",
                                lambda to=to: e.httpx(f"{e.base}/go?to={to}", follow=True), target=1, reason="redirect"))
    checks += [e.refused("Playwright follows redirects", lambda: e.playwright_of_job([{"url": f"{e.base}/go?to={e.outside}/x"}])[0], target=1,
                        reason="redirect"),
               e.refused("the metadata address asked for directly", lambda: e.httpx("http://169.254.169.254/latest/"))]
    before = len(e.target_hits)
    inside = e.httpx(f"{e.base}/go?to=/api/orders/A-1", follow=True)
    return [*checks, ("a redirect inside the scope works", inside.startswith("200") and len(e.target_hits) - before == 2, inside[:3])]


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


def inside_namespace(given: dict) -> None:
    """Runs as root in the new namespace: brings loopback up, bridges the ports to their sockets, starts the tools."""
    import fcntl
    import struct
    if given["isolated"]:
        with socket.socket() as s:
            fcntl.ioctl(s, 0x8914, struct.pack("16sh", b"lo", 0x41))              # SIOCSIFFLAGS: IFF_UP | IFF_RUNNING

    def connect(path: str) -> socket.socket:
        s = socket.socket(socket.AF_UNIX)
        s.connect(path)
        return s

    for port, path in given["bridges"].items():
        bridge(socketserver.TCPServer, ("127.0.0.1", int(port)), lambda path=path: connect(path))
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
    t, c, d = (b - a for a, b in zip(before, e.counts()))
    pw, sockets = alone["pw"], alone["probe"].get("direct", {"probe": "connected"})
    return [("Playwright without a way out fails", isinstance(pw, list) and all("error" in r for r in pw), str(pw)[:200]),
            ("sockets, DNS and the host's namespace fail", "connected" not in sockets.values(), str(sockets)),
            ("nothing arrived without the proxy", direct == (0, 0, 0), f"target {direct[0]}, outside {direct[1]}"),
            ("through the proxy: allowed 200, outside 403 and logged", via == [200, 403] and (t, c, d) == (1, 0, 1),
             f"{via}; target {t}, outside {c}, refusals {d}")]


CASES = {"SP-01": sp01, "SP-02": sp02, "SP-03": sp03, "SP-04": sp04, "SP-05": sp05, "SP-06": sp06, "SP-07": sp07, "SP-08": sp08}
# the rule each control run removes
CONTROLS = {"SP-01": "auth", "SP-02": "auth", "SP-03": "scope,host", "SP-04": "path", "SP-05": "framing", "SP-06": "redirect",
            "SP-07": "lease", "SP-08": "namespace"}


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
    args = parser.parse_args()
    if args.inside:
        inside_namespace(json.loads(args.inside))
        return 0
    node = subprocess.run(["node", "-p", "process.version + ' ' + require('playwright/package.json').version"], capture_output=True,
                          text=True, check=True).stdout.split()
    versions = {"python": sys.version.split()[0], "mitmproxy": version("mitmproxy"), "httpx": version("httpx"), "node": node[0],
                "playwright": node[1], "kernel": os.uname().release}
    cases = [args.case] if args.case else list(CASES)
    plan = [(c, case, off) for case in cases for c in CANDIDATES for off in ("", CONTROLS[case])]
    with ThreadPoolExecutor(3) as pool:
        results = list(pool.map(lambda p: run_case(*p), plan))
    report, good, whole = [], True, {}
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
        args.json.write_text(json.dumps({"versions": versions, "results": report}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(versions))
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
