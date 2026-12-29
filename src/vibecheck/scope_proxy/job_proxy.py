# SPDX-License-Identifier: Apache-2.0
"""The Scope Proxy of B4: opens and closes the proxy of a job (docs/08 sections 2.3 and 11.7, #310).

Every job gets a process of its own that knows only this job, so the token of one job is worth nothing at the proxy of
another; it asks for the job's lease and the stop file before every request (#311). MVP-1: local targets over plain http.
The rate is the executor's (executor.http_executor, #314).

A tool in a container (#318) cannot show a token: Playwright asks a proxy for a tunnel even to a target over plain http,
and that is refused. Its job gets an entry instead (open_tool_job): the proxy runs in a network namespace of its own and
listens there without a token, and only the sockets of a directory of this user lead to it. The container has no network
at all and that directory (sandbox.tool_container)."""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import ipaddress
import json
import os
import re
import secrets
import select
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any
from urllib.parse import urlsplit

from .. import safety
from ..errors import ConfigInvalid, SandboxInfraError, ScopeViolation
from ..executor.dispatch import DispatchJournal, SendPermit, SendRefused
from .job_rules import JobScope, Target

PYTHON_ENV = "VIBECHECK_SCOPE_PROXY_PYTHON"
START_SECONDS = 30.0
STOP_SECONDS = 10.0
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
# The package comes last on the path: the environment of the proxy keeps its own versions of everything else.
_PROGRAM = "import sys; sys.path.append(sys.argv[1]); from vibecheck.scope_proxy.mitm_process import main; main()"
Resolver = Callable[[str, int], list[str]]


class ProxyNotStarted(SandboxInfraError):
    """It says nothing about the target."""


def _addresses(host: str, port: int) -> list[str]:
    return list(dict.fromkeys(str(a[4][0]) for a in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)))


def pin(host: str, port: int, *, local: bool, edge_ip_ranges: list[str] | None = None, resolver: Resolver = _addresses) -> list[str]:
    """The addresses of `host`, resolved once. One address that is not allowed refuses them all."""
    try:
        found = resolver(host, port)
    except OSError as exc:
        raise SandboxInfraError(f"{host} cannot be resolved") from exc
    if not found:
        raise SandboxInfraError(f"{host} has no address")
    for address in found:
        # ip_problem allows loopback besides the public addresses; a local target is on this host and nowhere else
        problem = safety.ip_problem(address, local_target=True) if local else safety.ip_in_ranges(address, edge_ip_ranges)
        if local and problem is None and not ipaddress.ip_address(address).is_loopback:
            problem = f"{address} is not this host"
        if problem:
            raise ScopeViolation(f"{host}: {problem}")
    return found


def _first_that_answers(host: str, port: int, addresses: list[str]) -> str:
    for address in addresses:
        try:
            with socket.create_connection((address, port), 2):
                return address
        except OSError:
            continue
    raise SandboxInfraError(f"nothing answers at {host}:{port}")


def local_address(target_id: str, roe: Mapping[str, Any]) -> tuple[str, int]:
    """The host and the port of a target the proxy supports, or ScopeViolation. Nothing is looked up or connected to."""
    target = next((t for t in roe.get("targets") or [] if t.get("id") == target_id), None)
    if target is None or target.get("kind") != "http":
        raise ScopeViolation(f"{target_id} is not an http target of the ROE")
    url, host = urlsplit(target.get("base_url") or ""), safety.target_host(target)
    if url.scheme != "http" or host not in safety.LOCAL_TEST_HOSTS:
        raise ScopeViolation(f"{target_id}: only a local target over http is supported (MVP-1)")
    if url.path not in ("", "/") or url.query or url.fragment or "@" in url.netloc:
        raise ScopeViolation(f"{target_id}: base_url must be a host and a port")
    if safety.host_excluded(host, (roe.get("exclusions") or {}).get("hosts")):
        raise ScopeViolation(f"{target_id}: the host is in ROE exclusions.hosts")
    return host, url.port or 80


def _target(target_id: str, roe: Mapping[str, Any], resolver: Resolver) -> Target:
    host, port = local_address(target_id, roe)
    return Target(target_id, host, port, _first_that_answers(host, port, pin(host, port, local=True, resolver=resolver)))


def scope_of(run_id: str, job_id: str, testcase: Mapping[str, Any], roe: Mapping[str, Any], seed_manifest: dict[str, Any] | None,
             proven_reads: set[tuple[str, str]] | None, expires_at: str, token_sha256: str,
             permit: SendPermit, resolver: Resolver = _addresses) -> JobScope:
    allowlist = tuple(testcase["request_allowlist"])
    seeds = (seed_manifest or {}).get("seeds") or {}
    return JobScope(
        run_id=run_id, job_id=job_id, token_sha256=token_sha256,
        targets=tuple(_target(t, roe, resolver) for t in sorted({e["target_id"] for e in allowlist})), allowlist=allowlist,
        resolve={"{seed:" + key + "}": seed["id"] for key, seed in seeds.items() if isinstance(seed.get("id"), str) and seed["id"]},
        excluded_paths=tuple((roe.get("exclusions") or {}).get("paths") or ()),
        graphql_paths={target: sorted(paths) for target, paths in safety.graphql_paths(dict(roe)).items()},
        seed_manifest=seed_manifest, proven_reads=tuple(sorted(proven_reads or ())),
        max_requests=testcase["rate_limit"]["max_requests"], expires_at=expires_at, permit=permit)


@dataclass(frozen=True)
class Endpoint:
    """Where the tool of a job sends its requests. The token exists only here and in the hands of that tool."""

    url: str
    user: str
    token: str = field(repr=False)

    @property
    def authorization(self) -> str:
        """The Proxy-Authorization header."""
        return "Basic " + base64.b64encode(f"{self.user}:{self.token}".encode()).decode()


@dataclass(frozen=True)
class ToolEntry:
    """Where the tool container of a job sends its requests. `directory` is all the container gets of the network: one
    socket for each target, named after the port the target has (`<port>.sock`). Who gets into the directory is the job."""

    directory: Path
    ports: tuple[int, ...]


@dataclass(frozen=True)
class JobTraffic:
    """What a closed job did. `stopped_early`: the proxy had ended by itself or its log is broken, so requests
    may have failed for that alone and `refused` may be too low."""

    sent: int
    refused: int
    stopped_early: bool
    request_log: Path
    request_log_sha256: str


@dataclass
class _Running:
    process: subprocess.Popen[str]
    log: Path
    messages: IO[str]
    sockets: _Sockets | None = None


def _own_network() -> list[str]:
    """The command that starts a program in a network namespace of its own. As root, or else in a user namespace."""
    if sys.platform != "linux":
        raise ProxyNotStarted("the entry of a tool container needs the network namespaces of Linux")
    unshare = shutil.which("unshare")
    if unshare is None:
        raise ProxyNotStarted("the entry of a tool container needs unshare(1)")
    return [unshare, "--net"] if os.geteuid() == 0 else [unshare, "--user", "--map-root-user", "--net"]


def _pipe(a: socket.socket, b: socket.socket) -> None:
    def copy(source: socket.socket, sink: socket.socket) -> None:
        with suppress(OSError):
            while data := source.recv(65536):
                sink.sendall(data)
        with suppress(OSError):
            sink.shutdown(socket.SHUT_WR)

    back = threading.Thread(target=copy, args=(b, a), daemon=True)
    back.start()
    copy(a, b)
    back.join()


class _Sockets:
    """The directory of an entry. `in/`: what the tool container gets. `out/`: where the proxy, which has no network of its
    own, leaves for the targets; this process connects to the pinned address of each."""

    base: Path
    paths: dict[str, dict[str, str]]
    servers: list[socketserver.BaseServer]

    def __init__(self, targets: tuple[Target, ...]) -> None:
        if sys.platform == "win32":
            raise ProxyNotStarted("the entry of a tool container needs the network namespaces of Linux")
        if len({t.port for t in targets}) != len(targets):
            raise ScopeViolation("two targets of a job on one port: a tool container tells them apart by the port alone")
        self.base = Path(tempfile.mkdtemp(prefix="vch-entry-"))            # 0700; short: the path of a socket has 107 bytes
        self.servers = []
        (self.base / "in").mkdir(mode=0o700)
        (self.base / "out").mkdir(mode=0o700)
        self.paths = {"in": {t.target_id: str(self.base / "in" / f"{t.port}.sock") for t in targets},
                      "out": {t.target_id: str(self.base / "out" / f"{t.port}.sock") for t in targets}}
        try:
            for t in targets:
                self.servers.append(self._leads_to(self.paths["out"][t.target_id], (t.ip, t.port)))
        except BaseException:
            self.close()
            raise

    @staticmethod
    def _leads_to(path: str, address: tuple[str, int]) -> socketserver.BaseServer:
        if sys.platform == "win32":
            raise ProxyNotStarted("the entry of a tool container needs the network namespaces of Linux")

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                try:
                    far = socket.create_connection(address, 5)
                except OSError:
                    return                                              # the proxy sees the connection end: no answer
                with far:
                    far.settimeout(None)
                    _pipe(self.request, far)

        server: socketserver.BaseServer = type("Server", (socketserver.ThreadingMixIn, socketserver.UnixStreamServer),
                                               {"daemon_threads": True})(path, Handler)
        os.chmod(path, 0o600)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        return server

    def close(self) -> None:
        for server in self.servers:
            server.shutdown()
            server.server_close()
        self.servers.clear()
        shutil.rmtree(self.base, ignore_errors=True)


class JobProxies:
    """The open jobs of this process. `log_dir`: where the request logs stay (Z3, class C)."""

    def __init__(self, log_dir: Path, *, python: str | None = None, resolver: Resolver = _addresses) -> None:
        self._log_dir = log_dir
        self._python = python or os.environ.get(PYTHON_ENV)
        self._resolver = resolver
        self._jobs: dict[tuple[str, str], _Running] = {}
        self._opening: dict[tuple[str, str], object] = {}       # closing a job that is still starting takes it out of here
        self._killed: set[str] = set()                          # runs that open no proxy any more
        self._lock = threading.Lock()

    def open_job(self, run_id: str, job_id: str, testcase: Mapping[str, Any], roe: Mapping[str, Any], *, expires_at: str,
                 permit: SendPermit, seed_manifest: dict[str, Any] | None = None, proven_reads: set[tuple[str, str]] | None = None) -> Endpoint:
        """`testcase` is an approved one: what may be approved at all is not decided here. SendRefused when `permit`, which
        the proxy asks before every request, already lets nothing out."""
        token = secrets.token_hex(32)
        port = self._open(run_id, job_id, testcase, roe, expires_at, permit, seed_manifest, proven_reads,
                          hashlib.sha256(token.encode()).hexdigest(), "token")["port"]
        return Endpoint(f"http://127.0.0.1:{port}", job_id, token)

    def open_tool_job(self, run_id: str, job_id: str, testcase: Mapping[str, Any], roe: Mapping[str, Any], *, expires_at: str,
                      permit: SendPermit, seed_manifest: dict[str, Any] | None = None,
                      proven_reads: set[tuple[str, str]] | None = None) -> ToolEntry:
        """As open_job, for a tool that runs in a container (#318). ProxyNotStarted where no network namespace can be made:
        the job is not run then, and never with a listener that other programs of this host reach."""
        self._open(run_id, job_id, testcase, roe, expires_at, permit, seed_manifest, proven_reads, "", "socket")
        with self._lock:
            sockets = self._jobs[(run_id, job_id)].sockets
        assert sockets is not None
        return ToolEntry(sockets.base / "in", tuple(sorted(int(Path(p).stem) for p in sockets.paths["in"].values())))

    def _open(self, run_id: str, job_id: str, testcase: Mapping[str, Any], roe: Mapping[str, Any], expires_at: str, permit: SendPermit,
              seed_manifest: dict[str, Any] | None, proven_reads: set[tuple[str, str]] | None, token_sha256: str, entry: str) -> dict[str, Any]:
        if not self._python:
            raise ConfigInvalid(f"{PYTHON_ENV} does not name the Python that has requirements-mitmproxy.txt")
        if not _ID.fullmatch(run_id) or not _ID.fullmatch(job_id):
            raise ScopeViolation("a run or job id that cannot name a file")
        if (permit.lease.run_id, permit.lease.job_id) != (run_id, job_id):
            raise ScopeViolation(f"the lease is not the one of {run_id}/{job_id}")
        permit.check()
        DispatchJournal(Path(permit.ledger))                    # the ledger exists; its journal may not
        scope = dataclasses.replace(scope_of(run_id, job_id, testcase, roe, seed_manifest, proven_reads, expires_at,
                                             token_sha256, permit, self._resolver), entry=entry)
        key, mark = (run_id, job_id), object()
        with self._lock:
            if run_id in self._killed:
                raise SendRefused("stopped", f"{run_id} was stopped: no proxy is opened for {job_id}")
            if key in self._jobs or key in self._opening:
                raise ScopeViolation(f"{run_id}/{job_id} already has a proxy")
            self._opening[key] = mark
        running = None
        try:
            running, told = self._start(scope)                  # without the lock: closing the other jobs must not wait for it
        finally:
            with self._lock:
                wanted = self._opening.get(key) is mark
                if wanted:
                    del self._opening[key]
                    if running is not None:
                        self._jobs[key] = running
        if not wanted:
            _tell_to_end(running)
            _wait(running)
            raise SandboxInfraError(f"{run_id}/{job_id} was closed while its proxy was starting")
        return told

    def _start(self, scope: JobScope) -> tuple[_Running, dict[str, Any]]:
        self._log_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        log = self._log_dir / f"{scope.run_id}.{scope.job_id}.{secrets.token_hex(4)}.jsonl"
        opened = {"event": "opened", "run_id": scope.run_id, "job_id": scope.job_id, "expires_at": scope.expires_at,
                  "targets": [{"target_id": t.target_id, "host": t.host, "port": t.port, "ip": t.ip} for t in scope.targets]}
        with os.fdopen(os.open(log, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
            f.write(json.dumps(opened) + "\n")
        assert self._python is not None
        messages = tempfile.TemporaryFile("w+", encoding="utf-8", errors="replace")
        # nothing of our environment: it may hold credentials, and a proxy setting would send requests elsewhere
        environment = {k: os.environ[k] for k in ("SYSTEMROOT", "LD_LIBRARY_PATH") if k in os.environ}
        sockets, given = None, {"scope": scope.to_dict(), "log": str(log.resolve())}
        try:
            command = [self._python, "-I", "-c", _PROGRAM, str(Path(__file__).resolve().parents[2])]
            if scope.entry == "socket":
                command = [*_own_network(), *command]
                sockets = _Sockets(scope.targets)
                given["sockets"] = sockets.paths
            process = subprocess.Popen(command, env=environment,
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=messages, text=True, cwd=self._log_dir)
        except OSError as exc:
            messages.close()
            if sockets is not None:
                sockets.close()
            raise ProxyNotStarted(f"the Scope Proxy did not start: {exc}") from exc
        except BaseException:
            messages.close()
            raise
        running = _Running(process, log, messages, sockets)
        assert process.stdin is not None and process.stdout is not None
        try:
            process.stdin.write(json.dumps(given) + "\n")
            process.stdin.flush()
            ready, _, _ = select.select([process.stdout], [], [], START_SECONDS)
            told = json.loads(process.stdout.readline() if ready else "")
            if ("sockets" if sockets is not None else "port") not in told:
                raise KeyError("the proxy did not say where it listens")
            return running, told
        except BaseException as exc:
            process.kill()
            process.wait()
            if sockets is not None:
                sockets.close()
            messages.seek(0)
            told = messages.read()[-500:]
            with suppress(OSError):         # what was not read by a program that ended at once
                process.stdin.close()
            process.stdout.close()
            messages.close()
            if isinstance(exc, (OSError, ValueError, KeyError)):
                raise ProxyNotStarted(f"the Scope Proxy did not start: {told}") from exc
            raise

    def request_log(self, run_id: str, job_id: str) -> Path:
        """The request log of an open job, for the tool that sends its requests (client.JobClient)."""
        with self._lock:
            return self._jobs[(run_id, job_id)].log

    def close_job(self, run_id: str, job_id: str) -> JobTraffic:
        with self._lock:
            if self._opening.pop((run_id, job_id), None) is not None:
                raise SandboxInfraError(f"{run_id}/{job_id} was still starting; its proxy is not opened")
            running = self._jobs.pop((run_id, job_id))
        early = _tell_to_end(running)
        return _traffic(running, _wait(running) or early)

    def close_all(self, run_id: str) -> dict[str, JobTraffic]:
        """Every proxy of the run is stopped before the first log is read, and before anything is raised."""
        with self._lock:
            for key in [k for k in self._opening if k[0] == run_id]:
                del self._opening[key]
            jobs = {key[1]: self._jobs.pop(key) for key in [k for k in self._jobs if k[0] == run_id]}
        told = {job: _tell_to_end(running) for job, running in jobs.items()}
        early = {job: _wait(running) or told[job] for job, running in jobs.items()}
        out, unread = {}, []
        for job, running in jobs.items():
            try:
                out[job] = _traffic(running, early[job])
            except SandboxInfraError as exc:
                unread.append(str(exc))
        if unread:
            raise SandboxInfraError(f"every proxy of {run_id} is stopped, but: {'; '.join(unread)}")
        return out

    def kill(self, run_id: str) -> dict[str, JobTraffic]:
        """Stop the run: its proxies end, and none is opened again. The proxies another process opened stop at the stop file."""
        with self._lock:
            self._killed.add(run_id)
        return self.close_all(run_id)


def _tell_to_end(running: _Running) -> bool:
    """The proxy ends when its stdin closes. True: it had ended before."""
    assert running.process.stdin is not None
    try:
        running.process.stdin.close()
    except OSError:
        return True
    return False


def _wait(running: _Running) -> bool:
    """True: it did not end well."""
    process = running.process
    try:
        early = process.wait(STOP_SECONDS) != 0
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        early = True
    assert process.stdout is not None
    process.stdout.close()
    running.messages.close()
    if running.sockets is not None:
        running.sockets.close()
    return early


def _traffic(running: _Running, early: bool) -> JobTraffic:
    try:
        data = running.log.read_bytes()
    except OSError as exc:
        raise SandboxInfraError(f"the request log {running.log.name} cannot be read") from exc
    events = [_event(line) for line in data.splitlines()]
    return JobTraffic(events.count("sent"), events.count("refused"), early or None in events, running.log,
                      "sha256:" + hashlib.sha256(data).hexdigest())


def _event(line: bytes) -> str | None:
    """None: a line that was cut."""
    try:
        return str(json.loads(line)["event"])
    except (ValueError, KeyError, TypeError):
        return None
