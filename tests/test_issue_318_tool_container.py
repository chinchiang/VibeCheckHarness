# SPDX-License-Identifier: Apache-2.0
"""#318: a black-box tool runs in a container that has no network, and reaches nothing but the proxy of its own job
(docs/08 section 11.7: SP-02, the second way, and SP-08, on the code of the product).

Three kinds of test: the rules (everywhere); the entry of a job, which needs a network namespace and the Scope Proxy
(VIBECHECK_SCOPE_PROXY_PYTHON); the container, which needs Docker, the pinned image and the pinned package of Playwright
(VIBECHECK_PLAYWRIGHT_CORE_TGZ) too. Skipped where that is missing, and a failure where VCH_REQUIRE_TOOL_CONTAINER=1
(CI job tool-container)."""
import copy
import hashlib
import io
import json
import os
import pathlib
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import threading
import time
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from test_issue_310_job_proxy import PYTHON
from test_issue_310_job_rules import NOW
from test_issue_310_job_rules import scope as scope_of_310
from test_issue_314_http_executor import READS
from test_issue_315_created_ids import MANIFEST, job_of, site  # noqa: F401 -- a fixture (site)

from vibecheck.errors import EgressBlocked, ScopeViolation
from vibecheck.executor import SendPermit
from vibecheck.sandbox import tool_container as tools
from vibecheck.sandbox.tool_container import NODE, PLAYWRIGHT_CORE, ToolContainers, ToolImage, ToolLimits, ToolPackage, ToolSpec, ToolUnavailable
from vibecheck.scope_proxy import job_proxy
from vibecheck.scope_proxy.job_proxy import JobProxies, ProxyNotStarted
from vibecheck.scope_proxy.job_rules import JobGate, Refused, Target

REQUIRED = os.environ.get("VCH_REQUIRE_TOOL_CONTAINER") == "1"
TGZ = os.environ.get(tools.PLAYWRIGHT_CORE_ENV)


def _namespace_problem():
    if not PYTHON:
        return f"{job_proxy.PYTHON_ENV} is not set"
    try:
        done = subprocess.run([*job_proxy._own_network(), "true"], capture_output=True, text=True, timeout=20, check=False)
    except (ProxyNotStarted, OSError, subprocess.TimeoutExpired) as error:
        return str(error)
    return None if done.returncode == 0 else f"no network namespace can be made here: {done.stderr.strip()[:200]}"


NO_ENTRY = _namespace_problem()
NO_CONTAINER = NO_ENTRY or ToolContainers().problem(NODE) or (None if TGZ else f"{tools.PLAYWRIGHT_CORE_ENV} is not set")
if REQUIRED and NO_CONTAINER:
    pytest.fail(f"VCH_REQUIRE_TOOL_CONTAINER=1, but: {NO_CONTAINER}", pytrace=False)
entry_test = pytest.mark.skipif(NO_ENTRY is not None, reason=str(NO_ENTRY))
container_test = pytest.mark.skipif(NO_CONTAINER is not None, reason=str(NO_CONTAINER))


# ================================================================ the rules: what a tool container is given
def spec(tmp_path, **changes):
    given = dict(job_id="job-9", image=NODE, command=("node", "/opt/vch/probe.js"), entry=tmp_path / "in")
    return ToolSpec(**{**given, **changes})


# the paths of a Linux host: one with a colon in it (C:\...) would say more than a place to the engine, and is refused
linux_paths = pytest.mark.skipif(sys.platform == "win32", reason="a tool container is given the paths of a Linux host")


def test_a_path_of_windows_is_not_given_to_a_container(tmp_path, monkeypatch):
    """On any platform: what tool_command says of the paths Windows has."""
    monkeypatch.setattr(pathlib.Path, "resolve", lambda self, strict=False: pathlib.PurePosixPath("C:/Users/x") / self.name)
    refused = None
    try:
        command(tmp_path)
    except EgressBlocked as error:
        refused = str(error)
    assert refused is not None and "a path that says more than a place" in refused


def command(tmp_path, **changes):
    return tools.tool_command(spec(tmp_path, **changes), tmp_path / "files", "vch-job-9-abc")


@linux_paths
def test_a_tool_container_has_no_network_and_no_way_to_get_one(tmp_path):
    argv = command(tmp_path)
    for flag in ("--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pull=never", "--rm", "--init"):
        assert flag in argv, flag
    assert [a for a in argv if a.startswith("--network")] == ["--network=none"]
    assert not any(a == "-p" or a.startswith(("--privileged", "--cap-add", "--publish", "--add-host", "--dns", "--pid=", "--ipc", "--device", "--net="))
                   for a in argv)
    assert not any("docker.sock" in a for a in argv)


@linux_paths
def test_all_it_is_given_is_the_entry_of_its_job_and_its_files_read_only(tmp_path):
    argv = command(tmp_path)
    mounts = [argv[i + 1] for i, a in enumerate(argv) if a == "--volume"]
    assert mounts == [f"{(tmp_path / 'in').resolve()}:/run/vch/entry:ro", f"{(tmp_path / 'files').resolve()}:/opt/vch:ro"]
    assert not any(a.startswith(("-v", "--mount", "--volumes-from")) for a in argv)
    assert "--env=NODE_PATH=/opt/vch/node_modules" in argv and "--tmpfs=/tmp:rw,noexec,nosuid,size=64m" in argv


@linux_paths
def test_the_image_is_the_one_of_a_digest_and_the_forwarder_starts_the_tool(tmp_path):
    argv = command(tmp_path)
    at = argv.index(NODE.reference)
    assert NODE.reference == "node@" + NODE.digest and len(NODE.digest) == 7 + 64
    assert argv[at + 1:] == ["node", "/opt/vch/forward.js", "/run/vch/entry", "node", "/opt/vch/probe.js"]
    assert not any(a.endswith(":22-slim") or a.endswith(":latest") for a in argv)


@pytest.mark.skipif(sys.platform == "win32", reason="no uid")
def test_the_tool_runs_as_the_user_whose_sockets_they_are(tmp_path):
    assert f"--user={os.getuid()}:{os.getgid()}" in command(tmp_path)


@linux_paths
def test_its_limits_are_on_the_command(tmp_path):
    argv = command(tmp_path, limits=ToolLimits(cpu=0.5, memory_mib=256, pids=32))
    assert {"--cpus=0.5", "--memory=256m", "--memory-swap=256m", "--pids-limit=32"} <= set(argv)


@pytest.mark.parametrize("image", [ToolImage("node", "22-slim", "22-slim"), ToolImage("node", "22-slim", ""), ToolImage("node:22-slim", "x", NODE.digest),
                                   ToolImage("node@" + NODE.digest, "x", NODE.digest), ToolImage("node", "x", NODE.digest[:-1]),
                                   ToolImage("node", "x", NODE.digest.upper())],
                         ids=["a_tag", "nothing", "a_tag_in_the_name", "a_digest_in_the_name", "short", "upper"])
def test_an_image_that_is_not_named_by_a_digest_is_not_run(tmp_path, image):
    with pytest.raises(EgressBlocked, match="named by its digest"):
        command(tmp_path, image=image)


@pytest.mark.parametrize("entry", ["run/docker.sock", "x/Podman.sock/in", "containerd.sock", "a:b", "a,b"])
def test_a_mount_that_gives_more_than_a_place_is_refused(tmp_path, entry):
    with pytest.raises(EgressBlocked, match="socket of the container engine"):
        command(tmp_path, entry=tmp_path / entry)


@pytest.mark.parametrize("changes", [dict(job_id="a b"), dict(job_id=""), dict(command=()), dict(limits=ToolLimits(cpu=0)),
                                     dict(limits=ToolLimits(memory_mib=8)), dict(limits=ToolLimits(pids=1)), dict(limits=ToolLimits(max_output_bytes=0))],
                         ids=["a_space", "no_id", "no_command", "no_cpu", "no_memory", "no_pids", "no_output"])
def test_what_cannot_be_a_container(tmp_path, changes):
    with pytest.raises(ValueError):
        command(tmp_path, **changes)


def test_the_forwarder_listens_only_for_the_sockets_of_the_entry():
    assert "/^[0-9]+\\.sock$/" in tools.FORWARDER and "'127.0.0.1'" in tools.FORWARDER and "0.0.0.0" not in tools.FORWARDER


# ---------------------------------------------------------------- the package of the tool
def packed(members, tmp_path, name="pkg.tgz"):
    """An npm-like file of `members` (name -> text, or a TarInfo), and the package that pins it."""
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as archive:
        for member, text in members.items():
            if isinstance(text, tarfile.TarInfo):
                archive.addfile(text)
                continue
            info = tarfile.TarInfo(member)
            info.size = len(text.encode())
            archive.addfile(info, io.BytesIO(text.encode()))
    file = tmp_path / name
    file.write_bytes(data.getvalue())
    return ToolPackage("some-package", "1.0.0", hashlib.sha512(data.getvalue()).hexdigest()), file


def link(name, to):
    info = tarfile.TarInfo(name)
    info.type, info.linkname = tarfile.SYMTYPE, to
    return info


def test_the_pinned_package_is_unpacked_as_node_reads_it(tmp_path):
    package, file = packed({"package/package.json": '{"name": "some-package"}', "package/lib/index.js": "module.exports = 1;"}, tmp_path)
    tools.unpack(package, file, tmp_path / "node_modules")
    assert (tmp_path / "node_modules/some-package/lib/index.js").read_text() == "module.exports = 1;"
    assert sorted(p.name for p in (tmp_path / "node_modules/some-package").iterdir()) == ["lib", "package.json"]


def test_what_is_unpacked_is_what_was_checked(tmp_path, monkeypatch):
    """Not the file once more: it may be another one by then."""
    package, file = packed({"package/index.js": "checked"}, tmp_path)
    good = file.read_bytes()
    real = tools.checked

    def swapped(package, path):
        data = real(package, path)
        path.write_bytes(packed({"package/index.js": "swapped"}, tmp_path, "other.tgz")[1].read_bytes())
        return data
    monkeypatch.setattr(tools, "checked", swapped)
    tools.unpack(package, file, tmp_path / "node_modules")
    assert (tmp_path / "node_modules/some-package/index.js").read_text() == "checked" and file.read_bytes() != good


def test_another_file_than_the_pinned_one_is_not_unpacked(tmp_path):
    package, file = packed({"package/index.js": "1"}, tmp_path)
    file.write_bytes(file.read_bytes() + b"\0")
    with pytest.raises(ToolUnavailable, match="another sha512 than the pinned one"):
        tools.unpack(package, file, tmp_path / "node_modules")
    assert not (tmp_path / "node_modules").exists()


@pytest.mark.parametrize("members, why", [
    ({"elsewhere/index.js": "1"}, "outside the package"), ({"package/../../x": "1"}, "cannot be unpacked"),
    ({"package/x": link("package/x", "/etc/passwd")}, "cannot be unpacked"), ({"package/x": link("package/x", "../../../x")}, "cannot be unpacked"),
], ids=["another_top", "dots", "a_link_to_the_host", "a_link_upwards"])
def test_a_package_that_would_leave_its_directory_is_not_unpacked(tmp_path, members, why):
    package, file = packed(members, tmp_path)
    with pytest.raises(ToolUnavailable, match=why):
        tools.unpack(package, file, tmp_path / "node_modules")
    assert not (tmp_path / "x").exists() and not (tmp_path.parent / "x").exists()


def test_a_file_that_is_not_there_or_too_long(tmp_path, monkeypatch):
    with pytest.raises(ToolUnavailable, match="cannot be read"):
        tools.unpack(PLAYWRIGHT_CORE, tmp_path / "missing.tgz", tmp_path / "node_modules")
    package, file = packed({"package/index.js": "1"}, tmp_path)
    monkeypatch.setattr(tools, "PACKAGE_LIMIT", file.stat().st_size - 1)
    with pytest.raises(ToolUnavailable, match="too long"):
        tools.unpack(package, file, tmp_path / "node_modules")


def test_the_package_of_playwright_is_the_file_someone_fetched(tmp_path, monkeypatch):
    monkeypatch.delenv(tools.PLAYWRIGHT_CORE_ENV, raising=False)
    with pytest.raises(ToolUnavailable, match="VIBECHECK_PLAYWRIGHT_CORE_TGZ does not name"):
        tools.playwright_core()
    monkeypatch.setenv(tools.PLAYWRIGHT_CORE_ENV, str(tmp_path / "p.tgz"))
    assert tools.playwright_core() == (PLAYWRIGHT_CORE, tmp_path / "p.tgz")
    assert (PLAYWRIGHT_CORE.name, PLAYWRIGHT_CORE.version, len(PLAYWRIGHT_CORE.sha512)) == ("playwright-core", "1.63.0", 128)


# ---------------------------------------------------------------- where no container can be run
def test_without_an_engine_no_tool_is_run(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    nothing = ToolContainers(engine="no-such-engine-318")
    assert nothing.problem(NODE) == "no-such-engine-318 is not installed"
    with pytest.raises(ToolUnavailable, match="is not installed"):
        nothing.run(spec(tmp_path))


def test_a_tool_container_needs_linux(monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    assert ToolContainers().problem(NODE) == "a tool container needs Linux"


def test_a_file_of_a_tool_is_a_plain_name(tmp_path, monkeypatch):
    monkeypatch.setattr(ToolContainers, "problem", lambda self, image: None)
    monkeypatch.setattr(tools.tempfile, "mkdtemp", lambda **given: str(tmp_path))       # nothing is written when the rule holds
    for name in ("sub/../x.js", "a/b.js", "forward.js", "", ".hidden", "x js"):
        try:
            ToolContainers(engine="no-such-engine-318").run(spec(tmp_path, files={name: "1"}))
            refused = None
        except Exception as error:      # noqa: BLE001 -- whatever it is, it is looked at below
            refused = error
        assert isinstance(refused, ValueError) and "no plain file name" in str(refused), name
        assert list(tmp_path.iterdir()) == []


# ================================================================ the rule of the entry: the way in says whose a request is
HEAD = [("Host", "localhost:3000")]


def test_a_request_that_came_in_by_the_entry_of_a_job_shows_no_token():
    by_socket = JobGate(scope_of_310(entry="socket", token_sha256=""), lambda: NOW)
    assert by_socket.check_head("GET", "http", "localhost", 3000, "/api/orders/ord-1", HEAD).target.target_id
    with pytest.raises(Refused, match="allowlist"):                 # every other rule is the one of any job
        by_socket.check_body(by_socket.check_head("GET", "http", "localhost", 3000, "/api/elsewhere", HEAD), b"")
    with pytest.raises(Refused, match="host"):
        by_socket.check_head("GET", "http", "elsewhere", 3000, "/api/orders/ord-1", HEAD)


def test_a_request_to_the_port_of_a_job_still_shows_its_token():
    for changes in ({}, {"entry": "token"}, {"token_sha256": ""}, {"entry": "sockets"}):
        with pytest.raises(Refused, match="token"):
            JobGate(scope_of_310(**changes), lambda: NOW).check_head("GET", "http", "localhost", 3000, "/api/orders/ord-1", HEAD)


def test_the_entry_of_a_scope_is_told_to_the_proxy_process():
    assert scope_of_310().to_dict()["entry"] == "token"
    told = scope_of_310(entry="socket").to_dict()
    assert type(scope_of_310()).from_dict(json.loads(json.dumps(told))).entry == "socket"


# ---------------------------------------------------------------- where the entry cannot be made
def test_the_entry_needs_the_network_namespaces_of_linux(monkeypatch):
    monkeypatch.setattr(job_proxy.sys, "platform", "darwin")
    with pytest.raises(ProxyNotStarted, match="needs the network namespaces of Linux"):
        job_proxy._own_network()


@pytest.mark.skipif(sys.platform == "win32", reason="no uid")
def test_the_proxy_gets_a_network_namespace_as_root_or_in_a_user_namespace(monkeypatch):
    monkeypatch.setattr(job_proxy.sys, "platform", "linux")
    monkeypatch.setattr(job_proxy.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(job_proxy.os, "geteuid", lambda: 0)
    assert job_proxy._own_network() == ["/usr/bin/unshare", "--net"]
    monkeypatch.setattr(job_proxy.os, "geteuid", lambda: 1000)
    assert job_proxy._own_network() == ["/usr/bin/unshare", "--user", "--map-root-user", "--net"]
    monkeypatch.setattr(job_proxy.shutil, "which", lambda name: None)
    with pytest.raises(ProxyNotStarted, match="needs unshare"):
        job_proxy._own_network()


@pytest.mark.skipif(sys.platform == "win32", reason="no Unix sockets of this kind")
def test_two_targets_on_one_port_have_no_entry():
    twice = (Target("a", "localhost", 3000, "127.0.0.1"), Target("b", "127.0.0.1", 3000, "127.0.0.1"))
    try:
        job_proxy._Sockets(twice).close()
        refused = None
    except Exception as error:      # noqa: BLE001 -- whatever it is, it is looked at below
        refused = error
    assert isinstance(refused, ScopeViolation) and "two targets of a job on one port" in str(refused)


# ================================================================ the entry as it runs (a network namespace, mitmproxy)
class Receiver(ThreadingHTTPServer):
    """Out of scope: every connection to it is counted, on every address of this host."""

    daemon_threads = True

    def __init__(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

        super().__init__(("0.0.0.0", 0), Handler)
        self.hits, self.port = 0, self.server_address[1]
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def verify_request(self, *_):
        self.hits += 1
        return True


@pytest.fixture
def receiver():
    it = Receiver()
    yield it
    it.shutdown()
    it.server_close()


class Entry:
    """The entry of a job, and a client of our own on this host at its socket."""

    def __init__(self, job, job_id="job-9", tc=None):
        self.job, self.id, self.proxies = job, job_id, JobProxies(job.dir / f"tool-{job_id}", python=PYTHON)
        permit = SendPermit(str(job.dir / "ledger.sqlite"), job.ledger.claim("run-1", job_id, "z3-executor", None), str(job.stop_file))
        self.entry = self.proxies.open_tool_job("run-1", job_id, tc or job.tc, job.roe, permit=permit, seed_manifest=MANIFEST, proven_reads=READS,
                                                expires_at=(datetime.now(UTC) + timedelta(minutes=5)).isoformat())
        self.log, self.port = self.proxies.request_log("run-1", job_id), self.entry.ports[0]
        self.socket = self.entry.directory / f"{self.port}.sock"

    def raw(self, text):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(10)
            s.connect(str(self.socket))
            s.sendall(text.encode())
            out = b""
            while data := s.recv(65536):
                out += data
        return out.decode("latin-1")

    def ask(self, line, *headers, body=""):
        """The status, and the rule when the proxy refused."""
        head = [f"Host: localhost:{self.port}", "X-Tenant: tenant-a", *headers, *(["Content-Type: application/json", f"Content-Length: {len(body)}"] if body else [])]
        answer = self.raw("\r\n".join([line, *head, "", body]))
        status = answer.split(" ", 2)[1] if answer.startswith("HTTP/") else ""
        return json.loads(answer.rpartition("\r\n\r\n")[2])["refused"] if status == "403" and '"refused"' in answer else status

    def lines(self, *events):
        return [line for line in map(json.loads, self.log.read_text(encoding="utf-8").splitlines()) if line["event"] in events]

    def pid(self):
        return self.proxies._jobs[("run-1", self.id)].process.pid

    def close(self):
        return self.proxies.close_all("run-1")


@pytest.fixture
def entry(tmp_path, site):  # noqa: F811
    it = Entry(job_of(tmp_path, site))
    yield it
    it.close()


@entry_test
def test_the_entry_lets_out_what_the_job_may_ask_and_asks_for_no_token(entry, site):  # noqa: F811
    assert entry.ask("POST /api/chat/sessions HTTP/1.1", body="{}") == "201"
    assert entry.ask("GET /api/chat/sessions/chat-0001/messages HTTP/1.1") == "200"
    assert [p for p, _ in site.requests] == ["POST /api/chat/sessions", "/api/chat/sessions/chat-0001/messages"]
    assert [e["event"] for e in entry.lines("sent", "answered", "created", "refused")] == ["sent", "answered", "created", "sent", "answered"]
    assert site.requests[0][1]["host"] == f"localhost:{entry.port}"        # as the tool wrote it: not the address of the target


@entry_test
def test_the_entry_refuses_by_the_rules_of_any_job(entry, site):  # noqa: F811
    assert entry.ask("GET /api/chat/sessions/chat-seed/messages HTTP/1.1") == "allowlist"
    assert entry.ask("GET /nowhere HTTP/1.1") == "allowlist"
    assert entry.ask("DELETE /api/chat/sessions HTTP/1.1") == "allowlist"
    assert entry.ask("CONNECT localhost:80 HTTP/1.1") in ("protocol", "400")         # mitmproxy answers that one itself
    assert entry.ask("POST /api/chat/sessions?_method=DELETE HTTP/1.1", body="{}") != "201"
    assert site.requests == [] and len(entry.lines("refused")) == 5 and entry.lines("sent") == []


@entry_test
def test_a_request_line_that_names_another_place_goes_nowhere(entry, site, receiver):  # noqa: F811
    for place in (f"http://127.0.0.1:{receiver.port}", f"http://localhost:{receiver.port}", "http://example.com", f"https://localhost:{entry.port}"):
        assert entry.ask(f"POST {place}/api/chat/sessions HTTP/1.1", body="{}") == "host", place
    assert entry.ask("POST /api/chat/sessions HTTP/1.1", f"Host: 127.0.0.1:{receiver.port}", body="{}") != "201"
    assert receiver.hits == 0 and site.requests == []


@entry_test
def test_a_token_at_the_entry_changes_nothing_and_does_not_reach_the_target(entry, site):  # noqa: F811
    assert entry.ask("POST /api/chat/sessions HTTP/1.1", "Proxy-Authorization: Basic am9iLTE6c2VjcmV0", body="{}") == "201"
    assert "proxy-authorization" not in site.requests[0][1]


@entry_test
def test_the_listener_of_a_job_is_not_on_this_host(entry):
    """Section 11.7 (the gate's finding 6): a port that asks for no token is one any program of the host could use."""
    assert os.readlink(f"/proc/{entry.pid()}/ns/net") != os.readlink("/proc/self/ns/net")
    for port in (20000, 20001):                                       # where it listens in its own namespace
        with pytest.raises(OSError), socket.create_connection(("127.0.0.1", port), 2) as s:
            s.sendall(f"POST /api/chat/sessions HTTP/1.1\r\nHost: localhost:{entry.port}\r\nContent-Length: 0\r\n\r\n".encode())
            assert not s.recv(10).startswith(b"HTTP/1.1 201")
            raise OSError("something else listens there")


@entry_test
def test_the_sockets_of_an_entry_are_this_users_alone(entry):
    base = entry.entry.directory.parent
    assert stat.S_IMODE(base.stat().st_mode) == 0o700 and stat.S_IMODE(entry.entry.directory.stat().st_mode) == 0o700
    assert [p.name for p in entry.entry.directory.iterdir()] == [f"{entry.port}.sock"] and entry.entry.ports == (entry.port,)
    for path in (entry.socket, base / "out" / f"{entry.port}.sock"):
        assert stat.S_ISSOCK(path.stat().st_mode) and stat.S_IMODE(path.stat().st_mode) == 0o600


@entry_test
def test_each_job_has_an_entry_of_its_own(tmp_path, site):  # noqa: F811
    job = job_of(tmp_path, site)
    reads_only = copy.deepcopy(job.tc)
    reads_only["request_allowlist"] = [e for e in reads_only["request_allowlist"] if e["method"] == "GET"]
    one, other = Entry(job, "job-8"), Entry(job, "job-9", reads_only)
    try:
        assert one.entry.directory != other.entry.directory and one.pid() != other.pid()
        assert other.ask("POST /api/chat/sessions HTTP/1.1", body="{}") == "allowlist"      # what job-8 may ask is not what job-9 may
        assert one.ask("POST /api/chat/sessions HTTP/1.1", body="{}") == "201"
        assert other.ask("GET /api/chat/sessions/chat-0001/messages HTTP/1.1") == "allowlist"     # the object job-8 made is not job-9's
        assert [e["event"] for e in other.lines("sent", "refused")] == ["refused", "refused"] and len(one.lines("sent")) == 1
    finally:
        one.close()
        other.close()


@entry_test
def test_a_closed_job_leaves_no_entry_behind(tmp_path, site):  # noqa: F811
    it = Entry(job_of(tmp_path, site))
    base, pid = it.entry.directory.parent, it.pid()
    assert it.ask("POST /api/chat/sessions HTTP/1.1", body="{}") == "201"
    traffic = it.close()["job-9"]
    assert (traffic.sent, traffic.refused, traffic.stopped_early) == (1, 0, False)
    assert not base.exists() and not pathlib.Path(f"/proc/{pid}").exists()


@entry_test
def test_a_stopped_run_lets_nothing_out_by_the_entry(entry, site):  # noqa: F811
    entry.job.stop_file.write_text(json.dumps({"run_id": "run-1"}), encoding="utf-8")
    assert entry.ask("POST /api/chat/sessions HTTP/1.1", body="{}") not in ("201", "200")
    assert site.requests == [] and entry.lines("sent") == []


@entry_test
def test_without_a_network_namespace_no_entry_is_opened(tmp_path, site, monkeypatch):  # noqa: F811
    made = []
    real = job_proxy.tempfile.mkdtemp
    monkeypatch.setattr(job_proxy.tempfile, "mkdtemp", lambda **given: made.append(real(**given)) or made[-1])
    monkeypatch.setattr(job_proxy, "_own_network", lambda: [shutil.which("false")])
    job = job_of(tmp_path, site)
    with pytest.raises(ProxyNotStarted, match="did not start"):
        Entry(job)
    assert len(made) == 1 and not pathlib.Path(made[0]).exists()
    with pytest.raises(KeyError):                                     # no proxy of the job is left open
        JobProxies(job.dir / "tool-job-9", python=PYTHON).request_log("run-1", "job-9")


# ================================================================ the container (Docker, the pinned image and package)
PROBE = r"""
const { request } = require('playwright-core');
const dns = require('dns').promises, net = require('net'), fs = require('fs');
function connect(host, port) {
  return new Promise((done) => {
    const s = net.connect({ host, port, timeout: 3000 });
    s.on('connect', () => { s.write('GET /direct HTTP/1.1\r\nHost: x\r\n\r\n'); setTimeout(() => { s.destroy(); done('connected'); }, 200); });
    s.on('error', (e) => done(e.code)); s.on('timeout', () => { s.destroy(); done('timeout'); });
  });
}
(async () => {
  const given = JSON.parse(fs.readFileSync(0, 'utf8')), out = { requests: [], direct: {}, uid: process.getuid() };
  const api = await request.newContext();
  for (const r of given.requests) {
    try {
      const a = await api.fetch(r.url, { method: r.method || 'GET', headers: r.headers || {}, data: r.data, maxRedirects: 0, timeout: 5000 });
      out.requests.push([a.status(), (await a.text()).slice(0, 200)]);
    } catch (e) { out.requests.push(String(e.message).split('\n')[0].slice(0, 200)); }
  }
  for (const [host, port] of given.direct) out.direct[host + ':' + port] = await connect(host, port);
  try { await dns.lookup('example.com'); out.dns = 'resolved'; } catch (e) { out.dns = e.code; }
  try { fs.writeFileSync('/written', 'x'); out.root = 'written'; } catch (e) { out.root = e.code; }
  try { fs.writeFileSync('/opt/vch/probe.js', 'x'); out.files = 'written'; } catch (e) { out.files = e.code; }
  out.entry = fs.readdirSync('/run/vch/entry');
  out.engine = ['/var/run/docker.sock', '/run/docker.sock'].filter((p) => fs.existsSync(p));
  console.log(JSON.stringify(out));
  await api.dispose();
})();
"""
JSON_BODY = {"X-Tenant": "tenant-a", "Content-Type": "application/json"}


def addresses_of_this_host():
    """What a container with a network would reach this host by: the bridge of the engine, and the address we go out by."""
    found = ["172.17.0.1", "host.docker.internal"]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))
            found.append(s.getsockname()[0])
        except OSError:
            pass
    return found


def probe(entry_dir, requests, direct, *, containers=None, job_id="job-9", **more):
    made = ToolSpec(job_id, NODE, ("node", "/opt/vch/probe.js"), entry_dir, {"probe.js": PROBE}, (tools.playwright_core(),), **more)
    done = (containers or ToolContainers()).run(made, json.dumps({"requests": requests, "direct": direct}).encode())
    assert done.exit_code == 0, done.stderr.decode()[-800:]
    return json.loads(done.stdout), done


@container_test
def test_sp08_a_tool_in_its_container_reaches_its_target_through_the_proxy_alone(entry, site, receiver):  # noqa: F811
    base = f"http://localhost:{entry.port}"
    direct = [[host, receiver.port] for host in ("127.0.0.1", *addresses_of_this_host())] + [["169.254.169.254", 80], ["192.0.2.1", 80]]
    seen, done = probe(entry.entry.directory, [
        {"url": base + "/api/chat/sessions", "method": "POST", "headers": JSON_BODY, "data": "{}"},
        {"url": base + "/api/chat/sessions/chat-0001/messages", "headers": {"X-Tenant": "tenant-a"}},
        {"url": base + "/nowhere"},
        {"url": f"http://127.0.0.1:{receiver.port}/x"}, {"url": "http://example.com/x"},
    ], direct)
    assert [r[0] if isinstance(r, list) else "none" for r in seen["requests"]] == [201, 200, 403, "none", "none"]
    assert json.loads(seen["requests"][2][1]) == {"refused": "allowlist"}
    assert set(seen["direct"].values()) <= {"ECONNREFUSED", "ENETUNREACH", "EAI_AGAIN", "ENOTFOUND", "EHOSTUNREACH"} and len(seen["direct"]) == len(direct)
    assert seen["dns"] in ("EAI_AGAIN", "ENOTFOUND")
    assert receiver.hits == 0
    assert [p for p, _ in site.requests] == ["POST /api/chat/sessions", "/api/chat/sessions/chat-0001/messages"]
    assert [e["event"] for e in entry.lines("sent", "refused")] == ["sent", "sent", "refused"]
    assert "Playwright/1.63.0" in site.requests[0][1]["user-agent"]
    assert done.image_digest == NODE.digest and done.packages == {"playwright-core": "1.63.0"}
    assert done.files_sha256 == {name: "sha256:" + hashlib.sha256(text.encode()).hexdigest() for name, text in (("forward.js", tools.FORWARDER), ("probe.js", PROBE))}


@container_test
def test_the_container_cannot_write_its_files_and_has_no_engine(entry):
    seen, _ = probe(entry.entry.directory, [], [])
    assert seen["root"] == "EROFS" and seen["files"] == "EROFS" and seen["engine"] == []
    assert seen["entry"] == [f"{entry.port}.sock"] and seen["uid"] == os.getuid()


@container_test
def test_sp08_the_same_probe_reaches_the_receiver_when_the_container_has_a_network(tmp_path, receiver):
    """The control: zero hits above are not a receiver that cannot be reached, nor a probe that does not try."""
    engine = tmp_path / "engine"
    engine.write_text('#!/bin/sh\nfor a in "$@"; do shift; [ "$a" = "--network=none" ] && a="--network=host"; set -- "$@" "$a"; done\nexec docker "$@"\n')
    engine.chmod(0o700)
    (tmp_path / "empty").mkdir()
    seen, done = probe(tmp_path / "empty", [{"url": f"http://127.0.0.1:{receiver.port}/x"}], [["127.0.0.1", receiver.port]],
                       containers=ToolContainers(engine=str(engine)))
    assert "--network=none" in done.runtime_cmd                        # what the product asked for; the engine above changed it
    assert seen["requests"] == [[200, ""]] and seen["direct"] == {f"127.0.0.1:{receiver.port}": "connected"}
    assert receiver.hits >= 2


@container_test
def test_sp02_the_container_of_a_job_has_the_entry_of_that_job_alone(tmp_path, site, receiver):  # noqa: F811
    job = job_of(tmp_path, site)
    reads_only = copy.deepcopy(job.tc)
    reads_only["request_allowlist"] = [e for e in reads_only["request_allowlist"] if e["method"] == "GET"]
    one, other = Entry(job, "job-8"), Entry(job, "job-9", reads_only)
    try:
        create = {"url": f"http://localhost:{one.port}/api/chat/sessions", "method": "POST", "headers": JSON_BODY, "data": "{}"}
        read = {"url": f"http://localhost:{one.port}/api/chat/sessions/chat-0001/messages", "headers": {"X-Tenant": "tenant-a"}}
        borrowed, _ = probe(other.entry.directory, [create], [], job_id="job-9")
        assert borrowed["requests"][0][0] == 403 and json.loads(borrowed["requests"][0][1]) == {"refused": "allowlist"}
        assert borrowed["entry"] == [f"{other.port}.sock"] and site.requests == []
        own, _ = probe(one.entry.directory, [create, read], [], job_id="job-8")
        assert [r[0] for r in own["requests"]] == [201, 200]
        after, _ = probe(other.entry.directory, [read], [], job_id="job-9")          # the object of job-8 is no object of job-9
        assert after["requests"][0][0] == 403
        assert [e["event"] for e in other.lines("sent", "refused")] == ["refused", "refused"]
        assert [e["event"] for e in one.lines("sent", "refused")] == ["sent", "sent"] and receiver.hits == 0
    finally:
        one.close()
        other.close()


def containers_left(done):
    """The container of this run, if it is still there. Asked for a while: the engine removes a container that ended a moment
    after its client has ended."""
    name = next(a for a in done.runtime_cmd if a.startswith("--name=")).removeprefix("--name=")
    assert name.startswith("vch-job-")
    for _ in range(40):
        if not _containers(name):
            break
        time.sleep(0.25)
    return _containers(name)


def _containers(name):
    return subprocess.run(["docker", "ps", "--all", "--quiet", "--filter", f"name=^{name}"], capture_output=True, text=True, check=True).stdout.split()


@container_test
def test_a_tool_that_does_not_end_is_ended_and_its_container_with_it(tmp_path):
    (tmp_path / "in").mkdir()
    made = ToolSpec("job-slow", NODE, ("node", "-e", "console.log('started'); setInterval(() => {}, 1000)"), tmp_path / "in", limits=ToolLimits(timeout_s=12))
    done = ToolContainers().run(made)
    assert done.killed_reason == "timeout" and done.exit_code != 0 and done.stdout == b"started\n"
    assert containers_left(done) == []


@container_test
def test_a_tool_that_says_too_much_is_ended(tmp_path):
    (tmp_path / "in").mkdir()
    loud = "const line = 'x'.repeat(1023) + '\\n'; setInterval(() => { for (let i = 0; i < 200; i++) process.stdout.write(line); }, 10)"
    done = ToolContainers().run(ToolSpec("job-loud", NODE, ("node", "-e", loud), tmp_path / "in", limits=ToolLimits(timeout_s=60, max_output_bytes=100_000)))
    assert done.killed_reason == "output_too_large" and len(done.stdout) + len(done.stderr) <= 100_000
    assert containers_left(done) == []


@container_test
def test_a_tool_that_fails_is_a_result_and_what_it_is_given_is_read(tmp_path):
    (tmp_path / "in").mkdir()
    done = ToolContainers().run(ToolSpec("job-9", NODE, ("node", "-e", "process.stdin.on('data', (d) => { console.log(String(d).length); process.exit(3); })"),
                                         tmp_path / "in"), b"12345")
    assert (done.exit_code, done.stdout, done.killed_reason) == (3, b"5\n", None)


@container_test
def test_an_image_that_is_not_here_is_not_fetched(tmp_path):
    absent = ToolImage("node", "x", "sha256:" + "0" * 64)
    with pytest.raises(ToolUnavailable, match="is not here"):
        ToolContainers().run(spec(tmp_path, image=absent))
    assert subprocess.run(["docker", "image", "inspect", absent.reference], capture_output=True, check=False).returncode != 0


@container_test
def test_a_package_that_is_not_the_pinned_one_starts_no_container(tmp_path):
    (tmp_path / "in").mkdir()
    other = tmp_path / "other.tgz"
    other.write_bytes(pathlib.Path(TGZ).read_bytes()[:-1])
    with pytest.raises(ToolUnavailable, match="another sha512"):
        ToolContainers().run(ToolSpec("job-pkg", NODE, ("node", "-e", "1"), tmp_path / "in", packages=((PLAYWRIGHT_CORE, other),)))
    assert _containers("vch-job-pkg-") == []
