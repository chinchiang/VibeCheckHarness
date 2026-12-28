# SPDX-License-Identifier: Apache-2.0
"""The container of a black-box tool of B4 (docs/08 section 11.7, #318).

It has no network (`--network=none`, as the Z2 sandbox): no route, no DNS. All it gets of one is the directory of its job's
entry at the Scope Proxy (scope_proxy.job_proxy.ToolEntry), one Unix socket for each target. A forwarder that is started
before the tool listens on 127.0.0.1 at the port each target has and leads to its socket, so the tool asks for
`http://localhost:<port>` as it would without us, sets no proxy, and reaches nothing but the proxy of its own job.

The image is named by its digest and never pulled here. It is Node.js alone: the library of the tool (playwright-core) is
an npm package that someone fetched beforehand (PLAYWRIGHT_CORE_ENV names the file). It is unpacked for each job, after its
sha512 was found to be the pinned one, and the container reads it from a read-only directory. Where a container cannot be
run, the job is not run."""

from __future__ import annotations

import contextlib
import hashlib
import io
import os
import queue
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

from ..errors import EgressBlocked, SandboxInfraError

ENTRY = "/run/vch/entry"
FILES = "/opt/vch"
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_SOCKETS = ("docker.sock", "podman.sock", "containerd.sock")

# Listens where the targets of the job are for the tool, then starts the tool; ends with it. It runs as the tool does: a tool
# that breaks it loses the way to its own job's proxy and nothing else.
FORWARDER = """\
'use strict';
const net = require('net'), fs = require('fs'), { spawn } = require('child_process');
const dir = process.argv[2], command = process.argv.slice(3);
const sockets = fs.readdirSync(dir).filter((name) => /^[0-9]+\\.sock$/.test(name));
let waiting = 0;
function start() {
  const tool = spawn(command[0], command.slice(1), { stdio: 'inherit' });
  tool.on('error', () => process.exit(127));
  tool.on('exit', (code, signal) => process.exit(signal ? 1 : code));
}
function ready() { if (--waiting === 0) start(); }
function lead(path) {
  return (near) => {
    const far = net.connect(path);
    near.pipe(far); far.pipe(near);
    near.on('error', () => far.destroy()); far.on('error', () => near.destroy());
  };
}
for (const name of sockets) {
  const port = parseInt(name, 10);
  waiting += 2;
  net.createServer(lead(dir + '/' + name)).listen(port, '127.0.0.1', ready)
    .on('error', () => { console.error('vch: port ' + port + ' cannot be listened on'); process.exit(126); });
  net.createServer(lead(dir + '/' + name)).on('error', ready).listen(port, '::1', ready);   // where localhost is ::1 too
}
if (!sockets.length) start();
"""


class ToolUnavailable(SandboxInfraError):
    """No container can be run here. It says nothing about the target."""


@dataclass(frozen=True)
class ToolImage:
    repository: str
    tag: str                                 # for people; the digest is what is run
    digest: str

    @property
    def reference(self) -> str:
        return f"{self.repository}@{self.digest}"


@dataclass(frozen=True)
class ToolPackage:
    """An npm package as the registry has it (`npm pack <name>@<version>`). `sha512`: of that file, in hex."""

    name: str
    version: str
    sha512: str


# Node.js 22.24.0 and Playwright 1.63.0: the versions the gate of section 11.7 ran (docs/evidence/scope-proxy-gate-2026-12-23.md).
# playwright:api uses APIRequestContext alone, which needs no browser; the image of Playwright has the browsers and not the library.
NODE = ToolImage("node", "22-slim", "sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e")
PLAYWRIGHT_CORE = ToolPackage("playwright-core", "1.63.0",
                              "ad80ac045fcce478d4721e766dbb5538d1058efe97bbcb26f21ef674d951e5bcc81357ef0bf6f182ca7392349f53e3307843263ccf0a25e6c6ea79f2c68e660a")
PLAYWRIGHT_CORE_ENV = "VIBECHECK_PLAYWRIGHT_CORE_TGZ"
PACKAGE_LIMIT = 64 * 1024 * 1024


@dataclass(frozen=True)
class ToolLimits:
    cpu: float = 1.0
    memory_mib: int = 1024
    pids: int = 256
    timeout_s: float = 120.0
    max_output_bytes: int = 4 * 1024 * 1024


@dataclass(frozen=True)
class ToolSpec:
    """`entry`: the directory of the job's entry (ToolEntry.directory). `files`: name -> text, read-only in the container
    under /opt/vch. `command`: what the forwarder starts once it listens. `packages`: (the pinned package, its file)."""

    job_id: str
    image: ToolImage
    command: tuple[str, ...]
    entry: Path
    files: Mapping[str, str] = field(default_factory=dict)
    packages: tuple[tuple[ToolPackage, Path], ...] = ()
    limits: ToolLimits = field(default_factory=ToolLimits)


@dataclass(frozen=True)
class ToolResult:
    exit_code: int
    stdout: bytes
    stderr: bytes
    killed_reason: str | None                # timeout, output_too_large
    image_digest: str
    files_sha256: Mapping[str, str]          # what was in the container besides the image: the forwarder and `files`
    packages: Mapping[str, str]              # name -> version, each the pinned file
    runtime_cmd: tuple[str, ...]


@dataclass(frozen=True)
class ToolStarted:
    """What runs in a session: as ToolResult says it."""

    image_digest: str
    files_sha256: Mapping[str, str]
    packages: Mapping[str, str]
    runtime_cmd: tuple[str, ...]


class ToolEnded(SandboxInfraError):
    """The tool of a session gave no answer that can be used; the session is over."""


class ToolSession:
    """A tool container that is asked one line at a time (ToolContainers.open). Not for two threads at once."""

    def __init__(self, process: subprocess.Popen[bytes], kill: Callable[[], None], files_dir: Path, max_line: int, started: ToolStarted) -> None:
        self._process, self._kill, self._files_dir, self.started = process, kill, files_dir, started
        self._lines: queue.Queue[bytes | None] = queue.Queue()
        self._over = False
        threading.Thread(target=self._read, args=(max_line,), daemon=True).start()

    def _read(self, max_line: int) -> None:
        """Whole lines; None once the tool has ended, or said a line that is too long."""
        stream, kept = self._process.stdout, b""
        assert stream is not None
        while chunk := os.read(stream.fileno(), 65536):
            kept += chunk
            *whole, kept = kept.split(b"\n")
            if len(kept) > max_line or any(len(line) > max_line for line in whole):
                break
            for line in whole:
                self._lines.put(line)
        self._lines.put(None)

    def ask(self, line: bytes | None, seconds: float) -> bytes:
        """The next line of the tool, after it was given `line` (None: nothing). ToolEnded without one in time: the container
        is ended then, and every later call says so too."""
        if not self._over:
            try:
                if line is not None:
                    assert self._process.stdin is not None and b"\n" not in line
                    self._process.stdin.write(line + b"\n")
                    self._process.stdin.flush()
                said = self._lines.get(timeout=seconds)
                if said is not None:
                    return said
            except (OSError, queue.Empty):
                pass
            self.close()
        raise ToolEnded("the tool container gave no answer")

    def close(self) -> None:
        """Ends the container and removes its files. More than once is no error."""
        if self._over:
            return
        self._over = True
        self._kill()
        try:
            self._process.wait(15)
        except subprocess.TimeoutExpired:
            self._process.kill()
            self._process.wait()
        for pipe in (self._process.stdin, self._process.stdout):
            if pipe is not None:
                with contextlib.suppress(OSError):
                    pipe.close()
        shutil.rmtree(self._files_dir, ignore_errors=True)


def tool_command(spec: ToolSpec, files_dir: Path, name: str, *, engine: str = "docker") -> list[str]:
    """The command that runs the tool. EgressBlocked for what would give the container more than its job's entry."""
    if not _DIGEST.fullmatch(spec.image.digest) or "@" in spec.image.repository or ":" in spec.image.repository.rpartition("/")[2]:
        raise EgressBlocked(f"the image of a tool is named by its digest, not {spec.image.repository!r} {spec.image.digest!r}")
    if not _NAME.fullmatch(spec.job_id) or not _NAME.fullmatch(name):
        raise ValueError("a job id that cannot name a container")
    if not spec.command or spec.limits.cpu <= 0 or spec.limits.memory_mib < 64 or spec.limits.pids < 8 or spec.limits.max_output_bytes < 1:
        raise ValueError("invalid limits or no command for the tool")
    mounts = (str(spec.entry.resolve()), str(files_dir.resolve()))
    if any(marker in path.lower() for path in mounts for marker in _SOCKETS) or any(":" in path or "," in path for path in mounts):
        raise EgressBlocked("the socket of the container engine is not given to a tool, nor a path that says more than a place")
    user = "65534:65534"                     # nobody: where there is no user of this kind, no container is run either
    if sys.platform != "win32":
        user = f"{os.getuid()}:{os.getgid()}"
    return [
        engine, "run", "--rm", "--interactive", "--init", f"--name={name}", "--pull=never",
        "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        f"--cpus={spec.limits.cpu}", f"--memory={spec.limits.memory_mib}m", f"--memory-swap={spec.limits.memory_mib}m",
        f"--pids-limit={spec.limits.pids}",
        f"--user={user}",                    # the sockets of the entry are this user's; with no capability, root is no more
        "--tmpfs=/tmp:rw,noexec,nosuid,size=64m", "--env=HOME=/tmp", f"--env=NODE_PATH={FILES}/node_modules", "--workdir=/tmp",
        "--volume", f"{mounts[0]}:{ENTRY}:ro",
        "--volume", f"{mounts[1]}:{FILES}:ro",
        spec.image.reference, "node", f"{FILES}/forward.js", ENTRY, *spec.command,
    ]


def _sha256(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def playwright_core() -> tuple[ToolPackage, Path]:
    """The package of Playwright and the file PLAYWRIGHT_CORE_ENV names. ToolUnavailable without one."""
    named = os.environ.get(PLAYWRIGHT_CORE_ENV)
    if not named:
        raise ToolUnavailable(f"{PLAYWRIGHT_CORE_ENV} does not name the file of playwright-core {PLAYWRIGHT_CORE.version} (npm pack)")
    return PLAYWRIGHT_CORE, Path(named)


def checked(package: ToolPackage, file: Path) -> bytes:
    """The bytes of the file of a pinned package. ToolUnavailable when it is another file."""
    try:
        if file.stat().st_size > PACKAGE_LIMIT:
            raise ToolUnavailable(f"{file.name} is too long to be {package.name} {package.version}")
        data = file.read_bytes()
    except OSError as error:
        raise ToolUnavailable(f"the file of {package.name} cannot be read ({type(error).__name__})") from error
    if hashlib.sha512(data).hexdigest() != package.sha512:
        raise ToolUnavailable(f"{file.name} is not {package.name} {package.version}: another sha512 than the pinned one")
    return data


def unpack(package: ToolPackage, file: Path, modules: Path) -> None:
    """The package under `modules`/<name>, when the file is the pinned one. ToolUnavailable otherwise: nothing is unpacked."""
    data = checked(package, file)
    into = modules / package.name
    into.mkdir(parents=True)
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:     # what was checked, not the file again
            for member in archive:
                if not member.name.startswith("package/"):          # as npm packs it
                    raise ToolUnavailable(f"{file.name}: {member.name[:80]!r} is outside the package")
                member.name = member.name[len("package/"):]
                archive.extract(member, into, filter="data")        # no link or name that leaves the directory, no device
    except (tarfile.TarError, OSError) as error:
        raise ToolUnavailable(f"{file.name} cannot be unpacked ({type(error).__name__})") from error


class ToolContainers:
    """Runs tools, one container each."""

    def __init__(self, *, engine: str = "docker") -> None:
        self._engine = engine

    def problem(self, image: ToolImage) -> str | None:
        """Why no tool of this image can be run here, or None. Nothing is pulled."""
        if sys.platform != "linux":
            return "a tool container needs Linux"
        engine = shutil.which(self._engine)
        if engine is None:
            return f"{self._engine} is not installed"
        try:
            seen = subprocess.run([engine, "image", "inspect", "--format", "{{.Id}}", image.reference], capture_output=True, text=True,
                                  timeout=30, check=False)
        except (OSError, subprocess.TimeoutExpired) as error:
            return f"{self._engine} does not answer ({type(error).__name__})"
        if seen.returncode != 0:
            told = (seen.stderr.strip().splitlines() or ["no reason given"])[-1][:200]
            return f"the image {image.reference} is not here, or {self._engine} does not run: {told}"
        return None

    def run(self, spec: ToolSpec, stdin: bytes = b"") -> ToolResult:
        """ToolUnavailable when it cannot be run at all. A tool that fails is a result."""
        files_dir, name, argv, said = self._prepared(spec)
        try:
            code, out, err, killed = self._execute(argv, name, stdin, spec.limits)
        finally:
            shutil.rmtree(files_dir, ignore_errors=True)
        return ToolResult(code, out, err, killed, **said)

    def open(self, spec: ToolSpec, *, max_line: int) -> ToolSession:
        """A tool that is asked line by line, until close(). ToolUnavailable when it cannot be started. `max_line`: the
        longest line it may answer with."""
        files_dir, name, argv, said = self._prepared(spec)
        try:
            process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        except OSError as error:
            shutil.rmtree(files_dir, ignore_errors=True)
            raise ToolUnavailable(f"{self._engine} did not start: {error}") from error
        return ToolSession(process, lambda: self._kill(name), files_dir, max_line, ToolStarted(**said))

    def _prepared(self, spec: ToolSpec) -> tuple[Path, str, list[str], dict[str, Any]]:
        """(the directory of its files, the name of the container, the command, what a result says of them)."""
        why = self.problem(spec.image)
        if why is not None:
            raise ToolUnavailable(why)
        if any(not _FILE.fullmatch(name) or name == "forward.js" for name in spec.files):
            raise ValueError("a file of a tool with a name that is no plain file name")
        files = {"forward.js": FORWARDER, **spec.files}
        files_dir = Path(tempfile.mkdtemp(prefix="vch-tool-"))
        name = f"vch-{spec.job_id[:40]}-{secrets.token_hex(6)}"
        try:
            for package, file in spec.packages:
                unpack(package, file, files_dir / "node_modules")
            for file_name, text in files.items():
                with os.fdopen(os.open(files_dir / file_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400), "w", encoding="utf-8", newline="\n") as f:
                    f.write(text)
            argv = tool_command(spec, files_dir, name, engine=self._engine)
        except BaseException:
            shutil.rmtree(files_dir, ignore_errors=True)
            raise
        return files_dir, name, argv, {
            "image_digest": spec.image.digest, "files_sha256": {file_name: _sha256(text) for file_name, text in files.items()},
            "packages": {package.name: package.version for package, _ in spec.packages}, "runtime_cmd": tuple(argv)}

    def _execute(self, argv: list[str], name: str, stdin: bytes, limits: ToolLimits) -> tuple[int, bytes, bytes, str | None]:
        try:
            process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except OSError as error:
            raise ToolUnavailable(f"{self._engine} did not start: {error}") from error
        assert process.stdin is not None and process.stdout is not None and process.stderr is not None
        kept: dict[str, bytearray] = {"out": bytearray(), "err": bytearray()}
        over = threading.Event()

        def drain(stream: IO[bytes], into: bytearray) -> None:
            while chunk := stream.read(65536):
                if len(kept["out"]) + len(kept["err"]) + len(chunk) > limits.max_output_bytes:
                    over.set()
                    self._kill(name)
                    continue                            # read on, so that the engine can end
                into.extend(chunk)

        def feed(pipe: IO[bytes]) -> None:
            try:
                pipe.write(stdin)
                pipe.close()
            except OSError:
                pass

        threads = [threading.Thread(target=drain, args=(process.stdout, kept["out"]), daemon=True),
                   threading.Thread(target=drain, args=(process.stderr, kept["err"]), daemon=True),
                   threading.Thread(target=feed, args=(process.stdin,), daemon=True)]
        for thread in threads:
            thread.start()
        killed = None
        try:
            process.wait(limits.timeout_s)
        except subprocess.TimeoutExpired:
            killed = "timeout"
            self._kill(name)                            # ending the client alone leaves the container running
            try:
                process.wait(15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        for thread in threads:
            thread.join(5)
        if over.is_set():
            killed = "output_too_large"
        return process.returncode, bytes(kept["out"]), bytes(kept["err"]), killed

    def _kill(self, name: str) -> None:
        """Ends the container and waits until it is gone (`kill` alone returns before --rm has removed it)."""
        try:
            subprocess.run([self._engine, "rm", "--force", name], capture_output=True, timeout=30, check=False)
        except (OSError, subprocess.TimeoutExpired):
            pass
