# SPDX-License-Identifier: Apache-2.0
"""Z2 container sandbox implementation (docs/08 §8.2 N-19/N-20, §9.2 T-10; M1-X8; #153)."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from ..errors import EgressBlocked, SandboxInfraError
from ..keys.canonical import jcs

DEFAULT_MAX_OUTPUT_BYTES = 200 * 1024 * 1024  # 200 MiB (docs/08 N-20)
_DOCKER_SOCKET_MARKERS: tuple[str, ...] = ("docker.sock", "podman.sock")


@dataclass(frozen=True)
class SandboxLimits:
    cpu: float = 2.0
    memory_mib: int = 4096
    disk_gib: int = 10
    timeout_s: float = 1800.0
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES
    network: str = "none"


@dataclass(frozen=True)
class SandboxSpec:
    job_id: str
    image: str
    command: tuple[str, ...]
    repo_path: Path
    limits: SandboxLimits = field(default_factory=SandboxLimits)
    runtime: str = "runsc"
    env: dict[str, str] = field(default_factory=dict)
    extra_mounts: tuple[str, ...] = ()
    redact_secrets: tuple[str, ...] = ()


@dataclass(frozen=True)
class SandboxResult:
    job_id: str
    spec_sha256: str
    exit_code: int
    stdout: bytes
    stderr: bytes
    killed_reason: str | None   # None | "output_too_large" | "timeout" | "oom"
    egress_blocked: bool
    cached: bool
    runtime_cmd: tuple[str, ...]


class ContainerBackend(Protocol):
    def execute(self, argv: list[str], *, timeout_s: float) -> tuple[int, bytes, bytes, bool]:
        """Return (exit_code, stdout, stderr, timed_out)."""
        ...


class SubprocessContainerBackend:
    """Real container CLI execution backend via bounded streaming Popen (prevents OOM on runaway output, M-4)."""

    def execute(
        self,
        argv: list[str],
        *,
        timeout_s: float,
        max_output_bytes: int | None = None,
    ) -> tuple[int, bytes, bytes, bool]:
        try:
            proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except OSError as exc:
            raise SandboxInfraError(f"failed to execute container runtime {argv[0]!r}: {exc}") from exc

        cap = (max_output_bytes + 1) if (max_output_bytes is not None and max_output_bytes > 0) else None
        out_buf = bytearray()
        err_buf = bytearray()
        overflow = threading.Event()

        def _drain(stream: Any, buf: bytearray) -> None:
            if stream is None:
                return
            try:
                while True:
                    chunk = stream.read(4096)
                    if not chunk:
                        break
                    if cap is None:
                        buf.extend(chunk)
                    else:
                        remaining = cap - len(buf)
                        if remaining > 0:
                            buf.extend(chunk[:remaining])
                        if len(buf) >= cap:
                            overflow.set()
                            try:
                                proc.kill()
                            except OSError:
                                pass
                            break
            finally:
                try:
                    stream.close()
                except OSError:
                    pass

        t_out = threading.Thread(target=_drain, args=(proc.stdout, out_buf), daemon=True)
        t_err = threading.Thread(target=_drain, args=(proc.stderr, err_buf), daemon=True)
        t_out.start()
        t_err.start()

        timed_out = False
        try:
            proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                proc.kill()
            except OSError:
                pass
            proc.wait()
        finally:
            t_out.join(timeout=2.0)
            t_err.join(timeout=2.0)

        code = 124 if timed_out else int(proc.returncode or 0)
        return code, bytes(out_buf), bytes(err_buf), timed_out


def compute_spec_hash(spec: SandboxSpec) -> str:
    """Deterministic content hash of a SandboxSpec for idempotent deduplication (T-10)."""
    payload = {
        "image": spec.image,
        "command": list(spec.command),
        "repo_path": str(spec.repo_path.resolve()),
        "runtime": spec.runtime,
        "env": dict(sorted(spec.env.items())),
        "extra_mounts": list(spec.extra_mounts),
        "limits": {
            "cpu": spec.limits.cpu,
            "memory_mib": spec.limits.memory_mib,
            "disk_gib": spec.limits.disk_gib,
            "timeout_s": spec.limits.timeout_s,
            "max_output_bytes": spec.limits.max_output_bytes,
            "network": spec.limits.network,
        },
    }
    return "sha256:" + hashlib.sha256(jcs(payload)).hexdigest()


def build_container_command(spec: SandboxSpec, *, engine: str = "docker") -> list[str]:
    """Build a hardened Z2 container CLI invocation enforcing N-19 (--network=none, :ro, no docker.sock)."""
    if spec.limits.network != "none":
        raise EgressBlocked(f"Z2 sandbox requires network='none', got {spec.limits.network!r} (N-19)")
    if spec.limits.cpu <= 0 or spec.limits.memory_mib < 64 or spec.limits.max_output_bytes < 1:
        raise ValueError("invalid sandbox resource limits")

    # N-19 / M1-X8: never allow mounting Docker/Podman socket or referencing it in mounts/env
    for item in (*spec.extra_mounts, str(spec.repo_path), *spec.env.values()):
        lowered = item.lower()
        if any(marker in lowered for marker in _DOCKER_SOCKET_MARKERS):
            raise EgressBlocked(f"mounting or exposing container socket is forbidden: {item!r} (N-19 / M1-X8)")

    cmd: list[str] = [
        engine,
        "run",
        "--rm",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--cpus={spec.limits.cpu}",
        f"--memory={spec.limits.memory_mib}m",
        f"--memory-swap={spec.limits.memory_mib}m",
    ]
    if spec.runtime == "runsc":
        cmd.append("--runtime=runsc")
    cmd.extend(["-v", f"{spec.repo_path.resolve()}:/workspace:ro"])
    for mnt in spec.extra_mounts:
        cmd.extend(["-v", mnt])
    for k, v in sorted(spec.env.items()):
        cmd.extend(["-e", f"{k}={v}"])
    cmd.append(spec.image)
    cmd.extend(spec.command)
    return cmd


def _redact_bytes(data: bytes, secrets_list: tuple[str, ...]) -> bytes:
    out = data
    for secret in secrets_list:
        if secret:
            out = out.replace(secret.encode("utf-8"), b"[REDACTED]")
    return out


def detect_runsc_version(which: Callable[[str], str | None] = shutil.which) -> str | None:
    """Detect installed gVisor `runsc` version string for SBOM recording (M1-X8)."""
    exe = which("runsc")
    if exe is None:
        return None
    try:
        proc = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=5.0, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    first = (proc.stdout or proc.stderr or "").strip().splitlines()
    return first[0] if first else None


class SandboxRunner:
    """Z2 sandbox runner with N-19 isolation, N-20 resource/output limits, redaction, and spec deduplication."""

    def __init__(
        self,
        *,
        backend: ContainerBackend | None = None,
        engine: str = "docker",
    ) -> None:
        self._backend: ContainerBackend = backend if backend is not None else SubprocessContainerBackend()
        self._engine = engine
        self._completed: dict[str, SandboxResult] = {}

    def run(self, spec: SandboxSpec) -> SandboxResult:
        argv = build_container_command(spec, engine=self._engine)
        spec_hash = compute_spec_hash(spec)

        prior = self._completed.get(spec_hash)
        if prior is not None:
            return SandboxResult(
                job_id=spec.job_id,
                spec_sha256=prior.spec_sha256,
                exit_code=prior.exit_code,
                stdout=prior.stdout,
                stderr=prior.stderr,
                killed_reason=prior.killed_reason,
                egress_blocked=prior.egress_blocked,
                cached=True,
                runtime_cmd=prior.runtime_cmd,
            )

        if isinstance(self._backend, SubprocessContainerBackend):
            exit_code, stdout, stderr, timed_out = self._backend.execute(
                argv, timeout_s=spec.limits.timeout_s, max_output_bytes=spec.limits.max_output_bytes
            )
        else:
            exit_code, stdout, stderr, timed_out = self._backend.execute(argv, timeout_s=spec.limits.timeout_s)

        killed_reason: str | None = None
        if timed_out:
            killed_reason = "timeout"
        elif exit_code == 137:
            killed_reason = "oom"
        elif len(stdout) + len(stderr) > spec.limits.max_output_bytes:
            killed_reason = "output_too_large"
            cap = spec.limits.max_output_bytes
            stdout = stdout[:cap]
            stderr = stderr[: max(0, cap - len(stdout))]

        stdout = _redact_bytes(stdout, spec.redact_secrets)
        stderr = _redact_bytes(stderr, spec.redact_secrets)

        result = SandboxResult(
            job_id=spec.job_id,
            spec_sha256=spec_hash,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            killed_reason=killed_reason,
            egress_blocked=False,
            cached=False,
            runtime_cmd=tuple(argv),
        )
        self._completed[spec_hash] = result
        return result
