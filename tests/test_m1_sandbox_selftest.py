# SPDX-License-Identifier: Apache-2.0
"""Tests for M1 Z2 sandbox runner (T-10 / N-19 / N-20) and selftest CLI (T-12 / M1-X3; #153)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vibecheck import __main__ as cli
from vibecheck.errors import EgressBlocked
from vibecheck.models import validate_record
from vibecheck.sandbox import (
    SandboxLimits,
    SandboxRunner,
    SandboxSpec,
    build_container_command,
    detect_runsc_version,
)
from vibecheck.selftest import run_selftest


class _StubBackend:
    def __init__(self, responses: list[tuple[int, bytes, bytes, bool]]) -> None:
        self._responses = list(responses)
        self.calls = 0

    def execute(self, argv: list[str], *, timeout_s: float) -> tuple[int, bytes, bytes, bool]:
        self.calls += 1
        return self._responses.pop(0)


# ================================================================ T-10: sandbox (N-19, N-20)
def test_sandbox_command_hardening_and_n19_blocks(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    cmd = build_container_command(SandboxSpec(
        job_id="job-1",
        image="vibecheck-w1:0.5",
        command=("opengrep", "--sarif"),
        repo_path=repo,
    ))
    assert "--network=none" in cmd
    assert "--read-only" in cmd
    assert "--cap-drop=ALL" in cmd
    assert "--security-opt=no-new-privileges" in cmd
    assert "--runtime=runsc" in cmd
    assert f"{repo.resolve()}:/workspace:ro" in cmd

    # N-19: non-none network blocked
    with pytest.raises(Exception) as exc_net:
        build_container_command(SandboxSpec(
            job_id="job-net",
            image="vibecheck-w1:0.5",
            command=("curl", "https://example.com"),
            repo_path=repo,
            limits=SandboxLimits(network="host"),
        ))
    assert isinstance(exc_net.value, EgressBlocked)

    # N-19 / M1-X8: docker.sock mount blocked
    with pytest.raises(Exception) as exc_sock:
        build_container_command(SandboxSpec(
            job_id="job-sock",
            image="vibecheck-w1:0.5",
            command=("id",),
            repo_path=repo,
            extra_mounts=("/var/run/docker.sock:/var/run/docker.sock",),
        ))
    assert isinstance(exc_sock.value, EgressBlocked)

    assert detect_runsc_version(which=lambda _: None) is None


def test_sandbox_deduplication_redaction_and_n20_limits(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    backend = _StubBackend([
        (0, b"finding with SECRET_TOKEN_123", b"", False),
        (124, b"", b"", True),
        (137, b"", b"Killed", False),
        (0, b"A" * 500, b"", False),
    ])
    runner = SandboxRunner(backend=backend)

    # Deduplication: same spec runs once, second call returns cached result; canary secret redacted
    spec1 = SandboxSpec(
        job_id="job-a",
        image="vibecheck-w1:0.5",
        command=("scan",),
        repo_path=repo,
        redact_secrets=("SECRET_TOKEN_123",),
    )
    r1 = runner.run(spec1)
    r2 = runner.run(spec1)
    assert backend.calls == 1
    assert not r1.cached and r2.cached
    assert b"SECRET_TOKEN_123" not in r1.stdout and b"[REDACTED]" in r1.stdout

    # N-20 timeout
    r_to = runner.run(SandboxSpec(job_id="job-to", image="img", command=("sleep",), repo_path=repo))
    assert r_to.killed_reason == "timeout"

    # N-20 OOM (exit code 137)
    r_oom = runner.run(SandboxSpec(job_id="job-oom", image="img", command=("alloc",), repo_path=repo))
    assert r_oom.killed_reason == "oom"

    # N-20 output_too_large (> max_output_bytes)
    r_out = runner.run(SandboxSpec(
        job_id="job-out",
        image="img",
        command=("spam",),
        repo_path=repo,
        limits=SandboxLimits(max_output_bytes=100),
    ))
    assert r_out.killed_reason == "output_too_large"
    assert len(r_out.stdout) == 100


# ================================================================ T-12: selftest (M1-X3)
def test_selftest_run_cli_produces_valid_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out_path = tmp_path / "selftest-report.json"
    rc = cli.main([
        "selftest", "run",
        "--items", "ST-1,ST-3,ST-7",
        "--out", str(out_path),
        "--at", "2026-12-11T10:00:00+00:00",
        "--json",
    ])
    assert rc == 0
    rep = json.loads(capsys.readouterr().out)
    validate_record("selftest-report", rep)
    assert rep["overall_passed"] is True
    assert {i["item"]: (i["status"], i["passed"], i["value"]) for i in rep["items"]} == {
        "ST-1": ("RUN", True, 0),
        "ST-3": ("RUN", True, 0),
        "ST-7": ("RUN", True, 0),
    }
    assert out_path.is_file()

    # Twin-dependent item without twin_results (ST-4 -> NOT_RUN) -> overall_passed=False and CLI exit code 10
    out_not_run = tmp_path / "selftest-not-run.json"
    rc2 = cli.main(["selftest", "run", "--items", "ST-4", "--out", str(out_not_run)])
    assert rc2 == 10
    rep2 = json.loads(out_not_run.read_text(encoding="utf-8"))
    assert rep2["overall_passed"] is False and rep2["items"][0]["status"] == "NOT_RUN"

    # Direct function rejects unknown item
    with pytest.raises(ValueError, match="unknown selftest item"):
        run_selftest(["ST-99"])
