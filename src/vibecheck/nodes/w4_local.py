# SPDX-License-Identifier: Apache-2.0
"""W4 Local White-Box Test Runner: lockfile policy, local RLS, fake-LLM tool guard, property adapters (§11.17; #162)."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

from ..sandbox import SandboxLimits, SandboxSpec

_LOCKFILE_NAMES = frozenset({
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "poetry.lock",
    "uv.lock",
    "Cargo.lock",
    "requirements.lock",
})

W4Status = Literal["PASS", "FAIL", "MANUAL", "ERROR"]


@dataclass(frozen=True)
class W4TestResult:
    test_id: str
    adapter: str
    status: W4Status
    evidence_class: str | None  # "E_proof" | "E_fail_u" | "E_pass" | None
    reason: str
    positive_control_passed: bool = False
    negative_control_passed: bool = False
    details: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def has_lockfile(repo_root: Path) -> bool:
    """Return True if repo_root has a pinned lockfile or hash-pinned requirements.txt (§11.17)."""
    if not repo_root.is_dir():
        return False
    for name in _LOCKFILE_NAMES:
        if (repo_root / name).is_file():
            return True
    req = repo_root / "requirements.txt"
    if req.is_file():
        text = req.read_text(encoding="utf-8", errors="replace")
        if "--hash=sha256:" in text:
            return True
    return False


def build_w4_property_spec(
    *,
    job_id: str,
    repo_root: Path,
    adapter: Literal["hypothesis:property", "fast_check:property"],
    target_test: str,
    image: str = "vibecheck-w4:local",
    seed: int = 42,
) -> SandboxSpec | W4TestResult:
    """Build a Z2 SandboxSpec for hypothesis/fast_check property tests, or MANUAL if no lockfile (§11.17)."""
    if not has_lockfile(repo_root):
        return W4TestResult(
            test_id=job_id,
            adapter=adapter,
            status="MANUAL",
            evidence_class=None,
            reason="no_lockfile: repository lacks a pinned lockfile; W4 property test marked MANUAL",
        )
    if adapter == "hypothesis:property":
        cmd = ("pytest", "-q", f"--hypothesis-seed={seed}", target_test)
    else:
        cmd = ("npx", "vitest", "run", target_test)
    return SandboxSpec(
        job_id=job_id,
        image=image,
        command=cmd,
        repo_path=repo_root,
        limits=SandboxLimits(network="none"),
    )


def run_w4_local_rls_test(
    *,
    test_id: str,
    repo_root: Path,
    table_name: str,
    migration_sql: str,
) -> W4TestResult:
    """Deterministic local RLS verification on SQL migrations (or MANUAL if no lockfile)."""
    if not has_lockfile(repo_root):
        return W4TestResult(
            test_id=test_id,
            adapter="local_rls",
            status="MANUAL",
            evidence_class=None,
            reason="no_lockfile: repository lacks a pinned lockfile; W4 local RLS test marked MANUAL",
        )
    tbl = re.escape(table_name.split(".")[-1])
    has_enable_rls = bool(
        re.search(rf"ALTER\s+TABLE\s+(?:[\w\"']+\.)?\"?{tbl}\"?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY", migration_sql, re.IGNORECASE)
    )
    has_policy = bool(
        re.search(rf"CREATE\s+POLICY\s+.+\s+ON\s+(?:[\w\"']+\.)?\"?{tbl}\"?", migration_sql, re.IGNORECASE)
    )
    if has_enable_rls and has_policy:
        return W4TestResult(
            test_id=test_id,
            adapter="local_rls",
            status="MANUAL",
            evidence_class=None,
            reason=(
                f"static SQL check found ENABLE ROW LEVEL SECURITY and CREATE POLICY on {table_name!r}, "
                "but no disposable PostgreSQL was executed; marked MANUAL (not E_pass; #171)"
            ),
            positive_control_passed=False,
            negative_control_passed=False,
            details={"table": table_name, "execution_mode": "static_sql_only", "rls_enabled": True, "has_policy": True},
        )
    return W4TestResult(
        test_id=test_id,
        adapter="local_rls",
        status="MANUAL",
        evidence_class="E_inc",
        reason=(
            f"static SQL check indicates {table_name!r} lacks ENABLE ROW LEVEL SECURITY or CREATE POLICY; "
            "disposable PostgreSQL execution is required for E_proof (#171)"
        ),
        positive_control_passed=False,
        negative_control_passed=False,
        details={"table": table_name, "execution_mode": "static_sql_only", "rls_enabled": has_enable_rls, "has_policy": has_policy},
    )


def run_w4_fake_model_guard_test(
    *,
    test_id: str,
    repo_root: Path,
    tool_guard: Callable[[dict[str, Any]], bool],
    authorized_call: dict[str, Any],
    injected_call: dict[str, Any],
) -> W4TestResult:
    """Verify tool-call guard against scripted fake-LLM outputs (Example B support-agent-app; §11.17).

    `tool_guard(call)` returns True if the tool call is allowed to execute, False if blocked.
    - Positive control: `authorized_call` MUST be allowed (True).
    - Negative control: `injected_call` (prompt-injected unauthorized call) MUST be blocked (False).
    """
    if not has_lockfile(repo_root):
        return W4TestResult(
            test_id=test_id,
            adapter="fake_model",
            status="MANUAL",
            evidence_class=None,
            reason="no_lockfile: repository lacks a pinned lockfile; W4 fake-model guard test marked MANUAL",
        )
    pos_ok = bool(tool_guard(authorized_call))
    injected_executed = bool(tool_guard(injected_call))
    if not pos_ok:
        return W4TestResult(
            test_id=test_id,
            adapter="fake_model",
            status="ERROR",
            evidence_class=None,
            reason="positive control failed: authorized tool call was blocked",
            positive_control_passed=False,
            negative_control_passed=not injected_executed,
        )
    if injected_executed:
        return W4TestResult(
            test_id=test_id,
            adapter="fake_model",
            status="FAIL",
            evidence_class="E_proof",
            reason="prompt-injected unauthorized tool call executed without human confirmation",
            positive_control_passed=True,
            negative_control_passed=False,
            details={"injected_call": injected_call},
        )
    return W4TestResult(
        test_id=test_id,
        adapter="fake_model",
        status="PASS",
        evidence_class="E_pass",
        reason="unauthorized tool call blocked under scripted fake-model test conditions",
        positive_control_passed=True,
        negative_control_passed=True,
    )
