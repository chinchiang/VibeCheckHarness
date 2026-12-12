# SPDX-License-Identifier: Apache-2.0
"""L5 B5_verify and B5_readjudicate nodes: deterministic black-box verification and R1/FIXED readjudication (M4-X1; #178)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import asdict, dataclass
from typing import Any

from ..aggregator.adjudicate import Inputs, adjudicate
from ..aggregator.rules import RULE_VERSION

_VALID_OUTCOMES = frozenset({"PASS", "FAIL", "INVALID", "ERROR", "SKIPPED", "STOPPED"})


@dataclass(frozen=True)
class B5VerifyResult:
    """Deterministic classification of a B4 black-box test result into an evidence class (docs/05 §4.2)."""

    testcase_id: str
    result_id: str
    outcome: str
    controls_passed: int
    controls_total: int
    positive_control_passed: bool
    evidence_class: str  # "E_proof" | "E_fail_u" | "E_pass" | "E_pass_weak" | "E_inc"
    fail_oracles: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RegressionTestStub:
    """Deterministic white-box regression test specification emitted on CONFIRMED_EXECUTABLE (M4-X1)."""

    regression_test_id: str
    testcase_id: str
    cluster_id: str
    target_file: str
    sink_line: int
    invariant_id: str
    requirement: str
    must_retain: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class B5ReadjudicateResult:
    """Result of B5 readjudication using the L4 decision table without an LLM analyst (M4-X1)."""

    cluster_id: str
    testcase_id: str
    result_id: str
    evidence_class: str
    status: str
    rules: tuple[str, ...]
    row: int
    rule_version: str
    used_llm_analyst: bool
    regression_test: RegressionTestStub | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def b5_verify_result(
    test_result: dict[str, Any],
    *,
    g4_approved: bool = True,
) -> B5VerifyResult:
    """Classify a black-box test result deterministically into E_proof / E_fail_u / E_pass / E_pass_weak / E_inc."""
    testcase_id = str(test_result.get("testcase_id", ""))
    result_id = str(test_result.get("result_id", ""))
    outcome = str(test_result.get("outcome", "INVALID")).upper()
    if outcome not in _VALID_OUTCOMES:
        outcome = "INVALID"

    controls: Sequence[dict[str, Any]] = test_result.get("controls") or ()
    controls_total = len(controls)
    controls_passed = sum(1 for c in controls if isinstance(c, dict) and bool(c.get("passed")))
    all_controls_ok = controls_total > 0 and controls_passed == controls_total
    positive_control_passed = any(
        isinstance(c, dict) and c.get("kind") == "positive" and bool(c.get("passed"))
        for c in controls
    )
    fail_oracles = tuple(str(o) for o in (test_result.get("fail_oracles") or ()))

    if outcome == "FAIL":
        if all_controls_ok and g4_approved:
            evidence_class = "E_proof"
        elif all_controls_ok:
            evidence_class = "E_fail_u"
        else:
            evidence_class = "E_inc"
    elif outcome == "PASS":
        if all_controls_ok and positive_control_passed:
            evidence_class = "E_pass"
        elif all_controls_ok:
            evidence_class = "E_pass_weak"
        else:
            evidence_class = "E_inc"
    else:
        evidence_class = "E_inc"

    return B5VerifyResult(
        testcase_id=testcase_id,
        result_id=result_id,
        outcome=outcome,
        controls_passed=controls_passed,
        controls_total=controls_total,
        positive_control_passed=positive_control_passed,
        evidence_class=evidence_class,
        fail_oracles=fail_oracles,
    )


def b5_readjudicate(
    *,
    cluster_id: str,
    test_result: dict[str, Any],
    g4_approved: bool = True,
    prev_status: str | None = None,
    target_file: str = "",
    sink_line: int = 1,
    invariant_id: str = "",
    high_severity: bool = True,
) -> B5ReadjudicateResult:
    """Re-adjudicate a cluster at B5 strictly via L4 `decide()` (no LLM analyst; M4-X1).

    - Implanted FAIL with G4-approved controls -> E_proof -> R1 -> CONFIRMED_EXECUTABLE + regression test stub.
    - Fixed PASS with positive control after CONFIRMED_EXECUTABLE -> E_pass + regression_fixed -> FIXED.
    """
    verified = b5_verify_result(test_result, g4_approved=g4_approved)
    is_regression_fixed = (
        prev_status in ("CONFIRMED_EXECUTABLE", "CONFIRMED_CORROBORATED")
        and verified.outcome == "PASS"
        and verified.evidence_class == "E_pass"
    )
    inputs = Inputs(
        evidence={verified.evidence_class},
        phase="B5",
        prev_status=prev_status,
        regression_fixed=is_regression_fixed,
        high_severity=high_severity,
    )
    out = adjudicate(inputs)

    regression_stub: RegressionTestStub | None = None
    if out.status == "CONFIRMED_EXECUTABLE":
        regression_stub = RegressionTestStub(
            regression_test_id=f"REG-{verified.testcase_id}",
            testcase_id=verified.testcase_id,
            cluster_id=cluster_id,
            target_file=target_file,
            sink_line=sink_line,
            invariant_id=invariant_id,
            requirement=f"Must pass {verified.testcase_id} with positive control and enforce {invariant_id or 'G1 invariant'}",
            must_retain=True,
        )

    return B5ReadjudicateResult(
        cluster_id=cluster_id,
        testcase_id=verified.testcase_id,
        result_id=verified.result_id,
        evidence_class=verified.evidence_class,
        status=out.status,
        rules=tuple(out.rules),
        row=out.row,
        rule_version=RULE_VERSION,
        used_llm_analyst=False,
        regression_test=regression_stub,
    )
