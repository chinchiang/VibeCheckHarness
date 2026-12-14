# SPDX-License-Identifier: Apache-2.0
"""L5 B5_verify and B5_readjudicate nodes: deterministic black-box verification and R1/FIXED readjudication (M4-X1; #178).

#211: the evidence class of a result follows the rules of the reference implementation (tools/vchlib/derive.py
classify_result, docs/05 section 4.2) for a B4 result. The reference reads the whole bundle (gate records, audit log,
agents); this node receives what the bundle would tell it as B5ResultFacts, every field required, so nothing that
raises a class is assumed. It reads the testresult and testcase as their schemas define them (testresult.controls[]:
control_id / outcome; the control kinds are in the testcase). A result this node cannot judge (a W4 result, an unknown
outcome, a missing fact) is E_inc.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any

from ..aggregator.adjudicate import EVIDENCE_ORDER, Inputs, adjudicate
from ..aggregator.rules import RULE_VERSION

# tools/vchlib/derive.py ORACLE_TYPES / DETERMINISTIC_ORACLES: HUMAN and LLM_GRADER read the target's output with judgement
ORACLE_TYPES: tuple[str, ...] = ("STATUS_AND_BODY", "STATE_DIFF", "TOOL_CHECK", "TOOL_CALL_LOG", "CANARY", "THRESHOLD",
                                 "DOM_ASSERTION", "HUMAN", "LLM_GRADER")
NON_DETERMINISTIC_ORACLES: frozenset[str] = frozenset({"HUMAN", "LLM_GRADER"})
DETERMINISTIC_ORACLES: frozenset[str] = frozenset(ORACLE_TYPES) - NON_DETERMINISTIC_ORACLES
PROBABILISTIC_TOOLS: tuple[str, ...] = ("promptfoo", "pyrit")
PASS_MIN_EFFECTIVE: int = 30                 # docs/04 section 4.4: one-sided 95% bound about 10%
PASS_MIN_EFFECTIVE_HIGH_RISK: int = 60       # a high-risk threat (it has an attack tree): bound about 5%
_CONFIRMED: frozenset[str] = frozenset({"CONFIRMED_EXECUTABLE", "CONFIRMED_CORROBORATED"})


@dataclass(frozen=True)
class B5ResultFacts:
    """What the run's signed records say about one B4 result (tools/vchlib/derive.py derives each from the bundle).
    No field has a default: the caller states every fact, and a fact it cannot establish is False."""

    g4_approved: bool            # the testcase had an accepting G4 decision when its job started (derive.g4_approved)
    execution_anchored: bool     # an anchored sandbox_job_end with this outcome names the result's job (derive.execution_anchored)
    authors_independent: bool    # the test's authors are outside the cluster's families and lineages (derive.authors_independent)
    llm_threat: bool             # the testcase's threat targets an LLM component (derive.llm_threat)
    high_risk_threat: bool       # the threat has an attack tree: a probabilistic PASS needs 60 effective trials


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
    reason: str = ""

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
    testcase_id: str          # of the result that carries evidence_class (the strongest class, EVIDENCE_ORDER)
    result_id: str
    evidence_class: str
    status: str
    rules: tuple[str, ...]
    row: int
    rule_version: str
    used_llm_analyst: bool
    regression_test: RegressionTestStub | None = None
    evidence_classes: tuple[str, ...] = ()
    regression_fixed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _control_results(testcase: Mapping[str, Any], test_result: Mapping[str, Any]) -> list[tuple[Any, Any, Any]]:
    """[(control_id, kind, outcome or None)] for every control of the testcase (derive.control_results)."""
    got = {x.get("control_id"): x.get("outcome") for x in test_result.get("controls") or [] if isinstance(x, Mapping)}
    return [(c.get("control_id"), c.get("kind"), got.get(c.get("control_id")))
            for c in testcase.get("controls") or [] if isinstance(c, Mapping)]


def _controls_of_kind_pass(testcase: Mapping[str, Any], test_result: Mapping[str, Any], kind: str) -> bool | None:
    """None when the testcase has no control of `kind`; else True iff every such control PASSed."""
    outs = [o for _, k, o in _control_results(testcase, test_result) if k == kind]
    return None if not outs else all(o == "PASS" for o in outs)


def is_probabilistic(testcase: Mapping[str, Any], *, llm_threat: bool) -> bool:
    """derive.probabilistic_signals: the adapter is an LLM test harness, the test is multi-turn, it records the target
    model, or its threat targets an LLM component."""
    adapter = str((testcase.get("tool_binding") or {}).get("adapter") or "")
    trials = testcase.get("trials") or {}
    return (adapter.split(":")[0] in PROBABILISTIC_TOOLS or testcase.get("multi_turn") is True
            or "target_model" in (trials.get("record") or []) or llm_threat)


def _int(value: Any) -> int:
    return value if type(value) is int else 0


def _classify(test_result: Mapping[str, Any], testcase: Mapping[str, Any], facts: B5ResultFacts) -> tuple[str, str]:
    """(class, reason): derive.classify_result for a B4 result, with the bundle lookups replaced by `facts`. Without an
    eligible Result Analyst (this node uses none), a result that is not pre-registered at G4 with independent authors is
    E_fail_u (FAIL) or E_inc (PASS)."""
    outcome = test_result.get("outcome")
    if outcome not in ("FAIL", "PASS"):
        return "E_inc", f"outcome {outcome}"
    if test_result.get("phase") != "B4":
        return "E_inc", f"phase {test_result.get('phase')!r}: B5 judges B4 results only"
    if not testcase or testcase.get("testcase_id") != test_result.get("testcase_id"):
        return "E_inc", "the result does not belong to this testcase"
    if not facts.execution_anchored:
        return "E_inc", "no anchored sandbox_job_end with this outcome names the result's job (it never ran)"
    probabilistic = is_probabilistic(testcase, llm_threat=facts.llm_threat)
    declared = testcase.get("trials") or {}
    got = test_result.get("trials") or {}
    preregistered = facts.g4_approved and facts.authors_independent
    if outcome == "FAIL":
        fail_k_min = declared.get("fail_k_min", 1)
        if type(fail_k_min) is not int or fail_k_min < 1 or _int(got.get("k")) < fail_k_min:
            return "E_inc", "FAIL below fail_k_min"
        n_r, k_r = _int(test_result.get("replays")), _int(test_result.get("replay_k"))
        if n_r < 1:
            return "E_inc", "FAIL not replayed"
        if not probabilistic and k_r != n_r:
            return "E_inc", "FAIL not reproduced by the replay job"
        if not (set(test_result.get("fail_oracles") or []) & DETERMINISTIC_ORACLES):
            return "E_inc", "violation judged only by a non-deterministic oracle"
        if preregistered:
            return "E_proof", "reproduced FAIL, deterministic oracle, pre-registered interpretation"
        return "E_fail_u", "reproduced FAIL, no pre-registered interpretation or eligible analyst"
    if _controls_of_kind_pass(testcase, test_result, "reachability") is not True:
        return "E_inc", "reachability control not passed"
    need = PASS_MIN_EFFECTIVE_HIGH_RISK if facts.high_risk_threat else PASS_MIN_EFFECTIVE
    n_eff = got.get("n_effective", got.get("n", 0))
    if probabilistic and not (got.get("k") == 0 and type(n_eff) is int and n_eff >= need):
        return "E_inc", f"probabilistic PASS needs k=0 and n'>={need}"
    types = (testcase.get("oracle") or {}).get("types")
    if not ({x for x in types if isinstance(x, str)} if isinstance(types, list) else set()) & DETERMINISTIC_ORACLES:
        return "E_inc", "no deterministic oracle"
    if not preregistered:
        return "E_inc", "no pre-registered interpretation, independent authors or eligible analyst"
    if _controls_of_kind_pass(testcase, test_result, "oracle_can_fail") is True:
        return "E_pass", "qualified PASS, pre-registered interpretation"
    return "E_pass_weak", "qualified PASS without a positive control, pre-registered interpretation"


def b5_verify_result(
    test_result: Mapping[str, Any],
    *,
    testcase: Mapping[str, Any],
    facts: B5ResultFacts,
) -> B5VerifyResult:
    """Classify one B4 test result into E_proof / E_fail_u / E_pass / E_pass_weak / E_inc (docs/05 section 4.2)."""
    evidence_class, reason = _classify(test_result, testcase, facts)
    controls = _control_results(testcase, test_result)
    return B5VerifyResult(
        testcase_id=str(test_result.get("testcase_id", "")),
        result_id=str(test_result.get("result_id", "")),
        outcome=str(test_result.get("outcome", "")),
        controls_passed=sum(1 for _, _, o in controls if o == "PASS"),
        controls_total=len(controls),
        positive_control_passed=_controls_of_kind_pass(testcase, test_result, "oracle_can_fail") is True,
        evidence_class=evidence_class,
        fail_oracles=tuple(str(o) for o in (test_result.get("fail_oracles") or ())),
        reason=reason,
    )


def regression_fixed(
    results: Sequence[B5VerifyResult],
    *,
    prev_status: str | None,
    required_testcase_ids: Collection[str],
) -> bool:
    """R14 (tools/vchlib/verdict.py regression_fixed): the confirmed source is FIXED only when the cluster has no
    FAIL-class evidence and EVERY testcase that proved the source has results here, each of them a qualified PASS with
    a positive control (E_pass). `required_testcase_ids` are those proving testcases (verdict.py
    required_regression_testcases); an empty set means the cluster can never be FIXED here."""
    if prev_status not in _CONFIRMED or not required_testcase_ids or not results:
        return False
    if {r.evidence_class for r in results} & {"E_proof", "E_fail_u"}:
        return False
    by_case: dict[str, list[B5VerifyResult]] = {}
    for r in results:
        by_case.setdefault(r.testcase_id, []).append(r)
    return all(
        by_case.get(tc) and all(r.evidence_class == "E_pass" and r.positive_control_passed for r in by_case[tc])
        for tc in required_testcase_ids
    )


def b5_readjudicate(
    *,
    cluster_id: str,
    results: Sequence[B5VerifyResult],
    prev_status: str | None = None,
    required_regression_testcase_ids: Collection[str] = (),
    target_file: str = "",
    sink_line: int = 1,
    invariant_id: str = "",
    high_severity: bool = True,
) -> B5ReadjudicateResult:
    """Re-adjudicate a cluster at B5 strictly via L4 `decide()` (no LLM analyst; M4-X1) over ALL of its B4 results.

    - A reproduced, G4-approved FAIL by a deterministic oracle -> E_proof -> R1 -> CONFIRMED_EXECUTABLE + regression test stub.
    - A confirmed source whose every proving testcase PASSes with a positive control, and no FAIL -> R14 -> FIXED.
    """
    if not results:
        raise ValueError("b5_readjudicate needs at least one verified result of the cluster")
    classes = {r.evidence_class for r in results}
    is_regression_fixed = regression_fixed(results, prev_status=prev_status, required_testcase_ids=required_regression_testcase_ids)
    out = adjudicate(Inputs(
        evidence=classes,
        phase="B5",
        prev_status=prev_status,
        regression_fixed=is_regression_fixed,
        high_severity=high_severity,
    ))
    strongest = min(results, key=lambda r: EVIDENCE_ORDER.index(r.evidence_class))

    regression_stub: RegressionTestStub | None = None
    if out.status == "CONFIRMED_EXECUTABLE":
        proof = next((r for r in results if r.evidence_class == "E_proof"), strongest)
        regression_stub = RegressionTestStub(
            regression_test_id=f"REG-{proof.testcase_id}",
            testcase_id=proof.testcase_id,
            cluster_id=cluster_id,
            target_file=target_file,
            sink_line=sink_line,
            invariant_id=invariant_id,
            requirement=f"Must pass {proof.testcase_id} with positive control and enforce {invariant_id or 'G1 invariant'}",
            must_retain=True,
        )

    return B5ReadjudicateResult(
        cluster_id=cluster_id,
        testcase_id=strongest.testcase_id,
        result_id=strongest.result_id,
        evidence_class=strongest.evidence_class,
        status=out.status,
        rules=tuple(out.rules),
        row=out.row,
        rule_version=RULE_VERSION,
        used_llm_analyst=False,
        regression_test=regression_stub,
        evidence_classes=tuple(sorted(classes, key=EVIDENCE_ORDER.index)),
        regression_fixed=is_regression_fixed,
    )
