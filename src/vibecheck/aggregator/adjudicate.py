# SPDX-License-Identifier: Apache-2.0
"""Ordered adjudication rules of docs/05 section 4.2 (decision table rows 1-16, R8/R11 modifiers,
R12/R13/R15 annotations). Ported verbatim from tools/vchlib/adjudicate.py (docs/08 section 2.4; issue #126).

tests/contract/test_vchlib_parity.py keeps this copy equal to tools/vchlib/adjudicate.py across every example verdict
and Hypothesis-generated Inputs.
"""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass, field

from .rules import RULE_VERSION as RULE_VERSION

EVIDENCE_ORDER = ["E_proof", "E_fail_u", "E_pass", "E_pass_weak", "E_inc"]
PASS_CLASSES = frozenset({"E_pass", "E_pass_weak"})
CONFIRMED = ("CONFIRMED_EXECUTABLE", "CONFIRMED_CORROBORATED")


@dataclass
class Inputs:
    lane_a: bool = False
    g2_rejected: bool = False
    proof_overrides_g2: bool = False                      # an E_proof from a G4-approved B4 result with k_r >= 1 (R10)
    all_snippets_fail: bool = False                       # no member evidence item grounded, one NOT_FOUND
    evidence: set[str] = field(default_factory=set)       # classes present among linked results
    fail_u_independent: bool = False                      # an E_fail_u whose test authors are outside the cluster
    weighted_support: bool = False
    weighted_refute: bool = False
    score: float = 0.0                                    # S = sum(w * stance)
    strong_tool: bool = False                             # resolved high-precision SARIF result (row 10)
    weak_sarif: bool = False                              # any other resolved SARIF result (a signal, not corroboration)
    theta_confirm: float | None = None                    # None = +inf (disabled)
    theta_reject: float | None = None
    independent_families: int = 0
    diversity_degraded: bool = False
    g3_rejected: bool = False
    phase: str | None = None                              # caller context: "W3", "W4", "B5", ...
    prev_status: str | None = None                        # status of the superseded verdict (None = first verdict)
    regression_fixed: bool = False                        # every proving testcase of the confirmed source PASSed with positive control
    later_member_overlap: bool = False                    # a weighted vote cast before a same-family / same-root member joined
    carried_status: str | None = None                     # head status of the source cluster a carried-in cluster stands for
    oracle_unreviewed: bool = False                       # an LLM-written W4 test's reproduced FAIL not yet accepted by G2
    high_severity: bool = False                           # rubric severity critical / high; never rejected automatically
    analyst_disagrees: bool = False                       # an eligible Result Analyst disagrees with a pre-registered result


@dataclass
class Outcome:
    status: str
    row: int
    rules: list[str]
    status_cap: str | None = None
    advisory: bool = False
    annotations: set[str] = field(default_factory=set)
    sources: int = 0                                      # R2: independent families + weak SARIF + E_fail_u
    decided: str | None = None                            # status of the deciding rule, before the R8 / R11 modifiers


def trace_statuses(out: Outcome) -> list[str]:
    """The status each fired rule leaves (BL-01): the deciding rule and R2 leave `decided`, R8 caps to LIKELY,
    R11 and the R12 / R13 annotations leave the final status. A `->STATUS` claim in a rule_trace item must match."""
    return ["LIKELY" if r == "R8" else out.status if r in ("R11", "R12", "R13", "R15", "R16") else (out.decided or out.status)
            for r in out.rules]


def strongest(evidence: Collection[str]) -> str | None:
    for c in EVIDENCE_ORDER:
        if c in evidence:
            return c
    return None


def independent_sources(x: Inputs) -> int:
    """R2: independent families + (1 if a weak SARIF signal) + (1 if an independently authored E_fail_u result)."""
    return x.independent_families + int(bool(x.weak_sarif)) + int(x.fail_u_independent)


def fail_class(x: Inputs) -> bool:
    """A FAIL-class test result (E_proof or E_fail_u) is linked to the cluster."""
    return bool({"E_proof", "E_fail_u"} & x.evidence)


def r0_applies(x: Inputs) -> bool:
    """R0: every member evidence item is NOT_FOUND and nothing else points at the cluster
    (no resolved SARIF of either tier, no FAIL-class test evidence)."""
    return x.all_snippets_fail and not (x.strong_tool or x.weak_sarif or fail_class(x))


def _annotate(x: Inputs, out: Outcome) -> Outcome:
    """R12 / R13 annotations (any status) and the W4 phase annotation; appends fired rules in order."""
    if "E_inc" in x.evidence:
        out.annotations.add("test_inconclusive")                        # R12
    if out.row == 5 and PASS_CLASSES & x.evidence:
        out.annotations.add("conflicting_test_results")                 # R12 (R1 with a qualified PASS of either class)
    if x.oracle_unreviewed:
        out.annotations.add("oracle_unreviewed")                        # R12: an LLM-written W4 oracle nobody reviewed
    if x.analyst_disagrees:
        out.annotations.add("analyst_disagrees")                        # R12: shown and reviewed at B6, not a veto
    if {"test_inconclusive", "conflicting_test_results", "oracle_unreviewed", "analyst_disagrees"} & out.annotations:
        out.rules.append("R12")
    if x.g3_rejected:
        out.annotations.add("g3_rejected")                              # R13
        out.rules.append("R13")
    if x.phase == "W4" and x.prev_status is not None and x.prev_status != "DISPUTED" and out.status == "DISPUTED":
        out.annotations.add("w4_became_disputed")                       # became DISPUTED on W4 re-adjudication; flagged at G3
    if x.later_member_overlap:
        out.annotations.add("refute_by_later_member_family")            # R15: the vote stays valid; the overlap is shown
        out.rules.append("R15")
    return out


def adjudicate(x: Inputs) -> Outcome:
    """Ordered rules; every rule that fires is listed in Outcome.rules in firing order."""
    out = _floor(x, _decide(x))
    out.sources = independent_sources(x)
    return _annotate(x, out)


def _floor(x: Inputs, out: Outcome) -> Outcome:
    """R16: a carried-in cluster whose source was confirmed stays confirmed until a regression test shows it fixed (R14)."""
    if (x.carried_status not in CONFIRMED or x.lane_a or x.g2_rejected or out.row in (14, 15)
            or out.status in CONFIRMED + ("DISPUTED",)):
        return out
    out.annotations.add("regression_failed" if fail_class(x) else "fix_unverified")
    return Outcome(x.carried_status, 16, out.rules + ["R16"], None, False, out.annotations, decided=out.decided or out.status)


def _decide(x: Inputs) -> Outcome:
    inf = float("inf")
    t_conf = inf if x.theta_confirm is None else x.theta_confirm
    t_rej = inf if x.theta_reject is None else x.theta_reject
    ev = strongest(x.evidence)
    notes: set[str] = set()

    if x.lane_a:
        if r0_applies(x) and not x.high_severity:
            return Outcome("REJECTED", 1, ["R9"], "UNCORROBORATED", True, notes)
        return Outcome("UNCORROBORATED", 2, ["R9"], "UNCORROBORATED", True, notes)
    if x.g2_rejected:
        if fail_class(x):
            notes.add("post_g2_conflict")
        if ev == "E_proof" and x.proof_overrides_g2:
            return Outcome("CONFIRMED_EXECUTABLE", 5, ["R10", "R1"], None, False, notes)
        return Outcome("REJECTED", 3, ["R10"], None, False, notes)
    if x.regression_fixed:
        if x.strong_tool or x.weak_sarif:
            notes.add("fix_contradicted")
            return Outcome("DISPUTED", 15, ["R14"], None, False, notes)
        return Outcome("FIXED", 14, ["R14"], None, False, notes)
    if r0_applies(x):
        if x.high_severity:
            return Outcome("DISPUTED", 17, ["R0"], None, False, notes)
        return Outcome("REJECTED", 4, ["R0"], None, False, notes)
    if ev == "E_proof":
        return Outcome("CONFIRMED_EXECUTABLE", 5, ["R1"], None, False, notes)

    # R2: S, the two tool tiers and the independent sources
    signal = x.strong_tool or x.weak_sarif or "E_fail_u" in x.evidence
    sources = independent_sources(x)
    sup, ref = x.weighted_support, x.weighted_refute
    if sup and ref:
        status, row, rule = "DISPUTED", 6, "R3"
    elif ref and signal:
        status, row, rule = "DISPUTED", 7, "R4"
    elif ref and x.score <= -t_rej and x.independent_families <= 1 and not x.high_severity:
        status, row, rule = "REJECTED", 8, "R4"
    elif ref:
        status, row, rule = "DISPUTED", 9, "R4"
    elif x.strong_tool:
        status, row, rule = "CONFIRMED_CORROBORATED", 10, "R5"
    elif sup and x.score >= t_conf:
        status, row, rule = "CONFIRMED_CORROBORATED", 11, "R5"
    elif sources >= 2:
        status, row, rule = "LIKELY", 12, "R6"
    else:
        status, row, rule = "UNCORROBORATED", 13, "R7"
    rules = ["R2", rule]
    decided = status
    cap = None
    if x.diversity_degraded and row == 11:
        status, cap = "LIKELY", "LIKELY"
        rules.append("R8")
    if PASS_CLASSES & x.evidence:
        if status in ("CONFIRMED_CORROBORATED", "LIKELY") and "E_pass" in x.evidence:
            status = "DISPUTED"
            rules.append("R11")
        elif status in ("CONFIRMED_CORROBORATED", "LIKELY", "UNCORROBORATED"):
            notes.add("test_not_reproduced")
            rules.append("R11")
    return Outcome(status, row, rules, cap, False, notes, decided=decided)
