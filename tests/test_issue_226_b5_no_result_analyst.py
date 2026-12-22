# SPDX-License-Identifier: Apache-2.0
"""Issue #226 item 2: the runtime B5 uses no Result Analyst, and docs/08 section 2.4 says so.

The reference validator (`vchlib.derive.classify_result`) lets an eligible cross-family Result Analyst that agrees
raise a result that is not pre-registered (FAIL -> E_proof, PASS -> E_pass / E_pass_weak), and notes one that
disagrees (D4, `analyst_disagrees`). The decision of 2026-12-22 is not to port `analyst_check` to
`nodes/b5_readjudicate.py` for now: these tests pin what the runtime does instead, and that 08 states it.
"""

from __future__ import annotations

import ast
import pathlib
from typing import Any

from vchlib import derive

from vibecheck.nodes import B5ResultFacts, b5_readjudicate, b5_verify_result

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = ROOT / "docs" / "08-implementation-spec.md"
RUNTIME = ROOT / "src" / "vibecheck"

TC: dict[str, Any] = {
    "testcase_id": "TC-012-01",
    "tool_binding": {"kind": "GENERATED_SCRIPT", "adapter": "playwright:api"},
    "controls": [{"control_id": "CTL-01", "kind": "reachability"}, {"control_id": "CTL-02", "kind": "oracle_can_fail"}],
    "oracle": {"types": ["STATUS_AND_BODY"]},
    "trials": {"n": 1, "fail_k_min": 1, "replay_n": 2, "record": ["seed"]},
}
PREREGISTERED = B5ResultFacts(g4_approved=True, execution_anchored=True, authors_independent=True,
                              llm_threat=False, high_risk_threat=False)
NOT_PREREGISTERED = B5ResultFacts(g4_approved=False, execution_anchored=True, authors_independent=True,
                                  llm_threat=False, high_risk_threat=False)


def analyst(agrees: bool) -> dict[str, Any]:
    """What an eligible Result Analyst writes on a result (testresult.schema.json)."""
    return {"interpreted_by": {"agent_id": "result_analyst", "model_id": "m-analyst"},
            "interpretation": {"agrees": agrees, "summary": "the analyst's reading of the result"}}


def result(outcome: str, **over: Any) -> dict[str, Any]:
    failed = outcome == "FAIL"
    base = {"result_id": "R-TC-012-01-1", "testcase_id": "TC-012-01", "phase": "B4", "outcome": outcome,
            "controls": [{"control_id": "CTL-01", "outcome": "PASS"}, {"control_id": "CTL-02", "outcome": "PASS"}],
            "trials": {"n": 1, "k": 1 if failed else 0, "n_effective": 1},
            "replays": 2 if failed else 0, "replay_k": 2 if failed else 0,
            "fail_oracles": ["STATUS_AND_BODY"] if failed else []}
    return {**base, **over}


def test_a_fail_not_pre_registered_is_e_fail_u_whatever_an_analyst_says():
    for over in ({}, analyst(True), analyst(False)):
        got = b5_verify_result(result("FAIL", **over), testcase=TC, facts=NOT_PREREGISTERED)
        assert (got.evidence_class, got.reason) == ("E_fail_u", "reproduced FAIL, no pre-registered interpretation or eligible analyst")


def test_a_qualified_pass_not_pre_registered_is_e_inc_whatever_an_analyst_says():
    for over in ({}, analyst(True), analyst(False)):
        got = b5_verify_result(result("PASS", **over), testcase=TC, facts=NOT_PREREGISTERED)
        assert (got.evidence_class, got.reason) == ("E_inc", "no pre-registered interpretation, independent authors or eligible analyst")


def test_an_analyst_that_disagrees_leaves_no_note_on_a_pre_registered_result():
    """D4 in the reference: the class stands and the reason carries analyst_disagrees. Here nothing reads the analyst."""
    fail = b5_verify_result(result("FAIL", **analyst(False)), testcase=TC, facts=PREREGISTERED)
    passed = b5_verify_result(result("PASS", **analyst(False)), testcase=TC, facts=PREREGISTERED)
    assert fail.evidence_class == "E_proof" and passed.evidence_class == "E_pass"
    assert derive.ANALYST_DISAGREES not in fail.reason + passed.reason
    out = b5_readjudicate(cluster_id="CL-001", results=[fail], high_severity=True)
    assert out.status == "CONFIRMED_EXECUTABLE"
    assert out.used_llm_analyst is False
    assert not [r for r in out.rules if "analyst" in r.lower()]


def test_the_example_pass_an_eligible_analyst_raises_in_the_reference_stays_e_inc_here(base_bundle, monkeypatch):
    """R-TC-031-01-1 carries an eligible, agreeing Result Analyst. Without its pre-registration the reference still
    calls it a qualified PASS on the analyst's word; the runtime calls it E_inc."""
    ix = derive.Index(base_bundle)
    tr = ix.first("testresult", result_id="R-TC-031-01-1").data
    tc = ix.testcase_for(tr).data
    cluster = ix.first("cluster", cluster_id=tr["cluster_ids"][0]).data
    assert derive.analyst_check(ix, tr, cluster) == (True, None)
    facts = B5ResultFacts(g4_approved=True, execution_anchored=derive.execution_anchored(ix, tr),
                          authors_independent=derive.authors_independent(ix, tr, cluster),
                          llm_threat=derive.llm_threat(ix, tc), high_risk_threat=derive.pass_min_effective(ix, tc) == 60)
    assert b5_verify_result(tr, testcase=tc, facts=facts).evidence_class == derive.classify_result(ix, tr, cluster)[0]

    monkeypatch.setattr(derive, "preregistered", lambda *a, **k: False)
    reference = derive.classify_result(ix, tr, cluster)
    assert reference == ("E_pass_weak", "qualified PASS without a positive control, cross-family analyst")
    runtime = b5_verify_result(tr, testcase=tc, facts=B5ResultFacts(
        g4_approved=False, execution_anchored=facts.execution_anchored, authors_independent=facts.authors_independent,
        llm_threat=facts.llm_threat, high_risk_threat=facts.high_risk_threat))
    assert runtime.evidence_class == "E_inc"


def test_no_runtime_code_sets_analyst_disagrees():
    """Inputs.analyst_disagrees exists for the port; nothing in src/vibecheck passes it, so it is always False."""
    callers = []
    for path in RUNTIME.rglob("*.py"):
        if "_generated" in path.parts:
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.keyword) and node.arg == "analyst_disagrees":
                callers.append(str(path.relative_to(RUNTIME)))
            if isinstance(node, ast.Attribute) and node.attr == "analyst_disagrees" and isinstance(node.ctx, ast.Store):
                callers.append(str(path.relative_to(RUNTIME)))
    assert callers == []


def test_08_states_the_limit_and_what_it_does_to_the_evidence_class():
    section = SPEC.read_text(encoding="utf-8").split("### 2.4 參考實作", 1)[1].split("\n## ", 1)[0]
    note = section.split("**B5 的結果分類不使用結果分析員**", 1)
    assert len(note) == 2, "08 section 2.4 does not state the limit"
    text = note[1].split("\n\n", 1)[0]
    for needed in ("`analyst_check`", "`E_fail_u`", "`E_inc`", "`analyst_disagrees`", "#226"):
        assert needed in text, needed
