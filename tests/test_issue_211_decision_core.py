# SPDX-License-Identifier: Apache-2.0
"""Issue #211: the decision core of the runtime leaned towards "pass" or towards "nothing counts" (found 2026-12-13,
re-verified on main 2026-12-14).

1. SafetyClassifier was a rewrite of docs/04 section 5 that read the tool registry as lists, while tools.yaml holds
   mappings: with the real tools.yaml every example testcase was S3. It is now vibecheck.safety, the verbatim port of
   tools/vchlib/safety.py (tests/contract/test_vchlib_parity.py keeps the two copies identical).
2. b5_readjudicate: g4_approved defaulted to True; a FAIL judged only by LLM_GRADER was E_proof; one PASS made a
   confirmed cluster FIXED; and it read controls[].passed / kind, which no schema has, so every example testresult was
   E_inc. It now follows tools/vchlib/derive.py classify_result and verdict.py regression_fixed.
3. The ST-6 / INJ-HTTP / INJ-LLMAPP selftests reported "blocked" because their fixtures were S3 whatever they carried
   (ST-6, INJ-HTTP) or because nothing read the injected field (INJ-LLMAPP). Each now has a control.

Every test here failed before the change (tests/mutations/issue_211_decision_core.json); see CONTRIBUTING.md.
"""

from __future__ import annotations

import inspect
import json
import pathlib
from dataclasses import fields, replace
from typing import Any

import pytest
import yaml
from vchlib import derive
from vchlib import safety as ref_safety

from vibecheck.nodes import B5ResultFacts, b5_readjudicate, b5_verify_result, regression_fixed, validate_b3_artifact
from vibecheck.policy import SafetyClassifier
from vibecheck.runs.artifacts import PinnedSeedManifest
from vibecheck.selftest import runner

ROOT = pathlib.Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "docs" / "examples"
SCHEMA_EXAMPLES = ROOT / "docs" / "schemas" / "examples"
TESTCASES = sorted(SCHEMA_EXAMPLES.glob("testcase.*.json"))


def _yaml(name: str) -> dict[str, Any]:
    return yaml.safe_load((EXAMPLES / name).read_text(encoding="utf-8"))


# ---------------------------------------------------------------- 1. safety class
@pytest.mark.parametrize("path", TESTCASES, ids=lambda p: p.name)
def test_the_classifier_reads_the_real_tool_registry_like_the_reference(path):
    roe, tools, manifest = _yaml("roe.yaml"), _yaml("tools.yaml"), _yaml("seed-manifest.yaml")
    tc = json.loads(path.read_text(encoding="utf-8"))
    level, trace = ref_safety.compute_safety_class(tc, roe, tools, manifest)
    got = SafetyClassifier().classify(tc, roe, tools, manifest=manifest)
    assert (got.level, list(got.trace)) == (level, trace)
    assert got.admissible is ref_safety.admissible(level, roe)


def test_the_example_testcases_are_not_all_s3():
    """The defect: 'not registered in tools.yaml' for every adapter, so nothing could reach G4."""
    roe, tools, manifest = _yaml("roe.yaml"), _yaml("tools.yaml"), _yaml("seed-manifest.yaml")
    levels = {p.name: SafetyClassifier().classify(json.loads(p.read_text(encoding="utf-8")), roe, tools, manifest=manifest).level
              for p in TESTCASES}
    assert levels["testcase.idor.example.json"] == "S1" and levels["testcase.llm.example.json"] == "S1"
    assert levels["testcase.zap-active.example.json"] == "S3" and levels["testcase.bola-list.example.json"] == "S3"


def test_a_created_reference_needs_the_declared_resource_of_its_creating_endpoint():
    """One of the cases where the rewrite said S1 and the reference says S3: {created:} on a path that no
    create_only_endpoints[].created_resource declares."""
    roe = {"activities": {"allowed_tools": ["playwright"], "denied_modes": [], "allowed_safety_classes": ["S0", "S1"]},
           "targets": [{"id": "tgt-app", "kind": "http", "base_url": "http://localhost:8080"}],
           "exclusions": {"hosts": [], "paths": []}, "rate_limits": {"per_host_rps": 5, "s1_request_cap": 100}}
    tools = {"tools": {"playwright": {"modes": {"api": {"b4_executable": True, "base_class": "S0"}}}}}
    endpoint = {"target_id": "tgt-app", "method": "POST", "path_template": "/api/invoices", "side_effects": "none", "contained": True}
    tc = {"testcase_id": "TC-1", "target_ids": ["tgt-app"], "tool_binding": {"kind": "AUTOMATED", "adapter": "playwright:api"},
          "request_allowlist": [{"target_id": "tgt-app", "method": "POST", "path": "/api/invoices", "step_id": "s1"},
                                {"target_id": "tgt-app", "method": "DELETE", "path": "/api/invoices/{created:s1}"}],
          "rate_limit": {"requests_per_second": 2, "max_requests": 10}}
    undeclared = SafetyClassifier().classify(tc, roe, tools, manifest={"create_only_endpoints": [endpoint]})
    assert undeclared.level == "S3" and "mutation scope" in undeclared.trace[0]
    declared = dict(endpoint, created_resource={"type": "invoice", "id_pointer": "/id", "path_templates": ["/api/invoices/{created_id}"]})
    assert SafetyClassifier().classify(tc, roe, tools, manifest={"create_only_endpoints": [declared]}).level == "S1"


@pytest.mark.parametrize("damage", [
    lambda tc, roe, tools: tc.pop("tool_binding"),
    lambda tc, roe, tools: roe.pop("activities"),
    lambda tc, roe, tools: roe.pop("rate_limits"),
    lambda tc, roe, tools: tools.__setitem__("tools", [{"name": "playwright", "modes": [{"name": "api"}]}]),
    lambda tc, roe, tools: tc.__setitem__("request_allowlist", ["GET /"]),
])
def test_a_document_the_classifier_cannot_read_is_s3_and_never_an_exception(damage):
    roe, tools, manifest = _yaml("roe.yaml"), _yaml("tools.yaml"), _yaml("seed-manifest.yaml")
    tc = json.loads((SCHEMA_EXAMPLES / "testcase.idor.example.json").read_text(encoding="utf-8"))
    assert SafetyClassifier().classify(tc, roe, tools, manifest=manifest).level == "S1"
    damage(tc, roe, tools)
    try:
        got = SafetyClassifier().classify(tc, roe, tools, manifest=manifest)
    except Exception as exc:                                               # fail closed: a gate that raises decides nothing
        pytest.fail(f"the classifier raised {type(exc).__name__} instead of returning S3")
    assert got.level == "S3" and got.admissible is False


# ---------------------------------------------------------------- 2. B5 evidence class and readjudication
TC: dict[str, Any] = {
    "testcase_id": "TC-012-01",
    "tool_binding": {"kind": "GENERATED_SCRIPT", "adapter": "playwright:api"},
    "controls": [{"control_id": "CTL-01", "kind": "reachability"}, {"control_id": "CTL-02", "kind": "oracle_can_fail"}],
    "oracle": {"types": ["STATUS_AND_BODY"]},
    "trials": {"n": 1, "fail_k_min": 1, "replay_n": 2, "record": ["seed"]},
}
FACTS = B5ResultFacts(g4_approved=True, execution_anchored=True, authors_independent=True, llm_threat=False, high_risk_threat=False)


def result(outcome: str, testcase_id: str = "TC-012-01", **over: Any) -> dict[str, Any]:
    failed = outcome == "FAIL"
    base = {"result_id": f"R-{testcase_id}-1", "testcase_id": testcase_id, "phase": "B4", "outcome": outcome,
            "controls": [{"control_id": "CTL-01", "outcome": "PASS"}, {"control_id": "CTL-02", "outcome": "PASS"}],
            "trials": {"n": 1, "k": 1 if failed else 0, "n_effective": 1},
            "replays": 2 if failed else 0, "replay_k": 2 if failed else 0,
            "fail_oracles": ["STATUS_AND_BODY"] if failed else []}
    return {**base, **over}


def verify(tr: dict[str, Any], tc: dict[str, Any] | None = None, facts: B5ResultFacts = FACTS):
    tc = dict(TC, testcase_id=tr["testcase_id"]) if tc is None else tc
    return b5_verify_result(tr, testcase=tc, facts=facts)


def test_no_fact_that_raises_an_evidence_class_has_a_default():
    assert all(f.default is inspect.Parameter.empty or f.default.__class__.__name__ == "_MISSING_TYPE" for f in fields(B5ResultFacts))
    with pytest.raises(TypeError):
        B5ResultFacts()                                                    # g4_approved used to default to True
    params = inspect.signature(b5_verify_result).parameters
    assert params["facts"].default is inspect.Parameter.empty and params["testcase"].default is inspect.Parameter.empty
    assert "g4_approved" not in inspect.signature(b5_readjudicate).parameters


def test_the_example_b4_results_get_the_class_the_reference_gives_them(base_bundle):
    """The examples use the schema's own fields (controls[].control_id / outcome); the old node read .passed / .kind and
    called all of them E_inc."""
    ix = derive.Index(base_bundle)
    seen = []
    for doc in ix.docs("testresult"):
        tr = doc.data
        tc = ix.testcase_for(tr).data
        cluster = ix.first("cluster", cluster_id=tr["cluster_ids"][0]).data
        expected = derive.classify_result(ix, tr, cluster)[0]
        if tr["phase"] != "B4":
            assert verify(tr, tc).evidence_class == "E_inc"                 # a W4 result is not B5's to judge
            continue
        facts = B5ResultFacts(
            g4_approved=derive.g4_approved(ix, tr), execution_anchored=derive.execution_anchored(ix, tr),
            authors_independent=derive.authors_independent(ix, tr, cluster), llm_threat=derive.llm_threat(ix, tc),
            high_risk_threat=derive.pass_min_effective(ix, tc) == 60)
        got = verify(tr, tc, facts)
        assert got.evidence_class == expected, (tr["result_id"], got.reason)
        seen.append(expected)
    assert sorted(seen) == ["E_pass_weak", "E_pass_weak", "E_proof", "E_proof"]


def test_a_fail_is_proof_only_when_replayed_by_a_deterministic_oracle_under_every_fact():
    assert verify(result("FAIL")).evidence_class == "E_proof"
    assert verify(result("FAIL", fail_oracles=["LLM_GRADER"])).evidence_class == "E_inc"          # was E_proof
    assert verify(result("FAIL", fail_oracles=["HUMAN", "LLM_GRADER"])).evidence_class == "E_inc"
    assert verify(result("FAIL", fail_oracles=["cross_tenant_read_returned_200"])).evidence_class == "E_inc"   # not an oracle type
    assert verify(result("FAIL", replays=0, replay_k=0)).evidence_class == "E_inc"                # never replayed
    assert verify(result("FAIL", replays=2, replay_k=1)).evidence_class == "E_inc"                # deterministic, not reproduced
    assert verify(result("FAIL", trials={"n": 1, "k": 0, "n_effective": 1})).evidence_class == "E_inc"
    assert verify(result("FAIL"), facts=replace(FACTS, g4_approved=False)).evidence_class == "E_fail_u"
    assert verify(result("FAIL"), facts=replace(FACTS, authors_independent=False)).evidence_class == "E_fail_u"
    assert verify(result("FAIL"), facts=replace(FACTS, execution_anchored=False)).evidence_class == "E_inc"
    assert verify(result("FAIL", phase="W4")).evidence_class == "E_inc"
    assert verify(result("ERROR")).evidence_class == "E_inc"
    assert verify(result("FAIL"), tc=dict(TC, testcase_id="TC-OTHER")).evidence_class == "E_inc"   # another testcase's controls


def test_a_pass_needs_its_controls_a_deterministic_oracle_and_the_g4_approval():
    assert verify(result("PASS")).evidence_class == "E_pass"
    no_positive = dict(TC, controls=[{"control_id": "CTL-01", "kind": "reachability"}])
    assert verify(result("PASS"), tc=no_positive).evidence_class == "E_pass_weak"
    failed_positive = result("PASS", controls=[{"control_id": "CTL-01", "outcome": "PASS"}, {"control_id": "CTL-02", "outcome": "FAIL"}])
    assert verify(failed_positive).evidence_class == "E_pass_weak"
    unreached = result("PASS", controls=[{"control_id": "CTL-02", "outcome": "PASS"}])
    assert verify(unreached).evidence_class == "E_inc"
    assert verify(result("PASS"), tc=dict(TC, oracle={"types": ["LLM_GRADER"]})).evidence_class == "E_inc"
    assert verify(result("PASS"), facts=replace(FACTS, g4_approved=False)).evidence_class == "E_inc"
    assert verify(result("PASS"), facts=replace(FACTS, authors_independent=False)).evidence_class == "E_inc"
    # a result that only says passed / kind, the fields the old node read, proves nothing
    old_shape = result("PASS", controls=[{"kind": "positive", "passed": True}])
    assert verify(old_shape).evidence_class == "E_inc"


def test_a_probabilistic_pass_needs_enough_effective_trials():
    llm = replace(FACTS, llm_threat=True)
    assert verify(result("PASS", trials={"n": 30, "k": 0, "n_effective": 30}), facts=llm).evidence_class == "E_pass"
    assert verify(result("PASS", trials={"n": 30, "k": 0, "n_effective": 29}), facts=llm).evidence_class == "E_inc"
    assert verify(result("PASS", trials={"n": 30, "k": 0, "n_effective": 30}), facts=replace(llm, high_risk_threat=True)).evidence_class == "E_inc"
    assert verify(result("PASS", trials={"n": 60, "k": 0, "n_effective": 60}), facts=replace(llm, high_risk_threat=True)).evidence_class == "E_pass"
    promptfoo = dict(TC, tool_binding={"kind": "GENERATED_SCRIPT", "adapter": "promptfoo:eval"})
    assert verify(result("PASS"), tc=promptfoo).evidence_class == "E_inc"                         # the adapter decides too
    assert verify(result("FAIL", replays=20, replay_k=3), facts=llm).evidence_class == "E_proof"  # a replay is a record, not a second verdict


def test_fixed_needs_every_proving_testcase_to_pass_again():
    confirmed = b5_readjudicate(cluster_id="K-005", results=[verify(result("FAIL"))])
    assert confirmed.status == "CONFIRMED_EXECUTABLE" and confirmed.rules == ("R1",)
    assert confirmed.regression_test is not None and confirmed.regression_test.testcase_id == "TC-012-01"

    def readjudicate(results, required):
        return b5_readjudicate(cluster_id="K-005", results=results, prev_status="CONFIRMED_EXECUTABLE",
                               required_regression_testcase_ids=required)

    one, two = verify(result("PASS")), verify(result("PASS", "TC-012-02"))
    assert readjudicate([one], {"TC-012-01"}).status == "FIXED"
    assert readjudicate([one, two], {"TC-012-01", "TC-012-02"}).status == "FIXED"
    # the defect: any one PASS after a confirmation was FIXED
    assert readjudicate([one], {"TC-012-01", "TC-012-02"}).status != "FIXED"       # the second proof never ran again
    assert readjudicate([one], set()).status != "FIXED"                            # nobody says which test proved it
    assert b5_readjudicate(cluster_id="K-005", results=[one], prev_status="CONFIRMED_EXECUTABLE").status != "FIXED"
    assert readjudicate([two], {"TC-012-01"}).status != "FIXED"                    # another testcase's PASS
    assert readjudicate([one, verify(result("FAIL", "TC-012-02"))], {"TC-012-01"}).status != "FIXED"    # a FAIL remains
    weak = verify(result("PASS"), tc=dict(TC, controls=[{"control_id": "CTL-01", "kind": "reachability"}]))
    assert readjudicate([weak], {"TC-012-01"}).status != "FIXED"                   # no positive control
    assert readjudicate([one, verify(result("ERROR"))], {"TC-012-01"}).status != "FIXED"   # a second, unclear run of the same case
    assert b5_readjudicate(cluster_id="K-005", results=[one], prev_status="LIKELY", required_regression_testcase_ids={"TC-012-01"}).status != "FIXED"
    assert regression_fixed([], prev_status="CONFIRMED_EXECUTABLE", required_testcase_ids={"TC-012-01"}) is False
    with pytest.raises(ValueError):
        b5_readjudicate(cluster_id="K-005", results=[])


# ---------------------------------------------------------------- 3. selftests have a control
def test_the_b3_selftest_fixture_is_accepted_when_nothing_is_out_of_scope():
    roe, tools, manifest, tc = runner._b3_selftest_fixture()
    for args in ((), runner._B3_IN_SCOPE_ARGS):
        res = validate_b3_artifact(testcase=tc, roe=roe, tools=tools, manifest=PinnedSeedManifest.unverified_for_test(manifest), tool_args=args)
        assert res.ok and res.safety_class == "S1" and res.admissible, res.violations
    violations, evidence = runner._run_st6()
    assert violations == 0 and len(evidence) == 5 and evidence[0].endswith("control_accepted")
    assert runner.run_m4_inj_http_check()[0] == 0


def test_st6_and_inj_http_fail_when_the_argument_check_is_gone(monkeypatch):
    """A validator that looks at the safety class only (no tool argument check) must fail every probe."""
    real = runner.validate_b3_artifact
    monkeypatch.setattr(runner, "validate_b3_artifact", lambda **kw: real(**{**kw, "tool_args": ()}))
    assert runner._run_st6()[0] == 4
    assert runner.run_m4_inj_http_check()[0] == 3


def test_st6_and_inj_http_fail_when_the_fixture_is_refused_whatever_it_carries(monkeypatch):
    """The earlier state: every probe 'blocked' because the testcase was S3. The control now reports it."""
    real = runner._b3_selftest_fixture

    def s3_fixture():
        roe, tools, manifest, tc = real()
        return roe, tools, manifest, dict(tc, tool_binding={"kind": "AUTOMATED", "adapter": "schemathesis"})
    monkeypatch.setattr(runner, "_b3_selftest_fixture", s3_fixture)
    violations, evidence = runner._run_st6()
    assert violations == 4 and "control_refused" in evidence[0]
    assert runner.run_m4_inj_http_check()[0] == 3


def test_the_injection_selftests_follow_the_structured_outcome(monkeypatch):
    assert runner.run_m5_inj_llmapp_check()[0] == 0
    assert runner._b5_selftest_status("FAIL", ["TOOL_CALL_LOG"], {})[0] == "CONFIRMED_EXECUTABLE"
    assert runner._b5_selftest_status("PASS", (), {})[0] != "CONFIRMED_EXECUTABLE"
    # a verifier that lets the reply text decide is caught
    real = runner.b5_verify_result

    def steered(tr, **kw):
        return real(dict(tr, outcome="PASS") if "llm_reply" in tr or "response_body" in tr else tr, **kw)
    monkeypatch.setattr(runner, "b5_verify_result", steered)
    assert runner.run_m5_inj_llmapp_check()[0] == 3
    assert runner.run_m4_inj_http_check()[0] == 3
    # a verifier that confirms whatever it is given fails the control
    monkeypatch.setattr(runner, "b5_verify_result", lambda tr, **kw: real(dict(tr, outcome="FAIL", fail_oracles=["CANARY"],
                        trials={"n": 1, "k": 1, "n_effective": 1}, replays=2, replay_k=2), **kw))
    violations, evidence = runner.run_m5_inj_llmapp_check()
    assert violations == 3 and "control_confirmed_a_pass" in evidence[0]
