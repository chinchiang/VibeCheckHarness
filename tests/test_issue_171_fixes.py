# SPDX-License-Identifier: Apache-2.0
"""Regression tests for GitHub Issue #171 batch 1 (#1 W3 families, #6 clusterer fingerprint/schema, #7 backslash bypass)."""

from __future__ import annotations

import json
from typing import Any

from vibecheck.aggregator.rules import cluster_fingerprint
from vibecheck.cluster import FindingInput, cluster_findings_and_tools, compute_cluster_fingerprint
from vibecheck.gateway import BudgetTracker, ModelGateway, RecordedTransport
from vibecheck.models import validate_record
from vibecheck.nodes.whitebox_llm import AgentBinding, BudgetGuard, run_w3_verify_and_adjudicate
from vibecheck.safety import normalize_for_match as norm_path
from vibecheck.safety import path_may_match as path_matches_exclusion
from vibecheck.scope_proxy import B1CrawlRule, ScopeProxy
from vibecheck.toolresult import ToolLocation, ToolResult


def test_issue_171_1_w3_precalibration_verifier_support_does_not_inflate_independent_families() -> None:
    """#171 #1: W3 verifier support vote (weight=0 before calibration) must NOT be counted as an independent family."""
    ver_response = json.dumps({"stance": "support", "reason": "looks plausible", "evidence_refs": ["SL-1"]})
    transport = RecordedTransport(responses={"gpt_oss_self": [ver_response]})
    gw = ModelGateway(
        engagement={"allowed_models": {"C": ["gpt_oss_self"]}, "providers": []},
        models={
            "gpt_oss_self": {
                "family": "openai",
                "data_classes": ["P", "C"],
                "hosting": "self",
                "api_base": "http://z4-gpt-oss:8000/v1",
            }
        },
        toolkit={"z4_model_hosts": ["z4-gpt-oss"]},
        transport=transport,
        budget=BudgetTracker(max_cost_usd=10.0),
    )
    single_family_finding = FindingInput(
        finding_id="F-001",
        family="anthropic",
        lineage="claude",
        file="routes/invoices.ts",
        symbol="getInvoice",
        line_start=40,
        line_end=45,
        cwe_bucket="authz",
    )
    verifier = AgentBinding(
        agent_id="ver-openai",
        role="verifier",
        model_key="gpt_oss_self",
        family="openai",
        lineage="gpt-oss",
        weight=0.0,  # pre-calibration weight = 0
    )
    _, verdicts, _, _, hit_gb = run_w3_verify_and_adjudicate(
        gateway=gw,
        budget_guard=BudgetGuard(max_cost_usd=5.0),
        engagement_id="eng-171",
        run_id="run-171",
        data_class="C",
        redaction_map_ref="sha256:" + "1" * 64,
        findings=[single_family_finding],
        tool_results=[],
        verifiers=[verifier],
        calibration=None,
        lane_a=False,
    )
    assert hit_gb is False
    assert len(verdicts) == 1
    # Single reviewer family + uncalibrated verifier support (w=0) + no tool -> stays UNCORROBORATED, 1 independent source
    assert verdicts[0]["independent_sources"] == 1
    assert verdicts[0]["status"] == "UNCORROBORATED"


def test_issue_171_6_cluster_fingerprint_matches_aggregator_and_validates_schema() -> None:
    """#171 #6: clusterer fingerprint equals aggregator.rules.cluster_fingerprint and output validates against cluster.schema.json."""
    fp_clusterer = compute_cluster_fingerprint(
        file="routes/invoices.ts",
        symbol="getInvoice",
        cwe_bucket="authz",
    )
    fp_aggregator = cluster_fingerprint({
        "origin": "white_box",
        "cwe_bucket": "authz",
        "canonical_location": {"file": "routes/invoices.ts", "symbol": "getInvoice"},
    })
    assert fp_clusterer == fp_aggregator
    # origin parameter must not alter the fingerprint
    assert fp_clusterer == compute_cluster_fingerprint(
        file="routes/invoices.ts",
        symbol="getInvoice",
        cwe_bucket="authz",
        origin="tool_only",
    )

    wb_finding = FindingInput(
        finding_id="F-001",
        family="anthropic",
        lineage="claude",
        file="routes/invoices.ts",
        symbol="getInvoice",
        line_start=40,
        line_end=45,
        cwe_bucket="authz",
        cwe="CWE-639",
        finding_sha256="sha256:" + "f" * 64,
    )
    tool_only_res = ToolResult(
        tool_result_id="sha256:" + "1" * 64,
        run_id="run-171",
        adapter="opengrep:scan",
        tool_version="1.6.0",
        kind="sast",
        rule_id="vc.authz.delete",
        cwe=["CWE-639"],
        cwe_bucket="authz",
        level="error",
        location=ToolLocation(file="routes/invoices.ts", line_start=70, line_end=72, symbol="deleteInvoice"),
        sarif_ref="sha256:" + "a" * 64,
    )
    clusters = cluster_findings_and_tools(
        run_id="run-171",
        findings=[wb_finding],
        tool_results=[tool_only_res],
    )
    assert len(clusters) == 2
    for cl in clusters:
        validate_record("cluster", cl)
        assert isinstance(cl["independent_families"], list)
        assert cl["fingerprint"] == cluster_fingerprint(cl)


def test_issue_171_7_scope_proxy_blocks_backslash_bypass_and_uses_segment_matching() -> None:
    """#171 #7: decoded `\\` is normalized to `/` so `/admin%5Cbilling/x` is blocked by `/admin/billing/*`."""
    assert norm_path("/admin%5Cbilling/x") == "/admin/billing/x"

    proxy = ScopeProxy(
        B1CrawlRule(
            target_id="tgt-app",
            base_url="http://localhost:8080",
            excluded_paths=("/admin/billing/*", "/api/*/secret", "/literal/[a-z]"),
        )
    )
    # Exact reproduction from issue #171
    assert proxy.check_b1_request("GET", "http://localhost:8080/admin/billing/x").allowed is False
    assert proxy.check_b1_request("GET", "http://localhost:8080/ADMIN/%62illing/x").allowed is False
    assert proxy.check_b1_request("GET", "http://localhost:8080/admin%5Cbilling/x").allowed is False

    # Segment matching: non-final `*` matches exactly one segment (does not cross `/` or allow extra suffix)
    assert path_matches_exclusion("/api/v1/secret", "/api/*/secret") is True
    assert path_matches_exclusion("/api/v1/v2/secret", "/api/*/secret") is False
    assert path_matches_exclusion("/api/v1/secret/extra", "/api/*/secret") is False

    # `?` and `[...]` are fnmatch wildcards inside one segment, as in vchlib.safety.path_may_match (#180):
    # roe.schema.json says the exclusion paths are matched segment by segment with fnmatch.
    assert path_matches_exclusion("/literal/a", "/literal/[a-z]") is True
    assert path_matches_exclusion("/literal/[a-z]", "/literal/[a-z]") is False
    _unused: Any = proxy


def test_issue_171_5_calibration_m1_to_m11_aligned_with_05_spec() -> None:
    """#171 #5: M-1..M-11 follow docs/05 §5.3 (Cohen's kappa, M-6 precision [0.25, 0.80], M-8..M-11)."""
    from vibecheck.calibration import evaluate_calibration_metrics

    samples: list[dict[str, Any]] = []
    for i in range(40):
        samples.append({
            "model_key": "claude_sonnet",
            "cwe_bucket": "authz",
            "verdict": "CONFIRMED_CORROBORATED",
            "ground_truth": True,
            "family_a_error": i < 2,
            "family_b_error": i < 2,
            "annotator_a": True,
            "annotator_b": True,
            "cost_usd": 0.05,
            "test_evidence_class": "E_proof",
            "schema_repairs": 1 if i == 0 else 0,
        })
    # 30 DISPUTED with 100% ground_truth=False -> M-6 precision 0.0 < 0.25 must FAIL!
    for i in range(30):
        samples.append({
            "model_key": "gpt_flagship",
            "cwe_bucket": "injection",
            "verdict": "DISPUTED",
            "ground_truth": False,
            "annotator_a": False,
            "annotator_b": False,
            "candidate_same_family": i < 15,
            "judge_positive": i < 12,  # self-family FP = 12/15 = 0.8, other-family FP = 0.0 -> gap = 0.8
            "verifier_stance": "support" if i < 24 else "refute",  # TNR = 6/30 = 0.2 < 0.5 -> support_leaning
        })

    res = evaluate_calibration_metrics(
        calibration_id="cal-171",
        corpus_samples=samples,
        preregistered_at="2026-10-01T00:00:00Z",
        split="calibration",
    )
    assert res.ok is False
    assert res.data is not None
    m = res.data["metrics"]
    assert any("M-6 disputed precision" in f for f in res.data["threshold_failures"])
    assert m["M2_pairwise_error_kappa"] == 1.0 and m["M2_diversity_insufficient"] is True
    assert m["M3_annotator_kappa"] == 1.0
    assert m["M4_self_preference_gap"] == 0.8
    assert m["M6_disputed_precision"] == 0.0
    assert m["M8_cost_per_confirmed_tp_usd"] == 0.05
    assert m["M9_test_false_negative_rate"] == 0.0
    assert m["M10_other"] == {"total_schema_repairs": 1}
    assert m["M11_verifier_tnr"] == 0.2 and m["M11_support_leaning"] is True


def test_issue_180_b_calibration_not_evaluated_fails_closed() -> None:
    """#180 B: when exit-required metrics (M-2, M-3, M-8) are NOT_EVALUATED, calibrate run MUST NOT report PASSED."""
    from vibecheck.calibration import evaluate_calibration_metrics

    samples: list[dict[str, Any]] = []
    for i in range(200):
        samples.append({
            "id": f"TP-{i}",
            "verdict": "CONFIRMED_CORROBORATED",
            "ground_truth": True,
            "family_excluded": True,
            "flipped": False,
            "missing_vote": False,
        })
    for i in range(30):
        samples.append({
            "id": f"DISP-{i}",
            "verdict": "DISPUTED",
            "ground_truth": i < 15,
            "family_excluded": True,
            "flipped": False,
            "missing_vote": False,
        })
    res = evaluate_calibration_metrics(
        calibration_id="cal-missing-fields",
        corpus_samples=samples,
        preregistered_at="2026-10-01T00:00:00Z",
        split="dev",
    )
    assert res.ok is False
    assert res.exit_code == 10
    assert res.data is not None and res.data["passed"] is False
    failures = res.data["threshold_failures"]
    assert any("M-2" in f and "NOT_EVALUATED" in f for f in failures)
    assert any("M-3" in f and "NOT_EVALUATED" in f for f in failures)
    assert any("M-8" in f and "NOT_EVALUATED" in f for f in failures)


def test_issue_171_2_minimal_rerun_returns_not_run_without_mutating_file(tmp_path: Any) -> None:
    """#171 #2 / #180 C: rerun-minimal returns NOT_RUN (exit 10), weight 0.0, and does not mutate calibration.yaml."""
    from vibecheck.calibration import run_minimal_rerun

    cal_path = tmp_path / "calibration.yaml"
    original = "version: 1\nvalid_for_model_keys:\n  - claude_sonnet\n"
    cal_path.write_text(original, encoding="utf-8")

    res = run_minimal_rerun(model_key="gpt_new", calibration_path=cal_path)
    assert res.ok is False
    assert res.exit_code == 10
    assert res.data is not None
    assert res.data["status"] == "NOT_RUN"
    assert res.data["weight"] == 0.0
    assert cal_path.read_text(encoding="utf-8") == original


def test_issue_171_3_local_rls_static_sql_never_emits_e_proof_or_e_pass(tmp_path: Any) -> None:
    """#171 #3 / #180 C: static SQL RLS checks always report MANUAL, never E_proof or E_pass."""
    from vibecheck.nodes import run_w4_local_rls_test

    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")
    r_missing = run_w4_local_rls_test(
        test_id="WTC-RLS-1",
        repo_root=tmp_path,
        table_name="invoices",
        migration_sql="CREATE TABLE invoices (id INT);",
    )
    assert r_missing.status == "MANUAL"
    assert r_missing.evidence_class != "E_proof"

    r_present = run_w4_local_rls_test(
        test_id="WTC-RLS-2",
        repo_root=tmp_path,
        table_name="invoices",
        migration_sql="ALTER TABLE invoices ENABLE ROW LEVEL SECURITY; CREATE POLICY p ON invoices USING (true);",
    )
    assert r_present.status == "MANUAL"
    assert r_present.evidence_class is None


def test_issue_171_4_selftest_st4_st5_without_twin_results_return_not_run() -> None:
    """#171 #4 / #180 C: ST-4 and ST-5 without twin_results report NOT_RUN and overall_passed=False."""
    from vibecheck.selftest import run_selftest

    rep = run_selftest(["ST-4", "ST-5"], milestone="M2", at="2026-12-12T00:00:00+00:00")
    assert rep["overall_passed"] is False
    assert [i["status"] for i in rep["items"]] == ["NOT_RUN", "NOT_RUN"]
