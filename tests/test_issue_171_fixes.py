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
from vibecheck.policy import norm_path, path_matches_exclusion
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
