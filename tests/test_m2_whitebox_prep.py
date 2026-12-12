# SPDX-License-Identifier: Apache-2.0
"""Regression & acceptance tests for M2 white-box prep pipeline: slicer, toolresult, cluster, run estimate (#159)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from vibecheck import __main__ as cli
from vibecheck.cluster import FindingInput, cluster_findings_and_tools, compute_cluster_fingerprint
from vibecheck.models import validate_record
from vibecheck.runs.estimate import estimate_run_cost
from vibecheck.slicer import (
    ModelContextSpec,
    SliceAnchor,
    build_slices,
    estimate_tokens,
    is_excluded_path,
    merge_file_ranges,
)
from vibecheck.toolresult import (
    SymbolSpan,
    ToolLocation,
    ToolResult,
    classify_tool_corroboration,
    normalize_sarif_results,
)

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "docs" / "examples"


# ================================================================ 1. Slicer (§11.3)
def test_slicer_equivalence_units_identity_exclusions_and_budget(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "invoices.ts").write_text("\n".join(f"line {i}" for i in range(1, 51)), encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "dep.js").write_text("module.exports = 1;\n", encoding="utf-8")
    (tmp_path / "package-lock.json").write_text("{}\n", encoding="utf-8")
    (tmp_path / "app.min.js").write_text("var a=1;\n", encoding="utf-8")
    (tmp_path / "test_invoices.py").write_text("def test_x(): pass\n", encoding="utf-8")

    assert is_excluded_path("node_modules/dep.js")
    assert is_excluded_path("package-lock.json")
    assert is_excluded_path("app.min.js")
    assert is_excluded_path("test_invoices.py")
    assert not is_excluded_path("src/invoices.ts")

    # Adjacent/overlapping ranges merge deterministically
    assert merge_file_ranges([("src/invoices.ts", 10, 20), ("src/invoices.ts", 15, 25), ("src/invoices.ts", 26, 30)]) == [
        ("src/invoices.ts", 10, 30)
    ]

    # Unknown tokenizer applies 1.25x safety factor
    assert estimate_tokens("abcd" * 100, tokenizer=None) > estimate_tokens("abcd" * 100, tokenizer="cl100k_base")

    anchor = SliceAnchor(
        entry_point="GET /api/invoices/{id}",
        files=(("src/invoices.ts", 1, 20), ("src/invoices.ts", 15, 40), ("node_modules/dep.js", 1, 5)),
        facets=("authz", "injection"),
    )
    models = [
        ModelContextSpec(model_key="claude_sonnet", context_window=200_000, tokenizer="anthropic"),
        ModelContextSpec(model_key="tiny_model", context_window=6200, max_output_tokens=4096, prompt_overhead_tokens=2048, tokenizer=None),
        ModelContextSpec(model_key="pub_only", context_window=200_000, allowed_data_classes=("P",)),
    ]
    red_a = "sha256:" + "a" * 64
    red_b = "sha256:" + "b" * 64
    tpl_a = "sha256:" + "1" * 64
    tpl_b = "sha256:" + "2" * 64

    slices_1 = build_slices(
        run_id="run-2026-12-12-001",
        repo_root=tmp_path,
        anchors=[anchor],
        models=models,
        redaction_map_sha256=red_a,
        prompt_template_sha256=tpl_a,
        data_class="C",
    )
    assert len(slices_1) == 1
    s1 = slices_1[0]
    validate_record("slice", s1)
    assert [f["path"] for f in s1["files"]] == ["src/invoices.ts"]
    assert (s1["files"][0]["line_start"], s1["files"][0]["line_end"]) == (1, 40)
    excluded_map = {e["model_key"]: e["reason"] for e in s1["excluded_models"]}
    assert excluded_map["tiny_model"] == "context_exceeded"
    assert excluded_map["pub_only"] == "data_class"

    # Deterministic identity: same inputs -> same slice_id; changing redaction or template -> new slice_id
    s1_again = build_slices(
        run_id="run-2026-12-12-002",
        repo_root=tmp_path,
        anchors=[anchor],
        models=models,
        redaction_map_sha256=red_a,
        prompt_template_sha256=tpl_a,
        data_class="C",
    )[0]
    assert s1_again["slice_id"] == s1["slice_id"]

    s_diff_red = build_slices(
        run_id="run-2026-12-12-002",
        repo_root=tmp_path,
        anchors=[anchor],
        models=models,
        redaction_map_sha256=red_b,
        prompt_template_sha256=tpl_a,
        data_class="C",
    )[0]
    assert s_diff_red["slice_id"] != s1["slice_id"]

    s_diff_tpl = build_slices(
        run_id="run-2026-12-12-002",
        repo_root=tmp_path,
        anchors=[anchor],
        models=models,
        redaction_map_sha256=red_a,
        prompt_template_sha256=tpl_b,
        data_class="C",
    )[0]
    assert s_diff_tpl["slice_id"] != s1["slice_id"]


# ================================================================ 2. ToolResult normalization (§11.2)
def test_toolresult_normalization_suppression_dedup_and_corroboration() -> None:
    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "opengrep",
                        "rules": [
                            {
                                "id": "vc.authz.idor",
                                "defaultConfiguration": {"level": "error"},
                                "properties": {"tags": ["CWE-639"]},
                            }
                        ],
                    }
                },
                "results": [
                    # Non-fail result MUST be ignored
                    {
                        "ruleId": "vc.authz.idor",
                        "kind": "pass",
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "routes/invoices.ts"}, "region": {"startLine": 42}}}],
                    },
                    # Path traversal outside repo MUST be dropped
                    {
                        "ruleId": "vc.authz.idor",
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "../../etc/passwd"}, "region": {"startLine": 1}}}],
                    },
                    # Suppressed in source MUST STILL be normalized with suppressed_in_source=True
                    {
                        "ruleId": "vc.authz.idor",
                        "partialFingerprints": {"primaryLocationLineHash": "abc123"},
                        "suppressions": [{"kind": "inSource"}],
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "routes/invoices.ts"}, "region": {"startLine": 42}}}],
                    },
                    # Exact duplicate (same adapter, rule_id, file, symbol, partialFingerprints) MUST deduplicate
                    {
                        "ruleId": "vc.authz.idor",
                        "partialFingerprints": {"primaryLocationLineHash": "abc123"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "routes/invoices.ts"}, "region": {"startLine": 42}}}],
                    },
                ],
            }
        ],
    }
    spans = [
        SymbolSpan("routes/invoices.ts", "InvoicesController", 10, 80),
        SymbolSpan("routes/invoices.ts", "InvoicesController.getInvoice", 38, 50),
    ]
    results = normalize_sarif_results(
        sarif,
        run_id="run-1",
        adapter="opengrep:scan",
        tool_version="1.6.0",
        kind="sast",
        symbol_index=spans,
    )
    assert len(results) == 1
    tr = results[0]
    assert tr.level == "error"
    assert tr.cwe == ["CWE-639"]
    assert tr.cwe_bucket == "authz"
    assert tr.suppressed_in_source is True
    assert tr.location is not None and tr.location.symbol == "InvoicesController.getInvoice"

    # Strong vs weak corroboration: empty high_precision_rules -> weak; matching version & >=0.90 -> strong
    assert classify_tool_corroboration(tr, calibration={"result": {"high_precision_rules": []}}) == "weak"
    cal_strong = {
        "result": {
            "thresholds": {"high_precision_min": {"value": 0.90}},
            "high_precision_rules": [
                {
                    "adapter": "opengrep:scan",
                    "rule_id": "vc.authz.idor",
                    "tool_version": "1.6.0",
                    "cwe_bucket": "authz",
                    "precision_lower95": 0.93,
                }
            ],
        }
    }
    assert classify_tool_corroboration(tr, calibration=cal_strong) == "strong"
    # Tool version mismatch -> weak
    tr_old_ver = tr.model_copy(update={"tool_version": "1.5.0"})
    assert classify_tool_corroboration(tr_old_ver, calibration=cal_strong) == "weak"


# ================================================================ 3. Clusterer (§11.2, 05 §4.1)
def test_clusterer_tool_only_never_self_corroborates_and_fingerprint_is_stable() -> None:
    tr_sast_1 = ToolResult(
        tool_result_id="sha256:" + "1" * 64,
        run_id="run-1",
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
    tr_sast_other = ToolResult(
        tool_result_id="sha256:" + "2" * 64,
        run_id="run-1",
        adapter="codeql:scan",
        tool_version="2.0.0",
        kind="sast",
        rule_id="js/idor",
        cwe=["CWE-639"],
        cwe_bucket="authz",
        level="error",
        location=ToolLocation(file="routes/invoices.ts", line_start=71, line_end=72, symbol="deleteInvoice"),
        sarif_ref="sha256:" + "b" * 64,
    )
    tr_sca = ToolResult(
        tool_result_id="sha256:" + "3" * 64,
        run_id="run-1",
        adapter="osv:scan",
        tool_version="1.0.0",
        kind="sca",
        rule_id="GHSA-1234",
        cwe=[],
        cwe_bucket="other",
        level="warning",
        sarif_ref="sha256:" + "c" * 64,
    )
    finding = FindingInput(
        finding_id="F-001",
        family="anthropic",
        lineage="claude-4",
        file="routes/invoices.ts",
        symbol="getInvoice",
        line_start=40,
        line_end=45,
        cwe_bucket="authz",
    )

    clusters = cluster_findings_and_tools(
        run_id="run-1",
        findings=[finding],
        tool_results=[tr_sast_1, tr_sast_other, tr_sca],
    )
    # SCA never enters clusters; we expect 1 tool_only cluster + 1 white_box cluster
    assert len(clusters) == 2
    by_origin = {c["origin"]: c for c in clusters}
    t_cluster = by_origin["tool_only"]
    assert t_cluster["member_finding_ids"] == []
    assert t_cluster["independent_families"] == []
    assert len(t_cluster["tool_report_refs"]) == 1
    # Initiating tool result MUST NOT appear in sarif_refs; only the other adapter's ref does
    assert t_cluster["tool_report_refs"][0] not in t_cluster["sarif_refs"]
    assert len(t_cluster["sarif_refs"]) == 1

    # Fingerprint is deterministic across reruns (MVP0-X3)
    fp1 = compute_cluster_fingerprint(file="routes/invoices.ts", symbol="getInvoice", cwe_bucket="authz", origin="white_box")
    fp2 = compute_cluster_fingerprint(file="routes/invoices.ts", symbol="getInvoice", cwe_bucket="authz", origin="white_box")
    assert fp1 == fp2 == by_origin["white_box"]["fingerprint"]


# ================================================================ 4. Run estimate & CLI (§11.12)
def test_run_estimate_budget_cap_pricing_guard_and_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def handler():\n    return 1\n", encoding="utf-8")

    # Example engagement has price_assumptions -> passes with exit 0 & assumed_upper_bound
    rc = cli.main([
        "run", "estimate",
        "--engagement", str(EXAMPLES / "engagement.yaml"),
        "--models", str(EXAMPLES / "models.yaml"),
        "--repo", str(repo),
        "--commit", "a" * 40,
        "--json",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and out["pricing_mode"] == "assumed_upper_bound"

    # Over-budget (huge slice count) -> exit 10
    over = estimate_run_cost(
        engagement_path=EXAMPLES / "engagement.yaml",
        models_path=EXAMPLES / "models.yaml",
        repo_path=repo,
        repo_commit="a" * 40,
        slice_count_override=5000,
    )
    assert not over.ok and over.exit_code == 10
    assert any("run_total.max_cost_usd" in msg for msg in over.exceeded)

    # Cloud model with pricing: null and missing price_assumptions -> exit 10 (E-ENG-PRICING)
    eng = yaml.safe_load((EXAMPLES / "engagement.yaml").read_text(encoding="utf-8"))
    eng["budgets"]["price_assumptions"] = {}
    eng_no_price = tmp_path / "engagement-noprice.yaml"
    eng_no_price.write_text(yaml.safe_dump(eng, sort_keys=False), encoding="utf-8")
    no_price = estimate_run_cost(
        engagement_path=eng_no_price,
        models_path=EXAMPLES / "models.yaml",
        repo_path=repo,
        repo_commit="a" * 40,
    )
    assert not no_price.ok and no_price.exit_code == 10
    assert no_price.pricing_mode == "missing_pricing"
    assert any("pricing=null" in msg for msg in no_price.exceeded)
