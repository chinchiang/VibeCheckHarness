# SPDX-License-Identifier: Apache-2.0
"""M3 G3_gate policy checks and Example A / Example B end-to-end threat model tests (M3-X1, §11.5; #168)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from vibecheck.errors import PolicyDenied
from vibecheck.gates import assert_g3_can_open, evaluate_g3_approval
from vibecheck.keys import yamlstrict
from vibecheck.keys.canonical import content_hash
from vibecheck.models import validate_record
from vibecheck.nodes import (
    build_dfd_models,
    high_risk_boundary_crossings,
    run_b1_crawl,
    run_b2_threat_fanout_and_merge,
)
from vibecheck.scope_proxy import B1CrawlRule, ScopeProxy

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_crosswalk() -> dict[str, Any]:
    cw = yamlstrict.load((REPO_ROOT / "docs/examples/crosswalk.yaml").read_text(encoding="utf-8"))
    assert isinstance(cw, dict)
    return cw


def test_g3_blocks_pending_b1_diff_and_unmodeled_seed() -> None:
    proxy = ScopeProxy(B1CrawlRule(target_id="tgt-a", base_url="http://localhost:8080"))
    crawl = run_b1_crawl(proxy, [{"method": "GET", "url": "http://localhost:8080/legacy"}])
    model = build_dfd_models(
        run_id="run-20261212-001",
        dfd_id_prefix="ex-a-pending",
        w0_inventory={"endpoints": [{"method": "GET", "path": "/api/invoices", "auth_required": True}]},
        crawl_result=crawl,
    )
    # Pending b1_diff must block opening G3
    with pytest.raises(PolicyDenied, match="still pending"):
        assert_g3_can_open(merged_dfd=model.merged_dfd, seed_threats=[], threats=[])

    # Mark diffs dismissed with reason, then test unmodeled seed threat blocks G3
    for diff in model.merged_dfd["b1_diff"]:
        diff["disposition"] = "dismissed"
        diff["reason"] = "out of scope legacy endpoint"
        diff["decided_by"] = "b2-critic"

    unmodeled_seed = [
        {
            "seed_id": "ST-001",
            "source_cluster_id": "K-001",
            "verdict_id": "V-001",
            "cluster_status": "LIKELY",
            "cwe_bucket": "authz",
            "threat_id": None,
            "disputed_after_g2": False,
            "reason": "Seed not modeled",
        }
    ]
    with pytest.raises(PolicyDenied, match="not modeled"):
        assert_g3_can_open(merged_dfd=model.merged_dfd, seed_threats=unmodeled_seed, threats=[])


def test_g3_rejects_seed_dismissal_without_reason_and_bad_hashes() -> None:
    dfd = {
        "dfd_id": "DFD-g3-neg",
        "run_id": "run-20261212-001",
        "viewpoint": "merged",
        "elements": [
            {
                "element_id": "tb-auth",
                "type": "trust_boundary",
                "kind": "auth",
                "name": "Auth",
                "from": None,
                "to": None,
                "crosses": [],
                "provenance": "deterministic",
                "evidence_refs": ["inventory:/endpoints"],
            },
            {
                "element_id": "flow-llm",
                "type": "data_flow",
                "kind": None,
                "name": "LLM Flow",
                "from": "ee-browser",
                "to": "proc-1",
                "crosses": ["tb-auth"],
                "provenance": "llm_proposed",
                "evidence_refs": ["endpoint:GET /api/x"],
            },
        ],
        "b1_diff": [],
    }
    seed_threat = {
        "threat_id": "T-001",
        "title": "Seed IDOR",
        "description": "Tenant bypass",
        "taxonomy": [{"scheme": "stride", "id": "E"}],
        "dfd_elements": [{"element_id": "flow-llm", "type": "data_flow"}],
        "evidence": [{"kind": "cluster", "ref": "K-001", "match": "MATCHED"}],
        "source_cluster_id": "K-001",
        "source_finding_ids": [],
        "modeled_by": [{"agent_id": "tm-a", "family": "anthropic", "viewpoint": "merged"}],
        "attack_tree_ref": None,
        "risk": {"likelihood": "high", "impact": "high"},
        "review": {"status": "PENDING", "gate_record_id": None},
        "crosswalk": [],
    }
    seeds = [{"seed_id": "ST-001", "source_cluster_id": "K-001", "threat_id": "T-001"}]

    # Rejecting a seed threat without a reason -> PolicyDenied (M3-X1)
    with pytest.raises(PolicyDenied, match="non-empty reason"):
        evaluate_g3_approval(
            gate_record_id="GR-G3-001",
            merged_dfd=dfd,
            seed_threats=seeds,
            threats=[seed_threat],
            decisions=[{"threat_id": "T-001", "action": "reject", "reason": "   "}],
        )

    # Bad oracle_approvals hash -> PolicyDenied
    with pytest.raises(PolicyDenied, match="oracle_approvals"):
        evaluate_g3_approval(
            gate_record_id="GR-G3-001",
            merged_dfd=dfd,
            seed_threats=seeds,
            threats=[seed_threat],
            decisions=[{"threat_id": "T-001", "action": "accept"}],
            oracle_approvals=[{"testcase_id": "WTC-001", "testcase_sha256": "not-a-sha256", "approved": True}],
        )

    # Mismatched item_sha256 on llm_proposed DFD element -> PolicyDenied
    with pytest.raises(PolicyDenied, match="item_sha256 mismatch"):
        evaluate_g3_approval(
            gate_record_id="GR-G3-001",
            merged_dfd=dfd,
            seed_threats=seeds,
            threats=[seed_threat],
            decisions=[{"threat_id": "T-001", "action": "accept"}],
            accepted_dfd_elements=[{"element_id": "flow-llm", "item_sha256": "sha256:" + "0" * 64}],
        )


def test_example_a_invoices_app_b1_b2_g3_integration() -> None:
    """M3-X1: Example A (invoices-app IDOR/BOLA) full B1 -> B2 -> G3 approval with b1_diff and seed threat."""
    cw = _load_crosswalk()
    proxy = ScopeProxy(B1CrawlRule(target_id="tgt-invoices", base_url="http://localhost:8080"))
    crawl = run_b1_crawl(
        proxy,
        [
            {"method": "GET", "url": "http://localhost:8080/api/invoices", "status_code": 401},
            {"method": "GET", "url": "http://localhost:8080/health", "status_code": 200},
        ],
    )
    llm_flow = {
        "element_id": "flow-llm-invoice-export",
        "type": "data_flow",
        "kind": None,
        "name": "LLM Proposed Invoice Export Flow",
        "from": "ee-browser",
        "to": "proc-w0-get-api-invoices",
        "crosses": ["tb-auth", "tb-tenant"],
        "provenance": "llm_proposed",
        "evidence_refs": ["endpoint:GET /api/invoices"],
    }
    model = build_dfd_models(
        run_id="run-20261212-ex-a",
        dfd_id_prefix="ex-a",
        w0_inventory={
            "endpoints": [
                {"method": "GET", "path": "/api/invoices", "auth_required": True, "tenant_scoped": True},
            ],
            "db": {"tables": [{"name": "invoices"}]},
        },
        crawl_result=crawl,
        g1_declarations={"ownership": "tenant_field"},
        llm_proposals=[llm_flow],
    )
    # Before G3, llm_proposed flow is NOT in high-risk crossings
    assert "flow-llm-invoice-export" not in {f["element_id"] for f in high_risk_boundary_crossings(model.merged_dfd)}

    seeds = [
        {
            "seed_id": "ST-001",
            "source_cluster_id": "K-001",
            "verdict_id": "V-001",
            "cluster_status": "CONFIRMED_EXECUTABLE",
            "cwe_bucket": "authz",
            "threat_id": None,
            "disputed_after_g2": False,
            "reason": "IDOR on GET /api/invoices/{id}",
        }
    ]

    def _modeler_ex_a(_dfd: dict[str, Any], _tax: Any) -> list[dict[str, Any]]:
        return [
            {
                "title": "Invoice BOLA / IDOR across tenants",
                "description": "Missing tenant_id filter allows cross-tenant invoice read",
                "taxonomy": [{"scheme": "stride", "id": "E"}],
                "dfd_elements": [{"element_id": "proc-w0-get-api-invoices", "type": "process"}],
                "evidence": [{"kind": "cluster", "ref": "K-001", "match": "MATCHED"}],
                "source_cluster_id": "K-001",
                "source_finding_ids": ["F-001"],
                "modeled_by": [{"agent_id": "tm-a", "family": "anthropic", "viewpoint": "merged"}],
                "attack_tree_ref": None,
                "risk": {"likelihood": "high", "impact": "high"},
                "crosswalk": [],
            }
        ]

    b2_res = run_b2_threat_fanout_and_merge(
        dfd=model.merged_dfd,
        seed_threats=seeds,
        modelers=[_modeler_ex_a],
        crosswalk=cw,
    )
    # Dispose b1_diff (/health only_external -> dismissed with reason)
    for diff in model.merged_dfd["b1_diff"]:
        diff["disposition"] = "dismissed"
        diff["reason"] = "Public health check endpoint"
        diff["decided_by"] = "b2-critic"

    g3 = evaluate_g3_approval(
        gate_record_id="GR-G3-EX-A",
        merged_dfd=model.merged_dfd,
        seed_threats=b2_res.merge_result.updated_seeds,
        threats=b2_res.merge_result.threats,
        decisions=[{"threat_id": "T-001", "action": "accept"}],
        oracle_approvals=[
            {"testcase_id": "WTC-015-01", "testcase_sha256": "sha256:" + "a" * 64, "approved": True}
        ],
        accepted_dfd_elements=[{"element_id": "flow-llm-invoice-export", "item_sha256": content_hash(llm_flow)}],
    )
    assert g3.accepted_threat_ids == ("T-001",)
    assert g3.approved_oracle_hashes == {"WTC-015-01": "sha256:" + "a" * 64}
    assert "flow-llm-invoice-export" in {f["element_id"] for f in g3.high_risk_flows}
    for t in g3.updated_threats:
        validate_record("threat", t)
        assert t["review"]["status"] == "ACCEPTED"


def test_example_b_llm_support_agent_b1_b2_g3_integration() -> None:
    """M3-X1: Example B (LLM support agent prompt injection + tool abuse) full B1 -> B2 -> G3 approval."""
    cw = _load_crosswalk()
    proxy = ScopeProxy(B1CrawlRule(target_id="tgt-support", base_url="http://localhost:8081"))
    crawl = run_b1_crawl(
        proxy,
        [{"method": "GET", "url": "http://localhost:8081/api/chat/sessions", "status_code": 401}],
    )
    model = build_dfd_models(
        run_id="run-20261212-ex-b",
        dfd_id_prefix="ex-b",
        w0_inventory={
            "endpoints": [
                {"method": "GET", "path": "/api/chat/sessions", "auth_required": True, "tenant_scoped": True},
            ],
            "external_calls": [{"name": "llm-provider"}],
        },
        crawl_result=crawl,
        g1_declarations={"ownership": "tenant_field"},
    )
    seeds = [
        {
            "seed_id": "ST-001",
            "source_cluster_id": "K-031",
            "verdict_id": "V-031",
            "cluster_status": "LIKELY",
            "cwe_bucket": "authz",
            "threat_id": None,
            "disputed_after_g2": False,
            "reason": "Confused deputy refund tool call",
        },
        {
            "seed_id": "ST-002",
            "source_cluster_id": "K-032",
            "verdict_id": "V-032",
            "cluster_status": "UNCORROBORATED",
            "cwe_bucket": "other",
            "threat_id": None,
            "disputed_after_g2": False,
            "reason": "Low-risk informational seed dismissed at G3",
        },
    ]

    def _modeler_ex_b(_dfd: dict[str, Any], _tax: Any) -> list[dict[str, Any]]:
        return [
            {
                "title": "Prompt injection causing confused-deputy refund tool abuse",
                "description": "Injected support ticket triggers refund tool for another customer",
                "taxonomy": [
                    {"scheme": "owasp-llm@2026", "id": "LLM01"},
                    {"scheme": "owasp-asi@2026", "id": "ASI02"},
                    {"scheme": "maestro", "id": "MAESTRO-L3"},
                ],
                "dfd_elements": [{"element_id": "proc-w0-get-api-chat-sessions", "type": "process"}],
                "evidence": [{"kind": "cluster", "ref": "K-031", "match": "MATCHED"}],
                "source_cluster_id": "K-031",
                "source_finding_ids": ["F-031"],
                "modeled_by": [{"agent_id": "tm-b", "family": "openai", "viewpoint": "merged"}],
                "attack_tree_ref": None,
                "risk": {"likelihood": "high", "impact": "high"},
                "crosswalk": [],
            }
        ]

    b2_res = run_b2_threat_fanout_and_merge(
        dfd=model.merged_dfd,
        seed_threats=seeds,
        modelers=[_modeler_ex_b],
        crosswalk=cw,
        has_llm_features=True,
    )
    assert b2_res.id_only_violations == ()
    assert len(b2_res.merge_result.threats) == 2

    # Accept K-031 threat (T-001), reject K-032 seed threat (T-002) WITH explicit reason
    g3 = evaluate_g3_approval(
        gate_record_id="GR-G3-EX-B",
        merged_dfd=model.merged_dfd,
        seed_threats=b2_res.merge_result.updated_seeds,
        threats=b2_res.merge_result.threats,
        decisions=[
            {"threat_id": "T-001", "action": "accept"},
            {"threat_id": "T-002", "action": "reject", "reason": "Duplicate of out-of-scope informational note"},
        ],
    )
    assert g3.accepted_threat_ids == ("T-001",)
    assert g3.rejected_seed_threat_ids == ("T-002",)
    assert any(t["threat_id"] == "T-001" and t["review"]["status"] == "ACCEPTED" for t in g3.updated_threats)
    assert any(t["threat_id"] == "T-002" and t["review"]["status"] == "REJECTED" for t in g3.updated_threats)
