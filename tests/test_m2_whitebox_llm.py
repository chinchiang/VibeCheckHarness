# SPDX-License-Identifier: Apache-2.0
"""Regression & acceptance tests for M2 multi-family white-box LLM nodes, Commander, and GB budget guard (#161)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from vibecheck.agents import build_commander_plan
from vibecheck.errors import PolicyDenied
from vibecheck.gateway import BudgetTracker, ModelGateway, RecordedTransport, TransportResponse
from vibecheck.nodes import AgentBinding, BudgetGuard, run_m2_whitebox_pipeline
from vibecheck.slicer import ModelContextSpec, SliceAnchor, build_slices

REDACTION_REF = "sha256:" + "1" * 64
TEMPLATE_REF = "sha256:" + "2" * 64


def _make_gateway(transport: RecordedTransport, *, max_cost_usd: float = 100.0) -> ModelGateway:
    engagement = {
        "allowed_models": {"C": ["claude_sonnet", "gpt_flagship", "nemotron_self"]},
        "providers": [
            {"family": "anthropic", "zdr": "confirmed", "dpa_signed": True, "zdr_models": ["claude_sonnet"]},
            {"family": "openai", "zdr": "confirmed", "dpa_signed": True, "zdr_models": ["gpt_flagship"]},
        ],
    }
    models = {
        "claude_sonnet": {"family": "anthropic", "data_classes": ["P", "C"], "hosting": "cloud", "litellm": "anthropic/claude-sonnet-5"},
        "gpt_flagship": {"family": "openai", "data_classes": ["P", "C"], "hosting": "cloud", "litellm": "openai/gpt-6-sol"},
        "nemotron_self": {"family": "nvidia", "data_classes": ["P", "C"], "hosting": "self", "api_base": "http://z4-nim:8000/v1", "litellm": "nvidia/nemotron"},
    }
    return ModelGateway(
        engagement=engagement,
        models=models,
        toolkit={"z4_model_hosts": ["z4-nim"]},
        transport=transport,
        budget=BudgetTracker(max_cost_usd=max_cost_usd),
    )


def _make_invoices_slice(tmp_path: Path) -> list[dict[str, Any]]:
    routes = tmp_path / "routes"
    routes.mkdir(exist_ok=True)
    (routes / "invoices.ts").write_text(
        "\n".join(f"// line {i}" for i in range(1, 50)) + "\nexport function getInvoice(id: string) { return db.get(id); }\n",
        encoding="utf-8",
    )
    return build_slices(
        run_id="run-inv-001",
        repo_root=tmp_path,
        anchors=[SliceAnchor("GET /api/invoices/{id}", (("routes/invoices.ts", 1, 50),), facets=("authz",))],
        models=[ModelContextSpec("claude_sonnet", 200_000, tokenizer="anthropic")],
        redaction_map_sha256=REDACTION_REF,
        prompt_template_sha256=TEMPLATE_REF,
        data_class="C",
    )


# ================================================================ 1. M2-X2 + M2-X12: invoices-app IDOR + Commander
def test_m2_x2_invoices_app_idor_reaches_likely_with_seed_threat_and_commander_metrics(tmp_path: Path) -> None:
    slices = _make_invoices_slice(tmp_path)
    transport = RecordedTransport()
    # W0.5 invariants response
    transport.enqueue(TransportResponse(
        content=json.dumps({"invariants": [{"invariant_id": "INV-1", "title": "Tenant isolation", "cwe_bucket": "authz", "description": "Invoice must belong to caller tenant"}]}),
        cost_usd=0.05,
    ))
    # W2 reviewer 1 (anthropic)
    transport.enqueue(TransportResponse(
        content=json.dumps({"findings": [{"file": "routes/invoices.ts", "symbol": "getInvoice", "line_start": 40, "line_end": 45, "cwe_bucket": "authz", "summary": "Missing tenant check (IDOR)"}]}),
        cost_usd=0.10,
    ))
    # W2 reviewer 2 (openai)
    transport.enqueue(TransportResponse(
        content=json.dumps({"findings": [{"file": "routes/invoices.ts", "symbol": "getInvoice", "line_start": 42, "line_end": 45, "cwe_bucket": "authz", "summary": "IDOR on GET /api/invoices/{id}"}]}),
        cost_usd=0.10,
    ))
    # W3 cross-family verifier (nvidia)
    transport.enqueue(TransportResponse(
        content=json.dumps({"stance": "support", "confidence": 0.92, "rationale": "Confirmed missing tenant filter"}),
        cost_usd=0.02,
    ))

    gw = _make_gateway(transport)
    drafter = AgentBinding("inv_drafter", "invariants_drafter", "claude_sonnet", "anthropic", "claude")
    reviewers = [
        AgentBinding("rev_anthropic", "reviewer", "claude_sonnet", "anthropic", "claude"),
        AgentBinding("rev_openai", "reviewer", "gpt_flagship", "openai", "gpt"),
    ]
    verifiers = [
        # Same-family verifier MUST be excluded for clusters reported by anthropic
        AgentBinding("ver_anthropic", "verifier", "claude_sonnet", "anthropic", "claude", weight=1.0),
        AgentBinding("ver_nvidia", "verifier", "nemotron_self", "nvidia", "nemotron", weight=1.0),
    ]

    res = run_m2_whitebox_pipeline(
        gateway=gw,
        max_cost_usd=10.0,
        engagement_id="eng-inv",
        run_id="run-inv-001",
        data_class="C",
        redaction_map_ref=REDACTION_REF,
        inventory_summary={"endpoints": ["GET /api/invoices/{id}"]},
        slices=slices,
        drafter=drafter,
        reviewers=reviewers,
        verifiers=verifiers,
        commander_extra_dispatches=[(slices[0]["slice_id"], "business_logic")],
        cmd2_rounds=1,
    )
    assert res.run_status == "COMPLETED"
    assert len(res.verdicts) == 1
    v = res.verdicts[0]
    assert v["status"] == "LIKELY" and v["provisional"] is True
    # Only cross-family nvidia verifier voted (same-family anthropic was excluded!)
    assert [vote["family"] for vote in v["votes"]] == ["nvidia"]
    # Seed threat generated (M2-X2)
    assert len(res.seed_threats) == 1 and res.seed_threats[0]["cwe_bucket"] == "authz"
    # Commander value-add metrics reported (M2-X12)
    assert res.commander_value_add is not None
    assert res.commander_value_add["floor_task_count"] >= 5
    assert res.commander_value_add["extra_dispatch_count"] == 1
    assert res.commander_value_add["extra_effective_ratio"] == 1.0

    # Commander refuses empty mandatory floor
    with pytest.raises(Exception) as exc_floor:
        build_commander_plan(slices=slices, mandatory_facets=())
    assert isinstance(exc_floor.value, PolicyDenied)


# ================================================================ 2. M2-X4: Lane A never CONFIRMED_* (R9)
def test_m2_x4_lane_a_never_produces_confirmed_verdict(tmp_path: Path) -> None:
    slices = _make_invoices_slice(tmp_path)
    transport = RecordedTransport()
    transport.enqueue(TransportResponse(content=json.dumps({"invariants": []}), cost_usd=0.01))
    transport.enqueue(TransportResponse(
        content=json.dumps({"findings": [{"file": "routes/invoices.ts", "symbol": "getInvoice", "line_start": 40, "line_end": 45, "cwe_bucket": "authz", "summary": "IDOR"}]}),
        cost_usd=0.01,
    ))
    transport.enqueue(TransportResponse(
        content=json.dumps({"findings": [{"file": "routes/invoices.ts", "symbol": "getInvoice", "line_start": 40, "line_end": 45, "cwe_bucket": "authz", "summary": "IDOR"}]}),
        cost_usd=0.01,
    ))
    transport.enqueue(TransportResponse(
        content=json.dumps({"stance": "support", "confidence": 0.99, "rationale": "Strong support"}),
        cost_usd=0.01,
    ))

    gw = _make_gateway(transport)
    cal = {"result": {"thresholds": {"theta_confirm": {"value": 0.5}}}}
    res = run_m2_whitebox_pipeline(
        gateway=gw,
        max_cost_usd=10.0,
        engagement_id="eng-lane-a",
        run_id="run-la-001",
        data_class="C",
        redaction_map_ref=REDACTION_REF,
        inventory_summary={},
        slices=slices,
        drafter=AgentBinding("d", "invariants_drafter", "claude_sonnet", "anthropic", "claude"),
        reviewers=[
            AgentBinding("r1", "reviewer", "claude_sonnet", "anthropic", "claude"),
            AgentBinding("r2", "reviewer", "gpt_flagship", "openai", "gpt"),
        ],
        verifiers=[AgentBinding("v1", "verifier", "nemotron_self", "nvidia", "nemotron", weight=2.0)],
        calibration=cal,
        lane_a=True,
    )
    assert res.run_status == "COMPLETED"
    assert len(res.verdicts) == 1
    assert res.verdicts[0]["status"] not in ("CONFIRMED_CORROBORATED", "CONFIRMED_EXECUTABLE")


# ================================================================ 3. M2-X6: Budget fail-closed, 80% threshold, GB gate
def test_m2_x6_budget_guard_fail_closed_threshold_and_gb_gate(tmp_path: Path) -> None:
    # Missing or <=0 budget cap -> fail-closed PolicyDenied
    for bad_cap in (None, 0.0, -5.0):
        with pytest.raises(Exception) as exc:
            BudgetGuard(max_cost_usd=bad_cap)
        assert isinstance(exc.value, PolicyDenied)

    # 80% threshold emits budget_threshold; 100% stops fan-out into GB
    slices = _make_invoices_slice(tmp_path)
    transport = RecordedTransport()
    transport.enqueue(TransportResponse(content=json.dumps({"invariants": []}), cost_usd=0.85))  # 85% of $1.00
    transport.enqueue(TransportResponse(content=json.dumps({"findings": []}), cost_usd=0.50))    # should not be called

    gw = _make_gateway(transport, max_cost_usd=100.0)
    res = run_m2_whitebox_pipeline(
        gateway=gw,
        max_cost_usd=1.0,
        engagement_id="eng-bud",
        run_id="run-bud-001",
        data_class="C",
        redaction_map_ref=REDACTION_REF,
        inventory_summary={},
        slices=slices,
        drafter=AgentBinding("d", "invariants_drafter", "claude_sonnet", "anthropic", "claude"),
        reviewers=[AgentBinding("r1", "reviewer", "claude_sonnet", "anthropic", "claude")],
        verifiers=[],
        estimated_call_cost_usd=0.20,
    )
    assert res.run_status == "WAITING_GATE" and res.pending_gate == "GB"
    ev_types = [e["event_type"] for e in res.budget_events]
    assert "budget_threshold" in ev_types
    assert "budget_exhausted" in ev_types
    assert transport.requests_received == 1


# ================================================================ 4. M2-X11: Schema repair exhausted -> missing_votes
def test_m2_x11_invalid_llm_output_never_enters_blackboard(tmp_path: Path) -> None:
    slices = _make_invoices_slice(tmp_path)
    transport = RecordedTransport()
    # W0.5 valid
    transport.enqueue(TransportResponse(content=json.dumps({"invariants": []}), cost_usd=0.01))
    # W2 reviewer returns invalid JSON 3 times (initial + 2 repairs -> SchemaRepairExhausted)
    for _ in range(3):
        transport.enqueue(TransportResponse(content="NOT JSON AT ALL", cost_usd=0.01))

    gw = _make_gateway(transport)
    res = run_m2_whitebox_pipeline(
        gateway=gw,
        max_cost_usd=10.0,
        engagement_id="eng-schema",
        run_id="run-sch-001",
        data_class="C",
        redaction_map_ref=REDACTION_REF,
        inventory_summary={},
        slices=slices,
        drafter=AgentBinding("d", "invariants_drafter", "claude_sonnet", "anthropic", "claude"),
        reviewers=[AgentBinding("r1", "reviewer", "claude_sonnet", "anthropic", "claude")],
        verifiers=[],
    )
    assert res.run_status == "COMPLETED"
    assert res.findings == []
    assert len(res.missing_votes) == 1
    assert res.missing_votes[0]["reason"] == "SchemaRepairExhausted"
