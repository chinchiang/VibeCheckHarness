# SPDX-License-Identifier: Apache-2.0
"""Regression tests for real-model Multi-Agent Review Architecture fixes:
1. W3 cross-family verifier receives redacted `code_context` from `slices` for the cluster's file.
2. `W2_REVIEWER_SCHEMA` enforces canonical `cwe_bucket` enum (rejecting facet names like `data_access`).
3. W0.5 / W2 / W3 requests include explicit `system` role prompt messages.
"""

from __future__ import annotations

import json

from vibecheck.agents import CANONICAL_CWE_BUCKETS, W2_REVIEWER_SCHEMA
from vibecheck.gateway import BudgetTracker, ModelGateway, RecordedTransport, TransportResponse
from vibecheck.nodes import AgentBinding, run_m2_whitebox_pipeline

REDACTION_REF = "sha256:" + "1" * 64


def _make_gateway(transport: RecordedTransport) -> ModelGateway:
    engagement = {
        "allowed_models": {"P": ["google_flash", "anthropic_claude", "openai_codex"]},
        "providers": [],
    }
    models = {
        "google_flash": {"family": "google", "data_classes": ["P"], "hosting": "cloud", "litellm": "gemini/flash"},
        "anthropic_claude": {"family": "anthropic", "data_classes": ["P"], "hosting": "cloud", "litellm": "anthropic/claude"},
        "openai_codex": {"family": "openai", "data_classes": ["P"], "hosting": "cloud", "litellm": "openai/codex"},
    }
    return ModelGateway(
        engagement=engagement,
        models=models,
        toolkit={"z4_model_hosts": []},
        transport=transport,
        budget=BudgetTracker(max_cost_usd=10.0),
    )


def test_w3_receives_redacted_code_context_and_system_prompts():
    transport = RecordedTransport()
    # W0.5
    transport.enqueue(TransportResponse(
        content=json.dumps({"invariants": [{"invariant_id": "INV-1", "title": "RLS", "cwe_bucket": "authz", "description": "Enable RLS"}]}),
        cost_usd=0.01,
    ))
    # W2 google
    transport.enqueue(TransportResponse(
        content=json.dumps({"findings": [{"file": "app/notes.py", "symbol": "get_note", "line_start": 3, "line_end": 4, "cwe_bucket": "authz", "summary": "IDOR"}]}),
        cost_usd=0.01,
    ))
    # W2 anthropic
    transport.enqueue(TransportResponse(
        content=json.dumps({"findings": [{"file": "app/notes.py", "symbol": "get_note", "line_start": 3, "line_end": 4, "cwe_bucket": "authz", "summary": "IDOR"}]}),
        cost_usd=0.01,
    ))
    # W3 openai verifier
    transport.enqueue(TransportResponse(
        content=json.dumps({"stance": "support", "confidence": 0.95, "rationale": "Verified missing owner check in get_note"}),
        cost_usd=0.01,
    ))

    slices = [
        {
            "slice_id": "SL-1",
            "entry_points": ["GET /notes/{id}"],
            "facets": ["authz"],
            "files": [
                {"path": "app/notes.py", "content": "def get_note(nid): return db.get(nid)"},
                {"path": "app/other.py", "content": "def health(): return 'ok'"},
            ],
        }
    ]
    res = run_m2_whitebox_pipeline(
        gateway=_make_gateway(transport),
        max_cost_usd=5.0,
        engagement_id="ENG-1",
        run_id="run-ctx-001",
        data_class="P",
        redaction_map_ref=REDACTION_REF,
        inventory_summary={"files": ["app/notes.py"]},
        slices=slices,
        drafter=AgentBinding("w05", "invariants_drafter", "google_flash", "google", "gemini"),
        reviewers=[
            AgentBinding("w2-g", "reviewer", "google_flash", "google", "gemini", weight=0.5),
            AgentBinding("w2-a", "reviewer", "anthropic_claude", "anthropic", "claude", weight=0.5),
        ],
        verifiers=[
            AgentBinding("w3-o", "verifier", "openai_codex", "openai", "gpt", weight=0.8),
        ],
        calibration={"result": {"thresholds": {"theta_confirm": {"value": 0.6}}}},
    )

    assert res.run_status == "COMPLETED"
    assert len(res.verdicts) == 1
    assert res.verdicts[0]["status"] == "CONFIRMED_CORROBORATED"

    # Every call (W0.5, W2x2, W3) must start with a system prompt message
    assert len(transport.history) == 4
    for call in transport.history:
        assert call["messages"][0]["role"] == "system"
        assert call["messages"][1]["role"] == "user"

    # W3 call must include redacted code_context for app/notes.py ONLY (not unrelated app/other.py)
    w3_payload = json.loads(transport.history[-1]["messages"][1]["content"])
    assert "code_context" in w3_payload
    assert len(w3_payload["code_context"]) == 1
    assert w3_payload["code_context"][0]["path"] == "app/notes.py"
    assert "def get_note" in w3_payload["code_context"][0]["content"]


def test_w2_schema_rejects_facet_name_and_repairs_to_canonical_cwe_bucket():
    assert "data_access" not in CANONICAL_CWE_BUCKETS
    assert W2_REVIEWER_SCHEMA["properties"]["findings"]["items"]["properties"]["cwe_bucket"].get("enum") == list(CANONICAL_CWE_BUCKETS)

    transport = RecordedTransport()
    # W0.5
    transport.enqueue(TransportResponse(content=json.dumps({"invariants": []}), cost_usd=0.01))
    # W2 attempt 1: invalid facet name "data_access" -> triggers ModelGateway schema repair
    transport.enqueue(TransportResponse(
        content=json.dumps({"findings": [{"file": "001.sql", "symbol": "notes", "line_start": 1, "line_end": 5, "cwe_bucket": "data_access", "summary": "Missing RLS"}]}),
        cost_usd=0.01,
    ))
    # W2 repair attempt 2: canonical "authz" -> passes schema
    transport.enqueue(TransportResponse(
        content=json.dumps({"findings": [{"file": "001.sql", "symbol": "notes", "line_start": 1, "line_end": 5, "cwe_bucket": "authz", "summary": "Missing RLS"}]}),
        cost_usd=0.01,
    ))
    # W3 verifier
    transport.enqueue(TransportResponse(
        content=json.dumps({"stance": "support", "confidence": 0.9, "rationale": "Confirmed missing RLS"}),
        cost_usd=0.01,
    ))

    res = run_m2_whitebox_pipeline(
        gateway=_make_gateway(transport),
        max_cost_usd=5.0,
        engagement_id="ENG-2",
        run_id="run-enum-001",
        data_class="P",
        redaction_map_ref=REDACTION_REF,
        inventory_summary={"files": ["001.sql"]},
        slices=[{"slice_id": "SL-1", "entry_points": [], "facets": ["authz"], "files": [{"path": "001.sql", "content": "CREATE TABLE notes (id int);"}]}],
        drafter=AgentBinding("w05", "invariants_drafter", "google_flash", "google", "gemini"),
        reviewers=[AgentBinding("w2-a", "reviewer", "anthropic_claude", "anthropic", "claude", weight=0.5)],
        verifiers=[AgentBinding("w3-o", "verifier", "openai_codex", "openai", "gpt", weight=0.8)],
    )
    assert res.run_status == "COMPLETED"
    assert len(res.findings) == 1
    assert res.findings[0]["cwe_bucket"] == "authz"
    assert len(transport.history) == 4  # W0.5 + W2(rejected) + W2(repaired) + W3
