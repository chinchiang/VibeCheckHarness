# SPDX-License-Identifier: Apache-2.0
"""Tests for M1 ModelGateway: N-01..N-04 pre-flight checks, RecordedTransport, LLM cache, 429 Retry-After, and schema repair (T-11; #152)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from vibecheck.errors import (
    BudgetExceeded,
    DataClassDenied,
    EndpointDenied,
    ModelNotAllowed,
    ProviderRateLimited,
    ProviderRefused,
    ProviderUnavailable,
    RedactionMissing,
    SchemaRepairExhausted,
)
from vibecheck.gateway import (
    BudgetTracker,
    CompletionRequest,
    EngagementLlmCache,
    ModelGateway,
    RecordedTransport,
    TransportResponse,
    degrade_schema_for_llm,
)

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "docs" / "examples"

OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "verdict": {"type": "string", "enum": ["SUPPORT", "REFUTE"], "minLength": 1},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
    },
    "required": ["verdict", "confidence"],
}


def _load_examples() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    eng = yaml.safe_load((EXAMPLES / "engagement.yaml").read_text(encoding="utf-8"))
    models = yaml.safe_load((EXAMPLES / "models.yaml").read_text(encoding="utf-8"))
    tk = yaml.safe_load((EXAMPLES / "toolkit.yaml").read_text(encoding="utf-8"))
    return eng, models, tk


def _req(**overrides: Any) -> CompletionRequest:
    base: dict[str, Any] = {
        "engagement_id": "eng-acme-invoices-2026q4",
        "run_id": "run-2026-10-01-001",
        "node": "W2_review",
        "model_key": "gpt_flagship",
        "data_class": "C",
        "redaction_map_ref": "sha256:" + "a" * 64,
        "prompt_template_sha256": "sha256:" + "b" * 64,
        "messages": ({"role": "user", "content": "Review redacted slice"},),
        "output_schema": OUTPUT_SCHEMA,
        "params": {"temperature": 0.2},
        "estimated_cost_usd": 0.5,
    }
    base.update(overrides)
    return CompletionRequest(**base)


def test_n01_to_n04_and_budget_block_before_sending_any_request() -> None:
    eng, models, tk = _load_examples()
    transport = RecordedTransport()
    gw = ModelGateway(
        engagement=eng,
        models=models,
        toolkit=tk,
        transport=transport,
        budget=BudgetTracker(max_cost_usd=10.0, family_caps_usd={"openai": 5.0}),
    )

    # N-01: missing redaction_map_ref -> RedactionMissing
    with pytest.raises(Exception) as exc_n01:
        gw.complete(_req(redaction_map_ref=None))
    assert isinstance(exc_n01.value, RedactionMissing)

    # N-02: model not in allowed_models[C] -> ModelNotAllowed
    with pytest.raises(Exception) as exc_n02:
        gw.complete(_req(model_key="nonexistent_model"))
    assert isinstance(exc_n02.value, ModelNotAllowed)

    # N-03a: C-class sent to P-only model (even with ZDR & allowed_models) -> DataClassDenied
    eng_c_p = copy.deepcopy(eng)
    eng_c_p["allowed_models"]["C"].append("nemotron_cloud")
    eng_c_p["providers"] = [p for p in eng_c_p["providers"] if p.get("family") != "nvidia"] + [
        {"family": "nvidia", "zdr": "confirmed", "dpa_signed": True, "zdr_models": ["nemotron_cloud"]}
    ]
    gw_c_p = ModelGateway(engagement=eng_c_p, models=models, toolkit=tk, transport=transport, budget=BudgetTracker(max_cost_usd=10.0))
    with pytest.raises(Exception) as exc_n03a:
        gw_c_p.complete(_req(model_key="nemotron_cloud", data_class="C"))
    assert isinstance(exc_n03a.value, DataClassDenied)

    # N-03b: C-class cloud model without confirmed ZDR -> DataClassDenied
    eng_no_zdr = copy.deepcopy(eng)
    eng_no_zdr["providers"] = []
    gw_no_zdr = ModelGateway(engagement=eng_no_zdr, models=models, toolkit=tk, transport=transport, budget=BudgetTracker(max_cost_usd=10.0))
    with pytest.raises(Exception) as exc_n03b:
        gw_no_zdr.complete(_req(model_key="gpt_flagship", data_class="C"))
    assert isinstance(exc_n03b.value, DataClassDenied)

    # N-04: api_base override, store=True on gpt_flagship, and unknown params -> EndpointDenied
    for bad_params in (
        {"api_base": "https://evil.attacker.example/v1"},
        {"store": True},
        {"extra_headers": {"X-Leak": "1"}},
    ):
        with pytest.raises(Exception) as exc_n04:
            gw.complete(_req(model_key="gpt_flagship", params=bad_params))
        assert isinstance(exc_n04.value, EndpointDenied)

    # BudgetExceeded before sending
    with pytest.raises(Exception) as exc_bud:
        gw.complete(_req(estimated_cost_usd=99.0))
    assert isinstance(exc_bud.value, BudgetExceeded)

    # Crucial invariant: fake provider received ZERO requests!
    assert transport.requests_received == 0


def test_engagement_isolated_cache_and_schema_degradation() -> None:
    eng, models, tk = _load_examples()
    transport = RecordedTransport()
    valid_json = json.dumps({"verdict": "SUPPORT", "confidence": 0.9})
    transport.enqueue(TransportResponse(content=valid_json, input_tokens=100, output_tokens=20, cost_usd=0.2))
    transport.enqueue(TransportResponse(content=valid_json, input_tokens=100, output_tokens=20, cost_usd=0.2))

    cache = EngagementLlmCache()
    gw = ModelGateway(
        engagement=eng,
        models=models,
        toolkit=tk,
        transport=transport,
        budget=BudgetTracker(max_cost_usd=10.0),
        cache=cache,
    )

    r1 = gw.complete(_req())
    assert not r1.from_cache and r1.parsed["verdict"] == "SUPPORT" and transport.requests_received == 1
    # Verify schema sent to transport was degraded (no $schema, minLength, minimum) and store=False enforced
    sent_schema = transport.history[0]["output_schema"]
    assert "$schema" not in sent_schema
    assert "minLength" not in sent_schema["properties"]["verdict"]
    assert "minimum" not in sent_schema["properties"]["confidence"]
    assert transport.history[0]["params"]["store"] is False

    # Same engagement -> cache hit, no extra transport call
    r2 = gw.complete(_req())
    assert r2.from_cache and r2.parsed == r1.parsed and transport.requests_received == 1

    # Different engagement -> cache miss and distinct cache_key (strict engagement isolation!)
    r3 = gw.complete(_req(engagement_id="eng-other-tenant-2026"))
    assert not r3.from_cache and r3.cache_key != r1.cache_key and transport.requests_received == 2

    # Direct degradation helper sanity check
    deg = degrade_schema_for_llm(OUTPUT_SCHEMA)
    assert deg["required"] == ["verdict", "confidence"]


def test_schema_repair_up_to_two_attempts_then_exhausted() -> None:
    eng, models, tk = _load_examples()

    # Succeeds on 2nd repair (attempt index 2 -> 3 total calls)
    t_ok = RecordedTransport()
    t_ok.enqueue(TransportResponse(content="not-json"))
    t_ok.enqueue(TransportResponse(content=json.dumps({"verdict": "MAYBE", "confidence": 0.5})))
    t_ok.enqueue(TransportResponse(content=json.dumps({"verdict": "REFUTE", "confidence": 0.8})))
    gw_ok = ModelGateway(engagement=eng, models=models, toolkit=tk, transport=t_ok, budget=BudgetTracker(max_cost_usd=10.0))
    res = gw_ok.complete(_req())
    assert res.repair_attempts == 2 and res.parsed["verdict"] == "REFUTE" and t_ok.requests_received == 3

    # Fails after 2 repairs (3 invalid outputs -> SchemaRepairExhausted)
    t_fail = RecordedTransport()
    for _ in range(3):
        t_fail.enqueue(TransportResponse(content=json.dumps({"verdict": "INVALID"})))
    gw_fail = ModelGateway(engagement=eng, models=models, toolkit=tk, transport=t_fail, budget=BudgetTracker(max_cost_usd=10.0))
    with pytest.raises(SchemaRepairExhausted):
        gw_fail.complete(_req())
    assert t_fail.requests_received == 3


def test_http_429_retry_after_and_provider_errors() -> None:
    eng, models, tk = _load_examples()
    sleeps: list[float] = []

    # 429 with Retry-After=7.0, then 429 with Retry-After=120.0 (clamped to 60.0), then 200 OK
    t_429 = RecordedTransport()
    t_429.enqueue(TransportResponse(content="", status_code=429, retry_after_s=7.0))
    t_429.enqueue(TransportResponse(content="", status_code=429, retry_after_s=120.0))
    t_429.enqueue(TransportResponse(content=json.dumps({"verdict": "SUPPORT", "confidence": 0.7})))
    gw = ModelGateway(
        engagement=eng, models=models, toolkit=tk, transport=t_429,
        budget=BudgetTracker(max_cost_usd=10.0), sleep=sleeps.append,
    )
    res = gw.complete(_req())
    assert res.parsed["verdict"] == "SUPPORT"
    assert sleeps == [7.0, 60.0]

    # 4 consecutive 429s -> ProviderRateLimited
    t_rl = RecordedTransport()
    for _ in range(4):
        t_rl.enqueue(TransportResponse(content="", status_code=429, retry_after_s=1.0))
    gw_rl = ModelGateway(engagement=eng, models=models, toolkit=tk, transport=t_rl, budget=BudgetTracker(max_cost_usd=10.0), sleep=lambda _: None)
    with pytest.raises(ProviderRateLimited):
        gw_rl.complete(_req())

    # 4 consecutive 503s -> ProviderUnavailable
    t_503 = RecordedTransport()
    for _ in range(4):
        t_503.enqueue(TransportResponse(content="", status_code=503))
    gw_503 = ModelGateway(engagement=eng, models=models, toolkit=tk, transport=t_503, budget=BudgetTracker(max_cost_usd=10.0), sleep=lambda _: None)
    with pytest.raises(ProviderUnavailable):
        gw_503.complete(_req())

    # ProviderRefused -> immediate error without retry
    t_ref = RecordedTransport()
    t_ref.enqueue(TransportResponse(content="", refused=True))
    gw_ref = ModelGateway(engagement=eng, models=models, toolkit=tk, transport=t_ref, budget=BudgetTracker(max_cost_usd=10.0), sleep=lambda _: None)
    with pytest.raises(ProviderRefused):
        gw_ref.complete(_req())
    assert t_ref.requests_received == 1
