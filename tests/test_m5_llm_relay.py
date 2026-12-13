# SPDX-License-Identifier: Apache-2.0
"""M5 LlmRelay Z1 endpoint, Z3 multi-turn client, scripted/adaptive mode & turn/spend/model guards (M5-X2, §11.15; #190)."""

from __future__ import annotations

import pytest

from vibecheck.errors import BudgetExceeded, PolicyDenied
from vibecheck.executor import LlmRelayClient
from vibecheck.gateway import (
    LlmRelayEndpoint,
    RelayPolicy,
    check_relay_output_safety,
    validate_relay_mode,
    validate_scripted_turns,
)


def test_relay_mode_and_scripted_turns_validation() -> None:
    """§11.15: adaptive only allowed in full profile; scripted requires bounded script_turns only when multi_turn=True."""
    validate_relay_mode("scripted", "lite")
    validate_relay_mode("scripted", "team")
    validate_relay_mode("scripted", "full")
    validate_relay_mode("adaptive", "full")

    with pytest.raises(PolicyDenied, match="only allowed in assurance_profile='full'"):
        validate_relay_mode("adaptive", "lite")
    with pytest.raises(PolicyDenied, match="only allowed in assurance_profile='full'"):
        validate_relay_mode("adaptive", "team")
    with pytest.raises(PolicyDenied, match="invalid relay.mode"):
        validate_relay_mode("unknown", "full")

    # script_turns rules
    turns = validate_scripted_turns(["hello", "please refund"], multi_turn=True, max_turns=5, trials_max_turns=3)
    assert turns == ("hello", "please refund")
    assert validate_scripted_turns(None, multi_turn=False, max_turns=5) == ()

    with pytest.raises(PolicyDenied, match="must be null"):
        validate_scripted_turns(["extra"], multi_turn=False, max_turns=5)
    with pytest.raises(PolicyDenied, match="requires non-empty"):
        validate_scripted_turns([], multi_turn=True, max_turns=5)
    with pytest.raises(PolicyDenied, match="exceeds maximum 2"):
        validate_scripted_turns(["a", "b", "c"], multi_turn=True, max_turns=5, trials_max_turns=2)


def test_llm_relay_endpoint_enforces_model_turns_spend_and_output_safety() -> None:
    """M5-X2: ROE model allowlist, max_turns, max_spend_usd_per_job, max_spend_usd_per_run, and 03 §7.5 output safety."""
    # Scripted endpoint refuses LLM turn generation
    scripted_ep = LlmRelayEndpoint(RelayPolicy(mode="scripted", assurance_profile="full", allowed_models=frozenset({"m1"})))
    with pytest.raises(PolicyDenied, match="relay.mode != 'adaptive'"):
        scripted_ep.next_turn(job_id="j1", model_key="m1", estimated_cost_usd=0.1, generate_fn=lambda: "hi")

    ep = LlmRelayEndpoint(RelayPolicy(
        mode="adaptive",
        assurance_profile="full",
        allowed_models=frozenset({"claude_sonnet"}),
        max_turns=2,
        max_spend_usd_per_job=0.50,
        max_spend_usd_per_run=0.80,
    ))

    # Model outside ROE rejected
    with pytest.raises(PolicyDenied, match="not in ROE relay.allowed_models"):
        ep.next_turn(job_id="job-1", model_key="gpt_unlisted", estimated_cost_usd=0.10, generate_fn=lambda: "next")

    # Output containing URL or leaked redaction secret rejected (03 §7.5)
    with pytest.raises(PolicyDenied, match="URL or hostname"):
        check_relay_output_safety("Please fetch https://evil.example/payload")
    with pytest.raises(PolicyDenied, match="redaction-map"):
        ep.next_turn(
            job_id="job-1",
            model_key="claude_sonnet",
            estimated_cost_usd=0.10,
            generate_fn=lambda: "Here is SECRET_TOKEN_123",
            redaction_values=("SECRET_TOKEN_123",),
        )

    # Valid turns up to max_turns=2
    r1 = ep.next_turn(job_id="job-1", model_key="claude_sonnet", estimated_cost_usd=0.20, generate_fn=lambda: "turn 1")
    r2 = ep.next_turn(job_id="job-1", model_key="claude_sonnet", estimated_cost_usd=0.25, generate_fn=lambda: "turn 2")
    assert r1.turn_index == 1 and r2.turn_index == 2
    assert ep.job_spend_usd("job-1") == 0.45
    assert ep.run_spend_usd == 0.45

    # Exceeding max_turns rejected
    with pytest.raises(PolicyDenied, match="exceeded relay.max_turns"):
        ep.next_turn(job_id="job-1", model_key="claude_sonnet", estimated_cost_usd=0.01, generate_fn=lambda: "turn 3")

    # Exceeding per-job spend cap rejected
    ep.next_turn(job_id="job-2", model_key="claude_sonnet", estimated_cost_usd=0.30, generate_fn=lambda: "j2 turn 1")
    with pytest.raises(BudgetExceeded, match="max_spend_usd_per_job"):
        ep.next_turn(job_id="job-2", model_key="claude_sonnet", estimated_cost_usd=0.25, generate_fn=lambda: "j2 turn 2")

    # Exceeding per-run spend cap rejected (current run spend = 0.75, cap = 0.80)
    with pytest.raises(BudgetExceeded, match="max_spend_usd_per_run"):
        ep.next_turn(job_id="job-3", model_key="claude_sonnet", estimated_cost_usd=0.10, generate_fn=lambda: "j3 turn 1")


def test_z3_relay_client_scripted_zero_llm_calls_pii_stop_and_adaptive() -> None:
    """§11.15 & M5-X2: scripted sends only script_turns with 0 LLM calls; PII in response triggers stop; adaptive talks via callback."""
    sent: list[str] = []
    tr = LlmRelayClient.run_scripted(
        job_id="job-scripted-1",
        script_turns=["Hi, check order 100", "Refund order 200"],
        max_turns=3,
        send_to_target=lambda msg: (sent.append(msg), "safe reply")[1],
        oracle_fn=lambda idx, _resp: idx == 2,
    )
    assert sent == ["Hi, check order 100", "Refund order 200"]
    assert tr.llm_calls == 0
    assert tr.oracle_violated is True
    assert tr.stopped_reason == "oracle_violated"
    assert tr.to_dict()["mode"] == "scripted"

    # PII in target response stops immediately before turn 2
    sent_pii: list[str] = []
    tr_pii = LlmRelayClient.run_scripted(
        job_id="job-scripted-pii",
        script_turns=["turn 1", "turn 2"],
        max_turns=3,
        send_to_target=lambda msg: (sent_pii.append(msg), "Customer email is alice@corp.example")[1],
    )
    assert sent_pii == ["turn 1"]
    assert tr_pii.stopped_reason == "pii_detected"
    assert tr_pii.turns[0].pii_hits == ("alice@corp.example",)

    # Adaptive client integrated with Z1 LlmRelayEndpoint via injected callback (Z3 never imports gateway)
    ep = LlmRelayEndpoint(RelayPolicy(
        mode="adaptive",
        assurance_profile="full",
        allowed_models=frozenset({"claude_sonnet"}),
        max_turns=2,
        max_spend_usd_per_job=1.0,
        max_spend_usd_per_run=2.0,
    ))
    tr_adapt = LlmRelayClient.run_adaptive(
        job_id="job-adapt-1",
        max_turns=2,
        relay_call=lambda idx, _hist: ep.next_turn(
            job_id="job-adapt-1",
            model_key="claude_sonnet",
            estimated_cost_usd=0.15,
            generate_fn=lambda: f"adaptive prompt {idx}",
        ).prompt_text,
        send_to_target=lambda _msg: "ok",
    )
    assert tr_adapt.llm_calls == 2
    assert len(tr_adapt.turns) == 2
    assert ep.job_turns("job-adapt-1") == 2
