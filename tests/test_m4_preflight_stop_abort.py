# SPDX-License-Identifier: Apache-2.0
"""M4 B4_preflight, seed lifecycle, 03 §7.3 fault-injection stop conditions, and 5-step abort_handler tests (M4-X3; #176)."""

from __future__ import annotations

from typing import Any

import pytest

from vibecheck.errors import BuildMismatch, PolicyDenied, RestoreFailed
from vibecheck.executor import StopConditionConfig, StopConditionMonitor
from vibecheck.runs.artifacts import PinnedSeedManifest
from vibecheck.nodes import (
    SeedLifecycleManager,
    check_build_identity,
    run_abort_handler,
    run_b4_preflight,
)


def test_b4_preflight_build_identity_and_whoami() -> None:
    full_sha = "0123456789abcdef0123456789abcdef01234567"
    check_build_identity(full_sha, full_sha)
    check_build_identity(full_sha[:12], full_sha)

    with pytest.raises(BuildMismatch):
        check_build_identity(full_sha[:11], full_sha)  # < 12 chars rejected (N-36)
    with pytest.raises(BuildMismatch):
        check_build_identity("deadbeefdead", full_sha)

    res_bad_build = run_b4_preflight(
        target_id="tgt-app",
        repo_commit=full_sha,
        observed_build_id="deadbeefdead",
    )
    assert res_bad_build.ok is False and res_bad_build.status == "SKIPPED" and "build_mismatch" in res_bad_build.reason

    res_bad_whoami = run_b4_preflight(
        target_id="tgt-app",
        repo_commit=full_sha,
        observed_build_id=full_sha,
        whoami_expected="tenantA_user",
        whoami_observed="tenantB_user",
    )
    assert res_bad_whoami.ok is False and res_bad_whoami.status == "SKIPPED" and "session_unavailable" in res_bad_whoami.reason

    res_ok = run_b4_preflight(
        target_id="tgt-app",
        repo_commit=full_sha,
        observed_build_id=full_sha[:12],
        whoami_expected="tenantA_user",
        whoami_observed="tenantA_user",
        baseline_p95_ms=80.0,
    )
    assert res_ok.ok is True and res_ok.status == "READY" and res_ok.baseline_p95_ms == 80.0


def test_seed_lifecycle_idempotent_resolve_and_teardown() -> None:
    manifest: dict[str, Any] = {
        "namespace": "vc-{run_id}-",
        "teardown": {"method": "delete_namespace"},
        "seeds": {
            "tenant_a_invoice": {"path_templates": ["/api/invoices/{id}"]},
        },
    }
    created_calls: list[str] = []
    mgr = SeedLifecycleManager("run-1", PinnedSeedManifest.unverified_for_test(manifest))
    s1 = mgr.setup(creator=lambda k, ns: (created_calls.append(k) or f"{ns}{k}-01"))
    s2 = mgr.setup(creator=lambda k, ns: (created_calls.append(k) or f"{ns}{k}-02"))
    assert s1 == s2 and len(created_calls) == 1  # idempotent setup

    assert mgr.resolve_path("/api/invoices/{seed:tenant_a_invoice}") == "/api/invoices/vc-run-1-tenant_a_invoice-01"
    with pytest.raises(PolicyDenied, match="not allowed on path"):
        mgr.resolve_path("/api/users/{seed:tenant_a_invoice}")

    mgr.register_created("s1", "inv-new-99")
    assert mgr.resolve_path("/api/invoices/{created:s1}") == "/api/invoices/inv-new-99"

    cleaned: list[str] = []
    assert mgr.teardown(cleaner=lambda ns: cleaned.append(ns)) == "delete_namespace"
    assert cleaned == ["vc-run-1-"] and mgr.teardown_completed is True


def test_stop_conditions_every_03_section_7_3_row_fault_injection() -> None:
    # Row 1: 5xx ratio > 5% (with >= 20 requests), excluding expected_error_statuses
    m1 = StopConditionMonitor()
    for _ in range(18):
        assert m1.record_http_response(target_id="tgt-app", job_id="j1", status_code=200, latency_ms=50, now_s=0.0).triggered is False
    # Expected 500 does not trigger run stop
    assert m1.record_http_response(target_id="tgt-app", job_id="j1", status_code=500, latency_ms=50, expected_error_statuses=[500], now_s=0.0).triggered is False
    # 2 unexpected 500s out of 21 -> 9.5% > 5% -> abort_handler
    assert m1.record_http_response(target_id="tgt-app", job_id="j1", status_code=500, latency_ms=50, now_s=0.0).triggered is False
    d1 = m1.record_http_response(target_id="tgt-app", job_id="j1", status_code=502, latency_ms=50, now_s=0.0)
    assert d1.triggered and d1.condition == "5xx_ratio" and d1.action == "abort_handler"

    # Row 2: consecutive 5xx >= 10
    m2 = StopConditionMonitor()
    d2 = None
    for _ in range(10):
        d2 = m2.record_http_response(target_id="tgt-app", job_id="j2", status_code=503, latency_ms=50, now_s=0.0)
    assert d2 is not None and d2.triggered and d2.condition == "consecutive_5xx" and d2.action == "abort_handler"

    # Row 3: p95 latency > 3000ms OR > 3x baseline (with >= 20 requests)
    m3 = StopConditionMonitor(baseline_p95_ms=100.0)
    d3 = [m3.record_http_response(target_id="tgt-app", job_id="j3", status_code=200, latency_ms=350.0, now_s=0.0) for _ in range(20)]
    assert not any(d.triggered for d in d3[:19])          # judged with >= 20 requests in the window (#314)
    d3 = d3[19]
    assert d3.triggered and d3.condition == "p95_latency" and d3.action == "abort_handler"

    # Row 4: connection error / timeout ratio > 10%
    m4 = StopConditionMonitor()
    for _ in range(17):
        m4.record_http_response(target_id="tgt-app", job_id="j4", status_code=200, latency_ms=20, now_s=0.0)
    d4 = None
    for _ in range(3):
        d4 = m4.record_http_response(target_id="tgt-app", job_id="j4", status_code=None, latency_ms=500, conn_error=True, now_s=0.0)
    assert d4 is not None and d4.triggered and d4.condition == "conn_error_ratio" and d4.action == "abort_handler"

    # Row 5: HTTP 429 -> halve rate at 3, stop run if sustained >= 300s
    m5 = StopConditionMonitor()
    m5.record_http_response(target_id="tgt-app", job_id="j5", status_code=429, latency_ms=20, now_s=0.0)
    m5.record_http_response(target_id="tgt-app", job_id="j5", status_code=429, latency_ms=20, now_s=10.0)
    d5_half = m5.record_http_response(target_id="tgt-app", job_id="j5", status_code=429, latency_ms=20, now_s=20.0)
    assert d5_half.triggered and d5_half.action == "throttle_half" and m5.rate_halved is True
    # #212: "sustained" means the 429s keep coming (no gap longer than the window), here every 30 s up to 300 s
    d5_stop = d5_half
    for at in range(50, 301, 30):
        d5_stop = m5.record_http_response(target_id="tgt-app", job_id="j5", status_code=429, latency_ms=20, now_s=float(at))
    assert at == 290 and d5_stop.condition == "rate_429_throttle"
    d5_stop = m5.record_http_response(target_id="tgt-app", job_id="j5", status_code=429, latency_ms=20, now_s=300.0)
    assert d5_stop.triggered and d5_stop.condition == "rate_429_sustained" and d5_stop.action == "abort_handler"

    # Row 6: 3 consecutive health check failures
    m6 = StopConditionMonitor()
    assert m6.record_health_check(ok=False).triggered is False
    assert m6.record_health_check(ok=False).triggered is False
    d6 = m6.record_health_check(ok=False)
    assert d6.triggered and d6.condition == "health_check_failed" and d6.action == "abort_handler"

    # Row 7: PII hit in response (registered synthetic seed excluded, real PII stops job + B5 self-hosted only)
    m7 = StopConditionMonitor()
    seed_manifest = PinnedSeedManifest.unverified_for_test(
        {"seeds": {"cust": {"sensitive_fields": [{"field": "email", "value": "synth@example.test"}]}}})
    assert m7.check_response_pii(job_id="j7", response_body="contact synth@example.test", manifest=seed_manifest).triggered is False
    d7 = m7.check_response_pii(job_id="j7", response_body="leaked real.user@corp.example", manifest=seed_manifest)
    assert d7.triggered and d7.condition == "pii_detected" and d7.scope == "job" and d7.b5_self_hosted_only is True

    # Row 8: per-job request cap
    m8 = StopConditionMonitor()
    assert m8.record_http_response(target_id="tgt-app", job_id="j8", status_code=200, latency_ms=10, max_job_requests=2, now_s=0.0).triggered is False
    d8 = m8.record_http_response(target_id="tgt-app", job_id="j8", status_code=200, latency_ms=10, max_job_requests=2, now_s=0.0)
    assert d8.triggered and d8.condition == "job_request_cap" and d8.scope == "job"

    # Row 9: out-of-scope blocked >= 3 OR 1 outside ROE host
    m9 = StopConditionMonitor()
    d9 = m9.record_blocked_request(job_id="j9", outside_roe_host=True)
    assert d9.triggered and d9.artifact_suspect is True and d9.scope == "job"

    # Row 10: third-party contact -> stop job + policy_violation
    m10 = StopConditionMonitor()
    d10 = m10.record_third_party_contact(job_id="j10", host="evil.thirdparty.example")
    assert d10.triggered and d10.audit_event_type == "policy_violation"

    # Row 11: upstream LLM spend cap
    m11 = StopConditionMonitor(StopConditionConfig(upstream_llm_spend_cap_usd=5.0))
    d11 = m11.record_upstream_llm_spend(5.5)
    assert d11.triggered and d11.action == "stop_llm_tests"

    # Row 12: window ended -> graceful suspend
    m12 = StopConditionMonitor()
    d12 = m12.check_window_ended(window_ended=True)
    assert d12.triggered and d12.action == "suspend"

    # Row 13: manual kill switch -> immediate abort_handler
    m13 = StopConditionMonitor()
    d13 = m13.trigger_kill_switch(reason="operator emergency stop")
    assert d13.triggered and d13.action == "abort_handler"


def test_abort_handler_five_steps_and_restore_failure_escalation() -> None:
    log: list[str] = []
    ok_rep = run_abort_handler(
        run_id="run-1",
        reason="5xx_ratio",
        cause="stop_condition",
        cancel_jobs=lambda: log.append("cancel"),
        restore_snapshot=lambda: log.append("restore"),
        escalate_contacts=lambda r: ["ops@example.com"],
        revoke_sessions=lambda: log.append("revoke"),
        write_report=lambda st, r: log.append(f"report:{st}"),
    )
    # #212 (docs/03 section 5.6): a run stopped by a stop condition is STOPPED, which the test lead can resume
    assert ok_rep.final_run_status == "STOPPED" and ok_rep.restore_ok is True
    assert ok_rep.steps_executed == ("ah_cancel", "ah_restore", "ah_escalate", "ah_revoke", "ah_report")
    assert log == ["cancel", "restore", "revoke", "report:STOPPED"]

    def _fail_restore() -> None:
        raise RestoreFailed("snapshot disk offline")

    fail_rep = run_abort_handler(
        run_id="run-2",
        reason="kill_switch",
        cause="kill_switch",
        cancel_jobs=lambda: None,
        restore_snapshot=_fail_restore,
        escalate_contacts=lambda r: ["infra@example.com"],
        revoke_sessions=lambda: None,
        write_report=lambda st, r: None,
    )
    assert fail_rep.final_run_status == "FAILED" and fail_rep.restore_ok is False
    assert fail_rep.escalated_contacts == ("infra@example.com",)
