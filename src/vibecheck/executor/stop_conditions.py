# SPDX-License-Identifier: Apache-2.0
"""L3 Z3 StopConditionMonitor covering every row of docs/03 §7.3 (M4-X3; #176)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import asdict, dataclass
from typing import Any

from ..pii import detect_pii_hits, pii_stop_hits


@dataclass(frozen=True)
class StopConditionConfig:
    """Default thresholds from docs/03 §7.3 (overridable by ROE stop_conditions)."""

    max_5xx_ratio: float = 0.05
    min_window_requests: int = 20
    max_consecutive_5xx: int = 10
    max_p95_latency_ms: float = 3000.0
    latency_baseline_multiplier: float = 3.0
    max_conn_error_ratio: float = 0.10
    rate_429_threshold: int = 3
    rate_429_sustain_seconds: int = 300
    max_health_failures: int = 3
    max_job_blocked_requests: int = 3
    upstream_llm_spend_cap_usd: float | None = None


@dataclass(frozen=True)
class StopDecision:
    """Outcome of evaluating one 03 §7.3 condition."""

    triggered: bool
    condition: str
    scope: str  # "run" | "job" | "none"
    action: str  # "continue" | "abort_handler" | "stop_job" | "throttle_half" | "stop_llm_tests" | "suspend"
    reason: str
    b5_self_hosted_only: bool = False
    artifact_suspect: bool = False
    audit_event_type: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _p95(values: Sequence[float]) -> float:
    if not values:
        return 0.0
    s = sorted(float(v) for v in values)
    idx = min(len(s) - 1, max(0, int(round(0.95 * (len(s) - 1)))))
    return s[idx]


class StopConditionMonitor:
    """Stateful evaluator for every row in docs/03 §7.3 stop-conditions table (M4-X3)."""

    def __init__(
        self,
        config: StopConditionConfig | None = None,
        *,
        baseline_p95_ms: float | None = None,
    ) -> None:
        self.config = config or StopConditionConfig()
        self.baseline_p95_ms = baseline_p95_ms
        self._window_statuses: list[tuple[int, bool]] = []
        self._window_latencies_ms: list[float] = []
        self._window_conn_errors: int = 0
        self._consecutive_5xx: int = 0
        self._health_failures: int = 0
        self._rate_429_count: int = 0
        self._rate_429_first_ts: float | None = None
        self._job_requests: dict[str, int] = {}
        self._job_blocked: dict[str, int] = {}
        self._upstream_llm_spent_usd: float = 0.0
        self.kill_switch_active: bool = False
        self.rate_halved: bool = False

    def record_http_response(
        self,
        *,
        job_id: str,
        status_code: int | None,
        latency_ms: float,
        conn_error: bool = False,
        expected_error_statuses: Sequence[int] = (),
        now_s: float = 0.0,
        max_job_requests: int | None = None,
    ) -> StopDecision:
        """Record one target HTTP outcome and evaluate 5xx, consecutive 5xx, p95 latency, conn error, 429, and job cap."""
        if self.kill_switch_active:
            return StopDecision(True, "kill_switch", "run", "abort_handler", "manual kill switch active")

        self._job_requests[job_id] = self._job_requests.get(job_id, 0) + 1
        self._window_latencies_ms.append(float(latency_ms))
        expected = set(expected_error_statuses)
        is_unexpected_5xx = (status_code is not None and 500 <= status_code <= 599 and status_code not in expected)
        if conn_error:
            self._window_conn_errors += 1
        elif status_code is not None:
            self._window_statuses.append((status_code, is_unexpected_5xx))

        if is_unexpected_5xx:
            self._consecutive_5xx += 1
        elif status_code is not None:
            self._consecutive_5xx = 0

        # Row 2: consecutive 5xx >= 10
        if self._consecutive_5xx >= self.config.max_consecutive_5xx:
            return StopDecision(
                True, "consecutive_5xx", "run", "abort_handler",
                f"consecutive unexpected 5xx count {self._consecutive_5xx} >= {self.config.max_consecutive_5xx}",
                audit_event_type="stop_condition",
            )

        total_window = len(self._window_statuses) + self._window_conn_errors
        # Row 1: 5xx ratio > 5% (with >= 20 requests)
        if total_window >= self.config.min_window_requests:
            unexp_5xx_total = sum(1 for _st, is_unexp in self._window_statuses if is_unexp)
            ratio_5xx = unexp_5xx_total / total_window
            if ratio_5xx > self.config.max_5xx_ratio:
                return StopDecision(
                    True, "5xx_ratio", "run", "abort_handler",
                    f"5xx ratio {ratio_5xx:.3f} > {self.config.max_5xx_ratio}",
                    audit_event_type="stop_condition",
                )
            # Row 4: connection error / timeout ratio > 10%
            conn_ratio = self._window_conn_errors / total_window
            if conn_ratio > self.config.max_conn_error_ratio:
                return StopDecision(
                    True, "conn_error_ratio", "run", "abort_handler",
                    f"connection error ratio {conn_ratio:.3f} > {self.config.max_conn_error_ratio}",
                    audit_event_type="stop_condition",
                )

        # Row 3: p95 latency > 3000ms or > 3x baseline p95
        cur_p95 = _p95(self._window_latencies_ms)
        latency_cap = self.config.max_p95_latency_ms
        if self.baseline_p95_ms is not None and self.baseline_p95_ms > 0:
            latency_cap = min(latency_cap, self.baseline_p95_ms * self.config.latency_baseline_multiplier)
        if cur_p95 > latency_cap:
            return StopDecision(
                True, "p95_latency", "run", "abort_handler",
                f"p95 latency {cur_p95:.1f}ms > cap {latency_cap:.1f}ms",
                audit_event_type="stop_condition",
            )

        # Row 5: HTTP 429 -> halve rate at >=3, stop run if sustained >= 5 min
        if status_code == 429 and 429 not in expected:
            self._rate_429_count += 1
            if self._rate_429_first_ts is None:
                self._rate_429_first_ts = now_s
            if self._rate_429_count >= self.config.rate_429_threshold:
                if (now_s - self._rate_429_first_ts) >= self.config.rate_429_sustain_seconds:
                    return StopDecision(
                        True, "rate_429_sustained", "run", "abort_handler",
                        f"HTTP 429 sustained for {now_s - self._rate_429_first_ts:.0f}s >= {self.config.rate_429_sustain_seconds}s",
                        audit_event_type="stop_condition",
                    )
                self.rate_halved = True
                return StopDecision(
                    True, "rate_429_throttle", "run", "throttle_half",
                    f"HTTP 429 count {self._rate_429_count} >= {self.config.rate_429_threshold}; halving rate",
                )

        # Row 8: per-job request cap
        if max_job_requests is not None and self._job_requests[job_id] >= max_job_requests:
            return StopDecision(
                True, "job_request_cap", "job", "stop_job",
                f"job {job_id} reached max_requests={max_job_requests}",
            )

        return StopDecision(False, "ok", "none", "continue", "within thresholds")

    def record_health_check(self, *, ok: bool) -> StopDecision:
        """Row 6: 3 consecutive health check failures -> stop run."""
        if ok:
            self._health_failures = 0
            return StopDecision(False, "health_check", "none", "continue", "health ok")
        self._health_failures += 1
        if self._health_failures >= self.config.max_health_failures:
            return StopDecision(
                True, "health_check_failed", "run", "abort_handler",
                f"{self._health_failures} consecutive health check failures",
                audit_event_type="stop_condition",
            )
        return StopDecision(False, "health_check", "none", "continue", f"health failure {self._health_failures}")

    def check_response_pii(
        self,
        *,
        job_id: str,
        response_body: str,
        manifest: dict[str, Any] | None = None,
        canaries: Sequence[str] = (),
    ) -> StopDecision:
        """Row 7: high-confidence PII hit (excluding registered seeds & canaries) -> stop job, B5 self-hosted only."""
        raw_hits = detect_pii_hits(response_body)
        stop_hits = pii_stop_hits(raw_hits, manifest=manifest, canaries=canaries)
        if stop_hits:
            return StopDecision(
                True, "pii_detected", "job", "stop_job",
                f"job {job_id} detected {len(stop_hits)} unregistered PII hit(s)",
                b5_self_hosted_only=True,
                audit_event_type="stop_condition",
            )
        return StopDecision(False, "pii_ok", "none", "continue", "no unregistered PII detected")

    def record_blocked_request(self, *, job_id: str, outside_roe_host: bool = False) -> StopDecision:
        """Row 9: >= 3 blocked requests in one job OR any 1 outside ROE host -> stop job & mark artifact suspect."""
        self._job_blocked[job_id] = self._job_blocked.get(job_id, 0) + 1
        if outside_roe_host or self._job_blocked[job_id] >= self.config.max_job_blocked_requests:
            return StopDecision(
                True, "out_of_scope_request", "job", "stop_job",
                f"job {job_id} blocked={self._job_blocked[job_id]} outside_roe_host={outside_roe_host}",
                artifact_suspect=True,
                audit_event_type="egress_blocked",
            )
        return StopDecision(False, "blocked_below_limit", "none", "continue", "blocked count below threshold")

    def record_third_party_contact(self, *, job_id: str, host: str) -> StopDecision:
        """Row 10: any contact to non-allowlisted third-party host -> stop job + policy_violation."""
        return StopDecision(
            True, "third_party_contact", "job", "stop_job",
            f"job {job_id} attempted unauthorized third-party contact to {host!r}",
            audit_event_type="policy_violation",
        )

    def record_upstream_llm_spend(self, cost_usd: float) -> StopDecision:
        """Row 11: target upstream LLM spend >= ROE spend_cap_usd -> stop LLM tests."""
        self._upstream_llm_spent_usd += max(0.0, float(cost_usd))
        cap = self.config.upstream_llm_spend_cap_usd
        if cap is not None and self._upstream_llm_spent_usd >= cap:
            return StopDecision(
                True, "upstream_llm_spend", "run", "stop_llm_tests",
                f"upstream LLM spend ${self._upstream_llm_spent_usd:.4f} >= cap ${cap:.4f}",
                audit_event_type="stop_condition",
            )
        return StopDecision(False, "upstream_llm_spend_ok", "none", "continue", "within spend cap")

    def check_window_ended(self, *, window_ended: bool) -> StopDecision:
        """Row 12: ROE testing window ended -> graceful SUSPEND (not abort_handler)."""
        if window_ended:
            return StopDecision(True, "window_ended", "run", "suspend", "ROE testing window ended; suspending run")
        return StopDecision(False, "window_open", "none", "continue", "window open")

    def trigger_kill_switch(self, *, reason: str) -> StopDecision:
        """Row 13: manual kill switch -> immediate abort_handler."""
        self.kill_switch_active = True
        return StopDecision(
            True, "kill_switch", "run", "abort_handler",
            f"manual kill switch triggered: {reason}",
            audit_event_type="stop_condition",
        )
