# SPDX-License-Identifier: Apache-2.0
"""L3 Z3 StopConditionMonitor covering every row of docs/03 §7.3 (M4-X3; #176).

#212: the target metrics (5xx ratio, connection errors, p95 latency, 429) are those of one target over a sliding window
of `window_seconds` (docs/03 section 7.3: 60 seconds per target), not totals of the whole run: a long healthy start no
longer hides a target that starts failing, and one target's errors do not count against another.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from typing import Any

from ..pii import detect_pii_hits, pii_stop_hits
from ..runs.artifacts import PinnedSeedManifest, seed_manifest_doc

MIN_LATENCY_CAP_MS = 300.0       # docs/03 section 7.3: three times a baseline of a few milliseconds is only jitter
_KEPT = 200                      # samples of a target that go into the state of the next job


@dataclass(frozen=True)
class StopConditionConfig:
    """Default thresholds from docs/03 §7.3 (overridable by ROE stop_conditions)."""

    window_seconds: float = 60.0
    max_5xx_ratio: float = 0.05
    min_window_requests: int = 20
    max_consecutive_5xx: int = 10
    max_p95_latency_ms: float = 3000.0
    latency_baseline_multiplier: float = 3.0
    max_conn_error_ratio: float = 0.10
    rate_429_threshold: int = 3
    rate_429_window_seconds: float = 60.0
    rate_429_sustain_seconds: int = 300
    max_health_failures: int = 3
    max_job_blocked_requests: int = 3
    upstream_llm_spend_cap_usd: float | None = None

    @classmethod
    def of(cls, defaults: Mapping[str, Any], overrides: Mapping[str, Any]) -> StopConditionConfig:
        """The thresholds of a run: toolkit.yaml stop_condition_defaults, and what the ROE says in stop_conditions."""
        rules = {**defaults, **overrides}
        many = {**defaults["rate_limited_429"], **(overrides.get("rate_limited_429") or {})}
        return cls(window_seconds=rules["window_seconds"], max_5xx_ratio=rules["max_5xx_ratio"],
                   min_window_requests=rules["min_window_requests"], max_consecutive_5xx=rules["max_consecutive_5xx"],
                   max_p95_latency_ms=rules["max_p95_latency_ms"], latency_baseline_multiplier=rules["baseline_latency_multiplier"],
                   max_conn_error_ratio=rules["max_conn_error_ratio"], rate_429_threshold=many["count"],
                   rate_429_window_seconds=many["window_seconds"], rate_429_sustain_seconds=60 * many["sustain_minutes"],
                   max_health_failures=rules["health_fail_count"], max_job_blocked_requests=rules["out_of_scope_blocked_per_job"])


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
    target_id: str | None = None     # the target whose window triggered a run-scoped condition

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def p95(values: Sequence[float]) -> float:
    if not values:
        return 0.0
    s = sorted(float(v) for v in values)
    idx = min(len(s) - 1, max(0, int(round(0.95 * (len(s) - 1)))))
    return s[idx]


@dataclass
class _TargetWindow:
    """One target's samples inside the sliding window: (time, unexpected 5xx, connection error, latency ms, counted).
    `counted` is False for a sample with neither a status nor a connection error: the ratios cannot judge it."""

    samples: deque[tuple[float, bool, bool, float, bool]] = field(default_factory=deque)
    consecutive_5xx: int = 0
    rate_429_times: deque[float] = field(default_factory=deque)
    rate_429_since: float | None = None      # first 429 of the current unbroken streak
    rate_429_last: float | None = None

    def prune(self, now_s: float, window_seconds: float, window_429_seconds: float) -> None:
        while self.samples and self.samples[0][0] < now_s - window_seconds:
            self.samples.popleft()
        while self.rate_429_times and self.rate_429_times[0] < now_s - window_429_seconds:
            self.rate_429_times.popleft()


class StopConditionMonitor:
    """Stateful evaluator for every row in docs/03 §7.3 stop-conditions table (M4-X3)."""

    def __init__(
        self,
        config: StopConditionConfig | None = None,
        *,
        baseline_p95_ms: float | None = None,
        baselines_ms: Mapping[str, float] | None = None,
    ) -> None:
        """`baselines_ms`: the baseline p95 of each target; `baseline_p95_ms` is that of the others."""
        self.config = config or StopConditionConfig()
        self.baseline_p95_ms = baseline_p95_ms
        self.baselines_ms = dict(baselines_ms or {})
        self._targets: dict[str, _TargetWindow] = {}
        self._health_failures: int = 0
        self._job_requests: dict[str, int] = {}
        self._job_blocked: dict[str, int] = {}
        self._upstream_llm_spent_usd: float = 0.0
        self.health_checked_at: float | None = None      # on the caller's clock
        self.kill_switch_active: bool = False
        self.rate_halved: bool = False

    def state(self, now_s: float, epoch_s: float) -> dict[str, Any]:
        """What the next job of the run goes on from: the conditions are those of a target, not of a job. Whole numbers only,
        times in milliseconds since the epoch; `epoch_s` is the time at `now_s`."""
        def at(t: float | None) -> int | None:
            return None if t is None else round(1000 * (epoch_s - (now_s - t)))
        targets = {}
        for target_id, w in self._targets.items():
            w.prune(now_s, self.config.window_seconds, self.config.rate_429_window_seconds)
            targets[target_id] = {
                "samples": [[at(t), 1 if bad else 2 if conn else 0, round(ms)] for t, bad, conn, ms, counted in w.samples if counted][-_KEPT:],
                "consecutive_5xx": w.consecutive_5xx, "times_429": [at(t) for t in w.rate_429_times][-_KEPT:],
                "since_429": at(w.rate_429_since), "last_429": at(w.rate_429_last)}
        return {"targets": targets, "health_failures": self._health_failures, "health_checked_at": at(self.health_checked_at)}

    def load(self, state: Mapping[str, Any], now_s: float, epoch_s: float) -> None:
        """Go on from what the job before this one left (`state`). What has left the window since does not count."""
        def at(ms: int) -> float:
            return now_s - max(0.0, epoch_s - ms / 1000)

        def maybe(ms: int | None) -> float | None:
            return None if ms is None else at(ms)
        for target_id, w in state["targets"].items():
            window = self._targets[target_id] = _TargetWindow(
                deque((at(t), kind == 1, kind == 2, float(ms), True) for t, kind, ms in w["samples"]), w["consecutive_5xx"],
                deque(at(t) for t in w["times_429"]), maybe(w["since_429"]), maybe(w["last_429"]))
            window.prune(now_s, self.config.window_seconds, self.config.rate_429_window_seconds)
            self.rate_halved = self.rate_halved or len(window.rate_429_times) >= self.config.rate_429_threshold
        self._health_failures, self.health_checked_at = state["health_failures"], maybe(state["health_checked_at"])

    def record_http_response(
        self,
        *,
        job_id: str,
        target_id: str,
        status_code: int | None,
        latency_ms: float,
        now_s: float,
        conn_error: bool = False,
        expected_error_statuses: Sequence[int] = (),
        max_job_requests: int | None = None,
    ) -> StopDecision:
        """Record one HTTP outcome of `target_id` at `now_s` (seconds on the caller's monotonic clock) and evaluate that
        target's window: 5xx ratio, consecutive 5xx, p95 latency, connection errors, 429; then the job's request cap."""
        if self.kill_switch_active:
            return StopDecision(True, "kill_switch", "run", "abort_handler", "manual kill switch active")

        cfg = self.config
        self._job_requests[job_id] = self._job_requests.get(job_id, 0) + 1
        window = self._targets.setdefault(target_id, _TargetWindow())
        expected = set(expected_error_statuses)
        is_unexpected_5xx = (status_code is not None and 500 <= status_code <= 599 and status_code not in expected)
        counted = bool(conn_error) or status_code is not None
        window.samples.append((float(now_s), is_unexpected_5xx and not conn_error, bool(conn_error), float(latency_ms), counted))
        window.prune(float(now_s), cfg.window_seconds, cfg.rate_429_window_seconds)

        if is_unexpected_5xx:
            window.consecutive_5xx += 1
        elif status_code is not None:
            window.consecutive_5xx = 0

        def stop(condition: str, reason: str) -> StopDecision:
            return StopDecision(True, condition, "run", "abort_handler", f"target {target_id}: {reason}",
                                audit_event_type="stop_condition", target_id=target_id)

        # Row 2: consecutive 5xx >= 10
        if window.consecutive_5xx >= cfg.max_consecutive_5xx:
            return stop("consecutive_5xx", f"consecutive unexpected 5xx count {window.consecutive_5xx} >= {cfg.max_consecutive_5xx}")

        judged = [x for x in window.samples if x[4]]
        total_window = len(judged)
        # Row 1: 5xx ratio > 5% (with >= 20 requests in the window)
        if total_window >= cfg.min_window_requests:
            ratio_5xx = sum(1 for x in judged if x[1]) / total_window
            if ratio_5xx > cfg.max_5xx_ratio:
                return stop("5xx_ratio", f"5xx ratio {ratio_5xx:.3f} > {cfg.max_5xx_ratio} over {cfg.window_seconds:.0f}s")
            # Row 4: connection error / timeout ratio > 10%
            conn_ratio = sum(1 for x in judged if x[2]) / total_window
            if conn_ratio > cfg.max_conn_error_ratio:
                return stop("conn_error_ratio", f"connection error ratio {conn_ratio:.3f} > {cfg.max_conn_error_ratio} over {cfg.window_seconds:.0f}s")

            # Row 3: p95 latency > 3000ms or > 3x baseline p95 (300ms at least); one slow answer is no p95 (docs/03: at least 20 in the window)
            cur_p95, baseline = p95([x[3] for x in judged]), self.baselines_ms.get(target_id, self.baseline_p95_ms)
            latency_cap = cfg.max_p95_latency_ms
            if baseline is not None and baseline > 0:
                latency_cap = min(latency_cap, max(MIN_LATENCY_CAP_MS, baseline * cfg.latency_baseline_multiplier))
            if cur_p95 > latency_cap:
                return stop("p95_latency", f"p95 latency {cur_p95:.1f}ms > cap {latency_cap:.1f}ms")

        # Row 5: >= 3 HTTP 429 inside the window -> halve the rate; 429s that keep coming for 5 minutes -> stop the run.
        # A gap longer than one window ends the streak: two 429s hours apart are not "sustained".
        if status_code == 429 and 429 not in expected:
            if window.rate_429_last is None or (now_s - window.rate_429_last) > cfg.rate_429_window_seconds:
                window.rate_429_since = float(now_s)
            window.rate_429_last = float(now_s)
            window.rate_429_times.append(float(now_s))
            sustained = float(now_s) - (window.rate_429_since if window.rate_429_since is not None else float(now_s))
            if sustained >= cfg.rate_429_sustain_seconds:
                return stop("rate_429_sustained", f"HTTP 429 sustained for {sustained:.0f}s >= {cfg.rate_429_sustain_seconds}s")
            if len(window.rate_429_times) >= cfg.rate_429_threshold:
                self.rate_halved = True
                return StopDecision(
                    True, "rate_429_throttle", "run", "throttle_half",
                    f"target {target_id}: {len(window.rate_429_times)} HTTP 429 in {cfg.rate_429_window_seconds:.0f}s "
                    f">= {cfg.rate_429_threshold}; halving rate",
                    target_id=target_id,
                )

        # Row 8: per-job request cap
        if max_job_requests is not None and self._job_requests[job_id] >= max_job_requests:
            return StopDecision(
                True, "job_request_cap", "job", "stop_job",
                f"job {job_id} reached max_requests={max_job_requests}",
            )

        return StopDecision(False, "ok", "none", "continue", "within thresholds")

    def record_health_check(self, *, ok: bool, now_s: float | None = None) -> StopDecision:
        """Row 6: 3 consecutive health check failures -> stop run."""
        self.health_checked_at = now_s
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
        response_body: str | Sequence[str],
        manifest: PinnedSeedManifest | None = None,
        canaries: Sequence[str] = (),
    ) -> StopDecision:
        """Row 7: high-confidence PII hit (excluding registered seeds & canaries) -> stop job, B5 self-hosted only. Each text
        of `response_body` is looked at alone: numbers of two texts are not one phone number."""
        texts = [response_body] if isinstance(response_body, str) else response_body
        raw_hits = [hit for text in texts for hit in detect_pii_hits(text)]
        stop_hits = pii_stop_hits(raw_hits, manifest=seed_manifest_doc(manifest), canaries=canaries)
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
