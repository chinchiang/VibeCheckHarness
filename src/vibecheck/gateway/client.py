# SPDX-License-Identifier: Apache-2.0
"""ModelGateway implementation (docs/08 §2.3, §6.1, §6.2, §8.2 N-01..N-04, T-11; #152)."""

from __future__ import annotations

import hashlib
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator

from ..errors import (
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
from ..keys import jsonstrict
from ..keys.canonical import jcs
from ..policy import norm_host

DataClass = Literal["P", "C"]

ALLOWED_PARAMS: frozenset[str] = frozenset({"temperature", "max_tokens", "top_p", "seed", "reasoning_effort", "store"})
MAX_RATE_LIMIT_RETRIES = 3
MAX_SERVER_RETRIES = 3
MAX_SCHEMA_REPAIRS = 2
MAX_RETRY_AFTER_S = 60.0

_STRIP_SCHEMA_KEYS: frozenset[str] = frozenset({
    "$schema", "$id", "examples", "default", "format",
    "minLength", "maxLength", "pattern", "minimum", "maximum",
    "exclusiveMinimum", "exclusiveMaximum", "minItems", "maxItems", "uniqueItems",
})


@dataclass(frozen=True)
class CompletionRequest:
    engagement_id: str
    run_id: str
    node: str
    model_key: str
    data_class: DataClass
    redaction_map_ref: str | None
    prompt_template_sha256: str
    messages: tuple[dict[str, str], ...]
    output_schema: dict[str, Any]
    params: dict[str, Any] = field(default_factory=dict)
    estimated_cost_usd: float = 0.0


@dataclass(frozen=True)
class TransportResponse:
    content: str
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    status_code: int = 200
    retry_after_s: float | None = None
    refused: bool = False


@dataclass(frozen=True)
class CompletionResult:
    parsed: dict[str, Any]
    raw_content: str
    cache_key: str
    from_cache: bool
    repair_attempts: int
    input_tokens: int
    output_tokens: int
    cost_usd: float


class ModelTransport(Protocol):
    def send(
        self,
        *,
        model_spec: dict[str, Any],
        messages: list[dict[str, str]],
        output_schema: dict[str, Any],
        params: dict[str, Any],
        cache_key: str,
    ) -> TransportResponse: ...


class RecordedTransport:
    """Deterministic test transport: replays canned responses per cache_key and counts every request received."""

    def __init__(self, responses: dict[str, list[TransportResponse]] | None = None) -> None:
        self._queues: dict[str, deque[TransportResponse]] = {
            k: deque(v) for k, v in (responses or {}).items()
        }
        self._default_queue: deque[TransportResponse] = deque()
        self.requests_received: int = 0
        self.history: list[dict[str, Any]] = []

    def enqueue(self, response: TransportResponse, *, cache_key: str | None = None) -> None:
        if cache_key is None:
            self._default_queue.append(response)
        else:
            self._queues.setdefault(cache_key, deque()).append(response)

    def send(
        self,
        *,
        model_spec: dict[str, Any],
        messages: list[dict[str, str]],
        output_schema: dict[str, Any],
        params: dict[str, Any],
        cache_key: str,
    ) -> TransportResponse:
        self.requests_received += 1
        self.history.append({
            "litellm": model_spec.get("litellm"),
            "messages": list(messages),
            "output_schema": output_schema,
            "params": dict(params),
            "cache_key": cache_key,
        })
        q = self._queues.get(cache_key)
        if q:
            return q.popleft()
        if self._default_queue:
            return self._default_queue.popleft()
        raise ProviderUnavailable(f"RecordedTransport has no canned response for cache_key={cache_key}")


class BudgetTracker:
    """Run-level and per-family USD spend cap tracker (docs/08 §11.12)."""

    def __init__(self, *, max_cost_usd: float, family_caps_usd: dict[str, float] | None = None) -> None:
        self.max_cost_usd = float(max_cost_usd)
        self.family_caps_usd: dict[str, float] = {k: float(v) for k, v in (family_caps_usd or {}).items()}
        self.spent_usd: float = 0.0
        self.family_spent_usd: dict[str, float] = {}

    def check_budget(self, family: str, estimated_cost_usd: float) -> None:
        if self.spent_usd + estimated_cost_usd > self.max_cost_usd:
            raise BudgetExceeded(
                f"run budget exceeded: spent={self.spent_usd:.4f} + est={estimated_cost_usd:.4f} > cap={self.max_cost_usd:.4f}"
            )
        fam_cap = self.family_caps_usd.get(family)
        if fam_cap is not None and self.family_spent_usd.get(family, 0.0) + estimated_cost_usd > fam_cap:
            raise BudgetExceeded(
                f"family {family!r} budget exceeded: spent={self.family_spent_usd.get(family, 0.0):.4f} + est={estimated_cost_usd:.4f} > cap={fam_cap:.4f}"
            )

    def record_spend(self, family: str, cost_usd: float) -> None:
        self.spent_usd += float(cost_usd)
        self.family_spent_usd[family] = self.family_spent_usd.get(family, 0.0) + float(cost_usd)


class EngagementLlmCache:
    """Engagement-isolated LLM response cache (docs/03 §5.8, docs/08 §7.3)."""

    def __init__(self) -> None:
        self._store: dict[tuple[str, str], CompletionResult] = {}

    def get(self, engagement_id: str, cache_key: str) -> CompletionResult | None:
        return self._store.get((engagement_id, cache_key))

    def put(self, engagement_id: str, cache_key: str, result: CompletionResult) -> None:
        self._store[(engagement_id, cache_key)] = result


def degrade_schema_for_llm(schema: dict[str, Any]) -> dict[str, Any]:
    """Strip cross-vendor unsupported JSON Schema keywords while preserving structure."""
    def _clean(node: Any) -> Any:
        if isinstance(node, list):
            return [_clean(item) for item in node]
        if not isinstance(node, dict):
            return node
        out: dict[str, Any] = {}
        for key, val in node.items():
            if key in _STRIP_SCHEMA_KEYS:
                continue
            out[key] = _clean(val)
        return out

    cleaned = _clean(schema)
    assert isinstance(cleaned, dict)
    return cleaned


def compute_cache_key(request: CompletionRequest) -> str:
    """Deterministic cache key including engagement_id (docs/08 §6.3, §7.3)."""
    payload = {
        "engagement_id": request.engagement_id,
        "model_key": request.model_key,
        "data_class": request.data_class,
        "prompt_template_sha256": request.prompt_template_sha256,
        "messages": list(request.messages),
        "output_schema": request.output_schema,
        "params": request.params,
    }
    return "sha256:" + hashlib.sha256(jcs(payload)).hexdigest()


class ModelGateway:
    """Fail-closed LLM gateway enforcing N-01..N-04, budget caps, 429 Retry-After, and <=2 schema repairs."""

    def __init__(
        self,
        *,
        engagement: dict[str, Any],
        models: dict[str, Any],
        toolkit: dict[str, Any],
        transport: ModelTransport,
        budget: BudgetTracker,
        cache: EngagementLlmCache | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._engagement = engagement
        self._models = models
        self._toolkit = toolkit
        self._transport = transport
        self._budget = budget
        self._cache = cache if cache is not None else EngagementLlmCache()
        self._sleep = sleep

    def _is_self_hosted(self, model_spec: dict[str, Any]) -> bool:
        hosts = {norm_host(h) for h in (self._toolkit.get("z4_model_hosts") or []) if isinstance(h, str)}
        try:
            host = urlsplit(str(model_spec.get("api_base") or "")).hostname or ""
        except ValueError:
            return False
        return bool(host) and norm_host(host) in hosts

    def _preflight(self, request: CompletionRequest) -> dict[str, Any]:
        # 1. N-01: RedactionMissing (must run after W0 redaction)
        if not isinstance(request.redaction_map_ref, str) or not request.redaction_map_ref.strip():
            raise RedactionMissing("cannot call ModelGateway before W0 redaction (redaction_map_ref is missing)")

        # 2. N-02: ModelNotAllowed
        model_spec = self._models.get(request.model_key)
        allowed = set((self._engagement.get("allowed_models") or {}).get(request.data_class, []))
        if not isinstance(model_spec, dict) or request.model_key not in allowed:
            raise ModelNotAllowed(f"model {request.model_key!r} is not allowed for data_class {request.data_class}")

        # 3. N-03: DataClassDenied (model data_classes + ZDR/DPA for cloud C-class)
        if request.data_class not in (model_spec.get("data_classes") or []):
            raise DataClassDenied(f"model {request.model_key!r} cannot accept {request.data_class} data")
        if request.data_class == "C" and not self._is_self_hosted(model_spec):
            family = model_spec.get("family")
            prov = next(
                (p for p in (self._engagement.get("providers") or []) if isinstance(p, dict) and p.get("family") == family),
                None,
            )
            if not (
                isinstance(prov, dict)
                and prov.get("zdr") == "confirmed"
                and prov.get("dpa_signed") is True
                and request.model_key in (prov.get("zdr_models") or [])
            ):
                raise DataClassDenied(
                    f"cloud model {request.model_key!r} ({family}) cannot accept C data without confirmed ZDR and signed DPA"
                )

        # 4. N-04: EndpointDenied (unknown params, api_base override, store=True on store=False model, untrusted self-hosted api_base)
        unknown_params = set(request.params) - ALLOWED_PARAMS
        if unknown_params:
            raise EndpointDenied(f"disallowed parameter(s) outside allowlist: {sorted(unknown_params)}")
        if model_spec.get("store") is False and request.params.get("store") is True:
            raise EndpointDenied(f"model {request.model_key!r} requires store=false; store=true is denied")
        if model_spec.get("hosting") == "self" and not self._is_self_hosted(model_spec):
            raise EndpointDenied(f"self-hosted model {request.model_key!r} api_base is not in toolkit.z4_model_hosts")

        # 5. BudgetExceeded
        family = str(model_spec.get("family") or "")
        self._budget.check_budget(family, request.estimated_cost_usd)
        return model_spec

    def _send_with_retry(
        self,
        *,
        model_spec: dict[str, Any],
        messages: list[dict[str, str]],
        degraded_schema: dict[str, Any],
        params: dict[str, Any],
        cache_key: str,
    ) -> TransportResponse:
        rate_retries = 0
        server_retries = 0
        while True:
            resp = self._transport.send(
                model_spec=model_spec,
                messages=messages,
                output_schema=degraded_schema,
                params=params,
                cache_key=cache_key,
            )
            if resp.refused:
                raise ProviderRefused(f"provider refused request for {model_spec.get('litellm')!r}")
            if resp.status_code == 429:
                if rate_retries >= MAX_RATE_LIMIT_RETRIES:
                    raise ProviderRateLimited(f"HTTP 429 rate limit retries ({MAX_RATE_LIMIT_RETRIES}) exhausted")
                delay = min(float(resp.retry_after_s), MAX_RETRY_AFTER_S) if resp.retry_after_s is not None else float(2 ** (rate_retries + 1))
                self._sleep(max(0.0, delay))
                rate_retries += 1
                continue
            if resp.status_code >= 500:
                if server_retries >= MAX_SERVER_RETRIES:
                    raise ProviderUnavailable(f"HTTP {resp.status_code} retries ({MAX_SERVER_RETRIES}) exhausted")
                self._sleep(float(2 ** (server_retries + 1)))
                server_retries += 1
                continue
            return resp

    def complete(self, request: CompletionRequest) -> CompletionResult:
        """Execute pre-flight checks, check engagement-isolated cache, send with retries, and repair schema up to 2 times."""
        model_spec = self._preflight(request)
        cache_key = compute_cache_key(request)

        cached = self._cache.get(request.engagement_id, cache_key)
        if cached is not None:
            return CompletionResult(
                parsed=cached.parsed,
                raw_content=cached.raw_content,
                cache_key=cache_key,
                from_cache=True,
                repair_attempts=0,
                input_tokens=0,
                output_tokens=0,
                cost_usd=0.0,
            )

        degraded_schema = degrade_schema_for_llm(request.output_schema)
        validator = Draft202012Validator(request.output_schema)
        messages = [dict(m) for m in request.messages]
        effective_params = dict(request.params)
        if model_spec.get("store") is False:
            effective_params["store"] = False

        family = str(model_spec.get("family") or "")
        total_in = 0
        total_out = 0
        total_cost = 0.0

        for attempt in range(MAX_SCHEMA_REPAIRS + 1):
            resp = self._send_with_retry(
                model_spec=model_spec,
                messages=messages,
                degraded_schema=degraded_schema,
                params=effective_params,
                cache_key=cache_key,
            )
            total_in += resp.input_tokens
            total_out += resp.output_tokens
            total_cost += resp.cost_usd
            self._budget.record_spend(family, resp.cost_usd)

            parse_err: str | None = None
            parsed: Any = None
            try:
                parsed = jsonstrict.loads(resp.content)
            except ValueError as exc:
                parse_err = f"invalid JSON: {exc}"
            else:
                if not isinstance(parsed, dict):
                    parse_err = "response must be a JSON object"
                else:
                    errs = [e.message for e in validator.iter_errors(parsed)]
                    if errs:
                        parse_err = "; ".join(errs[:3])

            if parse_err is None:
                result = CompletionResult(
                    parsed=parsed,
                    raw_content=resp.content,
                    cache_key=cache_key,
                    from_cache=False,
                    repair_attempts=attempt,
                    input_tokens=total_in,
                    output_tokens=total_out,
                    cost_usd=total_cost,
                )
                self._cache.put(request.engagement_id, cache_key, result)
                return result

            if attempt >= MAX_SCHEMA_REPAIRS:
                raise SchemaRepairExhausted(
                    f"LLM output still invalid after {MAX_SCHEMA_REPAIRS} repair attempts: {parse_err}"
                )
            messages.append({"role": "assistant", "content": resp.content})
            messages.append({"role": "user", "content": f"Schema validation failed ({parse_err}). Return valid JSON only."})

        raise SchemaRepairExhausted("schema repair loop exhausted")
