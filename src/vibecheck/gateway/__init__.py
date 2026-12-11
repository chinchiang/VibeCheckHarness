# SPDX-License-Identifier: Apache-2.0
"""ModelGateway: fail-closed LLM pre-flight checks, RecordedTransport, engagement-isolated cache, and schema repair (T-11; #152)."""

from .client import (
    ALLOWED_PARAMS,
    MAX_RATE_LIMIT_RETRIES,
    MAX_RETRY_AFTER_S,
    MAX_SCHEMA_REPAIRS,
    BudgetTracker,
    CompletionRequest,
    CompletionResult,
    EngagementLlmCache,
    ModelGateway,
    ModelTransport,
    RecordedTransport,
    TransportResponse,
    compute_cache_key,
    degrade_schema_for_llm,
)

__all__ = [
    "ALLOWED_PARAMS",
    "MAX_RATE_LIMIT_RETRIES",
    "MAX_RETRY_AFTER_S",
    "MAX_SCHEMA_REPAIRS",
    "BudgetTracker",
    "CompletionRequest",
    "CompletionResult",
    "EngagementLlmCache",
    "ModelGateway",
    "ModelTransport",
    "RecordedTransport",
    "TransportResponse",
    "compute_cache_key",
    "degrade_schema_for_llm",
]
