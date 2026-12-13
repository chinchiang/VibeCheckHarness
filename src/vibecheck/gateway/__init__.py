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
from .http_transport import HttpModelTransport, JobLedgerChecker
from .relay import (
    RELAY_MODES,
    LlmRelayEndpoint,
    RelayPolicy,
    RelayTurnResponse,
    check_relay_output_safety,
    validate_relay_mode,
    validate_scripted_turns,
)

__all__ = [
    "ALLOWED_PARAMS",
    "MAX_RATE_LIMIT_RETRIES",
    "MAX_RETRY_AFTER_S",
    "MAX_SCHEMA_REPAIRS",
    "RELAY_MODES",
    "BudgetTracker",
    "CompletionRequest",
    "CompletionResult",
    "EngagementLlmCache",
    "HttpModelTransport",
    "JobLedgerChecker",
    "LlmRelayEndpoint",
    "ModelGateway",
    "ModelTransport",
    "RecordedTransport",
    "RelayPolicy",
    "RelayTurnResponse",
    "TransportResponse",
    "check_relay_output_safety",
    "compute_cache_key",
    "degrade_schema_for_llm",
    "validate_relay_mode",
    "validate_scripted_turns",
]
