# SPDX-License-Identifier: Apache-2.0
"""L2 black-box tool adapters and registry (docs/04 §4.3, docs/08 §1.2, M4-X6/M4-X9; #175)."""

from .base import LEGAL_GATE_UNREGISTERED, AdapterRegistry, ParsedFinding, RenderedJob, ToolAdapter
from .blackbox import (
    NucleiSignedAdapter,
    PlaywrightApiAdapter,
    SchemathesisAdapter,
    ZapAfAdapter,
    default_b4_registry,
)
from .llm_tools import (
    PROMPTFOO_FORCED_ENV,
    EgressObservation,
    PromptfooAdapter,
    PromptfooEgressAuditReport,
    PyRITAdapter,
    assert_zero_cloud_egress,
)

__all__ = [
    "LEGAL_GATE_UNREGISTERED",
    "PROMPTFOO_FORCED_ENV",
    "AdapterRegistry",
    "EgressObservation",
    "NucleiSignedAdapter",
    "ParsedFinding",
    "PlaywrightApiAdapter",
    "PromptfooAdapter",
    "PromptfooEgressAuditReport",
    "PyRITAdapter",
    "RenderedJob",
    "SchemathesisAdapter",
    "ToolAdapter",
    "ZapAfAdapter",
    "assert_zero_cloud_egress",
    "default_b4_registry",
]
