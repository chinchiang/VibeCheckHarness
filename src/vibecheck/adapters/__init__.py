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

__all__ = [
    "LEGAL_GATE_UNREGISTERED",
    "AdapterRegistry",
    "NucleiSignedAdapter",
    "ParsedFinding",
    "PlaywrightApiAdapter",
    "RenderedJob",
    "SchemathesisAdapter",
    "ToolAdapter",
    "ZapAfAdapter",
    "default_b4_registry",
]
