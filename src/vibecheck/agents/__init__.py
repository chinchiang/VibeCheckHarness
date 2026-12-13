# SPDX-License-Identifier: Apache-2.0
"""M2 Agent prompts, strict output schemas, and Commander planning (docs/08 §1.1, M2-X12; #161)."""

from .commander import CommanderPlan, DispatchTask, build_commander_plan, compute_commander_value_add
from .prompts import (
    CANONICAL_CWE_BUCKETS,
    COMMANDER_PROMPT_TEMPLATE,
    FACET_GROUPS,
    MANDATORY_FACETS,
    PROMPT_TEMPLATE_HASHES,
    W05_INVARIANTS_SCHEMA,
    W05_PROMPT_TEMPLATE,
    W05_SYSTEM_PROMPT,
    W2_PROMPT_TEMPLATE,
    W2_REVIEWER_SCHEMA,
    W2_SYSTEM_PROMPT,
    W3_PROMPT_TEMPLATE,
    W3_SYSTEM_PROMPT,
    W3_VERIFIER_SCHEMA,
)

__all__ = [
    "CANONICAL_CWE_BUCKETS",
    "COMMANDER_PROMPT_TEMPLATE",
    "CommanderPlan",
    "DispatchTask",
    "FACET_GROUPS",
    "MANDATORY_FACETS",
    "PROMPT_TEMPLATE_HASHES",
    "W05_INVARIANTS_SCHEMA",
    "W05_PROMPT_TEMPLATE",
    "W05_SYSTEM_PROMPT",
    "W2_PROMPT_TEMPLATE",
    "W2_REVIEWER_SCHEMA",
    "W2_SYSTEM_PROMPT",
    "W3_PROMPT_TEMPLATE",
    "W3_SYSTEM_PROMPT",
    "W3_VERIFIER_SCHEMA",
    "build_commander_plan",
    "compute_commander_value_add",
]
