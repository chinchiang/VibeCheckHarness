# SPDX-License-Identifier: Apache-2.0
"""Canonical agent prompt templates and strict JSON output schemas (docs/08 §1.1, M2-X11; #161)."""

from __future__ import annotations

from typing import Any

from ..keys.canonical import content_hash

FACET_GROUPS: tuple[tuple[str, ...], ...] = (
    ("authz", "authn_session", "business_logic", "data_access"),
    ("injection", "file_handling", "ssrf_outbound", "crypto", "secrets_config"),
    ("llm_integration", "frontend_client", "webhooks_integrations", "cicd_iac"),
)

MANDATORY_FACETS: tuple[str, ...] = (
    "authz",
    "authn_session",
    "injection",
    "data_access",
    "secrets_config",
)

W05_PROMPT_TEMPLATE = "vibecheck/w05_invariants/v1: Draft verifiable security invariants from redacted inventory."
W2_PROMPT_TEMPLATE = "vibecheck/w2_reviewer/v1: Independently review redacted code slice for security vulnerabilities."
W3_PROMPT_TEMPLATE = "vibecheck/w3_verifier/v1: Cross-family verify candidate cluster from redacted code slice."
COMMANDER_PROMPT_TEMPLATE = "vibecheck/commander/v1: Plan additional slices/facets above deterministic coverage floor."

PROMPT_TEMPLATE_HASHES: dict[str, str] = {
    "W0.5": content_hash({"template": W05_PROMPT_TEMPLATE}),
    "W2": content_hash({"template": W2_PROMPT_TEMPLATE}),
    "W3": content_hash({"template": W3_PROMPT_TEMPLATE}),
    "CMD": content_hash({"template": COMMANDER_PROMPT_TEMPLATE}),
}

W05_INVARIANTS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "invariants": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "invariant_id": {"type": "string"},
                    "title": {"type": "string"},
                    "cwe_bucket": {"type": "string"},
                    "description": {"type": "string"},
                },
                "required": ["invariant_id", "title", "cwe_bucket", "description"],
            },
        }
    },
    "required": ["invariants"],
}

W2_REVIEWER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "file": {"type": "string"},
                    "symbol": {"type": "string"},
                    "line_start": {"type": "integer"},
                    "line_end": {"type": "integer"},
                    "cwe_bucket": {"type": "string"},
                    "summary": {"type": "string"},
                },
                "required": ["file", "symbol", "line_start", "line_end", "cwe_bucket", "summary"],
            },
        }
    },
    "required": ["findings"],
}

W3_VERIFIER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "stance": {"type": "string", "enum": ["support", "refute", "uncertain"]},
        "confidence": {"type": "number"},
        "rationale": {"type": "string"},
    },
    "required": ["stance", "confidence", "rationale"],
}
