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

# Canonical CWE buckets aligned with docs/schemas/cluster.schema.json (never mix with facet names like data_access).
CANONICAL_CWE_BUCKETS: tuple[str, ...] = (
    "injection",
    "authz",
    "authn",
    "crypto",
    "secrets",
    "config",
    "deserialization",
    "ssrf",
    "path_traversal",
    "llm_specific",
    "other",
)

W05_PROMPT_TEMPLATE = "vibecheck/w05_invariants/v1: Draft verifiable security invariants from redacted inventory."
W2_PROMPT_TEMPLATE = "vibecheck/w2_reviewer/v1: Independently review redacted code slice for security vulnerabilities."
W3_PROMPT_TEMPLATE = "vibecheck/w3_verifier/v1: Cross-family verify candidate cluster from redacted code slice."
COMMANDER_PROMPT_TEMPLATE = "vibecheck/commander/v1: Plan additional slices/facets above deterministic coverage floor."

_BUCKET_LIST = ", ".join(CANONICAL_CWE_BUCKETS)
W05_SYSTEM_PROMPT = (
    "You are VibeCheckHarness W0.5 Invariants Drafter. Draft verifiable security invariants from the redacted "
    f"inventory JSON. Always use canonical cwe_bucket values from: [{_BUCKET_LIST}] (map missing RLS/IDOR to 'authz'). "
    "Return ONLY valid JSON conforming strictly to the required schema."
)
W2_SYSTEM_PROMPT = (
    "You are VibeCheckHarness W2 Blind Security Reviewer. Independently analyze the redacted code slice for concrete "
    "security vulnerabilities. Use exact file paths, exact function/table symbols, and accurate line ranges. "
    f"Always use canonical cwe_bucket values from: [{_BUCKET_LIST}] (map missing RLS, tenant isolation, and IDOR to 'authz'; "
    "SQL/command/XSS injection to 'injection'). Return ONLY valid JSON conforming strictly to the required schema."
)
W3_SYSTEM_PROMPT = (
    "You are VibeCheckHarness W3 Cross-Family Independent Verifier. Given a candidate cluster location, cwe_bucket, "
    "and the corresponding redacted code_context, independently verify whether the vulnerability exists in the code. "
    "Respond 'support' if the provided code confirms the vulnerability, 'refute' if the code shows effective controls "
    "or false positive, and 'uncertain' ONLY if the provided code_context is genuinely insufficient. "
    "Return ONLY valid JSON conforming strictly to the required schema."
)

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
                    "cwe_bucket": {"type": "string", "enum": list(CANONICAL_CWE_BUCKETS)},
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
                    "cwe_bucket": {"type": "string", "enum": list(CANONICAL_CWE_BUCKETS)},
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
