# SPDX-License-Identifier: Apache-2.0
"""M2/M3 White-Box & Black-Box Nodes (W0.5, W2, W3, W4, B1_crawl, B1_model; #161, #162, #166)."""

from .b1_modeling import (
    HIGH_RISK_BOUNDARY_KINDS,
    TRUSTED_PROVENANCES,
    B1CrawlResult,
    B1ModelResult,
    ObservedEndpoint,
    build_dfd_models,
    compute_b1_diff,
    high_risk_boundary_crossings,
    run_b1_crawl,
)
from .b2_threat_modeling import (
    OWASP_LLM_2025_TO_2026,
    OWASP_LLM_DEFAULT_VERSION,
    B2ThreatModelResult,
    convert_owasp_llm_2025_to_2026,
    run_b2_threat_fanout_and_merge,
    select_cmd3_taxonomies,
    validate_crosswalk_consistency,
    validate_id_only_taxonomy,
)
from .b3_artifacts import (
    FORBIDDEN_TOOL_FLAGS,
    ArtifactValidationResult,
    derive_b3_testcase,
    validate_b3_artifact,
)
from .w4_local import (
    W4Status,
    W4TestResult,
    build_w4_property_spec,
    has_lockfile,
    run_w4_fake_model_guard_test,
    run_w4_local_rls_test,
)
from .whitebox_llm import (
    AgentBinding,
    BudgetGuard,
    WhiteboxLlmResult,
    run_m2_whitebox_pipeline,
    run_w05_invariants,
    run_w2_multi_family_review,
    run_w3_verify_and_adjudicate,
)

__all__ = [
    "FORBIDDEN_TOOL_FLAGS",
    "HIGH_RISK_BOUNDARY_KINDS",
    "OWASP_LLM_2025_TO_2026",
    "OWASP_LLM_DEFAULT_VERSION",
    "TRUSTED_PROVENANCES",
    "AgentBinding",
    "ArtifactValidationResult",
    "B1CrawlResult",
    "B1ModelResult",
    "B2ThreatModelResult",
    "BudgetGuard",
    "ObservedEndpoint",
    "W4Status",
    "W4TestResult",
    "WhiteboxLlmResult",
    "build_dfd_models",
    "build_w4_property_spec",
    "compute_b1_diff",
    "convert_owasp_llm_2025_to_2026",
    "derive_b3_testcase",
    "has_lockfile",
    "high_risk_boundary_crossings",
    "run_b1_crawl",
    "run_b2_threat_fanout_and_merge",
    "run_m2_whitebox_pipeline",
    "run_w05_invariants",
    "run_w2_multi_family_review",
    "run_w3_verify_and_adjudicate",
    "run_w4_fake_model_guard_test",
    "run_w4_local_rls_test",
    "select_cmd3_taxonomies",
    "validate_b3_artifact",
    "validate_crosswalk_consistency",
    "validate_id_only_taxonomy",
]
