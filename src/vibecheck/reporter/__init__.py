# SPDX-License-Identifier: Apache-2.0
"""M2 Deterministic White-Box Reporter, Narrative Linter, and Export (docs/08 §4.2, §11.16, §11.17; #162)."""

from .b6_report import (
    FEEDBACK_LABELS,
    FEEDBACK_ROLES,
    FIX_BRIEF_MAX_CHARS,
    PublishAction,
    PublishOpResult,
    TraceabilityRow,
    build_b6_report_json,
    build_fix_brief,
    create_signed_feedback,
    publish_report,
    render_b6_sarif,
    scan_fix_brief_for_leaks,
    validate_traceability_integrity,
)
from .exporter import (
    ReportOpResult,
    build_whitebox_report_skeleton,
    export_report_for_run,
    export_whitebox_report,
    render_whitebox_markdown,
    show_report_for_run,
)
from .g07_pilot import (
    G07_REQUIRED_APPS,
    G07_REQUIRED_TOOLS,
    G07CellMetric,
    G07PilotReport,
    build_g07_pilot_report,
)
from .github_publisher import GitHubIssueClient, GitHubPublishError, PublishExecutionReport, execute_publish_actions
from .html_report import find_external_resource_refs, render_static_html_report
from .linter import FORBIDDEN_CLAIMS, LintResult, lint_narrative
from .pytm_export import (
    PYTM_UNSUPPORTED_SCHEMES,
    G08ComparisonReport,
    PytmExportResult,
    compare_b2_and_pytm_recall,
    export_dfd_to_pytm,
)

__all__ = [
    "FEEDBACK_LABELS",
    "FEEDBACK_ROLES",
    "FIX_BRIEF_MAX_CHARS",
    "FORBIDDEN_CLAIMS",
    "G07_REQUIRED_APPS",
    "G07_REQUIRED_TOOLS",
    "PYTM_UNSUPPORTED_SCHEMES",
    "G07CellMetric",
    "G07PilotReport",
    "G08ComparisonReport",
    "GitHubIssueClient",
    "GitHubPublishError",
    "LintResult",
    "PublishAction",
    "PublishExecutionReport",
    "PublishOpResult",
    "PytmExportResult",
    "ReportOpResult",
    "TraceabilityRow",
    "build_b6_report_json",
    "build_fix_brief",
    "build_g07_pilot_report",
    "build_whitebox_report_skeleton",
    "compare_b2_and_pytm_recall",
    "create_signed_feedback",
    "execute_publish_actions",
    "export_dfd_to_pytm",
    "export_report_for_run",
    "export_whitebox_report",
    "find_external_resource_refs",
    "lint_narrative",
    "publish_report",
    "render_b6_sarif",
    "render_static_html_report",
    "render_whitebox_markdown",
    "scan_fix_brief_for_leaks",
    "show_report_for_run",
    "validate_traceability_integrity",
]
