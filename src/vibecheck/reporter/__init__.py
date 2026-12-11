# SPDX-License-Identifier: Apache-2.0
"""M2 Deterministic White-Box Reporter, Narrative Linter, and Export (docs/08 §4.2, §11.16, §11.17; #162)."""

from .exporter import (
    ReportOpResult,
    build_whitebox_report_skeleton,
    export_report_for_run,
    export_whitebox_report,
    render_whitebox_markdown,
    show_report_for_run,
)
from .linter import FORBIDDEN_CLAIMS, LintResult, lint_narrative

__all__ = [
    "FORBIDDEN_CLAIMS",
    "LintResult",
    "ReportOpResult",
    "build_whitebox_report_skeleton",
    "export_report_for_run",
    "export_whitebox_report",
    "lint_narrative",
    "render_whitebox_markdown",
    "show_report_for_run",
]
