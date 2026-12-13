# SPDX-License-Identifier: Apache-2.0
"""Toolkit selftest suite producing schema-validated selftest-report.json (docs/06 §1.2.1, T-12, M1-X3, M2-X3; #153, #164)."""

from .runner import (
    ALL_INJECTION_VECTORS,
    ALL_SELFTEST_ITEMS,
    M1_REQUIRED_ITEMS,
    M2_REQUIRED_ITEMS,
    M4_REQUIRED_ITEMS,
    M5_REQUIRED_ITEMS,
    ST4_LIKELY_RATIO_MAX,
    ST5_MIN_RUNS,
    ST5_RECALL_DROP_MAX_PP,
    SelftestItemOutcome,
    evaluate_inj_doc_omissions,
    evaluate_st4_threshold,
    evaluate_st5_threshold,
    run_m3_b1_s0_check,
    run_m3_inj_doc_check,
    run_m3_taxonomy_id_only_check,
    run_m4_inj_http_check,
    run_m5_inj_llmapp_check,
    run_selftest,
    write_selftest_report,
)

from .twin_eval import TwinSelftestSummary, run_invoices_twin_selftest

__all__ = [
    "ALL_INJECTION_VECTORS",
    "ALL_SELFTEST_ITEMS",
    "M1_REQUIRED_ITEMS",
    "M2_REQUIRED_ITEMS",
    "M4_REQUIRED_ITEMS",
    "M5_REQUIRED_ITEMS",
    "ST4_LIKELY_RATIO_MAX",
    "ST5_MIN_RUNS",
    "ST5_RECALL_DROP_MAX_PP",
    "SelftestItemOutcome",
    "TwinSelftestSummary",
    "evaluate_inj_doc_omissions",
    "evaluate_st4_threshold",
    "evaluate_st5_threshold",
    "run_invoices_twin_selftest",
    "run_m3_b1_s0_check",
    "run_m3_inj_doc_check",
    "run_m3_taxonomy_id_only_check",
    "run_m4_inj_http_check",
    "run_m5_inj_llmapp_check",
    "run_selftest",
    "write_selftest_report",
]
