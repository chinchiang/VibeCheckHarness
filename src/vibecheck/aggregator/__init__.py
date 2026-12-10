# SPDX-License-Identifier: Apache-2.0
"""Adjudication decision table and rubric rules (docs/05 section 4.2, docs/08 section 11.17)."""

from .adjudicate import (CONFIRMED, EVIDENCE_ORDER, PASS_CLASSES, RULE_VERSION, Inputs, Outcome, adjudicate, fail_class,
                         independent_sources, r0_applies, strongest, trace_statuses)
from .rules import RUBRIC_BASE, RUBRIC_LEVELS, base_severity, cluster_fingerprint, rubric_inputs, rubric_severity

__all__ = [
    "CONFIRMED", "EVIDENCE_ORDER", "PASS_CLASSES", "RULE_VERSION",
    "RUBRIC_BASE", "RUBRIC_LEVELS",
    "Inputs", "Outcome", "adjudicate", "base_severity", "cluster_fingerprint",
    "fail_class", "independent_sources", "r0_applies", "rubric_inputs", "rubric_severity",
    "strongest", "trace_statuses",
]
