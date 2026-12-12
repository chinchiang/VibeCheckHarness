# SPDX-License-Identifier: Apache-2.0
"""Deterministic Clusterer and B2 threat merger (docs/08 §11.2, §11.17; #159, #167)."""

from .b2_merger import B2MergeResult, compute_b2_merger_key, merge_b2_threats
from .clusterer import FindingInput, cluster_findings_and_tools, compute_cluster_fingerprint

__all__ = [
    "B2MergeResult",
    "FindingInput",
    "cluster_findings_and_tools",
    "compute_b2_merger_key",
    "compute_cluster_fingerprint",
    "merge_b2_threats",
]
