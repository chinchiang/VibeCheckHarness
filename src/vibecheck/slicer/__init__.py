# SPDX-License-Identifier: Apache-2.0
"""W2 equivalence-unit Slicer (docs/08 §11.3; #159)."""

from .slicer import (
    ALL_FACETS,
    MAX_FILE_BYTES,
    UNKNOWN_TOKENIZER_SAFETY_FACTOR,
    ModelContextSpec,
    SliceAnchor,
    build_slices,
    compute_slice_id,
    estimate_tokens,
    is_excluded_path,
    merge_file_ranges,
)

__all__ = [
    "ALL_FACETS",
    "MAX_FILE_BYTES",
    "ModelContextSpec",
    "SliceAnchor",
    "UNKNOWN_TOKENIZER_SAFETY_FACTOR",
    "build_slices",
    "compute_slice_id",
    "estimate_tokens",
    "is_excluded_path",
    "merge_file_ranges",
]
