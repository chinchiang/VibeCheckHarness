# SPDX-License-Identifier: Apache-2.0
"""W1 ToolResult normalization and corroboration classification (docs/08 §11.2; #159)."""

from .normalize import (
    DEFAULT_CWE_BUCKET_MAP,
    PackageRef,
    SarifLevel,
    SymbolSpan,
    ToolKind,
    ToolLocation,
    ToolResult,
    classify_tool_corroboration,
    normalize_repo_path,
    normalize_sarif_results,
    resolve_innermost_symbol,
)

__all__ = [
    "DEFAULT_CWE_BUCKET_MAP",
    "PackageRef",
    "SarifLevel",
    "SymbolSpan",
    "ToolKind",
    "ToolLocation",
    "ToolResult",
    "classify_tool_corroboration",
    "normalize_repo_path",
    "normalize_sarif_results",
    "resolve_innermost_symbol",
]
