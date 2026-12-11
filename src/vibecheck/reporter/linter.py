# SPDX-License-Identifier: Apache-2.0
"""Report narrative linter (docs/08 §11.17; #162).

Rejects forbidden absolute safety claims (06 §3 #28) and fabricated cluster/finding/verdict IDs.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any

FORBIDDEN_CLAIMS: tuple[str, ...] = (
    "沒有漏洞",
    "安全無虞",
    "已完全測試",
    "100% 覆蓋",
    "100%覆蓋",
    "完全安全",
    "保證安全",
    "no vulnerabilities",
    "fully secure",
    "100% coverage",
    "completely tested",
    "guaranteed safe",
)

_CLUSTER_ID_RE = re.compile(r"\b(K-\d{3,})\b")
_FINDING_ID_RE = re.compile(r"\b(F-\d{3,})\b")
_VERDICT_ID_RE = re.compile(r"\b(V-\d{3,}-\d+)\b")


@dataclass(frozen=True)
class LintResult:
    ok: bool
    violations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def lint_narrative(
    text: str,
    *,
    valid_cluster_ids: set[str] | None = None,
    valid_finding_ids: set[str] | None = None,
    valid_verdict_ids: set[str] | None = None,
) -> LintResult:
    """Validate LLM-generated report narrative against forbidden claims and authoritative IDs (§11.17)."""
    violations: list[str] = []
    lowered = text.lower()

    for phrase in FORBIDDEN_CLAIMS:
        if phrase.lower() in lowered:
            violations.append(f"forbidden safety claim detected: {phrase!r}")

    if valid_cluster_ids is not None:
        for cid in sorted(set(_CLUSTER_ID_RE.findall(text))):
            if cid not in valid_cluster_ids:
                violations.append(f"unknown cluster_id referenced in narrative: {cid!r}")

    if valid_finding_ids is not None:
        for fid in sorted(set(_FINDING_ID_RE.findall(text))):
            if fid not in valid_finding_ids:
                violations.append(f"unknown finding_id referenced in narrative: {fid!r}")

    if valid_verdict_ids is not None:
        for vid in sorted(set(_VERDICT_ID_RE.findall(text))):
            if vid not in valid_verdict_ids:
                violations.append(f"unknown verdict_id referenced in narrative: {vid!r}")

    return LintResult(ok=len(violations) == 0, violations=tuple(violations))
