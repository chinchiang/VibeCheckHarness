# SPDX-License-Identifier: Apache-2.0
"""Deterministic Clusterer for white-box LLM findings and tool-only results (docs/05 §4.1, docs/08 §11.2; #159)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..aggregator.rules import base_severity, cluster_fingerprint
from ..toolresult.normalize import ToolResult

_CLUSTERABLE_TOOL_KINDS = frozenset({"sast", "rule_rls", "rule_public_env"})

_DEFAULT_CWE_BY_BUCKET: dict[str, str] = {
    "injection": "CWE-89",
    "authz": "CWE-639",
    "authn": "CWE-287",
    "crypto": "CWE-327",
    "secrets": "CWE-798",
    "config": "CWE-16",
    "deserialization": "CWE-502",
    "ssrf": "CWE-918",
    "path_traversal": "CWE-22",
    "llm_specific": "CWE-1427",
    "other": "CWE-20",
}


@dataclass(frozen=True)
class FindingInput:
    finding_id: str
    family: str
    lineage: str
    file: str
    symbol: str
    line_start: int
    line_end: int
    cwe_bucket: str
    cwe: str | None = None
    finding_sha256: str | None = None


def compute_cluster_fingerprint(
    *,
    file: str,
    symbol: str,
    cwe_bucket: str,
    origin: str = "white_box",
) -> str:
    """Stable deterministic fingerprint across reruns on the same commit (docs/08 §11.16, MVP0-X3; #171).

    Delegates to `aggregator.rules.cluster_fingerprint` (`sha256(JCS({cwe_bucket, file, symbol}))`),
    excluding `origin` and line numbers so all modules compute identical fingerprints.
    """
    _ = origin  # retained for signature compatibility; spec fingerprint excludes origin
    return cluster_fingerprint({
        "origin": "white_box",
        "cwe_bucket": cwe_bucket,
        "canonical_location": {"file": file, "symbol": symbol},
    })


def _ranges_overlap(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return a_start <= b_end and b_start <= a_end


def cluster_findings_and_tools(
    *,
    run_id: str,
    findings: list[FindingInput],
    tool_results: list[ToolResult],
) -> list[dict[str, Any]]:
    """Deterministically group LLM findings and clusterable ToolResults into clusters (§11.2, 05 §4.1).

    Invariants enforced:
    - `sca`, `secret`, and `package_existence` never enter clusters.
    - Initiating `ToolResult` of a `tool_only` cluster goes into `tool_report_refs`, NEVER `sarif_refs`.
    - Only *other* tools hitting the same `(file, symbol, cwe_bucket)` enter `sarif_refs` of a `tool_only` cluster.
    - Deterministic ordering & stable `fingerprint` across reruns.
    """
    # 1. Group white-box findings by (file, symbol, cwe_bucket)
    wb_groups: dict[tuple[str, str, str], list[FindingInput]] = {}
    for f in sorted(findings, key=lambda x: (x.file, x.symbol, x.cwe_bucket, x.finding_id)):
        wb_groups.setdefault((f.file, f.symbol, f.cwe_bucket), []).append(f)

    # 2. Index clusterable tool results by (file, symbol, cwe_bucket)
    tool_groups: dict[tuple[str, str, str], list[ToolResult]] = {}
    for tr in sorted(tool_results, key=lambda x: (x.adapter, x.rule_id or "", x.tool_result_id)):
        if tr.kind not in _CLUSTERABLE_TOOL_KINDS or tr.location is None:
            continue
        key = (tr.location.file, tr.location.symbol or "<module>", tr.cwe_bucket or "other")
        tool_groups.setdefault(key, []).append(tr)

    clusters: list[dict[str, Any]] = []
    all_keys = sorted(set(wb_groups.keys()) | set(tool_groups.keys()))
    seq = 1

    for key in all_keys:
        file_path, symbol, bucket = key
        wb_members = wb_groups.get(key, [])
        t_matches = tool_groups.get(key, [])
        cid = f"K-{seq:03d}"
        seq += 1

        if wb_members:
            # Also attach any tool result in the same (file, symbol, bucket) whose line range overlaps
            sarif_refs: list[str] = []
            for tr in t_matches:
                if tr.sarif_ref and tr.location is not None:
                    if any(
                        _ranges_overlap(m.line_start, m.line_end, tr.location.line_start, tr.location.line_end)
                        or m.symbol == tr.location.symbol
                        for m in wb_members
                    ):
                        if tr.sarif_ref not in sarif_refs:
                            sarif_refs.append(tr.sarif_ref)
            families = sorted({m.family for m in wb_members})
            lineages = sorted({m.lineage for m in wb_members})
            cwes = sorted({m.cwe for m in wb_members if m.cwe}) or [_DEFAULT_CWE_BY_BUCKET.get(bucket, "CWE-20")]
            clusters.append({
                "cluster_id": cid,
                "run_id": run_id,
                "origin": "white_box",
                "threat_id": None,
                "canonical_location": {
                    "file": file_path,
                    "symbol": symbol,
                    "source": None,
                    "sink": {"file": file_path, "line": wb_members[0].line_start},
                },
                "cwe_bucket": bucket,
                "cwes": cwes,
                "member_finding_ids": [m.finding_id for m in wb_members],
                "families": families,
                "lineages": lineages,
                "independent_families": families,
                "tool_report_refs": [],
                "sarif_refs": sarif_refs,
                "linked_cluster_ids": [],
                "fingerprint": compute_cluster_fingerprint(
                    file=file_path, symbol=symbol, cwe_bucket=bucket,
                ),
                "baseline_state": None,
                "reopened": False,
                "severity": base_severity(bucket),
                "carried_from": None,
                "member_finding_sha256": [m.finding_sha256 for m in wb_members],
            })
        else:
            # tool_only cluster (BL-13 / E-CLUSTER-ORIGIN):
            # The first tool result is the report (tool_report_refs), NEVER corroboration (sarif_refs).
            # Only *other* adapters at the same location go into sarif_refs.
            primary = t_matches[0]
            report_refs = [primary.sarif_ref] if primary.sarif_ref else []
            corroborating_refs: list[str] = []
            for tr in t_matches[1:]:
                if tr.adapter != primary.adapter and tr.sarif_ref and tr.sarif_ref not in report_refs:
                    if tr.sarif_ref not in corroborating_refs:
                        corroborating_refs.append(tr.sarif_ref)
            tool_cwes = sorted({c for tr in t_matches for c in tr.cwe if c}) or [_DEFAULT_CWE_BY_BUCKET.get(bucket, "CWE-20")]
            clusters.append({
                "cluster_id": cid,
                "run_id": run_id,
                "origin": "tool_only",
                "threat_id": None,
                "canonical_location": {
                    "file": file_path,
                    "symbol": symbol,
                    "source": None,
                    "sink": {"file": file_path, "line": primary.location.line_start if primary.location else 1},
                },
                "cwe_bucket": bucket,
                "cwes": tool_cwes,
                "member_finding_ids": [],
                "families": [],
                "lineages": [],
                "independent_families": [],
                "tool_report_refs": report_refs,
                "sarif_refs": corroborating_refs,
                "linked_cluster_ids": [],
                "fingerprint": compute_cluster_fingerprint(
                    file=file_path, symbol=symbol, cwe_bucket=bucket,
                ),
                "baseline_state": None,
                "reopened": False,
                "severity": base_severity(bucket),
                "carried_from": None,
                "member_finding_sha256": [],
            })

    return clusters
