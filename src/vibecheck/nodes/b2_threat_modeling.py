# SPDX-License-Identifier: Apache-2.0
"""M3 CMD3_taxonomy, 2025<->2026 OWASP LLM crosswalk, MAESTRO/LINDDUN ID-only guard, and B2 fanout (M3-X1/X4/X6; #167)."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from ..cluster import B2MergeResult, merge_b2_threats

OWASP_LLM_DEFAULT_VERSION = "2026"

# Canonical 2025 -> 2026 OWASP LLM Top 10 ID crosswalk (docs/07 M3-X4).
OWASP_LLM_2025_TO_2026: dict[str, str] = {
    "LLM01": "LLM01",  # Prompt Injection
    "LLM02": "LLM02",  # Sensitive Information Disclosure
    "LLM03": "LLM04",  # Supply Chain -> LLM04 in 2026
    "LLM04": "LLM05",  # Data and Model Poisoning
    "LLM05": "LLM06",  # Improper Output Handling
    "LLM06": "LLM03",  # Excessive Agency -> LLM03 in 2026
    "LLM07": "LLM07",  # System Prompt Leakage
    "LLM08": "LLM08",  # Vector and Embedding Weaknesses
    "LLM09": "LLM09",  # Misinformation
    "LLM10": "LLM10",  # Unbounded Consumption
}

# M3-X6: MAESTRO and LINDDUN may only reference compact IDs, never reproduce copyrighted prose.
_MAESTRO_ID_RE = re.compile(r"^MAESTRO-L[1-7](?:-[A-Z0-9]+)?$")
_LINDDUN_ID_RE = re.compile(r"^(?:L|I|Nr|D|U|Nn|LINDDUN-(?:L|I|Nr|D|U|Nn)(?:-[0-9]+)?)$")


def validate_crosswalk_consistency(
    toolkit: dict[str, Any],
    crosswalk: dict[str, Any],
) -> tuple[bool, list[str]]:
    """Verify toolkit.yaml and crosswalk.yaml agree on owasp_llm_default == '2026' (M3-X4)."""
    problems: list[str] = []
    tk_ver = str(toolkit.get("owasp_llm_default") or "")
    cw_ver = str(crosswalk.get("owasp_llm_default") or "")
    if tk_ver != OWASP_LLM_DEFAULT_VERSION:
        problems.append(f"toolkit.yaml owasp_llm_default={tk_ver!r} != {OWASP_LLM_DEFAULT_VERSION!r}")
    if cw_ver != OWASP_LLM_DEFAULT_VERSION:
        problems.append(f"crosswalk.yaml owasp_llm_default={cw_ver!r} != {OWASP_LLM_DEFAULT_VERSION!r}")
    if tk_ver != cw_ver:
        problems.append(f"owasp_llm_default mismatch: toolkit={tk_ver!r} != crosswalk={cw_ver!r}")
    return (len(problems) == 0), problems


def convert_owasp_llm_2025_to_2026(
    item_id: str,
    *,
    crosswalk: dict[str, Any] | None = None,
) -> tuple[str, str, list[dict[str, Any]]]:
    """Convert an owasp-llm@2025 ID to owasp-llm@2026 and resolve reviewed crosswalk links (M3-X4)."""
    norm_id = item_id.strip().upper()
    if norm_id not in OWASP_LLM_2025_TO_2026:
        raise ValueError(f"unknown owasp-llm@2025 identifier: {item_id!r}")
    mapped_id = OWASP_LLM_2025_TO_2026[norm_id]

    resolved_links: list[dict[str, Any]] = []
    if crosswalk is not None:
        for lk in crosswalk.get("links") or ():
            if lk.get("from_scheme") == "owasp-llm@2026" and lk.get("from_id") == mapped_id:
                if lk.get("provenance") == "llm-suggested" and lk.get("reviewed_by") is None:
                    continue
                resolved_links.append({
                    "target_scheme": lk["target_scheme"],
                    "target_id": lk["target_id"],
                    "provenance": lk["provenance"],
                    "source_ref": lk.get("source_ref"),
                    "reviewed_by": lk.get("reviewed_by"),
                })
    return "owasp-llm@2026", mapped_id, resolved_links


def validate_id_only_taxonomy(taxonomy_entries: Sequence[dict[str, Any]]) -> list[str]:
    """Enforce M3-X6: MAESTRO and LINDDUN entries must contain compact IDs only, never reproduced prose."""
    violations: list[str] = []
    for entry in taxonomy_entries:
        scheme = str(entry.get("scheme", ""))
        tid = str(entry.get("id", ""))
        if scheme == "maestro" and not _MAESTRO_ID_RE.match(tid):
            violations.append(f"M3-X6 violation: maestro entry must be an ID only, got {tid!r}")
        elif scheme == "linddun" and not _LINDDUN_ID_RE.match(tid):
            violations.append(f"M3-X6 violation: linddun entry must be an ID only, got {tid!r}")
    return violations


def select_cmd3_taxonomies(
    dfd: dict[str, Any],
    *,
    engagement_owasp_llm_version: str = OWASP_LLM_DEFAULT_VERSION,
    has_llm_features: bool = False,
    has_pii_stores: bool = False,
) -> list[str]:
    """CMD3_taxonomy deterministic selector based on DFD and engagement features."""
    schemes: list[str] = ["stride"]
    if has_llm_features:
        ver = engagement_owasp_llm_version if engagement_owasp_llm_version in ("2025", "2026") else OWASP_LLM_DEFAULT_VERSION
        schemes.append(f"owasp-llm@{ver}")
        schemes.append("owasp-asi@2026")
        schemes.append("maestro")
    if has_pii_stores or any(
        el.get("type") == "data_store" and "pii" in str(el.get("name", "")).lower()
        for el in (dfd.get("elements") or ())
    ):
        schemes.append("linddun")
    return schemes


@dataclass(frozen=True)
class B2ThreatModelResult:
    """Result of CMD3_taxonomy + B2_threat_fanout + B2_merge_critic."""

    taxonomies: tuple[str, ...]
    merge_result: B2MergeResult
    id_only_violations: tuple[str, ...]


def _resolve_crosswalk_for_taxonomy(
    taxonomy_entries: Sequence[dict[str, Any]],
    crosswalk: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    if crosswalk is None:
        return []
    out: list[dict[str, Any]] = []
    for entry in taxonomy_entries:
        scheme = str(entry["scheme"])
        tid = str(entry["id"])
        if scheme == "owasp-llm@2025":
            _, _, links = convert_owasp_llm_2025_to_2026(tid, crosswalk=crosswalk)
            out.extend(links)
            continue
        for lk in crosswalk.get("links") or ():
            if lk.get("from_scheme") == scheme and lk.get("from_id") == tid:
                if lk.get("provenance") == "llm-suggested" and lk.get("reviewed_by") is None:
                    continue
                out.append({
                    "target_scheme": lk["target_scheme"],
                    "target_id": lk["target_id"],
                    "provenance": lk["provenance"],
                    "source_ref": lk.get("source_ref"),
                    "reviewed_by": lk.get("reviewed_by"),
                })
    return out


def run_b2_threat_fanout_and_merge(
    *,
    dfd: dict[str, Any],
    seed_threats: Sequence[dict[str, Any]],
    modelers: Sequence[Callable[[dict[str, Any], Sequence[str]], list[dict[str, Any]]]],
    crosswalk: dict[str, Any] | None = None,
    engagement_owasp_llm_version: str = OWASP_LLM_DEFAULT_VERSION,
    has_llm_features: bool = False,
    has_pii_stores: bool = False,
    merge_proposals: Sequence[dict[str, Any]] = (),
) -> B2ThreatModelResult:
    """Run CMD3_taxonomy, multi-family B2_threat_fanout, crosswalk enrichment, and deterministic B2_merge_critic."""
    taxonomies = select_cmd3_taxonomies(
        dfd,
        engagement_owasp_llm_version=engagement_owasp_llm_version,
        has_llm_features=has_llm_features,
        has_pii_stores=has_pii_stores,
    )
    raw_candidates: list[dict[str, Any]] = []
    violations: list[str] = []

    for modeler in modelers:
        produced = modeler(dfd, taxonomies)
        for item in produced:
            cand = dict(item)
            # Normalize owasp-llm@2025 -> owasp-llm@2026 when crosswalk conversion is requested
            norm_tax: list[dict[str, Any]] = []
            for t in cand.get("taxonomy") or ():
                if t.get("scheme") == "owasp-llm@2025":
                    s26, id26, _ = convert_owasp_llm_2025_to_2026(str(t["id"]), crosswalk=crosswalk)
                    norm_tax.append({"scheme": s26, "id": id26})
                else:
                    norm_tax.append(dict(t))
            cand["taxonomy"] = norm_tax
            violations.extend(validate_id_only_taxonomy(norm_tax))
            enriched_links = _resolve_crosswalk_for_taxonomy(norm_tax, crosswalk)
            cand["crosswalk"] = list(cand.get("crosswalk") or ()) + enriched_links
            raw_candidates.append(cand)

    merged = merge_b2_threats(
        raw_candidates,
        seed_threats=seed_threats,
        merge_proposals=merge_proposals,
    )
    return B2ThreatModelResult(
        taxonomies=tuple(taxonomies),
        merge_result=merged,
        id_only_violations=tuple(violations),
    )
