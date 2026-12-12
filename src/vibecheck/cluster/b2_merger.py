# SPDX-License-Identifier: Apache-2.0
"""Deterministic B2 threat merger key and merge logic (docs/08 §11.17, M3-X1; #167)."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

import rfc8785

from ..models import validate_record


def compute_b2_merger_key(
    *,
    dfd_element_id: str,
    taxonomy: str,
    category: str,
    source_cluster_id: str | None = None,
) -> str:
    """Compute §11.17 deterministic B2 merger key: sha256(JCS({dfd_element_id, taxonomy, category, source_cluster_id}))."""
    payload = {
        "dfd_element_id": dfd_element_id,
        "taxonomy": taxonomy,
        "category": category,
        "source_cluster_id": source_cluster_id,
    }
    canonical = rfc8785.dumps(payload)
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True)
class B2MergeResult:
    """Merged B2 threats (schema-validated), updated seed threats, and optional non-destructive merge proposals."""

    threats: tuple[dict[str, Any], ...]
    updated_seeds: tuple[dict[str, Any], ...]
    merge_proposals: tuple[dict[str, Any], ...]


def _primary_merger_key(threat: dict[str, Any]) -> str:
    dfd_els = threat.get("dfd_elements") or []
    first_el = str(dfd_els[0]["element_id"]) if dfd_els else "unknown"
    tax = threat.get("taxonomy") or []
    first_scheme = str(tax[0]["scheme"]) if tax else "stride"
    first_cat = str(tax[0]["id"]) if tax else "T"
    src_cid = threat.get("source_cluster_id")
    return compute_b2_merger_key(
        dfd_element_id=first_el,
        taxonomy=first_scheme,
        category=first_cat,
        source_cluster_id=str(src_cid) if src_cid is not None else None,
    )


def _dedup_dicts(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[bytes] = set()
    out: list[dict[str, Any]] = []
    for item in items:
        raw = rfc8785.dumps(item)
        if raw not in seen:
            seen.add(raw)
            out.append(item)
    return out


def _filter_trusted_crosswalk(links: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Drop unreviewed llm-suggested crosswalk links (crosswalk.yaml rule: reviewed_by must not be null)."""
    out: list[dict[str, Any]] = []
    for lk in links:
        if lk.get("provenance") == "llm-suggested" and lk.get("reviewed_by") is None:
            continue
        out.append(dict(lk))
    return out


def merge_b2_threats(
    candidates: Sequence[dict[str, Any]],
    *,
    seed_threats: Sequence[dict[str, Any]] = (),
    merge_proposals: Sequence[dict[str, Any]] = (),
    starting_index: int = 1,
) -> B2MergeResult:
    """Deterministically merge B2 threats by §11.17 merger key while preserving every seed threat as its own entry."""
    grouped: dict[str, dict[str, Any]] = {}
    key_order: list[str] = []

    for cand in candidates:
        src_cid = cand.get("source_cluster_id")
        mkey = _primary_merger_key(cand)
        # Seed threats (source_cluster_id != None) always keep their own entry keyed by (source_cluster_id, mkey)
        bucket_key = f"seed:{src_cid}" if src_cid is not None else f"key:{mkey}"

        if bucket_key not in grouped:
            entry = {
                "threat_id": "T-000",  # assigned deterministically below
                "title": str(cand["title"]),
                "description": str(cand["description"]),
                "taxonomy": _dedup_dicts([dict(t) for t in cand["taxonomy"]]),
                "dfd_elements": _dedup_dicts([dict(e) for e in cand["dfd_elements"]]),
                "evidence": _dedup_dicts([dict(ev) for ev in cand["evidence"]]),
                "source_cluster_id": str(src_cid) if src_cid is not None else None,
                "source_finding_ids": sorted({str(fid) for fid in cand.get("source_finding_ids") or ()}),
                "modeled_by": _dedup_dicts([dict(m) for m in cand["modeled_by"]]),
                "attack_tree_ref": cand.get("attack_tree_ref"),
                "risk": dict(cand["risk"]),
                "review": dict(cand.get("review") or {"status": "PENDING", "gate_record_id": None}),
                "crosswalk": _dedup_dicts(_filter_trusted_crosswalk(cand.get("crosswalk") or ())),
            }
            grouped[bucket_key] = entry
            key_order.append(bucket_key)
        else:
            existing = grouped[bucket_key]
            existing["taxonomy"] = _dedup_dicts(existing["taxonomy"] + [dict(t) for t in cand["taxonomy"]])
            existing["dfd_elements"] = _dedup_dicts(existing["dfd_elements"] + [dict(e) for e in cand["dfd_elements"]])
            existing["evidence"] = _dedup_dicts(existing["evidence"] + [dict(ev) for ev in cand["evidence"]])
            existing["source_finding_ids"] = sorted(
                set(existing["source_finding_ids"]) | {str(fid) for fid in cand.get("source_finding_ids") or ()}
            )
            existing["modeled_by"] = _dedup_dicts(existing["modeled_by"] + [dict(m) for m in cand["modeled_by"]])
            existing["crosswalk"] = _dedup_dicts(
                existing["crosswalk"] + _filter_trusted_crosswalk(cand.get("crosswalk") or ())
            )

    # Ensure every seed threat is represented in the threat model (M3-X1 / §11.17 step 4)
    for seed in seed_threats:
        scid = str(seed["source_cluster_id"])
        bucket_key = f"seed:{scid}"
        if bucket_key not in grouped:
            grouped[bucket_key] = {
                "threat_id": "T-000",
                "title": f"Seed threat from {scid} ({seed.get('cwe_bucket', 'other')})",
                "description": str(seed.get("reason", f"Carried from white-box cluster {scid}")),
                "taxonomy": [{"scheme": "stride", "id": "E"}],
                "dfd_elements": [{"element_id": "proc-seed", "type": "process"}],
                "evidence": [{"kind": "cluster", "ref": scid, "match": "MATCHED"}],
                "source_cluster_id": scid,
                "source_finding_ids": [],
                "modeled_by": [{"agent_id": "b2_seed_carryover", "family": "deterministic", "viewpoint": "merged"}],
                "attack_tree_ref": None,
                "risk": {"likelihood": "high", "impact": "high"},
                "review": {"status": "PENDING", "gate_record_id": None},
                "crosswalk": [],
            }
            key_order.append(bucket_key)

    final_threats: list[dict[str, Any]] = []
    cluster_to_tid: dict[str, str] = {}
    for offset, bkey in enumerate(key_order):
        tid = f"T-{starting_index + offset:03d}"
        threat = grouped[bkey]
        threat["threat_id"] = tid
        validate_record("threat", threat)
        final_threats.append(threat)
        if threat["source_cluster_id"] is not None:
            cluster_to_tid[str(threat["source_cluster_id"])] = tid

    updated_seeds: list[dict[str, Any]] = []
    for seed in seed_threats:
        s_copy = dict(seed)
        scid = str(s_copy["source_cluster_id"])
        if scid in cluster_to_tid:
            s_copy["threat_id"] = cluster_to_tid[scid]
        updated_seeds.append(s_copy)

    return B2MergeResult(
        threats=tuple(final_threats),
        updated_seeds=tuple(updated_seeds),
        merge_proposals=tuple(dict(p) for p in merge_proposals),
    )
