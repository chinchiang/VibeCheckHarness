# SPDX-License-Identifier: Apache-2.0
"""M3 crosswalk, CMD3_taxonomy, B2 multi-family fanout, and deterministic merger tests (M3-X1/X4/X6, §11.17; #167)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from vibecheck.cluster import compute_b2_merger_key, merge_b2_threats
from vibecheck.keys import yamlstrict
from vibecheck.models import validate_record
from vibecheck.nodes import (
    convert_owasp_llm_2025_to_2026,
    run_b2_threat_fanout_and_merge,
    select_cmd3_taxonomies,
    validate_crosswalk_consistency,
    validate_id_only_taxonomy,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_examples() -> tuple[dict[str, Any], dict[str, Any]]:
    tk = yamlstrict.load((REPO_ROOT / "docs/examples/toolkit.yaml").read_text(encoding="utf-8"))
    cw = yamlstrict.load((REPO_ROOT / "docs/examples/crosswalk.yaml").read_text(encoding="utf-8"))
    assert isinstance(tk, dict) and isinstance(cw, dict)
    return tk, cw


def test_crosswalk_consistency_with_repo_examples() -> None:
    tk, cw = _load_examples()
    ok, problems = validate_crosswalk_consistency(tk, cw)
    assert ok is True
    assert problems == []

    bad_tk = dict(tk, owasp_llm_default="2025")
    bad_cw = dict(cw, owasp_llm_default="2025")
    ok2, probs2 = validate_crosswalk_consistency(bad_tk, bad_cw)
    assert ok2 is False
    assert any("toolkit.yaml" in p for p in probs2)


def test_owasp_llm_2025_to_2026_conversion_and_unreviewed_link_filtering() -> None:
    _, cw = _load_examples()
    # Add an unreviewed llm-suggested link for LLM03 to confirm it is excluded from derivation
    cw_with_unreviewed = dict(cw)
    cw_with_unreviewed["links"] = list(cw["links"]) + [
        {
            "from_scheme": "owasp-llm@2026",
            "from_id": "LLM03",
            "target_scheme": "cwe",
            "target_id": "CWE-999",
            "provenance": "llm-suggested",
            "source_ref": None,
            "reviewed_by": None,
        }
    ]
    scheme, mapped_id, links = convert_owasp_llm_2025_to_2026("LLM06", crosswalk=cw_with_unreviewed)
    assert scheme == "owasp-llm@2026"
    assert mapped_id == "LLM03"
    target_ids = {lk["target_id"] for lk in links}
    assert "CWE-862" in target_ids
    assert "INV-LLM-003" in target_ids
    assert "CWE-999" not in target_ids

    with pytest.raises(ValueError, match="unknown owasp-llm@2025"):
        convert_owasp_llm_2025_to_2026("LLM99")


def test_maestro_and_linddun_id_only_guard() -> None:
    valid = [
        {"scheme": "maestro", "id": "MAESTRO-L3"},
        {"scheme": "maestro", "id": "MAESTRO-L7-AGENT"},
        {"scheme": "linddun", "id": "L"},
        {"scheme": "linddun", "id": "LINDDUN-I-1"},
        {"scheme": "stride", "id": "E"},
    ]
    assert validate_id_only_taxonomy(valid) == []

    prose_violations = validate_id_only_taxonomy([
        {"scheme": "maestro", "id": "MAESTRO Layer 3: copied prose description"},
        {"scheme": "linddun", "id": "Linkability allows correlating user records"},
    ])
    assert len(prose_violations) == 2


def test_b2_merger_key_determinism_and_seed_preservation() -> None:
    k1 = compute_b2_merger_key(
        dfd_element_id="proc-w0-get-api-invoices",
        taxonomy="stride",
        category="E",
        source_cluster_id=None,
    )
    k2 = compute_b2_merger_key(
        dfd_element_id="proc-w0-get-api-invoices",
        taxonomy="stride",
        category="E",
        source_cluster_id=None,
    )
    k_diff_ver = compute_b2_merger_key(
        dfd_element_id="proc-w0-get-api-invoices",
        taxonomy="owasp-llm@2026",
        category="LLM01",
        source_cluster_id=None,
    )
    assert k1 == k2
    assert k1.startswith("sha256:")
    assert k1 != k_diff_ver

    # Two families report the same non-seed threat -> merged into 1 threat with both families in modeled_by
    base_non_seed = {
        "title": "IDOR on invoices",
        "description": "Missing tenant check on invoice lookup",
        "taxonomy": [{"scheme": "stride", "id": "E"}],
        "dfd_elements": [{"element_id": "proc-w0-get-api-invoices", "type": "process"}],
        "evidence": [{"kind": "endpoint", "ref": "GET /api/invoices", "match": "MATCHED"}],
        "source_cluster_id": None,
        "source_finding_ids": [],
        "attack_tree_ref": None,
        "risk": {"likelihood": "high", "impact": "high"},
        "crosswalk": [
            {
                "target_scheme": "cwe",
                "target_id": "CWE-999",
                "provenance": "llm-suggested",
                "source_ref": None,
                "reviewed_by": None,
            }
        ],
    }
    cand_a = dict(base_non_seed, modeled_by=[{"agent_id": "tm-a", "family": "anthropic", "viewpoint": "merged"}])
    cand_b = dict(base_non_seed, modeled_by=[{"agent_id": "tm-b", "family": "openai", "viewpoint": "external"}])

    # Two seed threats targeting the same DFD element must NEVER be merged together (§11.17 step 4)
    seed_cand_1 = dict(
        base_non_seed,
        title="Seed K-001",
        source_cluster_id="K-001",
        modeled_by=[{"agent_id": "tm-a", "family": "anthropic", "viewpoint": "merged"}],
    )
    seed_cand_2 = dict(
        base_non_seed,
        title="Seed K-002",
        source_cluster_id="K-002",
        modeled_by=[{"agent_id": "tm-b", "family": "openai", "viewpoint": "merged"}],
    )
    seeds = [
        {
            "seed_id": "ST-001",
            "source_cluster_id": "K-001",
            "verdict_id": "V-001",
            "cluster_status": "CONFIRMED_EXECUTABLE",
            "cwe_bucket": "authz",
            "threat_id": None,
            "disputed_after_g2": False,
            "reason": "Confirmed IDOR",
        },
        {
            "seed_id": "ST-002",
            "source_cluster_id": "K-002",
            "verdict_id": "V-002",
            "cluster_status": "LIKELY",
            "cwe_bucket": "authz",
            "threat_id": None,
            "disputed_after_g2": False,
            "reason": "Likely tenant bypass",
        },
        {
            "seed_id": "ST-003",
            "source_cluster_id": "K-003",
            "verdict_id": "V-003",
            "cluster_status": "UNCORROBORATED",
            "cwe_bucket": "injection",
            "threat_id": None,
            "disputed_after_g2": False,
            "reason": "High severity uncorroborated seed not emitted by modelers",
        },
    ]

    merged = merge_b2_threats([cand_a, cand_b, seed_cand_1, seed_cand_2], seed_threats=seeds)
    # 1 merged non-seed + 3 distinct seed threats = 4 threats
    assert len(merged.threats) == 4
    non_seed = next(t for t in merged.threats if t["source_cluster_id"] is None)
    assert {m["family"] for m in non_seed["modeled_by"]} == {"anthropic", "openai"}
    assert non_seed["crosswalk"] == []  # unreviewed llm-suggested link stripped
    # Every seed has a unique non-null threat_id
    seed_tids = [s["threat_id"] for s in merged.updated_seeds]
    assert all(tid is not None for tid in seed_tids)
    assert len(set(seed_tids)) == 3


def test_b2_fanout_and_merge_end_to_end() -> None:
    _, cw = _load_examples()
    dfd = {
        "dfd_id": "DFD-support-merged",
        "run_id": "run-20261212-001",
        "viewpoint": "merged",
        "elements": [
            {
                "element_id": "ds-customer-pii",
                "type": "data_store",
                "kind": None,
                "name": "Customer PII Store",
                "from": None,
                "to": None,
                "crosses": [],
                "provenance": "deterministic",
                "evidence_refs": ["inventory:/db/tables/customer_pii"],
            }
        ],
        "b1_diff": [],
    }
    tax = select_cmd3_taxonomies(dfd, engagement_owasp_llm_version="2025", has_llm_features=True)
    assert "stride" in tax
    assert "owasp-llm@2025" in tax
    assert "owasp-asi@2026" in tax
    assert "maestro" in tax
    assert "linddun" in tax

    def _modeler_a(_dfd: dict[str, Any], _tax: Any) -> list[dict[str, Any]]:
        return [
            {
                "title": "Prompt injection leading to excessive agency",
                "description": "Untrusted input triggers refund tool without confirmation",
                "taxonomy": [
                    {"scheme": "owasp-llm@2025", "id": "LLM06"},
                    {"scheme": "maestro", "id": "MAESTRO-L3"},
                ],
                "dfd_elements": [{"element_id": "ds-customer-pii", "type": "data_store"}],
                "evidence": [{"kind": "inventory", "ref": "/db/tables/customer_pii", "match": "MATCHED"}],
                "source_cluster_id": None,
                "source_finding_ids": [],
                "modeled_by": [{"agent_id": "tm-anthropic", "family": "anthropic", "viewpoint": "merged"}],
                "attack_tree_ref": None,
                "risk": {"likelihood": "high", "impact": "high"},
                "crosswalk": [],
            }
        ]

    def _modeler_b(_dfd: dict[str, Any], _tax: Any) -> list[dict[str, Any]]:
        return [
            {
                "title": "Excessive agency on refund tool",
                "description": "Same threat identified by second family using 2026 taxonomy",
                "taxonomy": [
                    {"scheme": "owasp-llm@2026", "id": "LLM03"},
                    {"scheme": "linddun", "id": "L"},
                ],
                "dfd_elements": [{"element_id": "ds-customer-pii", "type": "data_store"}],
                "evidence": [{"kind": "inventory", "ref": "/db/tables/customer_pii", "match": "MATCHED"}],
                "source_cluster_id": None,
                "source_finding_ids": [],
                "modeled_by": [{"agent_id": "tm-openai", "family": "openai", "viewpoint": "external"}],
                "attack_tree_ref": None,
                "risk": {"likelihood": "high", "impact": "high"},
                "crosswalk": [],
            }
        ]

    res = run_b2_threat_fanout_and_merge(
        dfd=dfd,
        seed_threats=[],
        modelers=[_modeler_a, _modeler_b],
        crosswalk=cw,
        engagement_owasp_llm_version="2025",
        has_llm_features=True,
    )
    assert res.id_only_violations == ()
    # Because modeler A's owasp-llm@2025 LLM06 converts to owasp-llm@2026 LLM03, both merge into 1 threat!
    assert len(res.merge_result.threats) == 1
    threat = res.merge_result.threats[0]
    validate_record("threat", threat)
    assert {m["family"] for m in threat["modeled_by"]} == {"anthropic", "openai"}
    assert any(lk["target_id"] == "CWE-862" for lk in threat["crosswalk"])
