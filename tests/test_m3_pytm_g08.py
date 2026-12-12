# SPDX-License-Identifier: Apache-2.0
"""M3 offline pytm partial export and G-08 B2-vs-pytm recall comparison tests (M3-X2; #169)."""

from __future__ import annotations

import pytest

from vibecheck.reporter import compare_b2_and_pytm_recall, export_dfd_to_pytm


def test_pytm_partial_export_syntactically_valid_and_respects_g3_acceptance() -> None:
    dfd = {
        "dfd_id": "DFD-invoices-merged",
        "run_id": "run-20261212-001",
        "viewpoint": "merged",
        "elements": [
            {
                "element_id": "tb-internet",
                "type": "trust_boundary",
                "kind": "network",
                "name": "Internet",
                "from": None,
                "to": None,
                "crosses": [],
                "provenance": "deterministic",
                "evidence_refs": ["inventory:/endpoints"],
            },
            {
                "element_id": "ee-browser",
                "type": "external_entity",
                "kind": None,
                "name": "User Browser",
                "from": None,
                "to": None,
                "crosses": [],
                "provenance": "deterministic",
                "evidence_refs": ["inventory:/endpoints"],
            },
            {
                "element_id": "proc-api",
                "type": "process",
                "kind": None,
                "name": "GET /api/invoices",
                "from": None,
                "to": None,
                "crosses": [],
                "provenance": "deterministic",
                "evidence_refs": ["endpoint:GET /api/invoices"],
            },
            {
                "element_id": "ds-invoices",
                "type": "data_store",
                "kind": None,
                "name": "invoices",
                "from": None,
                "to": None,
                "crosses": [],
                "provenance": "deterministic",
                "evidence_refs": ["inventory:/db/tables/invoices"],
            },
            {
                "element_id": "flow-req",
                "type": "data_flow",
                "kind": None,
                "name": "Browser -> API",
                "from": "ee-browser",
                "to": "proc-api",
                "crosses": ["tb-internet"],
                "provenance": "deterministic",
                "evidence_refs": ["endpoint:GET /api/invoices"],
            },
            {
                "element_id": "proc-llm-unaccepted",
                "type": "process",
                "kind": None,
                "name": "LLM Proposed Helper",
                "from": None,
                "to": None,
                "crosses": [],
                "provenance": "llm_proposed",
                "evidence_refs": ["endpoint:GET /api/invoices"],
            },
        ],
        "b1_diff": [],
    }
    threats = [
        {
            "threat_id": "T-001",
            "taxonomy": [
                {"scheme": "stride", "id": "E"},
                {"scheme": "owasp-asi@2026", "id": "ASI02"},
                {"scheme": "maestro", "id": "MAESTRO-L3"},
                {"scheme": "linddun", "id": "L"},
            ],
        }
    ]

    exported = export_dfd_to_pytm(dfd, threats=threats)
    # Syntactically valid Python script
    compile(exported.python_source, "<pytm-export>", "exec")
    assert exported.partial_export is True
    assert exported.boundaries == ("tb-internet",)
    assert exported.actors == ("ee-browser",)
    assert exported.processes == ("proc-api",)
    assert exported.datastores == ("ds-invoices",)
    assert exported.dataflows == ("flow-req",)
    assert exported.omitted_unaccepted_llm_elements == ("proc-llm-unaccepted",)
    assert exported.omitted_schemes == ("linddun", "maestro", "owasp-asi@2026")

    # Once G3 accepts the llm_proposed element, it is exported
    exported_after_g3 = export_dfd_to_pytm(
        dfd,
        threats=threats,
        g3_accepted_element_ids={"proc-llm-unaccepted"},
    )
    assert "proc-llm-unaccepted" in exported_after_g3.processes
    assert exported_after_g3.omitted_unaccepted_llm_elements == ()


def test_g08_recall_comparison_report_with_raw_data_and_markdown() -> None:
    labeled = [
        {"label_id": "GT-1", "title": "IDOR", "cwe_ids": ["CWE-639"]},
        {"label_id": "GT-2", "title": "SQLi", "cwe_ids": ["CWE-89"]},
        {"label_id": "GT-3", "title": "Confused Deputy", "cwe_ids": ["CWE-862"]},
        {"label_id": "GT-4", "title": "SSRF", "cwe_ids": ["CWE-918"]},
    ]
    b2_threats = [
        {"threat_id": "T-001", "crosswalk": [{"target_scheme": "cwe", "target_id": "CWE-639"}]},
        {"threat_id": "T-002", "crosswalk": [{"target_scheme": "cwe", "target_id": "CWE-89"}]},
        {"threat_id": "T-003", "crosswalk": [{"target_scheme": "cwe", "target_id": "CWE-862"}]},
    ]
    pytm_findings = [
        {"rule_id": "PYTM-1", "cwe_ids": ["CWE-89"]},
        {"rule_id": "PYTM-2", "cwe_ids": ["CWE-918"]},
    ]

    rep = compare_b2_and_pytm_recall(
        app_id="invoices-app",
        labeled_threats=labeled,
        b2_threats=b2_threats,
        pytm_findings=pytm_findings,
    )
    assert rep.design_reference_only is True
    assert rep.labeled_count == 4
    assert rep.b2_recall == 0.75
    assert rep.pytm_recall == 0.5
    assert rep.both_matched_ids == ("GT-2",)
    assert rep.b2_only_ids == ("GT-1", "GT-3")
    assert rep.pytm_only_ids == ("GT-4",)
    assert rep.b2_missed_ids == ("GT-4",)
    assert rep.pytm_missed_ids == ("GT-1", "GT-3")
    assert len(rep.raw_data["labeled_threats"]) == 4

    md = rep.to_markdown()
    assert "G-08 Recall Comparison Report: invoices-app" in md
    assert "Design reference only" in md
    assert "0.7500" in md and "0.5000" in md

    with pytest.raises(ValueError, match="at least one human-labeled threat"):
        compare_b2_and_pytm_recall(app_id="empty", labeled_threats=[], b2_threats=[], pytm_findings=[])
