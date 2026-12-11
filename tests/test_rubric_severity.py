# SPDX-License-Identifier: Apache-2.0
"""#127: full severity rubric (docs/08 section 11.17) ported to runtime and wired into W1."""

from __future__ import annotations

import json
import os

import pytest
from test_gate_writer import Run, fresh_engagement, semantic_errors
from test_mvp0a_toolresults import CASES, FIXTURES
from test_w0_in_run import HMAC_KEY, W0_AT, project_copy, scan_w0, store_w0_artifacts
from test_w1_in_run import W1_AT, next_cluster_number
from vchlib import derive, yamlstrict
from vchlib.bundle import Bundle, Doc
from vchlib.derive import Index
from vchlib.sarif import export_sarif
from vchlib.w1_toolresults import run_w1

from vibecheck.aggregator.rules import base_severity, rubric_inputs, rubric_severity
from vibecheck.runs.w0 import record_w0
from vibecheck.runs.w1 import record_w1


def _ref_index(*, inventory=None, merged_dfd=None, invariants=None):
    b = Bundle(FIXTURES)
    if inventory is not None:
        b.docs.append(Doc("inventory.json", "inventory", inventory, ""))
    if merged_dfd is not None:
        b.docs.append(Doc("dfd.json", "dfd", merged_dfd, ""))
    if invariants is not None:
        b.docs.append(Doc("invariants.yaml", "invariants", invariants, ""))
    return Index(b)


def _synthetic_scenario(*, origin="tool_only", bucket="ssrf", file="routes/api.ts", symbol="routes/api.ts::handler",
                        auth_required=True, cross_network=True, has_inbound=True, data_level="internal", pii=False):
    rid = "run-rubric-1"
    inventory = {
        "run_id": rid,
        "endpoints": [{"method": "GET", "path": "/api/items", "file": file, "auth_required": auth_required}],
        "db": {"tables": [{"name": "items"}]},
    }
    elements = [
        {"element_id": "P1", "type": "process", "evidence_refs": ["endpoint:GET /api/items"]},
        {"element_id": "DS1", "type": "data_store", "evidence_refs": ["inventory:/db/tables/0"]},
        {"element_id": "B1", "type": "boundary", "kind": "network"},
        {"element_id": "F_DB", "type": "data_flow", "from": "P1", "to": "DS1", "crosses": []},
    ]
    if has_inbound:
        elements.append({"element_id": "F_IN", "type": "data_flow", "from": "EXT", "to": "P1",
                         "crosses": ["B1"] if cross_network else []})
    merged_dfd = {"run_id": rid, "viewpoint": "merged", "elements": elements}
    invariants = {"data_classification": [{"level": data_level, "pii": pii, "fields": ["items.email"]}]} if data_level else {}
    loc = ({"endpoint": {"target_id": "tgt-1", "method": "GET", "path_template": "/api/items"}}
           if origin == "black_box" else {"file": file, "symbol": symbol})
    cluster = {"run_id": rid, "origin": origin, "cwe_bucket": bucket, "canonical_location": loc}
    return cluster, inventory, merged_dfd, invariants


@pytest.mark.parametrize("name,kwargs,expected_sev", [
    ("restricted_internet_anon", {"bucket": "ssrf", "data_level": "restricted", "auth_required": False}, "critical"),
    ("pii_bumps_internal_data", {"bucket": "ssrf", "data_level": "internal", "pii": True, "auth_required": True}, "high"),
    ("public_data_lowers_score", {"bucket": "ssrf", "data_level": "public", "auth_required": True}, "low"),
    ("internal_reachability_lowers_score", {"bucket": "ssrf", "cross_network": False, "auth_required": True}, "low"),
    ("unknown_reachability_does_not_lower", {"bucket": "ssrf", "has_inbound": False, "auth_required": True}, "medium"),
    ("black_box_endpoint_match", {"origin": "black_box", "bucket": "ssrf", "auth_required": False}, "high"),
    ("public_table_symbol_maps_without_dfd", {"bucket": "authz", "symbol": "public.items", "data_level": "confidential"}, "critical"),
])
def test_rubric_variations_match_reference_implementation(name, kwargs, expected_sev):
    cluster, inv, dfd, invariants = _synthetic_scenario(**kwargs)
    if name == "public_table_symbol_maps_without_dfd":
        dfd = None
    ix = _ref_index(inventory=inv, merged_dfd=dfd, invariants=invariants)
    assert rubric_inputs(cluster, inventory=inv, merged_dfd=dfd, invariants=invariants) == derive.rubric_inputs(ix, cluster)
    sev = rubric_severity(cluster, inventory=inv, merged_dfd=dfd, invariants=invariants)
    assert sev == derive.rubric_severity(ix, cluster) == expected_sev


def test_unresolved_inputs_never_lower_the_score():
    cluster = {"run_id": "run-empty", "origin": "tool_only", "cwe_bucket": "secrets",
               "canonical_location": {"file": "unknown.ts", "symbol": "unknown.ts::fn"}}
    inp = rubric_inputs(cluster, inventory=None, merged_dfd=None, invariants=None)
    assert inp == {"bucket": "secrets", "data": None, "pii": False, "reachability": "unknown", "auth": None}
    assert rubric_severity(cluster) == base_severity("secrets") == "high"


@pytest.mark.skipif(not hasattr(os, "fwalk"), reason="W0 snapshot reader requires POSIX descriptors")
def test_w1_with_inventory_uses_full_rubric_and_passes_validator_without_severity_error(tmp_path):
    """The full `findings` fixture has a secrets finding on an unauthenticated endpoint: full rubric raises it to critical."""
    project_dir, spec = project_copy(tmp_path, "findings")
    run = Run(fresh_engagement(tmp_path))
    run.claim()
    run.g0a()
    scanned = scan_w0(project_dir, run.record, build_provenance="prebuilt/provenance.json")
    inventory, redaction_map = record_w0(run.writer, run.record, scanned, at=W0_AT, countersigner=run.z3())
    store_w0_artifacts(run, inventory, redaction_map)
    run.g1()
    invariants = yamlstrict.load((run.root / "docs" / "examples" / "invariants.yaml").read_text(encoding="utf-8"))
    w1_report = run_w1(
        project_dir,
        inventory=scanned,
        package_snapshot=FIXTURES / spec["package_snapshot"] if spec.get("package_snapshot") else None,
        advisory_snapshot=FIXTURES / spec["advisory_snapshot"] if spec.get("advisory_snapshot") else None,
        build_provenance="prebuilt/provenance.json",
        hmac_key=HMAC_KEY,
    )
    results = export_sarif(w1_report).results
    clusters = record_w1(run.writer, run.record, results, at=W1_AT, countersigner=run.z3(),
                         next_cluster_number=next_cluster_number(run.root),
                         inventory=inventory, invariants=invariants, allow_test_keys=True)
    assert any(k["cwe_bucket"] == "secrets" and k["severity"] == "critical" for k in clusters)
    for cluster in clusters:
        (run.examples / f"cluster.{cluster['cluster_id'].lower()}.example.json").write_text(
            json.dumps(cluster, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    run.save()
    assert semantic_errors(run.root) == []
    assert CASES["findings"] is not None
