# SPDX-License-Identifier: Apache-2.0
"""#129: W5 exports white-box SARIF 2.1.0 and report-manifest, computes baseline_state, and completes the run."""

from __future__ import annotations

import json
import os

import pytest
from test_gate_writer import Run, fresh_engagement, semantic_errors
from test_mvp0a_toolresults import FIXTURES
from test_w0_in_run import HMAC_KEY, W0_AT, project_copy, scan_w0, store_w0_artifacts
from test_w1_in_run import W1_AT, next_cluster_number
from test_w3_tool_only import W3_AT
from vchlib import yamlstrict
from vchlib.sarif import export_sarif, validate_sarif
from vchlib.w1_toolresults import run_w1

from vibecheck.keys.canonical import content_hash
from vibecheck.runs.artifacts import Produced, check_resume
from vibecheck.runs.w0 import record_w0
from vibecheck.runs.w1 import record_w1
from vibecheck.runs.w3 import adjudicate_w3_tool_only
from vibecheck.runs.w5 import apply_baseline, publish_w5_report, render_whitebox_sarif

pytestmark = pytest.mark.skipif(not hasattr(os, "fwalk"), reason="W0 snapshot reader requires POSIX descriptors")

W5_AT = "2026-10-21T14:00:00+08:00"      # after W3 (13:00), inside engagement validity


def w5_run(tmp_path):
    project_dir, spec = project_copy(tmp_path, "findings")
    run = Run(fresh_engagement(tmp_path))
    run.claim()
    g0a_rec = run.g0a()
    scanned = scan_w0(project_dir, run.record, build_provenance="prebuilt/provenance.json")
    inventory, redaction_map = record_w0(run.writer, run.record, scanned, at=W0_AT, countersigner=run.z3())
    store_w0_artifacts(run, inventory, redaction_map)
    g1_rec = run.g1()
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
    for cluster in clusters:
        (run.examples / f"cluster.{cluster['cluster_id'].lower()}.example.json").write_text(
            json.dumps(cluster, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    verdicts = adjudicate_w3_tool_only(run.root, run.writer, run.record, clusters, at=W3_AT, countersigner=run.z3())
    for verdict in verdicts:
        (run.examples / f"verdict.{verdict['verdict_id'].lower()}.example.json").write_text(
            json.dumps(verdict, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    audit_rel = run.log.relative_to(run.root).as_posix()
    sarif_doc, manifest = publish_w5_report(
        run.root, run.writer, run.record,
        report_id="RPT-2026-10-21-001", at=W5_AT, countersigner=run.z3(),
        clusters=clusters, verdicts=verdicts, gate_records=[g0a_rec, g1_rec],
        audit_log_ref=audit_rel, inventory=inventory, invariants=invariants, allow_test_keys=True,
    )
    (run.examples / "report-manifest.example.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    events = run.save()
    return run, events, clusters, verdicts, sarif_doc, manifest


def test_w5_sarif_and_report_manifest_pass_validator_and_lifecycle(tmp_path):
    run, events, clusters, verdicts, sarif_doc, manifest = w5_run(tmp_path)

    # 1. SARIF 2.1.0 schema and normative kind/level check
    sarif_results = sarif_doc["runs"][0]["results"]
    assert len(sarif_results) == len(clusters) == 2
    assert all(r["kind"] == "review" and r["level"] == "none" for r in sarif_results)
    validate_sarif(sarif_doc)

    # 2. Report manifest, run state, and #102 artifact lifecycle
    assert run.record["status"] == "COMPLETED"
    assert run.record["report_manifest_ref"] == content_hash(manifest)
    assert manifest["report_only_clusters"] == [k["cluster_id"] for k in clusters]
    assert manifest["verdict_counts"]["UNCORROBORATED"] == 2
    states = check_resume(run.root, run.record)
    assert isinstance(states["invariants"], Produced)

    # 3. Audit trail ends with report_published -> run_status_changed -> run_end anchor
    assert [e["event_type"] for e in events[-3:]] == ["report_published", "run_status_changed", "audit_anchor"]
    assert events[-1]["payload"]["reason"] == "run_end"

    # 4. Validator passes with zero semantic errors
    assert semantic_errors(run.root) == []


def test_rerun_on_same_commit_marks_every_cluster_unchanged_with_same_fingerprints(tmp_path):
    _, _, clusters_1, verdicts_1, sarif_1, _ = w5_run(tmp_path / "run1")
    run_2, _, clusters_2, verdicts_2, _, _ = w5_run(tmp_path / "run2")

    absent = apply_baseline(clusters_2, clusters_1)
    assert absent == []
    assert [k["fingerprint"] for k in clusters_2] == [k["fingerprint"] for k in clusters_1]
    assert all(k["baseline_state"] == "unchanged" for k in clusters_2)

    sarif_2 = render_whitebox_sarif(run_2.record, clusters_2, verdicts_2)
    validate_sarif(sarif_2)
    res_1 = sarif_1["runs"][0]["results"]
    res_2 = sarif_2["runs"][0]["results"]
    assert [r["partialFingerprints"] for r in res_2] == [r["partialFingerprints"] for r in res_1]
    assert all(r["baselineState"] == "unchanged" for r in res_2)
