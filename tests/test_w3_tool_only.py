# SPDX-License-Identifier: Apache-2.0
"""#128: W3 adjudicates tool_only clusters, logs anchored verdict_changed events, and passes the validator."""

from __future__ import annotations

import json
import os

import pytest
from test_g0a_trust import edit_engagement
from test_gate_writer import Run, fresh_engagement, semantic_errors
from test_mvp0a_toolresults import FIXTURES
from test_w0_in_run import HMAC_KEY, W0_AT, project_copy, scan_w0, store_w0_artifacts
from test_w1_in_run import W1_AT, next_cluster_number
from vchlib import yamlstrict
from vchlib.sarif import export_sarif
from vchlib.w1_toolresults import run_w1

from vibecheck.keys.canonical import content_hash
from vibecheck.runs.w0 import record_w0
from vibecheck.runs.w1 import record_w1
from vibecheck.runs.w3 import adjudicate_w3_tool_only

pytestmark = pytest.mark.skipif(not hasattr(os, "fwalk"), reason="W0 snapshot reader requires POSIX descriptors")

W3_AT = "2026-10-21T13:00:00+08:00"      # after W1 (12:00), inside engagement validity


def w3_run(tmp_path, *, uncalibrated=False):
    project_dir, spec = project_copy(tmp_path, "findings")
    root = fresh_engagement(tmp_path)
    if uncalibrated:
        cal_path = root / "docs" / "examples" / "calibration.yaml"
        cal = yamlstrict.load(cal_path.read_text(encoding="utf-8"))
        for entry in (cal["result"]["thresholds"]["theta_confirm"]["by_bucket"] or {}).values():
            entry["generalised"] = False
        cal_path.write_text(json.dumps(cal, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        edit_engagement(root, lambda d: d["config_pins"].update(calibration=content_hash(cal)))
    run = Run(root)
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
    for cluster in clusters:
        (run.examples / f"cluster.{cluster['cluster_id'].lower()}.example.json").write_text(
            json.dumps(cluster, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    verdicts = adjudicate_w3_tool_only(run.root, run.writer, run.record, clusters, at=W3_AT, countersigner=run.z3())
    for verdict in verdicts:
        (run.examples / f"verdict.{verdict['verdict_id'].lower()}.example.json").write_text(
            json.dumps(verdict, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    events = run.save()
    return run, events, clusters, verdicts


def test_w3_adjudicates_tool_only_clusters_and_passes_validator(tmp_path):
    run, events, clusters, verdicts = w3_run(tmp_path)
    assert len(verdicts) == len(clusters) == 2
    assert all(v["status"] == "UNCORROBORATED" for v in verdicts)
    assert all(v["independent_sources"] == 0 and v["tool_signal"] == [] and v["tool_corroboration"] == [] for v in verdicts)
    assert run.record["verdicts"] == [v["verdict_id"] for v in verdicts]

    w3_events = [e for e in events if e["node"] == "W3"]
    assert [e["event_type"] for e in w3_events] == ["verdict_changed", "verdict_changed", "audit_anchor"]
    pinned = {e["payload"]["verdict_id"]: e["payload"]["verdict_sha256"]
              for e in w3_events if e["event_type"] == "verdict_changed"}
    assert pinned == {v["verdict_id"]: content_hash(v) for v in verdicts}
    assert semantic_errors(run.root) == []


def test_w3_marks_provisional_when_uncalibrated(tmp_path):
    run, _, _, verdicts = w3_run(tmp_path, uncalibrated=True)
    assert len(verdicts) == 2
    assert all(v["provisional"] is True and v["theta_confirm"] is None for v in verdicts)
    assert semantic_errors(run.root) == []


def test_tampering_verdict_after_event_is_caught_by_validator(tmp_path):
    run, _, _, verdicts = w3_run(tmp_path)
    v = verdicts[0]
    v["status"] = "LIKELY"
    (run.examples / f"verdict.{v['verdict_id'].lower()}.example.json").write_text(
        json.dumps(v, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    codes = {code for code, _, _ in semantic_errors(run.root)}
    assert {"E-AUDIT-VERDICT", "E-VERDICT-STATUS"} <= codes
