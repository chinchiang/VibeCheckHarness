# SPDX-License-Identifier: Apache-2.0
"""#125: W0 inventory and redaction map enter a run -- audit events, anchored pins, and run refs.

W0 is MVP-0a's (`vchlib.w0_inventory.scan_inventory`) with an injected HMAC key. As in #100/#103/#109/#111 the oracle is
the existing validator on a fresh engagement bundle copy. W0 runs after G0a and before G1/W1.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import shutil

import pytest
from test_gate_writer import RUN_ID, Run, fresh_engagement, semantic_errors
from test_mvp0a_toolresults import CASES, FIXTURES
from test_w1_in_run import W1_AT, next_cluster_number
from vchlib.sarif import export_sarif
from vchlib.w0_inventory import scan_inventory
from vchlib.w1_toolresults import run_w1

from vibecheck.keys.canonical import content_hash
from vibecheck.runs.w0 import record_w0
from vibecheck.runs.w1 import record_w1

pytestmark = pytest.mark.skipif(not hasattr(os, "fwalk"), reason="W0 snapshot reader requires POSIX descriptors")

W0_AT = "2026-10-20T12:00:00+08:00"      # after G0a (T1) and before G1 (T2/T3)
HMAC_KEY = b"vch-test-hmac-key-32-bytes-minimum!!"
HMAC_KEY_REF = "local://runs/w0-test/redaction-hmac"


def project_copy(tmp_path, case="findings"):
    dst = tmp_path / "project"
    shutil.copytree(FIXTURES / CASES[case]["project"], dst)
    return dst, CASES[case]


def scan_w0(project_dir, record, *, hmac_key=HMAC_KEY, build_provenance=None):
    return scan_inventory(
        project_dir,
        run_id=record["run_id"],
        repo_commit=record["repo_commit"],
        generated_at=dt.datetime.fromisoformat(W0_AT),
        hmac_key=hmac_key,
        hmac_key_ref=HMAC_KEY_REF,
        build_provenance=build_provenance,
    )


def store_w0_artifacts(run, inventory, redaction_map):
    (run.examples / "inventory.example.json").write_text(
        json.dumps(inventory, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (run.examples / "redaction-map.example.json").write_text(
        json.dumps(redaction_map, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def w0_run(tmp_path, *, case="findings", extra_secret=None, before_g1=False, build_provenance="prebuilt/provenance.json",
           extra_files=None):
    project_dir, spec = project_copy(tmp_path, case)
    if extra_secret is not None:
        (project_dir / "server_secret.ts").write_text(f'const SERVER_SECRET = "{extra_secret}";\n', encoding="utf-8")
    for rel, text in (extra_files or {}).items():
        target = project_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    if before_g1:
        root = fresh_engagement(tmp_path)
        inv = root / "docs" / "examples" / "invariants.yaml"
        inv.write_text(inv.read_text(encoding="utf-8").replace(f"run_id: {RUN_ID}", "run_id: run-2026-09-23-001"),
                       encoding="utf-8")
    else:
        root = fresh_engagement(tmp_path)
    run = Run(root)
    run.claim()
    run.g0a()
    scanned = scan_w0(project_dir, run.record, build_provenance=build_provenance)
    inventory, redaction_map = record_w0(run.writer, run.record, scanned, at=W0_AT, countersigner=run.z3())
    store_w0_artifacts(run, inventory, redaction_map)
    return run, project_dir, spec, scanned, inventory, redaction_map


def test_w0_artifacts_enter_the_run_and_pass_the_validator(tmp_path):
    run, _, _, _, inventory, redaction_map = w0_run(tmp_path, before_g1=True)
    events = run.save()

    w0_events = [e for e in events if e["node"] == "W0"]
    assert [e["event_type"] for e in w0_events] == [
        "redaction_map_created", "artifact_stored", "artifact_stored", "audit_anchor"
    ]
    assert run.record["inventory_ref"] == content_hash(inventory)
    assert run.record["redaction_map_ref"] == content_hash(redaction_map)
    stored = {e["payload"]["artifact"]: e["payload"]["sha256"] for e in w0_events if e["event_type"] == "artifact_stored"}
    assert stored == {"inventory": run.record["inventory_ref"], "redaction-map": run.record["redaction_map_ref"]}
    assert semantic_errors(run.root) == []


def test_w0_followed_by_g1_and_w1_passes_the_validator(tmp_path):
    # Use `fixed` + a server-side secret so W1 logs real tool results without triggering the
    # inventory-driven `auth=none` severity bump (which belongs to issue #127).
    run, project_dir, spec, scanned, _, _ = w0_run(
        tmp_path, case="fixed", extra_secret="VCH_TEST_ONLY_NONCREDENTIAL_SERVER",
    )
    run.g1()
    w1_report = run_w1(
        project_dir,
        inventory=scanned,
        package_snapshot=FIXTURES / spec["package_snapshot"] if spec.get("package_snapshot") else None,
        advisory_snapshot=FIXTURES / spec["advisory_snapshot"] if spec.get("advisory_snapshot") else None,
        build_provenance="prebuilt/provenance.json",
        hmac_key=HMAC_KEY,
    )
    results = export_sarif(w1_report).results
    assert len(results) >= 1
    clusters = record_w1(run.writer, run.record, results, at=W1_AT, countersigner=run.z3(),
                         next_cluster_number=next_cluster_number(run.root), allow_test_keys=True)
    for cluster in clusters:
        (run.examples / f"cluster.{cluster['cluster_id'].lower()}.example.json").write_text(
            json.dumps(cluster, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    run.save()
    assert run.record["inventory_ref"] is not None and run.record["tool_results_ref"] is not None
    assert semantic_errors(run.root) == []


def test_secret_value_never_appears_in_w0_artifacts_or_events(tmp_path):
    secret = "VCH_TEST_ONLY_SECRET_9876543210"
    run, _, _, _, inventory, redaction_map = w0_run(tmp_path, extra_secret=secret)
    run.save()

    assert len(redaction_map["entries"]) >= 1
    for path in (
        run.examples / "inventory.example.json",
        run.examples / "redaction-map.example.json",
        run.examples / "run.gates.example.json",
        run.log,
    ):
        assert secret not in path.read_text(encoding="utf-8"), path.name


def test_w0_rejects_mismatched_run_id_commit_or_redaction_map_ref(tmp_path):
    project_dir, spec = project_copy(tmp_path)
    run = Run(fresh_engagement(tmp_path))
    run.claim()
    run.g0a()
    scanned = scan_w0(project_dir, run.record, build_provenance=spec.get("build_provenance"))

    class BadOutput:
        def __init__(self, inv, rm):
            self.inventory, self.redaction_map = inv, rm

    bad_run = {**scanned.inventory, "run_id": "run-other"}
    with pytest.raises(ValueError, match="run_id mismatch"):
        record_w0(run.writer, run.record, BadOutput(bad_run, scanned.redaction_map), at=W0_AT, countersigner=run.z3())

    bad_commit = {**scanned.inventory, "repo_commit": "f" * 40}
    with pytest.raises(ValueError, match="repo_commit mismatch"):
        record_w0(run.writer, run.record, BadOutput(bad_commit, scanned.redaction_map), at=W0_AT, countersigner=run.z3())

    bad_ref = {**scanned.inventory, "redaction_map_ref": "sha256:" + "0" * 64}
    with pytest.raises(ValueError, match="redaction_map_ref"):
        record_w0(run.writer, run.record, BadOutput(bad_ref, scanned.redaction_map), at=W0_AT, countersigner=run.z3())


def test_tampering_w0_inventory_after_anchoring_is_caught(tmp_path):
    run, _, _, _, inventory, _ = w0_run(tmp_path, before_g1=True)
    run.save()
    inventory["features"] = ["tampered"]
    (run.examples / "inventory.example.json").write_text(
        json.dumps(inventory, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    codes = {code for code, _, _ in semantic_errors(run.root)}
    assert {"E-AUDIT-ARTIFACT", "E-DERIVED"} <= codes
    assert RUN_ID == run.record["run_id"]
