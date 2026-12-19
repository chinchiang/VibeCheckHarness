# SPDX-License-Identifier: Apache-2.0
"""#130: end-to-end deterministic white-box run without LLMs on notes-rls-app (`vibecheck run whitebox`)."""

from __future__ import annotations

import json
import os
import socket

import pytest
from test_gate_writer import RUN_ID, fresh_engagement, semantic_errors
from test_mvp0a_toolresults import CASES, FIXTURES
from test_w0_in_run import HMAC_KEY, project_copy
from vchlib.sarif import validate_sarif

from vibecheck import __main__ as cli

pytestmark = pytest.mark.skipif(not hasattr(os, "fwalk"), reason="W0 snapshot reader requires POSIX descriptors")

KEYS_DIR = FIXTURES.parent / "TEST_ONLY_private_keys"
AT = "2026-10-21T10:00:00+08:00"
COMMIT = "0123456789abcdef0123456789abcdef01234567"


def _run_cli(tmp_path, case_name, *, monkeypatch=None):
    if monkeypatch is not None:
        def _no_network(*args, **kwargs):
            raise AssertionError("MVP0-X2: outbound network call is forbidden during white-box run")

        monkeypatch.setattr(socket, "create_connection", _no_network)
        monkeypatch.setattr(socket.socket, "connect", _no_network)

    project_dir, spec = project_copy(tmp_path, case_name)
    root = fresh_engagement(tmp_path)
    out_dir = root / "docs" / "schemas" / "examples"
    hmac_file = tmp_path / "w0.hmac"
    hmac_file.write_bytes(HMAC_KEY)
    argv = [
        "run", "whitebox",
        "--root", str(root),
        "--target", str(project_dir),
        "--run-id", RUN_ID,
        "--repo-commit", COMMIT,
        "--trigger", "manual",
        "--invariants", "docs/examples/invariants.yaml",
        "--out-dir", str(out_dir),
        "--z3-key", str(KEYS_DIR / "z3_executor.TEST_ONLY.pem"),
        "--anchor-state", str(tmp_path / "z3-state.json"),
        "--claimant", f"alice:test_lead:{KEYS_DIR / 'alice.TEST_ONLY.pem'}",
        "--approver", f"frank:app_owner:{KEYS_DIR / 'frank.TEST_ONLY.pem'}",
        "--hmac-key-file", str(hmac_file),
        "--build-provenance", "prebuilt/provenance.json",
        "--at", AT,
        "--allow-test-keys",
    ]
    if spec.get("package_snapshot"):
        pkg_copy = tmp_path / "packages.json"
        pkg_text = (FIXTURES / spec["package_snapshot"]).read_text(encoding="utf-8")
        pkg_copy.write_text(pkg_text.replace("2026-12-01T00:00:00Z", "2026-10-20T00:00:00Z"), encoding="utf-8")
        argv += ["--package-snapshot", str(pkg_copy)]
    if spec.get("advisory_snapshot"):
        adv_copy = tmp_path / "advisories.json"
        adv_text = (FIXTURES / spec["advisory_snapshot"]).read_text(encoding="utf-8")
        adv_copy.write_text(adv_text.replace("2026-12-01T00:00:00Z", "2026-10-20T00:00:00Z"), encoding="utf-8")
        argv += ["--advisory-snapshot", str(adv_copy)]
    code = cli.main(argv)
    assert code == 0
    return root, out_dir


def test_notes_rls_app_end_to_end_finds_all_three_implanted_issues_offline(tmp_path, monkeypatch):
    root, out_dir = _run_cli(tmp_path, "findings", monkeypatch=monkeypatch)

    sarif = json.loads((out_dir / "whitebox.sarif").read_text(encoding="utf-8"))
    validate_sarif(sarif)
    results = sarif["runs"][0]["results"]
    assert len(results) == 3

    # All three implanted MVP0-X1 issues appear in SARIF and trace back to W1 tool_invocation_end events
    events = [json.loads(line) for line in (out_dir / f"audit-event.{RUN_ID}.example.jsonl").read_text(encoding="utf-8").splitlines()]
    w1_ends = [e for e in events if e["event_type"] == "tool_invocation_end" and e["node"] == "W1"]
    adapters = {e["payload"]["adapter"] for e in w1_ends}
    assert {"rules:rls", "rules:public_env", "pkgcheck:exists"} <= adapters

    run_doc = json.loads((out_dir / f"run.{RUN_ID}.example.json").read_text(encoding="utf-8"))
    assert run_doc["status"] == "COMPLETED"
    assert semantic_errors(root) == []


def test_fixed_control_case_produces_no_findings_and_passes_validator(tmp_path, monkeypatch):
    root, out_dir = _run_cli(tmp_path, "fixed", monkeypatch=monkeypatch)
    sarif = json.loads((out_dir / "whitebox.sarif").read_text(encoding="utf-8"))
    validate_sarif(sarif)
    assert sarif["runs"][0]["results"] == []
    run_doc = json.loads((out_dir / f"run.{RUN_ID}.example.json").read_text(encoding="utf-8"))
    assert run_doc["status"] == "COMPLETED" and run_doc["gaps"] == []
    assert semantic_errors(root) == []


def test_missing_snapshot_records_gap_without_fabricating_package_finding(tmp_path, monkeypatch):
    root, out_dir = _run_cli(tmp_path, "missing-data", monkeypatch=monkeypatch)
    sarif = json.loads((out_dir / "whitebox.sarif").read_text(encoding="utf-8"))
    validate_sarif(sarif)
    results = sarif["runs"][0]["results"]
    assert len(results) == 2
    assert not any("pkgcheck:exists" in r["ruleId"] for r in results)

    run_doc = json.loads((out_dir / f"run.{RUN_ID}.example.json").read_text(encoding="utf-8"))
    assert run_doc["status"] == "COMPLETED_WITH_GAPS"
    assert run_doc["gaps"] == [{"kind": "tool_failed", "ref": "pkgcheck:exists", "reason": "snapshot_missing"}]
    manifest = json.loads((out_dir / "report-manifest.example.json").read_text(encoding="utf-8"))
    assert manifest["gaps"] == run_doc["gaps"]
    assert semantic_errors(root) == []
    assert CASES["missing-data"] is not None


def test_whitebox_stops_when_g0a_fails(tmp_path):
    project_dir, _ = project_copy(tmp_path, "fixed")
    root = fresh_engagement(tmp_path)
    eng = root / "docs" / "examples" / "engagement.yaml"
    eng.write_text(eng.read_text(encoding="utf-8").replace('purpose: "ACME', 'purpose: "Tampered ACME', 1), encoding="utf-8")
    out_dir = root / "docs" / "schemas" / "examples"
    hmac_file = tmp_path / "w0.hmac"
    hmac_file.write_bytes(HMAC_KEY)
    code = cli.main([
        "run", "whitebox", "--root", str(root), "--target", str(project_dir), "--run-id", RUN_ID,
        "--repo-commit", COMMIT, "--trigger", "manual", "--invariants", "docs/examples/invariants.yaml",
        "--out-dir", str(out_dir), "--z3-key", str(KEYS_DIR / "z3_executor.TEST_ONLY.pem"),
        "--anchor-state", str(tmp_path / "z3-state.json"),
        "--claimant", f"alice:test_lead:{KEYS_DIR / 'alice.TEST_ONLY.pem'}",
        "--approver", f"frank:app_owner:{KEYS_DIR / 'frank.TEST_ONLY.pem'}",
        "--hmac-key-file", str(hmac_file), "--at", AT, "--allow-test-keys",
    ])
    assert code == 3 and not (out_dir / "whitebox.sarif").exists()
    # It stops right after G0a: W0 does not read the project (no redaction map, no stored artifacts) and no G1 opens.
    log = out_dir / f"audit-event.{RUN_ID}.example.jsonl"
    kinds = [json.loads(line)["event_type"] for line in log.read_text(encoding="utf-8").splitlines()]
    assert kinds[-2:] == ["gate_decision", "audit_anchor"]
    assert {"redaction_map_created", "artifact_stored", "gate_opened"}.isdisjoint(kinds[kinds.index("gate_decision"):])
