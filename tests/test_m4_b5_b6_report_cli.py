# SPDX-License-Identifier: Apache-2.0
"""M4 B5 readjudicate, Example A E2E, B6 JSON/SARIF 2.1.0, traceability, and report publish / feedback add CLI (#178)."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import jsonschema
import pytest
import yaml
from referencing import Registry, Resource

from vibecheck.__main__ import main as cli_main
from vibecheck.errors import PolicyDenied
from vibecheck.keys import crypto
from vibecheck.nodes import B5ResultFacts, b5_readjudicate, b5_verify_result
from vibecheck.reporter import (
    TraceabilityRow,
    build_b6_report_json,
    create_signed_feedback,
    publish_report,
    render_b6_sarif,
    validate_traceability_integrity,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SARIF_SCHEMA_PATH = REPO_ROOT / "docs" / "schemas" / "vendor" / "sarif-2.1.0-errata01" / "sarif-schema-2.1.0.json"
FEEDBACK_SCHEMA_PATH = REPO_ROOT / "docs" / "schemas" / "feedback.schema.json"
COMMON_SCHEMA_PATH = REPO_ROOT / "docs" / "schemas" / "common.schema.json"


_TC_012_01: dict[str, Any] = {
    "testcase_id": "TC-012-01",
    "tool_binding": {"kind": "GENERATED_SCRIPT", "adapter": "playwright:api"},
    "controls": [
        {"control_id": "CTL-01", "kind": "reachability"},       # tenantA reads its own invoice
        {"control_id": "CTL-02", "kind": "oracle_can_fail"},    # the FAIL condition hits on a legitimate read
    ],
    "oracle": {"types": ["STATUS_AND_BODY", "STATE_DIFF"]},
    "trials": {"n": 1, "fail_k_min": 1, "replay_n": 2, "record": ["seed"]},
}
_APPROVED = B5ResultFacts(g4_approved=True, execution_anchored=True, authors_independent=True,
                          llm_threat=False, high_risk_threat=True)


def _invoices_app_probe(*, implanted: bool) -> dict[str, Any]:
    """Deterministic Example A (`invoices-app`) black-box TC-012-01 test result, as testresult.schema.json writes it."""
    return {
        "result_id": "R-TC-012-01-1" if implanted else "R-TC-012-01-2",
        "testcase_id": "TC-012-01",
        "phase": "B4",
        "outcome": "FAIL" if implanted else "PASS",
        "controls": [{"control_id": "CTL-01", "outcome": "PASS"}, {"control_id": "CTL-02", "outcome": "PASS"}],
        "trials": {"n": 1, "k": 1 if implanted else 0, "n_effective": 1},
        "replays": 2 if implanted else 0,
        "replay_k": 2 if implanted else 0,
        "fail_oracles": ["STATUS_AND_BODY"] if implanted else [],
    }


def test_example_a_invoices_app_e2e_implanted_fail_r1_and_fixed_pass() -> None:
    """M4-X1: invoices-app implanted TC-012-01 -> FAIL -> R1 CONFIRMED_EXECUTABLE + regression test; fixed -> PASS (FIXED)."""
    implanted_res = _invoices_app_probe(implanted=True)
    v_imp = b5_verify_result(implanted_res, testcase=_TC_012_01, facts=_APPROVED)
    assert v_imp.evidence_class == "E_proof"
    assert v_imp.controls_passed == 2 and v_imp.controls_total == 2

    adj_imp = b5_readjudicate(
        cluster_id="K-005",
        results=[v_imp],
        target_file="routes/invoices.ts",
        sink_line=42,
        invariant_id="INV-AC-007",
    )
    assert adj_imp.status == "CONFIRMED_EXECUTABLE"
    assert "R1" in adj_imp.rules
    assert adj_imp.used_llm_analyst is False
    assert adj_imp.regression_test is not None
    assert adj_imp.regression_test.regression_test_id == "REG-TC-012-01"
    assert adj_imp.regression_test.target_file == "routes/invoices.ts"
    assert adj_imp.regression_test.sink_line == 42
    assert adj_imp.regression_test.must_retain is True

    # Fixed version -> the proving testcase PASSes with its positive control -> FIXED
    fixed_res = _invoices_app_probe(implanted=False)
    v_fix = b5_verify_result(fixed_res, testcase=_TC_012_01, facts=_APPROVED)
    assert v_fix.evidence_class == "E_pass"

    adj_fix = b5_readjudicate(
        cluster_id="K-005",
        results=[v_fix],
        prev_status=adj_imp.status,
        required_regression_testcase_ids={"TC-012-01"},
        target_file="routes/invoices.ts",
        sink_line=42,
        invariant_id="INV-AC-007",
    )
    assert adj_fix.status == "FIXED"
    assert adj_fix.regression_test is None

    # Negative: unapproved G4 -> E_fail_u (not E_proof), failed reachability control on a PASS -> E_inc
    assert b5_verify_result(implanted_res, testcase=_TC_012_01, facts=replace(_APPROVED, g4_approved=False)).evidence_class == "E_fail_u"
    broken_ctrl = dict(fixed_res, controls=[{"control_id": "CTL-01", "outcome": "FAIL"}, {"control_id": "CTL-02", "outcome": "PASS"}])
    assert b5_verify_result(broken_ctrl, testcase=_TC_012_01, facts=_APPROVED).evidence_class == "E_inc"


def test_b6_json_sarif_schema_and_traceability_matrix() -> None:
    """M4-X7: B6 JSON report + unbroken traceability matrix + SARIF 2.1.0 schema and §3.27.9-3.27.10 kind/level."""
    fp1 = "sha256:" + "1" * 64
    fp2 = "sha256:" + "2" * 64
    fp3 = "sha256:" + "3" * 64
    fp4 = "sha256:" + "4" * 64
    run_rec = {
        "run_id": "run-2026-04-10-001",
        "engagement_id": "eng-invoices-01",
        "repo_commit": "a" * 40,
    }
    clusters = [
        {
            "cluster_id": "K-005",
            "fingerprint": fp1,
            "cwe_bucket": "authz",
            "severity": "high",
            "canonical_location": {"file": "routes/invoices.ts", "symbol": "getInvoice", "sink": {"line": 42}},
            "baseline_state": "new",
        },
        {
            "cluster_id": "K-006",
            "fingerprint": fp2,
            "cwe_bucket": "injection",
            "severity": "medium",
            "canonical_location": {"file": "routes/search.ts", "symbol": "search", "sink": {"line": 18}},
        },
        {
            "cluster_id": "K-007",
            "fingerprint": fp3,
            "cwe_bucket": "config",
            "severity": "low",
            "canonical_location": {"file": "config.ts", "symbol": "load", "sink": {"line": 5}},
        },
        {
            "cluster_id": "K-008",
            "fingerprint": fp4,
            "cwe_bucket": "other",
            "severity": "info",
            "canonical_location": {"file": "util.ts", "symbol": "fmt", "sink": {"line": 9}},
        },
    ]
    verdicts = [
        {"cluster_id": "K-005", "verdict_id": "V-005-1", "status": "CONFIRMED_EXECUTABLE", "severity": "high", "rules": ["R1"], "provisional": False},
        {"cluster_id": "K-006", "verdict_id": "V-006-1", "status": "FIXED", "severity": "medium", "rules": ["R16"], "provisional": False},
        {"cluster_id": "K-007", "verdict_id": "V-007-1", "status": "REJECTED", "severity": "low", "rules": ["R3"], "provisional": False},
        {"cluster_id": "K-008", "verdict_id": "V-008-1", "status": "DISPUTED", "severity": "info", "rules": ["R7"], "provisional": True},
    ]
    row = TraceabilityRow(
        threat_id="T-012",
        taxonomy="owasp-api@2023:API1",
        dfd_element_ids=("P-API", "DS-INVOICES"),
        source_cluster_id="K-005",
        cluster_fingerprint=fp1,
        source_finding_ids=("F-017", "F-021"),
        requirement_id="INV-AC-007",
        requirement_source="invariants",
        asvs_level="8.2.2",
        testcase_id="TC-012-01",
        adapter="schemathesis",
        safety_class="S1",
        g4_decision="APPROVED",
        result_ids=("R-TC-012-01-1",),
        outcome="FAIL",
        controls_passed="2/2",
        fail_oracles=("cross_tenant_read_returned_200",),
        evidence_class="E_proof",
        verdict_status="CONFIRMED_EXECUTABLE",
        provisional=False,
        baseline_state="new",
        severity="high",
        observed_build_id="build-123",
        build_verified=True,
    )

    report_json = build_b6_report_json(
        run_record=run_rec,
        clusters=clusters,
        verdicts=verdicts,
        traceability=[row],
        test_results=[_invoices_app_probe(implanted=True)],
        known_finding_ids={"F-017", "F-021"},
        known_testcase_ids={"TC-012-01"},
        known_result_ids={"R-TC-012-01-1"},
    )
    assert report_json["counts"]["CONFIRMED_EXECUTABLE"] == 1
    assert len(report_json["traceability"]) == 1

    # Broken traceability chain must be rejected
    broken_violations = validate_traceability_integrity(
        [row],
        known_finding_ids={"F-017"},  # F-021 missing
        known_testcase_ids={"TC-012-01"},
        known_result_ids=set(),  # R-TC-012-01-1 missing
    )
    assert len(broken_violations) >= 2
    with pytest.raises(PolicyDenied, match="broken links"):
        build_b6_report_json(
            run_record=run_rec,
            clusters=clusters,
            verdicts=verdicts,
            traceability=[row],
            known_finding_ids={"F-017", "F-021"},
            known_testcase_ids={"TC-012-01"},
            known_result_ids=set(),
        )

    # SARIF 2.1.0 schema validation + §3.27.9-3.27.10 kind/level rules
    sarif = render_b6_sarif(
        run_record=run_rec,
        clusters=clusters,
        verdicts=verdicts,
        feedbacks=[{"fingerprint": fp4, "sarif_suppression": "underReview", "reason": "needs triage"}],
    )
    sarif_schema = json.loads(SARIF_SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.validate(instance=sarif, schema=sarif_schema)

    by_cid = {r["properties"]["vc_cluster_id"]: r for r in sarif["runs"][0]["results"]}
    assert (by_cid["K-005"]["kind"], by_cid["K-005"]["level"]) == ("fail", "error")
    assert (by_cid["K-006"]["kind"], by_cid["K-006"]["level"]) == ("pass", "none")
    assert (by_cid["K-007"]["kind"], by_cid["K-007"]["level"]) == ("notApplicable", "none")
    assert (by_cid["K-008"]["kind"], by_cid["K-008"]["level"]) == ("review", "none")
    assert by_cid["K-008"]["suppressions"][0]["status"] == "underReview"


def test_publisher_cli_and_dedup_pii_secret_filter(tmp_path: Path, capsys: pytest.CaptureFixture[str], keys) -> None:
    """§4.2, §11.16: report publish disabled -> exit 5; enabled -> fingerprint dedup, absent comment only, secret/PII filter."""
    fp_new = "sha256:" + "a" * 64
    fp_existing = "sha256:" + "b" * 64
    fp_leak = "sha256:" + "c" * 64
    fp_absent = "sha256:" + "d" * 64

    state_dir = tmp_path / "state"
    run_dir = state_dir / "runs" / "run-pub-1"
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text(json.dumps({"run_id": "run-pub-1", "engagement_id": "eng-1", "repo_commit": "0" * 40}), encoding="utf-8")
    (run_dir / "clusters.json").write_text(json.dumps([
        {"cluster_id": "K-001", "fingerprint": fp_new, "cwe_bucket": "authz", "severity": "high", "canonical_location": {"file": "a.ts", "symbol": "fnA", "sink": {"line": 10}}},
        {"cluster_id": "K-002", "fingerprint": fp_existing, "cwe_bucket": "injection", "severity": "high", "canonical_location": {"file": "b.ts", "symbol": "fnB", "sink": {"line": 20}}, "baseline_state": "unchanged"},
    ]), encoding="utf-8")
    (run_dir / "verdicts.json").write_text(json.dumps([
        {"cluster_id": "K-001", "status": "CONFIRMED_EXECUTABLE", "severity": "high"},
        {"cluster_id": "K-002", "status": "LIKELY", "severity": "high"},
    ]), encoding="utf-8")
    (run_dir / "absent_fingerprints.json").write_text(json.dumps([fp_absent]), encoding="utf-8")

    existing_path = tmp_path / "existing.json"
    existing_path.write_text(json.dumps({fp_existing: 42, fp_absent: 7}), encoding="utf-8")

    # Disabled publishing -> exit 5
    # #214: the command verifies the engagement first, so both engagements are the example's, re-signed after the edit
    examples = Path(__file__).resolve().parents[1] / "docs" / "examples"
    verify_args = ["--key-registry", str(examples / "key-registry.yaml"), "--toolkit", str(examples / "toolkit.yaml"),
                   "--allow-test-keys", "--at", "2026-10-15T12:00:00Z"]

    def signed_engagement(name: str, publishing: dict[str, Any]) -> Path:
        eng = yaml.safe_load((examples / "engagement.yaml").read_text(encoding="utf-8"))
        eng["publishing"] = publishing
        eng["signatures"] = [crypto.sign_document(eng, s["signer"], keys[s["signer"]]) for s in eng["signatures"]]
        path = tmp_path / name
        path.write_text(json.dumps(eng, ensure_ascii=False), encoding="utf-8")
        return path

    eng_off = signed_engagement("eng-off.yaml", {"enabled": False, "platform": None, "token_scopes": []})
    rc_off = cli_main([
        "report", "publish", "run-pub-1",
        "--state-dir", str(state_dir),
        "--engagement", str(eng_off), *verify_args,
        "--dry-run", "--json",
    ])
    assert rc_off == 5
    out_off = json.loads(capsys.readouterr().out)
    assert out_off["ok"] is False and out_off["exit_code"] == 5

    # Enabled publishing --dry-run -> dedup create/update + comment_absent
    eng_on = signed_engagement("eng-on.yaml", {"enabled": True, "platform": "github", "token_scopes": ["issues:write"]})
    rc_on = cli_main([
        "report", "publish", "run-pub-1",
        "--state-dir", str(state_dir),
        "--engagement", str(eng_on), *verify_args,
        "--existing-issues", str(existing_path),
        "--dry-run", "--json",
    ])
    assert rc_on == 0
    out_on = json.loads(capsys.readouterr().out)
    actions_by_fp = {a["fingerprint"]: a for a in out_on["actions"]}
    assert actions_by_fp[fp_new]["action"] == "create"
    assert actions_by_fp[fp_existing]["action"] == "update"
    assert actions_by_fp[fp_existing]["issue_number"] == 42
    assert actions_by_fp[fp_absent]["action"] == "comment_absent"

    # Fix brief with PII or secret must be blocked from publishing
    pub_leak = publish_report(
        run_record={"run_id": "run-pub-1"},
        engagement={"publishing": {"enabled": True, "platform": "github"}},
        clusters=[{"cluster_id": "K-003", "fingerprint": fp_leak, "cwe_bucket": "secrets", "severity": "critical"}],
        verdicts=[{"cluster_id": "K-003", "status": "CONFIRMED_EXECUTABLE", "severity": "critical"}],
        evidence_by_cluster={"K-003": "leaked email victim@corp.example and Bearer abcdefghijklmnop123456"},
        dry_run=True,
    )
    assert pub_leak.ok is True
    assert len(pub_leak.actions) == 0
    assert len(pub_leak.blocked_items) == 1
    assert pub_leak.blocked_items[0]["cluster_id"] == "K-003"


def test_feedback_add_cli_schema_and_sod_rules(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """§4.2, §11.16: vibecheck feedback add produces schema-valid Ed25519-signed feedback and enforces role/Lite/SoD rules."""
    key_path = tmp_path / "reviewer.pem"
    key_path.write_bytes(crypto.new_private_pem())

    fp = "sha256:" + "e" * 64
    out_path = tmp_path / "fb-001.json"

    rc = cli_main([
        "feedback", "add",
        "--fingerprint", fp,
        "--label", "false_positive",
        "--reason", "Protected by upstream mTLS gateway",
        "--sign", str(key_path),
        "--signer", "alice",
        "--role", "app_owner",
        "--engagement-id", "eng-invoices-01",
        "--run-id", "run-2026-04-10-001",
        "--cluster-id", "K-005",
        "--feedback-id", "FB-001",
        "--out", str(out_path),
        "--json",
    ])
    assert rc == 0
    fb = json.loads(capsys.readouterr().out)
    assert out_path.is_file()
    # app_owner alone on false_positive -> underReview (not accepted without security_reviewer co-signer)
    assert fb["sarif_suppression"] == "underReview"

    # Validate against docs/schemas/feedback.schema.json + common.schema.json
    fb_schema = json.loads(FEEDBACK_SCHEMA_PATH.read_text(encoding="utf-8"))
    common_schema = json.loads(COMMON_SCHEMA_PATH.read_text(encoding="utf-8"))
    reg: Registry[Any] = Registry().with_resource("common.schema.json", Resource.from_contents(common_schema))
    validator = jsonschema.Draft202012Validator(fb_schema, registry=reg)
    validator.validate(fb)

    # With cryptographically verified distinct security_reviewer co-signer -> accepted
    sec_key_path = tmp_path / "sec-bob.pem"
    sec_key_path.write_bytes(crypto.new_private_pem())
    sec_priv = crypto.load_private_pem(sec_key_path)
    sec_fp = crypto.fingerprint(crypto.raw_public(sec_priv.public_key()))
    fb_accepted = create_signed_feedback(
        feedback_id="FB-002",
        engagement_id="eng-invoices-01",
        run_id="run-2026-04-10-001",
        cluster_id="K-005",
        fingerprint=fp,
        label="false_positive",
        reason="Co-signed false positive",
        signer_id="alice",
        signer_role="app_owner",
        private_key_path=key_path,
        co_signed_by={"person_id": "sec-bob", "role": "security_reviewer", "key_fingerprint": sec_fp},
        co_signer_private_key_path=sec_key_path,
    )
    assert fb_accepted["sarif_suppression"] == "accepted"
    validator.validate(fb_accepted)

    # Lite profile blocks false_positive -> exit 5
    rc_lite = cli_main([
        "feedback", "add",
        "--fingerprint", fp,
        "--label", "false_positive",
        "--reason", "cannot suppress in lite",
        "--sign", str(key_path),
        "--signer", "alice",
        "--role", "app_owner",
        "--engagement-id", "eng-invoices-01",
        "--run-id", "run-2026-04-10-001",
        "--cluster-id", "K-005",
        "--assurance-profile", "lite",
    ])
    assert rc_lite == 5

    # Unauthorized role -> exit 5
    rc_role = cli_main([
        "feedback", "add",
        "--fingerprint", fp,
        "--label", "wont_fix",
        "--reason", "wrong role",
        "--sign", str(key_path),
        "--signer", "charlie",
        "--role", "test_lead",
        "--engagement-id", "eng-invoices-01",
        "--run-id", "run-2026-04-10-001",
        "--cluster-id", "K-005",
    ])
    assert rc_role == 5
