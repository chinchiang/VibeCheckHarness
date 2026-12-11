# SPDX-License-Identifier: Apache-2.0
"""#145 (BL-84): `vibecheck run claim`, `vibecheck gate list/verify/approve`, decisions validation, and TEST ONLY guards."""

from __future__ import annotations

import json

import pytest
from test_gate_writer import RUN_ID, T0, T1, T2, T3, Run, fresh_engagement, key, semantic_errors
from test_mvp0a_toolresults import FIXTURES
from vchlib import yamlstrict

from vibecheck import __main__ as cli
from vibecheck.audit import AuditWriter, LocalCountersigner
from vibecheck.gates import validate_decisions
from vibecheck.runs.claim import claim_run
from vibecheck.runs.manifest import init_run, start_audit_log
from vibecheck.runs.w1 import record_w1

KEYS_DIR = FIXTURES.parent / "TEST_ONLY_private_keys"
COMMIT = "0123456789abcdef0123456789abcdef01234567"


def _base_decisions(**overrides):
    doc = {
        "gate": "G1",
        "run_id": RUN_ID,
        "gate_id": "GR-G1-0001",
        "decisions": [{
            "item_id": "INV-AC-007",
            "decision": "accept",
            "note": None,
            "risk_override": None,
            "carried_from": None,
            "edited_item": None,
        }],
        "answers": [{"question_id": 1, "answer": "tenant isolation", "proposed_by_model": False}],
    }
    doc.update(overrides)
    return doc


def test_validate_decisions_catches_bl84_business_mismatches():
    # Valid passes
    assert validate_decisions(_base_decisions(), run_id=RUN_ID, expected_gate="G1",
                              expected_gate_id="GR-G1-0001", valid_item_ids=["INV-AC-007"])["gate_id"] == "GR-G1-0001"

    # Wrong pending gate_id
    with pytest.raises(ValueError, match="pending gate"):
        validate_decisions(_base_decisions(gate_id="GR-G1-OTHER"), run_id=RUN_ID, expected_gate="G1",
                           expected_gate_id="GR-G1-0001", valid_item_ids=["INV-AC-007"])

    # Unknown item_id
    with pytest.raises(ValueError, match="not an item"):
        validate_decisions(_base_decisions(), run_id=RUN_ID, expected_gate="G1",
                           expected_gate_id="GR-G1-0001", valid_item_ids=["INV-OTHER"])

    # Duplicate item_id
    dup_items = _base_decisions(decisions=[_base_decisions()["decisions"][0], _base_decisions()["decisions"][0]])
    with pytest.raises(ValueError, match="duplicate decisions item_id"):
        validate_decisions(dup_items, run_id=RUN_ID, expected_gate="G1",
                           expected_gate_id="GR-G1-0001", valid_item_ids=["INV-AC-007"])

    # Duplicate answers question_id
    dup_q = _base_decisions(answers=[
        {"question_id": 1, "answer": "a", "proposed_by_model": False},
        {"question_id": 1, "answer": "b", "proposed_by_model": False},
    ])
    with pytest.raises(ValueError, match="duplicate answers question_id"):
        validate_decisions(dup_q, run_id=RUN_ID, expected_gate="G1",
                           expected_gate_id="GR-G1-0001", valid_item_ids=["INV-AC-007"])

    # Missing note on reject / needs_info
    bad_reject = _base_decisions(decisions=[{**_base_decisions()["decisions"][0], "decision": "reject", "note": None}])
    with pytest.raises(ValueError, match="note is required"):
        validate_decisions(bad_reject, run_id=RUN_ID, expected_gate="G1",
                           expected_gate_id="GR-G1-0001", valid_item_ids=["INV-AC-007"])


def test_claim_start_audit_and_w1_refuse_test_only_keys_by_default(tmp_path):
    root = fresh_engagement(tmp_path)
    record = init_run(root, run_id=RUN_ID, repo_commit=COMMIT, trigger="manual", plan="white_box")
    writer = AuditWriter(tmp_path / "audit.jsonl", run_id=RUN_ID, engagement_id=record["engagement_id"],
                         data_class=record["data_class"])
    z3 = LocalCountersigner(tmp_path / "z3.json", key("z3_executor"))

    with pytest.raises(ValueError, match="TEST ONLY"):
        start_audit_log(writer, record, at=T0, countersigner=z3)
    with pytest.raises(ValueError, match="TEST ONLY"):
        claim_run(writer, record, person_id="alice", role="test_lead", key=key("alice"), at=T0, countersigner=z3)
    with pytest.raises(ValueError, match="TEST ONLY"):
        record_w1(writer, record, [], at=T1, countersigner=z3, next_cluster_number=1)


def test_cli_claim_gate_verify_list_and_approve_pass_validator(tmp_path, capsys):
    root = fresh_engagement(tmp_path)
    examples = root / "docs" / "schemas" / "examples"
    run_path = examples / "run.gates.example.json"
    audit_path = examples / f"audit-event.{RUN_ID}.example.jsonl"
    state_path = tmp_path / "z3-state.json"
    z3_pem = str(KEYS_DIR / "z3_executor.TEST_ONLY.pem")

    # 1. run init --audit-log
    assert cli.main([
        "run", "init", "--root", str(root), "--run-id", RUN_ID, "--repo-commit", COMMIT,
        "--trigger", "manual", "--out", str(run_path), "--audit-log", str(audit_path),
        "--z3-key", z3_pem, "--anchor-state", str(state_path), "--at", T0, "--allow-test-keys",
    ]) == 0

    # 2. run claim
    assert cli.main([
        "run", "claim", "--run", str(run_path), "--audit-log", str(audit_path),
        "--z3-key", z3_pem, "--anchor-state", str(state_path),
        "--claimant", f"alice:test_lead:{KEYS_DIR / 'alice.TEST_ONLY.pem'}",
        "--at", T0, "--allow-test-keys",
    ]) == 0

    # 3. gate verify (G0a)
    assert cli.main([
        "gate", "verify", "--root", str(root), "--run", str(run_path), "--audit-log", str(audit_path),
        "--z3-key", z3_pem, "--anchor-state", str(state_path),
        "--gate-record-id", "GR-G0a-cli", "--out", str(examples / "gate-record.gr-g0a-cli.example.json"),
        "--at", T1, "--allow-test-keys",
    ]) == 0

    # 4. gate list --json
    assert cli.main(["gate", "list", "--run", str(run_path), "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert [g["gate"] for g in listed["recorded"]] == ["G0a"] and listed["pending"] == ["G1"]

    # 5. gate approve (G1) with BL-84 decisions file
    inv = yamlstrict.load((root / "docs" / "examples" / "invariants.yaml").read_text(encoding="utf-8"))
    dec_path = tmp_path / "decisions.g1.json"
    dec_doc = {
        "gate": "G1",
        "run_id": RUN_ID,
        "gate_id": "GR-G1-cli",
        "decisions": [{
            "item_id": item["requirement_id"], "decision": "accept", "note": None,
            "risk_override": None, "carried_from": None, "edited_item": None,
        } for item in inv["invariants"]],
        "answers": [{"question_id": 1, "answer": "tenant_user owns own records", "proposed_by_model": False}],
    }
    dec_path.write_text(json.dumps(dec_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    assert cli.main([
        "gate", "approve", "--root", str(root), "--run", str(run_path), "--audit-log", str(audit_path),
        "--z3-key", z3_pem, "--anchor-state", str(state_path),
        "--invariants", "docs/examples/invariants.yaml", "--gate-record-id", "GR-G1-cli",
        "--approver", f"frank:app_owner:{KEYS_DIR / 'frank.TEST_ONLY.pem'}",
        "--decisions", str(dec_path), "--out", str(examples / "gate-record.gr-g1-cli.example.json"),
        "--at", T3, "--allow-test-keys",
    ]) == 0

    assert semantic_errors(root) == []

    # 6. CLI rejects a bad decisions file with exit code 3
    bad_dec = tmp_path / "bad-decisions.json"
    bad_dec.write_text(json.dumps({**dec_doc, "gate_id": "GR-G1-WRONG"}), encoding="utf-8")
    code = cli.main([
        "gate", "approve", "--root", str(root), "--run", str(run_path), "--audit-log", str(audit_path),
        "--z3-key", z3_pem, "--anchor-state", str(state_path),
        "--invariants", "docs/examples/invariants.yaml", "--gate-record-id", "GR-G1-cli2",
        "--approver", f"frank:app_owner:{KEYS_DIR / 'frank.TEST_ONLY.pem'}",
        "--decisions", str(bad_dec), "--out", str(tmp_path / "unused.json"),
        "--at", T3, "--allow-test-keys",
    ])
    assert code == 3
    assert T2 != T3 and Run is not None
