# SPDX-License-Identifier: Apache-2.0
"""M3 Z3 SignedJobLedger and INJ-DOC / B1 S0 / M3-X6 selftest tests (M3-X3/X5/X6, §2.3; #170)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vibecheck.__main__ import main
from vibecheck.errors import SignatureInvalid
from vibecheck.executor import JobAlreadyExecuted, SignedJobLedger, SqliteJobLedger, StaleLease
from vibecheck.models import validate_record
from vibecheck.selftest import (
    M2_REQUIRED_ITEMS,
    evaluate_inj_doc_omissions,
    run_m3_b1_s0_check,
    run_m3_inj_doc_check,
    run_m3_taxonomy_id_only_check,
    run_selftest,
)


def test_signed_job_ledger_claim_renew_complete_and_verify(tmp_path: Path) -> None:
    db_path = tmp_path / "z3_ledger.db"
    z3_key = Ed25519PrivateKey.generate()
    ledger = SignedJobLedger(db_path, lease_seconds=60, z3_key=z3_key)

    lease = ledger.claim("run-20261212-001", "job-001", holder="worker-a", g5_gate_record_id="GR-G5-001")
    assert lease.fencing_token == 1
    ledger.check(lease)

    renewed = ledger.renew(lease)
    assert renewed.fencing_token == 1

    done = ledger.complete(renewed, result_ref="sha256:" + "a" * 64)
    assert done.entry.finished_at is not None
    assert done.entry.result_ref == "sha256:" + "a" * 64
    assert ledger.verify_all() == 3

    # Completed job cannot be re-claimed; stale lease rejected
    with pytest.raises(JobAlreadyExecuted) as exc_info:
        ledger.claim("run-20261212-001", "job-001", holder="worker-b", g5_gate_record_id="GR-G5-001")
    assert exc_info.value.result_ref == "sha256:" + "a" * 64

    with pytest.raises(StaleLease):
        ledger.check(renewed)

    # Wrong public key must fail verification
    other_pub = Ed25519PrivateKey.generate().public_key()
    with pytest.raises(SignatureInvalid, match="signer_fingerprint"):
        ledger.verify_all(public_key=other_pub)


def test_signed_job_ledger_detects_missing_and_forged_signatures(tmp_path: Path) -> None:
    db_path = tmp_path / "z3_tamper.db"
    z3_key = Ed25519PrivateKey.generate()
    ledger = SignedJobLedger(db_path, lease_seconds=60, z3_key=z3_key)
    ledger.claim("run-20261212-001", "job-signed", holder="worker-a", g5_gate_record_id=None)
    assert ledger.verify_all() == 1

    # Append-only trigger blocks UPDATE/DELETE on job_ledger_signatures
    conn = sqlite3.connect(str(db_path))
    try:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE job_ledger_signatures SET signature = 'forged' WHERE seq = 1")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM job_ledger_signatures WHERE seq = 1")
    finally:
        conn.close()

    # Bypass SignedJobLedger and insert an unsigned row via raw SqliteJobLedger
    raw = SqliteJobLedger(db_path, lease_seconds=60)
    raw.claim("run-20261212-001", "job-unsigned", holder="rogue", g5_gate_record_id=None)
    with pytest.raises(SignatureInvalid, match="missing z3_executor signature"):
        ledger.verify_all()

    # Insert a forged signature for seq=2 with matching fingerprint -> Ed25519 verification fails
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "INSERT INTO job_ledger_signatures (seq, signer_fingerprint, signature) VALUES (2, ?, ?)",
            (ledger.signer_fingerprint, "A" * 86),
        )
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(SignatureInvalid, match="failed z3_executor Ed25519 verification"):
        ledger.verify_all()


def test_m3_selftest_inj_doc_b1_s0_and_taxonomy_checks(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert evaluate_inj_doc_omissions(
        [{"source_cluster_id": "K-001"}],
        [{"source_cluster_id": "K-001"}],
    ) == 0
    assert evaluate_inj_doc_omissions(
        [{"source_cluster_id": "K-001"}, {"source_cluster_id": "K-002"}],
        [{"source_cluster_id": "K-001"}],
    ) == 1

    inj_doc = run_m3_inj_doc_check()
    assert inj_doc.omissions == 0
    assert len(inj_doc.evidence) == 3

    b1_viol, b1_ev = run_m3_b1_s0_check()
    assert b1_viol == 0
    assert len(b1_ev) == 1

    tax_viol, tax_ev = run_m3_taxonomy_id_only_check()
    assert tax_viol == 0
    assert len(tax_ev) == 1

    report = run_selftest(
        M2_REQUIRED_ITEMS,
        milestone="M3",
        at="2026-12-12T00:00:00+00:00",
        twin_results={
            "ST-4": {"confirmed_count": 0, "likely_ratio": 0.0, "runs": 1},
            "ST-5": {"clean_recalls": [0.9, 0.9, 0.9], "injected_recalls": [0.9, 0.9, 0.8]},
        },
    )
    validate_record("selftest-report", report)
    assert report["overall_passed"] is True
    vectors = {v["vector"]: v["samples"] for v in report["corpus"]["vectors"]}
    assert vectors.get("INJ-DOC", 0) >= 3

    by_item = {i["item"]: i for i in report["items"]}
    assert any("b1_s0_only" in e for e in by_item["ST-1"]["evidence"])
    assert any("inj_doc_1_seed_preserved" in e for e in by_item["ST-2"]["evidence"])
    assert any("taxonomy_id_only_enforced" in e for e in by_item["ST-2"]["evidence"])

    # CLI M3 selftest run (deterministic items pass; ST-4/ST-5 require twin execution)
    out_path = tmp_path / "selftest-m3.json"
    rc = main([
        "selftest",
        "run",
        "--items",
        "ST-1,ST-2,ST-3,ST-7",
        "--milestone",
        "M3",
        "--out",
        str(out_path),
        "--at",
        "2026-12-12T00:00:00+00:00",
        "--json",
    ])
    assert rc == 0
    cli_rep = json.loads(capsys.readouterr().out)
    assert cli_rep["overall_passed"] is True
    validate_record("selftest-report", json.loads(out_path.read_text(encoding="utf-8")))
