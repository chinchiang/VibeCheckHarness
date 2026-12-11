# SPDX-License-Identifier: Apache-2.0
"""Regression & acceptance tests for M2 GateService, timeouts, ASI09 spot checks, and gate show/reject CLIs (#160)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from vibecheck import __main__ as cli
from vibecheck.errors import PolicyDenied
from vibecheck.gates import GateService, select_asi09_spot_checks
from vibecheck.keys import crypto
from vibecheck.keys.canonical import signing_payload

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "docs" / "examples"
KEYS = ROOT / "tests" / "fixtures" / "TEST_ONLY_private_keys"
KEY_REGISTRY = EXAMPLES / "key-registry.yaml"
ALICE_KEY = KEYS / "alice.TEST_ONLY.pem"
CAROL_KEY = KEYS / "carol.TEST_ONLY.pem"
SUBJ_HASH = "sha256:" + "a" * 64


def _sign_gate_body(
    *,
    gate_id: str,
    run_id: str,
    gate: str,
    outcome: str,
    decisions: list[dict[str, Any]],
    signer: str,
    key_path: Path,
    at: str,
) -> dict[str, Any]:
    priv = crypto.load_private_pem(key_path)
    fp = crypto.fingerprint(crypto.raw_public(priv))
    body: dict[str, Any] = {
        "gate_id": gate_id,
        "run_id": run_id,
        "gate": gate,
        "subject_hash": SUBJ_HASH,
        "outcome": outcome,
        "decisions": decisions,
    }
    return {
        "alg": "ed25519",
        "signer": signer,
        "key_fingerprint": fp,
        "value": crypto.sign_bytes(priv, signing_payload(body)),
        "signed_at": at,
    }


# ================================================================ 1. Lifecycle, idempotency, SoD, forged sig (M2-X5)
def test_gate_service_idempotency_conflict_forged_sig_and_sod(tmp_path: Path) -> None:
    svc = GateService(tmp_path)
    svc.open_gate(
        gate_id="G5-001",
        run_id="run-1",
        gate="G5",
        subject_hash=SUBJ_HASH,
        items=[
            {"item_id": "J-2", "severity": "low", "location": "a.py:2"},
            {"item_id": "J-1", "severity": "critical", "location": "a.py:1"},
        ],
        initiators=["alice"],
        opened_at="2026-10-01T10:00:00Z",
    )
    decisions = [{"item_id": "J-1", "decision": "accept"}, {"item_id": "J-2", "decision": "accept"}]

    # Forged signature -> exit 4
    bad_sig = {"alg": "ed25519", "signer": "carol", "key_fingerprint": "ed25519:SHA256:fake", "value": "AAAA", "signed_at": "2026-10-01T11:00:00Z"}
    res_forged = svc.submit_decision(
        gate_id="G5-001",
        outcome="APPROVED",
        decisions=decisions,
        signatures=[bad_sig],
        key_registry_path=KEY_REGISTRY,
        at="2026-10-01T11:00:00Z",
    )
    assert not res_forged.ok and res_forged.exit_code == 4

    # Separation of duties: initiator alice cannot approve G5 -> exit 5
    alice_sig = _sign_gate_body(
        gate_id="G5-001", run_id="run-1", gate="G5", outcome="APPROVED",
        decisions=decisions, signer="alice", key_path=ALICE_KEY, at="2026-10-01T11:00:00Z",
    )
    res_sod = svc.submit_decision(
        gate_id="G5-001",
        outcome="APPROVED",
        decisions=decisions,
        signatures=[alice_sig],
        key_registry_path=KEY_REGISTRY,
        at="2026-10-01T11:00:00Z",
    )
    assert not res_sod.ok and res_sod.exit_code == 5

    # Non-initiator carol approves G5 -> exit 0
    carol_sig = _sign_gate_body(
        gate_id="G5-001", run_id="run-1", gate="G5", outcome="APPROVED",
        decisions=decisions, signer="carol", key_path=CAROL_KEY, at="2026-10-01T11:00:00Z",
    )
    res_ok = svc.submit_decision(
        gate_id="G5-001",
        outcome="APPROVED",
        decisions=decisions,
        signatures=[carol_sig],
        key_registry_path=KEY_REGISTRY,
        at="2026-10-01T11:00:00Z",
    )
    assert res_ok.ok and res_ok.exit_code == 0 and not res_ok.idempotent

    # Idempotent resubmission with same approval_hash -> exit 0, idempotent=True
    res_idem = svc.submit_decision(
        gate_id="G5-001",
        outcome="APPROVED",
        decisions=decisions,
        signatures=[carol_sig],
        key_registry_path=KEY_REGISTRY,
        at="2026-10-01T11:05:00Z",
    )
    assert res_idem.ok and res_idem.exit_code == 0 and res_idem.idempotent

    # Conflicting resubmission with different decision -> exit 7
    res_conf = svc.submit_decision(
        gate_id="G5-001",
        outcome="REJECTED",
        decisions=[{"item_id": "J-1", "decision": "reject"}],
        signatures=[carol_sig],
        key_registry_path=KEY_REGISTRY,
        at="2026-10-01T11:06:00Z",
    )
    assert not res_conf.ok and res_conf.exit_code == 7


# ================================================================ 2. Timeouts, expiration, and G2 undecided -> NEEDS_INFO
def test_gate_timeouts_expiration_and_g2_undecided_items(tmp_path: Path) -> None:
    svc = GateService(tmp_path)
    svc.open_gate(
        gate_id="G2-001",
        run_id="run-2",
        gate="G2",
        subject_hash=SUBJ_HASH,
        items=[
            {"item_id": "K-001", "severity": "high"},
            {"item_id": "K-002", "severity": "medium"},
        ],
        initiators=["alice"],
        opened_at="2026-10-01T10:00:00Z",
    )
    # Early expire before 7d deadline -> exit 7
    early = svc.expire_gate("G2-001", at="2026-10-03T10:00:00Z")
    assert not early.ok and early.exit_code == 7

    # Late human approval after 7d deadline -> exit 7
    late_sig = _sign_gate_body(
        gate_id="G2-001", run_id="run-2", gate="G2", outcome="APPROVED",
        decisions=[{"item_id": "K-001", "decision": "accept"}],
        signer="carol", key_path=CAROL_KEY, at="2026-10-10T10:00:00Z",
    )
    late = svc.submit_decision(
        gate_id="G2-001",
        outcome="APPROVED",
        decisions=[{"item_id": "K-001", "decision": "accept"}],
        signatures=[late_sig],
        key_registry_path=KEY_REGISTRY,
        at="2026-10-10T10:00:00Z",
    )
    assert not late.ok and late.exit_code == 7

    # Valid expire after deadline -> unsigned EXPIRED, G2 items become needs_info, next_run_status=RUNNING
    exp = svc.expire_gate("G2-001", at="2026-10-08T10:30:00Z")
    assert exp.ok and exp.status == "expired" and exp.next_run_status == "RUNNING"
    assert exp.record is not None and exp.record["signatures"] == []
    assert all(d["decision"] == "needs_info" for d in exp.record["decisions"])

    # G2 approved with one undecided item -> undecided item auto-normalized to needs_info
    svc.open_gate(
        gate_id="G2-002",
        run_id="run-2",
        gate="G2",
        subject_hash=SUBJ_HASH,
        items=[{"item_id": "K-001", "severity": "high"}, {"item_id": "K-002", "severity": "low"}],
        initiators=["alice"],
        opened_at="2026-10-01T10:00:00Z",
    )
    partial_dec = [{"item_id": "K-001", "decision": "accept"}]
    sig2 = _sign_gate_body(
        gate_id="G2-002", run_id="run-2", gate="G2", outcome="APPROVED",
        decisions=partial_dec, signer="carol", key_path=CAROL_KEY, at="2026-10-02T10:00:00Z",
    )
    ok_g2 = svc.submit_decision(
        gate_id="G2-002",
        outcome="APPROVED",
        decisions=partial_dec,
        signatures=[sig2],
        key_registry_path=KEY_REGISTRY,
        at="2026-10-02T10:00:00Z",
    )
    assert ok_g2.ok and ok_g2.record is not None
    dec_map = {d["item_id"]: d["decision"] for d in ok_g2.record["decisions"]}
    assert dec_map == {"K-001": "accept", "K-002": "needs_info"}


# ================================================================ 3. ASI09 Spot-Check (M2-X7)
def test_asi09_spot_check_sampling_reviewer_separation_and_sla() -> None:
    confirmed = [f"K-{i:03d}" for i in range(1, 41)]  # 40 -> 10% = 4 (>=3)
    g2_items = [f"G-{i:03d}" for i in range(1, 11)]   # 10 -> max(2, 1) = 2

    # Reviewer cannot be original approver or initiator
    with pytest.raises(Exception) as exc_app:
        select_asi09_spot_checks(
            run_id="run-asi",
            confirmed_cluster_ids=confirmed,
            g2_decision_item_ids=g2_items,
            reviewer_id="carol",
            original_approvers={"carol"},
            initiators={"alice"},
            created_at="2026-10-05T09:00:00Z",
        )
    assert isinstance(exc_app.value, PolicyDenied)

    with pytest.raises(Exception) as exc_init:
        select_asi09_spot_checks(
            run_id="run-asi",
            confirmed_cluster_ids=confirmed,
            g2_decision_item_ids=g2_items,
            reviewer_id="alice",
            original_approvers={"carol"},
            initiators={"alice"},
            created_at="2026-10-05T09:00:00Z",
        )
    assert isinstance(exc_init.value, PolicyDenied)

    # Independent reviewer within 5 business days (Mon Oct 5 -> Mon Oct 12) -> overdue=False
    sel_ok = select_asi09_spot_checks(
        run_id="run-asi",
        confirmed_cluster_ids=confirmed,
        g2_decision_item_ids=g2_items,
        reviewer_id="dave",
        original_approvers={"carol"},
        initiators={"alice"},
        created_at="2026-10-05T09:00:00Z",
        completed_at="2026-10-09T17:00:00Z",
    )
    assert len(sel_ok.confirmed_sampled) == 4
    assert len(sel_ok.g2_sampled) == 2
    assert sel_ok.overdue is False

    # Completed after 5 business days -> overdue=True
    sel_late = select_asi09_spot_checks(
        run_id="run-asi",
        confirmed_cluster_ids=confirmed,
        g2_decision_item_ids=g2_items,
        reviewer_id="dave",
        original_approvers={"carol"},
        initiators={"alice"},
        created_at="2026-10-05T09:00:00Z",
        completed_at="2026-10-13T10:00:00Z",
    )
    assert sel_late.overdue is True


# ================================================================ 4. CLI: gate show & gate reject
def test_cli_gate_show_and_reject_forbids_g2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    svc = GateService(tmp_path)
    svc.open_gate(
        gate_id="G2-CLI",
        run_id="run-cli",
        gate="G2",
        subject_hash=SUBJ_HASH,
        items=[
            {"item_id": "K-002", "severity": "low"},
            {"item_id": "K-001", "severity": "critical"},
        ],
        initiators=["alice"],
        opened_at="2026-10-01T10:00:00Z",
    )
    svc.open_gate(
        gate_id="G1-CLI",
        run_id="run-cli",
        gate="G1",
        subject_hash=SUBJ_HASH,
        items=[{"item_id": "INV-1", "severity": "high"}],
        initiators=["alice"],
        opened_at="2026-10-01T10:00:00Z",
    )

    out_dir = tmp_path / "pkg"
    rc_show = cli.main(["gate", "show", "G2-CLI", "--state-dir", str(tmp_path), "--out", str(out_dir), "--json"])
    assert rc_show == 0
    shown = json.loads(capsys.readouterr().out)
    assert [it["item_id"] for it in shown["record"]["items"]] == ["K-001", "K-002"]
    assert (out_dir / "G2-CLI-package.json").is_file()

    # Missing gate -> exit 6
    assert cli.main(["gate", "show", "G2-MISSING", "--state-dir", str(tmp_path)]) == 6
    capsys.readouterr()

    # Whole-gate reject on G2 -> forbidden (exit 5)
    rc_g2_rej = cli.main([
        "gate", "reject", "G2-CLI",
        "--state-dir", str(tmp_path),
        "--reason", "cannot reject whole G2",
        "--sign", "--signer", "carol", "--key", str(CAROL_KEY),
        "--key-registry", str(KEY_REGISTRY),
        "--at", "2026-10-02T10:00:00Z",
        "--allow-test-keys",
    ])
    assert rc_g2_rej == 5
    capsys.readouterr()

    # Whole-gate reject on G1 -> exit 0
    rc_g1_rej = cli.main([
        "gate", "reject", "G1-CLI",
        "--state-dir", str(tmp_path),
        "--reason", "invariants incomplete",
        "--sign", "--signer", "carol", "--key", str(CAROL_KEY),
        "--key-registry", str(KEY_REGISTRY),
        "--at", "2026-10-02T10:00:00Z",
        "--allow-test-keys",
        "--json",
    ])
    assert rc_g1_rej == 0
    assert json.loads(capsys.readouterr().out)["record"]["outcome"] == "REJECTED"
