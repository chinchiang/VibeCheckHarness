# SPDX-License-Identifier: Apache-2.0
"""Regression tests for `vibecheck report withdraw`, `keys impact`, and `run expire` / `resume_expired` (#147; BL-53/54/69)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from vchlib.bundle import load_bundle
from vchlib.checks import run_all
from vchlib.checks_audit import g_audit
from vchlib.checks_runs import g_runs
from vchlib.context import Ctx
from vchlib.report import Report
from vibecheck import __main__ as cli
from vibecheck.audit import AuditWriter, LocalCountersigner
from vibecheck.keys import crypto
from vibecheck.lite import init_single_host
from vibecheck.ops import OpsError, SignerKey, expire_resumable_run, keys_impact, withdraw_report, write_withdrawal
from vibecheck.runs.manifest import init_run, start_audit_log, write_run

ROOT = Path(__file__).resolve().parents[1]
KEYS = ROOT / "tests" / "fixtures" / "TEST_ONLY_private_keys"
ALICE_FP = "ed25519:SHA256:Ky18wBOUaXHcEHxhUsM/vuhUCjGa9bY7wyIGXDDoK1o"
Z3_FP = "ed25519:SHA256:h/t5VqgBjtTvjfNBWFT8yNazYL2YS3zYhzKfZE3OOb4"
COMMIT = "0123456789abcdef0123456789abcdef01234567"


def _clone_main_bundle(tmp_path: Path) -> Path:
    dest = tmp_path / "bundle"
    shutil.copytree(ROOT / "docs" / "schemas", dest / "docs" / "schemas")
    shutil.copytree(ROOT / "docs" / "examples", dest / "docs" / "examples", ignore=shutil.ignore_patterns("variants"))
    shutil.copy2(ROOT / "requirements.txt", dest / "requirements.txt")
    return dest


def test_withdraw_report_passes_validator_and_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bundle_root = _clone_main_bundle(tmp_path)
    report_path = bundle_root / "docs" / "schemas" / "examples" / "report-manifest.example.json"
    wd_path = bundle_root / "docs" / "schemas" / "examples" / "report-withdrawal.example.json"

    rc = cli.main([
        "report", "withdraw",
        "--root", str(bundle_root),
        "--withdrawal-id", "WD-002",
        "--report", str(report_path),
        "--reason", "key_compromised",
        "--detail", "因測試金鑰外洩撤回既有報告，改由 followup run 重跑核准",
        "--test-lead", f"alice:{KEYS / 'alice.TEST_ONLY.pem'}",
        "--security-reviewer", f"heidi:{KEYS / 'heidi.TEST_ONLY.pem'}",
        "--withdrawn-at", "2026-10-08T09:00:00+08:00",
        "--customer-notified-at", "2026-10-08T10:00:00+08:00",
        "--out", str(wd_path),
        "--allow-test-keys",
        "--json",
    ])
    assert rc == 0
    wd = json.loads(capsys.readouterr().out)
    assert wd["withdrawal_id"] == "WD-002"
    assert wd["reason"] == "key_compromised"
    assert [s["role"] for s in wd["signers"]] == ["test_lead", "security_reviewer"]

    res = run_all(load_bundle(bundle_root))
    assert res.errors == [], res.errors


def test_withdraw_report_enforces_separation_timestamps_and_key_rules(tmp_path: Path) -> None:
    bundle_root = _clone_main_bundle(tmp_path)
    report_path = bundle_root / "docs" / "schemas" / "examples" / "report-manifest.example.json"
    alice_key = crypto.load_private_pem(KEYS / "alice.TEST_ONLY.pem")
    heidi_key = crypto.load_private_pem(KEYS / "heidi.TEST_ONLY.pem")
    dave_key = crypto.load_private_pem(KEYS / "dave.TEST_ONLY.pem")
    erin_old_key = crypto.load_private_pem(KEYS / "erin_old.TEST_ONLY.pem")

    # TEST ONLY key refused without allow_test_keys
    with pytest.raises(OpsError) as exc_test:
        withdraw_report(
            bundle_root,
            withdrawal_id="WD-010",
            report_manifest=report_path,
            reason="factual_error",
            detail="test",
            test_lead=SignerKey("alice", alice_key),
            security_reviewer=SignerKey("heidi", heidi_key),
            withdrawn_at="2026-10-08T09:00:00+08:00",
            allow_test_keys=False,
        )
    assert exc_test.value.exit_code == 4

    # Same person cannot sign both roles in team profile
    with pytest.raises(OpsError) as exc_sep:
        withdraw_report(
            bundle_root,
            withdrawal_id="WD-011",
            report_manifest=report_path,
            reason="factual_error",
            detail="test",
            test_lead=SignerKey("alice", alice_key),
            security_reviewer=SignerKey("alice", alice_key),
            withdrawn_at="2026-10-08T09:00:00+08:00",
            allow_test_keys=True,
        )
    assert exc_sep.value.exit_code == 5

    # Revoked key refused
    with pytest.raises(OpsError) as exc_rev:
        withdraw_report(
            bundle_root,
            withdrawal_id="WD-012",
            report_manifest=report_path,
            reason="factual_error",
            detail="test",
            test_lead=SignerKey("alice", alice_key),
            security_reviewer=SignerKey("erin", erin_old_key),
            withdrawn_at="2026-10-08T09:00:00+08:00",
            allow_test_keys=True,
        )
    assert exc_rev.value.exit_code == 4

    # Backdated withdrawal signed by a retired key (before its revocation time) is still refused (E-SIG-BACKDATED)
    early_report = tmp_path / "early-report.json"
    early_report.write_text(json.dumps({
        "report_id": "RPT-2026-09-09-001",
        "run_id": "run-2026-09-09-001",
        "generated_at": "2026-09-09T00:00:00+08:00",
    }), encoding="utf-8")
    with pytest.raises(OpsError) as exc_backdate:
        withdraw_report(
            bundle_root,
            withdrawal_id="WD-016",
            report_manifest=early_report,
            reason="factual_error",
            detail="backdated test",
            test_lead=SignerKey("alice", alice_key),
            security_reviewer=SignerKey("erin", erin_old_key),
            withdrawn_at="2026-09-10T09:00:00+08:00",
            allow_test_keys=True,
        )
    assert exc_backdate.value.exit_code == 4

    # Wrong role refused (dave is infrastructure_owner, not security_reviewer)
    with pytest.raises(OpsError) as exc_role:
        withdraw_report(
            bundle_root,
            withdrawal_id="WD-013",
            report_manifest=report_path,
            reason="factual_error",
            detail="test",
            test_lead=SignerKey("alice", alice_key),
            security_reviewer=SignerKey("dave", dave_key),
            withdrawn_at="2026-10-08T09:00:00+08:00",
            allow_test_keys=True,
        )
    assert exc_role.value.exit_code == 4

    # withdrawn_at before report generated_at refused
    with pytest.raises(OpsError) as exc_early:
        withdraw_report(
            bundle_root,
            withdrawal_id="WD-014",
            report_manifest=report_path,
            reason="factual_error",
            detail="test",
            test_lead=SignerKey("alice", alice_key),
            security_reviewer=SignerKey("heidi", heidi_key),
            withdrawn_at="2026-09-01T00:00:00+08:00",
            allow_test_keys=True,
        )
    assert exc_early.value.exit_code == 5

    # customer_notified_at before withdrawn_at refused
    with pytest.raises(OpsError) as exc_notif:
        withdraw_report(
            bundle_root,
            withdrawal_id="WD-015",
            report_manifest=report_path,
            reason="factual_error",
            detail="test",
            test_lead=SignerKey("alice", alice_key),
            security_reviewer=SignerKey("heidi", heidi_key),
            withdrawn_at="2026-10-08T09:00:00+08:00",
            customer_notified_at="2026-10-08T08:00:00+08:00",
            allow_test_keys=True,
        )
    assert exc_notif.value.exit_code == 5


def test_withdraw_report_allows_consolidated_lite_person(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "bundle" / "cfg"
    key_dir = tmp_path / "keys"
    passphrase = b"lite-withdraw-passphrase"
    at = "2026-10-01T10:00:00+00:00"
    init_single_host(
        cfg_dir,
        key_dir=key_dir,
        person_id="alice",
        repo_url="https://git.example.local/app",
        repo_owner="Alice",
        engagement_id="eng-lite-wd-001",
        mode="static",
        passphrase=passphrase,
        confirm=True,
        at=at,
    )
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps({
        "report_id": "RPT-2026-10-01-001",
        "engagement_id": "eng-lite-wd-001",
        "run_id": "run-2026-10-01-001",
        "generated_at": "2026-10-01T11:00:00+00:00",
    }), encoding="utf-8")
    alice_key = crypto.load_private_pem(key_dir / "alice.pem", passphrase)
    wd = withdraw_report(
        tmp_path / "bundle",
        withdrawal_id="WD-100",
        report_manifest=report_path,
        reason="factual_error",
        detail="單人 Lite 模式撤回測試",
        test_lead=SignerKey("alice", alice_key),
        security_reviewer=SignerKey("alice", alice_key),
        withdrawn_at="2026-10-01T12:00:00+00:00",
        config_dir="cfg",
    )
    out = tmp_path / "wd.json"
    write_withdrawal(out, wd)
    assert out.is_file()
    assert len(wd["signatures"]) == 2


def test_keys_impact_scans_bundle_and_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bundle_root = _clone_main_bundle(tmp_path)

    imp_alice = keys_impact(bundle_root, fingerprint=ALICE_FP)
    assert imp_alice.registry_entry is not None
    assert imp_alice.registry_entry["person_id"] == "alice"
    assert "run-2026-09-23-001" in imp_alice.affected_runs
    assert "RPT-2026-10-06-001" in imp_alice.affected_reports
    assert any(it.kind == "gate-record" for it in imp_alice.items)
    assert any(it.kind == "audit-event" for it in imp_alice.items)
    assert "followup" in imp_alice.recovery_guidance

    imp_z3 = keys_impact(bundle_root, fingerprint=Z3_FP)
    assert any(it.role_or_event == "audit_anchor:z3_countersignature" for it in imp_z3.items)
    assert "run-2026-09-23-001" in imp_z3.affected_runs

    rc = cli.main(["keys", "impact", "--root", str(bundle_root), "--fingerprint", ALICE_FP, "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["fingerprint"] == ALICE_FP
    assert "run-2026-09-23-001" in payload["affected_runs"]

    with pytest.raises(OpsError) as exc_bad:
        keys_impact(bundle_root, fingerprint="not-a-fingerprint")
    assert exc_bad.value.exit_code == 2


def test_expire_resumable_run_passes_audit_and_run_checks(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bundle_root = _clone_main_bundle(tmp_path)
    z3_key = crypto.load_private_pem(KEYS / "z3_executor.TEST_ONLY.pem")
    anchor_state = tmp_path / "anchor.state"
    run_id = "run-2026-10-20-001"
    audit_path = bundle_root / "docs" / "schemas" / "examples" / f"audit-event.{run_id}.example.jsonl"
    run_path = bundle_root / "docs" / "schemas" / "examples" / f"run.{run_id}.example.json"

    record = init_run(bundle_root, run_id=run_id, repo_commit=COMMIT, trigger="manual", plan="white_box")
    writer = AuditWriter(audit_path, run_id=run_id, engagement_id=record["engagement_id"], data_class=record["data_class"])
    cs = LocalCountersigner(anchor_state, z3_key)
    start_audit_log(writer, record, at="2026-10-20T10:00:00+08:00", countersigner=cs, allow_test_keys=True)

    # Transition RUNNING -> SUSPENDED before validity ends
    writer.append(
        "run_status_changed",
        ts="2026-10-21T10:00:00+08:00",
        actor={"kind": "system", "id": "run-controller"},
        node="START",
        zone="Z1",
        idempotency_key=f"{run_id}:START:suspend:1",
        payload={"from": "RUNNING", "to": "SUSPENDED", "reason": "awaiting operator"},
    )
    record["audit_anchors"].append(writer.anchor(ts="2026-10-21T10:00:00+08:00", node="START", zone="Z1", reason="checkpoint", countersigner=cs))
    record["status"] = "SUSPENDED"
    record["resume_node"] = "G1"
    write_run(run_path, record)

    # Attempting to expire BEFORE engagement.validity.not_after (2026-10-31T23:59:59+08:00) is refused
    with pytest.raises(OpsError) as exc_before:
        expire_resumable_run(
            bundle_root, writer, dict(record), at="2026-10-31T12:00:00+08:00",
            countersigner=cs, allow_test_keys=True,
        )
    assert exc_before.value.exit_code == 5

    # Expiring AFTER engagement.validity.not_after via CLI succeeds
    rc = cli.main([
        "run", "expire",
        "--root", str(bundle_root),
        "--run", str(run_path),
        "--audit-log", str(audit_path),
        "--z3-key", str(KEYS / "z3_executor.TEST_ONLY.pem"),
        "--anchor-state", str(anchor_state),
        "--at", "2026-11-01T00:30:00+08:00",
        "--allow-test-keys",
        "--json",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "COMPLETED_WITH_GAPS"
    assert any(g["kind"] == "expired" and g["ref"] == run_id for g in out["gaps"])

    # Verify with vchlib g_audit & g_runs: zero resume/status/gaps/chain/anchor errors for our run
    b = load_bundle(bundle_root)
    ctx = Ctx(b)
    rep = Report()
    g_audit(rep, ctx)
    g_runs(rep, ctx)
    my_errors = [
        e for e in rep.errors
        if (run_id in e.where or run_id in e.msg) and e.code in ("E-RUN-RESUME", "E-RUN-STATUS", "E-RUN-GAPS", "E-AUDIT-CHAIN", "E-AUDIT-ANCHOR-SIG")
    ]
    assert my_errors == [], my_errors


def test_expire_resumable_run_rejects_non_resumable_and_test_keys(tmp_path: Path) -> None:
    bundle_root = _clone_main_bundle(tmp_path)
    z3_key = crypto.load_private_pem(KEYS / "z3_executor.TEST_ONLY.pem")
    run_id = "run-2026-10-22-001"
    record = init_run(bundle_root, run_id=run_id, repo_commit=COMMIT, trigger="manual", plan="white_box")
    writer = AuditWriter(tmp_path / "audit.jsonl", run_id=run_id, engagement_id=record["engagement_id"], data_class=record["data_class"])
    cs = LocalCountersigner(tmp_path / "anchor.state", z3_key)

    # TEST ONLY key refused when allow_test_keys=False
    with pytest.raises(OpsError) as exc_tk:
        expire_resumable_run(bundle_root, writer, record, at="2026-11-01T00:30:00+08:00", countersigner=cs, allow_test_keys=False)
    assert exc_tk.value.exit_code == 4

    # RUNNING run cannot be closed via resume_expired
    with pytest.raises(Exception) as exc_state:
        expire_resumable_run(bundle_root, writer, record, at="2026-11-01T00:30:00+08:00", countersigner=cs, allow_test_keys=True)
    assert isinstance(exc_state.value, OpsError) and exc_state.value.exit_code == 7
