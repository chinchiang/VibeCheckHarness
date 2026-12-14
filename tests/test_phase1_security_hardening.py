# SPDX-License-Identifier: Apache-2.0
"""Phase 1 security fail-closed hardening tests (C-5, H-2, H-3, H-4, H-5, H-7)."""

from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path
from typing import Any

import pytest
from test_issue_212_s2_preconditions import drilled
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vibecheck import __main__ as cli
from vibecheck.audit import AuditConflict
from vibecheck.errors import PolicyDenied, ScopeViolation
from vibecheck.gates import assert_s2_can_execute, verify_g5_gate_record
from vibecheck.graph import RunLedger
from vibecheck.graph.runner import load_or_create_checkpoint_key
from vibecheck.keys import crypto
from vibecheck.policy import _in_roe_windows, resolve_target
from vibecheck.reporter import create_signed_feedback, render_b6_sarif


def _make_key_entry(person_id: str, role: str) -> tuple[Ed25519PrivateKey, dict[str, Any]]:
    key = Ed25519PrivateKey.generate()
    raw_pub = crypto.raw_public(key.public_key())
    return key, {
        "person_id": person_id,
        "roles": [role],
        "fingerprint": crypto.fingerprint(raw_pub),
        "public_key": crypto.b64(raw_pub),
        "not_before": "2020-01-01T00:00:00Z",
        "not_after": "2035-01-01T00:00:00Z",
        "revoked_at": None,
        "revocation_reason": None,
    }


def test_c5_g5_gate_cryptographic_verification_and_dual_approval() -> None:
    """C-5: assert_s2_can_execute cryptographically verifies G5 GateRecord signatures, outcome, and dual approval."""
    k1, e1 = _make_key_entry("alice", "test_lead")
    k2, e2 = _make_key_entry("bob", "security_reviewer")
    registry = {"entries": [e1, e2]}

    base_rec: dict[str, Any] = {
        "gate_record_id": "GR-G5-001",
        "run_id": "run-s2-1",
        "gate": "G5",
        "outcome": "APPROVED",
        "decided_at": "2026-12-13T00:00:00Z",
        "signatures": [],
    }
    sig1 = crypto.sign_document(base_rec, "alice", k1)
    sig2 = crypto.sign_document(base_rec, "bob", k2)
    single_signed = dict(base_rec, signatures=[sig1])
    dual_signed = dict(base_rec, signatures=[sig1, sig2])

    # Single signature passes single-approval mode, rejected when dual approval required
    assert verify_g5_gate_record(single_signed, registry=registry, expected_gate_record_id="GR-G5-001", expected_run_id="run-s2-1") == ("alice",)
    with pytest.raises(PolicyDenied, match="2 distinct human approver"):
        assert_s2_can_execute(
            job_id="job-s2",
            g5_gate_record_id="GR-G5-001",
            snapshots=drilled("tgt-db", at="2026-12-12T00:00:00Z"),
            target_id="tgt-db",
            now="2026-12-13T00:00:00Z",
            gate_record=single_signed,
            registry=registry,
            expected_run_id="run-s2-1",
            require_dual_approval=True,
        )

    # Dual-signed valid record passes
    assert_s2_can_execute(
        job_id="job-s2",
        g5_gate_record_id="GR-G5-001",
        snapshots=drilled("tgt-db", at="2026-12-12T00:00:00Z"),
        target_id="tgt-db",
        now="2026-12-13T00:00:00Z",
        gate_record=dual_signed,
        registry=registry,
        expected_run_id="run-s2-1",
        require_dual_approval=True,
    )

    # Unsigned or forged signature rejected
    with pytest.raises(PolicyDenied, match="no Ed25519 signatures"):
        verify_g5_gate_record(base_rec, registry=registry)
    forged = dict(base_rec, signatures=[dict(sig1, value="A" * 86 + "==")])
    with pytest.raises(PolicyDenied, match="invalid Ed25519 signature"):
        verify_g5_gate_record(forged, registry=registry)
    rejected_outcome = dict(dual_signed, outcome="REJECTED")
    with pytest.raises(PolicyDenied, match="APPROVED"):
        verify_g5_gate_record(rejected_outcome, registry=registry)


def test_h3_policy_resolve_target_port_base_path_and_window_fail_closed() -> None:
    """H-3: resolve_target enforces port and base_url path prefix; _in_roe_windows fails closed on empty/start==end."""
    roe = {
        "targets": [{"target_id": "tgt-1", "kind": "http", "base_url": "https://api.example.com:8443/staging"}],
        "exclusions": {"hosts": [], "paths": []},
    }
    assert resolve_target(roe, "https://api.example.com:8443/staging/invoices")["target_id"] == "tgt-1"

    # Wrong port rejected
    with pytest.raises(ScopeViolation):
        resolve_target(roe, "https://api.example.com/staging/invoices")
    # Outside base path prefix rejected
    with pytest.raises(ScopeViolation):
        resolve_target(roe, "https://api.example.com:8443/prod/invoices")
    with pytest.raises(ScopeViolation):
        resolve_target(roe, "https://api.example.com:8443/staging-other/invoices")

    # Empty windows or start == end fail closed
    now = dt.datetime(2026, 12, 13, 12, 0, tzinfo=dt.timezone.utc)
    assert _in_roe_windows(now, []) is False
    assert _in_roe_windows(now, [{"days": ["sun"], "start": "00:00", "end": "00:00", "tz": "UTC"}]) is False


def test_h2_run_ledger_audit_conflict_invalid_commit_and_key_mode(tmp_path: Path) -> None:
    """H-2: RunLedger raises AuditConflict on differing payload for same key, rejects non-40-hex commit, chmods .checkpoint.key."""
    ledger = RunLedger(tmp_path, "run-h2-01", engagement_id="eng-h2")
    with pytest.raises(PolicyDenied, match="40-hex repo_commit"):
        ledger.append_audit("run_created", "run-h2-01:init", {"repo_commit": "not-a-sha"})

    assert ledger.append_audit("run_created", "run-h2-01:init", {"repo_commit": "a" * 40}) is True
    with pytest.raises(AuditConflict, match="different content"):
        ledger.append_audit("run_created", "run-h2-01:init", {"repo_commit": "b" * 40})

    load_or_create_checkpoint_key(tmp_path)
    kf = tmp_path / ".checkpoint.key"
    assert kf.is_file()
    if sys.platform != "win32":
        assert (kf.stat().st_mode & 0o777) == 0o600


def test_h4_h5_h7_feedback_cosign_sarif_open_info_and_no_window_check_removed(tmp_path: Path) -> None:
    """H-4/H-5/H-7: unverified co_signed_by stays underReview, SARIF UNCORROBORATED->open & info->none, --no-window-check removed."""
    key_path = tmp_path / "alice.pem"
    key_path.write_bytes(crypto.new_private_pem())
    fp = "sha256:" + "f" * 64

    # Without co_signer_private_key_path, co_signed_by metadata alone MUST NOT grant accepted
    fb = create_signed_feedback(
        feedback_id="FB-010",
        engagement_id="eng-1",
        run_id="run-1",
        cluster_id="K-001",
        fingerprint=fp,
        label="false_positive",
        reason="Unverified co-signer claim",
        signer_id="alice",
        signer_role="app_owner",
        private_key_path=key_path,
        co_signed_by={"person_id": "bob", "role": "security_reviewer", "key_fingerprint": "ed25519:SHA256:" + "A" * 43},
    )
    assert fb["sarif_suppression"] == "underReview"

    # H-5: SARIF UNCORROBORATED -> open/none; LIKELY+info -> fail/none; superseded verdict ignored
    sarif = render_b6_sarif(
        run_record={"run_id": "run-1", "repo_commit": "a" * 40},
        clusters=[
            {"cluster_id": "K-1", "fingerprint": fp, "cwe_bucket": "other", "severity": "info"},
            {"cluster_id": "K-2", "fingerprint": "sha256:" + "2" * 64, "cwe_bucket": "authz", "severity": "info"},
        ],
        verdicts=[
            {"cluster_id": "K-1", "status": "CONFIRMED_EXECUTABLE", "superseded_by": "V-1-2"},
            {"cluster_id": "K-1", "status": "UNCORROBORATED", "severity": "info"},
            {"cluster_id": "K-2", "status": "LIKELY", "severity": "info"},
        ],
    )
    by_cid = {r["properties"]["vc_cluster_id"]: r for r in sarif["runs"][0]["results"]}
    assert (by_cid["K-1"]["kind"], by_cid["K-1"]["level"]) == ("open", "none")
    assert (by_cid["K-2"]["kind"], by_cid["K-2"]["level"]) == ("fail", "none")

    # H-7: --no-window-check removed from `roe verify` CLI
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["roe", "verify", "roe.yaml", "--no-window-check"])
    assert exc_info.value.code == 2
