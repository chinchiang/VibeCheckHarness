# SPDX-License-Identifier: Apache-2.0
"""#158 items 2 & 3: RunLedger AuditWriter hash chain + Z3 countersigner, and checkpoint state_sha256 == run.json content_hash."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vibecheck.audit import LocalCountersigner, verify_audit_log
from vibecheck.errors import PolicyDenied
from vibecheck.graph import (
    RunLedger,
    SqliteCheckpointer,
    generate_checkpoint_key,
    new_run_state,
    run_record_content_hash,
    run_state_to_run_record,
    state_content_hash,
)
from vibecheck.keys import crypto
from vibecheck.keys.canonical import content_hash
from vibecheck.models import validate_record
from vibecheck.runs.manifest import init_run

ROOT = Path(__file__).resolve().parents[1]


def test_issue_158_item2_run_ledger_produces_verifiable_audit_hash_chain_and_anchor(tmp_path: Path) -> None:
    """#158 #2: RunLedger.append_audit + anchor_audit emits schema-valid hash-chained audit.jsonl passing verify_audit_log."""
    z3_key = Ed25519PrivateKey.generate()
    z3_raw_pub_b64 = crypto.b64(crypto.raw_public(z3_key.public_key()))
    z3_fp = crypto.fingerprint(crypto.raw_public(z3_key.public_key()))
    registry = {
        "entries": [{
            "person_id": crypto.ANCHOR_SIGNER,
            "roles": ["z3_executor"],
            "fingerprint": z3_fp,
            "public_key": z3_raw_pub_b64,
            "not_before": "2020-01-01T00:00:00Z",
            "not_after": "2035-01-01T00:00:00Z",
            "revoked_at": None,
            "revocation_reason": None,
        }],
    }
    countersigner = LocalCountersigner(tmp_path / "z3-counter.json", z3_key)

    ledger = RunLedger(
        tmp_path,
        "run-158-audit-01",
        engagement_id="eng-158-01",
        data_class="C",
        countersigner=countersigner,
    )
    assert ledger.append_audit("run_created", "run-158-audit-01:init", {"repo_commit": "a" * 40, "run_kind": "initial"}) is True
    assert ledger.append_audit("g0a_verified", "run-158-audit-01:g0a", {"engagement_hash": "sha256:" + "b" * 64}) is True
    assert ledger.append_audit("run_completed", "run-158-audit-01:finish", {"final_artifact_hash": "sha256:" + "c" * 64}) is True

    # Idempotency dedup returns False and does not duplicate
    assert ledger.append_audit("run_completed", "run-158-audit-01:finish", {"final_artifact_hash": "sha256:" + "c" * 64}) is False

    anchor_ref = ledger.anchor_audit(node="END", reason="run_completed")
    assert anchor_ref["seq"] == 4
    assert anchor_ref["line_sha256"].startswith("sha256:")

    events = ledger.read_audit_events()
    assert [e["seq"] for e in events] == [1, 2, 3, 4]
    assert events[-1]["event_type"] == "audit_anchor"
    for ev in events:
        validate_record("audit-event", ev)

    # Full chain + Z3 countersignature passes `verify_audit_log` (backing `vibecheck audit verify`)
    ver = verify_audit_log(ledger.audit_path, registry=registry)
    assert ver.ok is True
    assert ver.events_checked == 4 and ver.anchors_checked == 1

    # Missing countersigner fails closed
    bare_ledger = RunLedger(tmp_path, "run-158-no-cs", engagement_id="eng-158-01")
    with pytest.raises(PolicyDenied, match="AnchorCountersigner"):
        bare_ledger.anchor_audit(node="END", reason="run_completed")


def test_issue_158_item3_checkpoint_state_sha256_matches_persisted_run_record_content_hash(tmp_path: Path) -> None:
    """#158 #3: checkpoint_metadata.state_sha256 equals content_hash(run.json) via unified run_state_to_run_record."""
    # The run record is the one `run init` writes for the example engagement (#214): a RunState has one.
    record = init_run(ROOT, run_id="run-158-hash-01", repo_commit="1" * 40, trigger="manual", plan="white_box")
    state = new_run_state(record, repo_path="/repo", at="2026-12-13T00:00:00Z").model_copy(update={
        "status": "COMPLETED",
        "current_node": "m1_finish",
        "completed_nodes": ["run_init", "G0a_engagement_check", "m1_finish"],
        "updated_at": "2026-12-13T00:01:00Z",
    })

    ledger = RunLedger(tmp_path, state.run_id, engagement_id=state.engagement_id)
    ledger.write_snapshot(state)
    persisted = json.loads(ledger.snapshot_path.read_text(encoding="utf-8"))

    cp_store = SqliteCheckpointer(tmp_path / "checkpoints.sqlite", encryption_key=generate_checkpoint_key())
    saved = cp_store.put(
        thread_id=state.thread_id,
        node="m1_finish",
        next_node=None,
        state=state,
    )

    expected_hash = content_hash(persisted)
    assert saved.state_sha256 == expected_hash
    assert state_content_hash(state) == expected_hash
    assert run_record_content_hash(run_state_to_run_record(state)) == expected_hash
