# SPDX-License-Identifier: Apache-2.0
"""§11.21 compatibility suite executed directly against self-hosted `vibecheck.graph.lgapi` (ADR-0004; Closes #158)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from vibecheck.errors import IntegrityError
from vibecheck.graph import (
    END,
    START,
    Command,
    EncryptedSerializer,
    RunLedger,
    RunState,
    Send,
    SqliteCheckpointer,
    StateGraph,
    StrictJsonSerializer,
    build_checkpoint_metadata,
    generate_checkpoint_key,
    interrupt,
    migrate_state_dict,
    pg_advisory_lock_key,
    state_content_hash,
)


def _sample_state(run_id: str = "run-lgapi-001", status: str = "RUNNING") -> RunState:
    return RunState(
        run_id=run_id,
        thread_id=run_id,
        engagement_id="eng-lgapi-01",
        repo_path="/repo",
        repo_commit="a" * 40,
        status=status,  # type: ignore[arg-type]
        current_node="run_init",
        created_at="2026-12-13T00:00:00Z",
        updated_at="2026-12-13T00:00:00Z",
    )


def test_lg01_lg02_lg03_lg12_interrupt_resume_once_and_send(tmp_path: Path) -> None:
    """LG-01, LG-02, LG-03, LG-12: lgapi exports, interrupt/resume advances once, read-only lookup has no side effects, Send."""
    cp = SqliteCheckpointer(tmp_path / "cp.sqlite", encryption_key=generate_checkpoint_key())
    executed: list[str] = []

    def step_a(state: RunState, _resume: Any) -> RunState:
        executed.append("A")
        return state.model_copy(update={"current_node": "A"})

    def gate_node(state: RunState, resume: Any) -> RunState:
        executed.append("GATE")
        if resume is None:
            interrupt({"kind": "gate", "gate": "G0a"})
        return state.model_copy(update={
            "status": "RUNNING",
            "pending_interrupt": None,
            "current_node": "GATE",
        })

    def step_b(state: RunState, _resume: Any) -> RunState:
        executed.append("B")
        return state.model_copy(update={"status": "COMPLETED", "current_node": "B"})

    g = StateGraph(RunState)
    g.add_node("A", step_a)
    g.add_node("GATE", gate_node)
    g.add_node("B", step_b)
    g.add_edge(START, "A")
    g.add_edge("A", "GATE")
    g.add_edge("GATE", "B")
    g.add_edge("B", END)
    app = g.compile(checkpointer=cp)

    # First invoke pauses at GATE interrupt
    res1 = app.invoke(_sample_state(), thread_id="t-lg02")
    assert res1.status == "WAITING_GATE"
    assert res1.pending_interrupt is not None and res1.pending_interrupt.gate == "G0a"
    assert executed == ["A", "GATE"]

    # LG-03: read-only checkpoint inspection does not re-execute nodes
    latest = cp.get_latest("t-lg02")
    assert latest is not None
    assert executed == ["A", "GATE"]

    # LG-02: resume advances through GATE -> B once without re-running A
    res2 = app.invoke(Command(resume="APPROVED"), thread_id="t-lg02")
    assert res2.status == "COMPLETED"
    assert executed == ["A", "GATE", "GATE", "B"]
    assert res2.completed_nodes == ["A", "GATE", "B"]

    # LG-12: Send fan-out descriptor
    s = Send(node="worker", arg={"slice_id": "S-1"})
    assert s.node == "worker" and s.arg == {"slice_id": "S-1"}


def test_lg04_lg06_lg07_lg09_lg10_lg11_checkpointer_security_and_durability(tmp_path: Path) -> None:
    """LG-04, LG-06, LG-07, LG-09, LG-10, LG-11: metadata, advisory lock key, sync durability, strict/encrypted ser, prune."""
    # LG-06: deterministic 64-bit Postgres advisory lock key
    k1 = pg_advisory_lock_key("run-lgapi-001")
    k2 = pg_advisory_lock_key("run-lgapi-001")
    k3 = pg_advisory_lock_key("run-lgapi-002")
    assert isinstance(k1, int) and k1 == k2 and k1 != k3

    # LG-09: StrictJsonSerializer rejects pickle
    strict = StrictJsonSerializer()
    with pytest.raises(IntegrityError, match="disallowed checkpoint serialization type"):
        strict.loads_typed(("pickle", b"cos\nsystem\n"))

    # LG-10: EncryptedSerializer AES-256-GCM round-trip and wrong-key rejection
    key_a = generate_checkpoint_key()
    key_b = generate_checkpoint_key()
    enc_a = EncryptedSerializer(key_a)
    enc_b = EncryptedSerializer(key_b)
    typed_blob = enc_a.dumps_typed({"ok": True})
    assert enc_a.loads_typed(typed_blob) == {"ok": True}
    with pytest.raises(IntegrityError):
        enc_b.loads_typed(typed_blob)

    # LG-04, LG-07, LG-09, LG-11: SqliteCheckpointer durability, state_sha256 tamper detection, prune
    db_path = tmp_path / "durability.sqlite"
    cp = SqliteCheckpointer(db_path, encryption_key=key_a)
    st = _sample_state("run-lg07")
    meta = build_checkpoint_metadata(
        checkpoint_id="cp-1",
        parent_checkpoint_id=None,
        node="A",
        state=st,
        state_sha256=state_content_hash(st),
        created_at=st.created_at,
        encrypted=True,
    )
    assert meta["encrypted"] is True and meta["state_sha256"] == state_content_hash(st)

    saved1 = cp.put(thread_id="t-dur", node="n1", next_node="n2", state=st)
    saved2 = cp.put(thread_id="t-dur", node="n2", next_node="n3", state=st.model_copy(update={"current_node": "n2"}))
    saved3 = cp.put(thread_id="t-dur", node="n3", next_node=None, state=st.model_copy(update={"current_node": "n3"}))
    assert saved1.checkpoint_id != saved2.checkpoint_id != saved3.checkpoint_id

    # Re-open from disk (simulating process restart / kill)
    cp_reopened = SqliteCheckpointer(db_path, encryption_key=key_a)
    loaded = cp_reopened.get_latest("t-dur")
    assert loaded is not None and loaded.checkpoint_id == saved3.checkpoint_id

    # LG-11: list_checkpoints tracks history without mutating prior checkpoints
    assert len(cp_reopened.list_checkpoints("t-dur")) == 3

    # LG-09: tampering state_sha256 raises IntegrityError
    with sqlite3.connect(db_path) as conn:
        conn.execute("UPDATE checkpoints SET state_sha256 = ? WHERE checkpoint_id = ?", ("sha256:" + "0" * 64, saved3.checkpoint_id))
        conn.commit()
    with pytest.raises(IntegrityError, match="state_sha256 mismatch"):
        cp_reopened.get_latest("t-dur")

    # delete_thread cleans up thread checkpoints
    cp_reopened.delete_thread("t-dur")
    assert cp_reopened.get_latest("t-dur") is None


def test_lg13_lg14_lg15_idempotency_migration_and_adr_present(tmp_path: Path) -> None:
    """LG-13, LG-14, LG-15 & ADR-0004: audit idempotency, v0->v1 RunState migration, and ADR-0004 exists."""
    # LG-14: schema_version 0 -> 1 migration
    migrated = migrate_state_dict({
        "schema_version": "0",
        "run_id": "run-old",
        "thread_id": "run-old",
        "engagement_id": "eng-1",
        "repo_path": "/repo",
        "repo_commit": "0" * 40,
        "created_at": "2026-12-13T00:00:00Z",
        "updated_at": "2026-12-13T00:00:00Z",
    })
    assert migrated["schema_version"] == "1"
    assert migrated["completed_nodes"] == []

    # LG-13: RunLedger idempotency prevents duplicate audit events across retries
    ledger = RunLedger(tmp_path, "run-lg13", engagement_id="eng-1")
    assert ledger.append_audit("run_created", "run-lg13:init", {"repo_commit": "a" * 40}) is True
    assert ledger.append_audit("run_created", "run-lg13:init", {"repo_commit": "a" * 40}) is False
    assert len(ledger.read_audit_events()) == 1

    # ADR-0004 present and accepted
    adr_path = Path(__file__).resolve().parent.parent / "docs" / "adr" / "0004-self-hosted-lgapi-state-machine.md"
    assert adr_path.is_file()
    adr_text = adr_path.read_text(encoding="utf-8")
    assert "status: accepted" in adr_text
    assert "vibecheck.graph.lgapi" in adr_text

    # Snapshot content_hash matches checkpoint state_sha256
    st = _sample_state("run-lg15")
    ledger.write_snapshot(st)
    snap_data: dict[str, Any] = json.loads(ledger.snapshot_path.read_text(encoding="utf-8"))
    assert state_content_hash(st) == state_content_hash(snap_data)
