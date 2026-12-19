# SPDX-License-Identifier: Apache-2.0
"""Regression & acceptance tests for M1 orchestration skeleton (T-09, N-15, N-24, M1-X4; #151)."""

from __future__ import annotations

import ast
import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from test_gate_writer import INVARIANTS, key
from test_graph_g1_g0b import EVENING, EVENING_G1, Graph, outcome

from vibecheck import __main__ as cli
from vibecheck.audit import LocalCountersigner
from vibecheck.errors import IntegrityError
from vibecheck.graph import (
    EncryptedSerializer,
    PostgresCheckpointer,
    open_run_ledger,
    RunState,
    SqliteCheckpointer,
    StrictJsonSerializer,
    abort_run,
    generate_checkpoint_key,
    get_run_status,
    new_run_state,
    pg_advisory_lock_key,
    resume_run,
    start_run,
)
from vibecheck.keys import crypto
from vibecheck.gates import Approver
from vibecheck.models import validate_record
from vibecheck.runs.manifest import init_run

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "docs" / "examples"
KEYS = ROOT / "tests" / "fixtures" / "TEST_ONLY_private_keys"
ENGAGEMENT = EXAMPLES / "engagement.yaml"
KEY_REGISTRY = EXAMPLES / "key-registry.yaml"
TOOLKIT = EXAMPLES / "toolkit.yaml"
ALICE_KEY = KEYS / "alice.TEST_ONLY.pem"
Z3_KEY = KEYS / "z3_executor.TEST_ONLY.pem"
VALID_AT = "2026-10-15T12:00:00Z"
# #258, second part: a white_box run waits at G1 for its approvers; the runs here that go from run_init to m1_finish
# without a gate are Lane A runs, which nobody claims
LANE_A_CLI = ["--kind", "lane_a", "--trigger", "pull_request", "--pr-origin", "same_repo"]


def _countersigner(state_dir: Path) -> LocalCountersigner:
    """Every run is started, and goes on, with the anchor countersigner (#258): it ends with its run_end anchor."""
    return LocalCountersigner(Path(state_dir) / "z3-anchors.json", crypto.load_private_pem(Z3_KEY))


def _state(run_id: str, *, repo_path: str, repo_commit: str) -> RunState:
    """A run of the example engagement that has run no node: its run record is the one `run init` writes (#214)."""
    record = init_run(ROOT, run_id=run_id, repo_commit=repo_commit, trigger="manual", plan="white_box")
    return new_run_state(record, repo_path=repo_path, at=VALID_AT)


def test_only_lgapi_imports_langgraph() -> None:
    src_root = ROOT / "src" / "vibecheck"
    importers: list[str] = []
    for py_file in sorted(src_root.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                if any(alias.name == "langgraph" or alias.name.startswith("langgraph.") for alias in node.names):
                    importers.append(py_file.relative_to(ROOT).as_posix())
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if mod == "langgraph" or mod.startswith("langgraph."):
                    importers.append(py_file.relative_to(ROOT).as_posix())
    assert set(importers) == {"src/vibecheck/graph/lgapi.py"}


# ================================================================ 2. Serializers (LG-09 / LG-10)
def test_strict_json_serializer_rejects_pickle_and_encrypted_hides_plaintext(tmp_path: Path) -> None:
    ser = StrictJsonSerializer()
    # Both binary pickle and JSON-shaped payload under a disallowed type_tag must be rejected.
    for bad_payload in (b"\x80\x04\x95\x00", b'{"pwn": true}'):
        with pytest.raises(Exception) as exc:
            ser.loads_typed(("pickle", bad_payload))
        assert isinstance(exc.value, IntegrityError)

    key = generate_checkpoint_key()
    enc = EncryptedSerializer(key)
    db_path = tmp_path / "enc.sqlite"
    cp = SqliteCheckpointer(db_path, serializer=enc, durability="sync")
    secret_marker = "TOP-SECRET-CLIENT-REPO-MARKER-998877"
    st = _state("run-enc-001", repo_path=f"/private/{secret_marker}", repo_commit="a" * 40)
    assert st.engagement_id == "eng-acme-invoices-2026q4" and st.data_class == "C"
    saved = cp.put(thread_id=st.run_id, node="run_init", next_node="G0a_engagement_check", state=st)

    # Raw SQLite file must not contain plaintext secret marker (LG-10)
    raw_bytes = db_path.read_bytes()
    assert secret_marker.encode("utf-8") not in raw_bytes

    # Metadata validates against checkpoint-metadata.schema.json (authoritative=False)
    meta = cp.get_metadata(saved.checkpoint_id)
    assert meta is not None
    assert meta["authoritative"] is False
    validate_record("checkpoint-metadata", meta)

    # Tampered ciphertext raises IntegrityError
    with pytest.raises(Exception) as enc_exc:
        enc.loads_typed(("aesgcm+json", b"\x00" * 40))
    assert isinstance(enc_exc.value, IntegrityError)


# ================================================================ 3. Metadata repair & state_sha256 (LG-04 / LG-09)
def test_checkpoint_metadata_repair_and_tamper_detection(tmp_path: Path) -> None:
    db_path = tmp_path / "repair.sqlite"
    cp = SqliteCheckpointer(db_path, encryption_key=generate_checkpoint_key(), durability="sync")
    st = _state("run-rep-001", repo_path="/tmp/repo", repo_commit="b" * 40)
    # Simulate kill between checkpoint commit and metadata write (write_metadata=False)
    saved = cp.put(thread_id=st.run_id, node="run_init", next_node="G0a_engagement_check", state=st, write_metadata=False)
    assert cp.get_metadata(saved.checkpoint_id) is None

    # Insert an orphan metadata row too
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "INSERT INTO checkpoint_metadata (checkpoint_id, thread_id, metadata_json) VALUES (?, ?, ?)",
            ("cp-orphan", st.run_id, "{}"),
        )
        conn.commit()

    repaired = cp.repair_metadata(st.run_id)
    assert repaired == 2
    assert cp.get_metadata("cp-orphan") is None
    rebuilt = cp.get_metadata(saved.checkpoint_id)
    assert rebuilt is not None and rebuilt["state_sha256"] == saved.state_sha256
    validate_record("checkpoint-metadata", rebuilt)

    # Tampering stored state_sha256 triggers IntegrityError on load
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "UPDATE checkpoints SET state_sha256 = ? WHERE checkpoint_id = ?",
            ("sha256:" + "0" * 64, saved.checkpoint_id),
        )
        conn.commit()
    with pytest.raises(Exception) as tamper_exc:
        cp.get_latest(st.run_id)
    assert isinstance(tamper_exc.value, IntegrityError)


# ================================================================ 4. N-24 (D7): human initiator signature
def test_n24_rejects_unsigned_and_automation_run_start(tmp_path: Path) -> None:
    # Missing --sign on non-lane_a -> exit 5 (PolicyDenied)
    res_unsigned = start_run(
        state_dir=tmp_path / "s1",
        countersigner=_countersigner(tmp_path / "s1"),
        run_id="run-n24-unsigned",
        engagement_path=ENGAGEMENT,
        key_registry_path=KEY_REGISTRY,
        toolkit_path=TOOLKIT,
        root=ROOT,
        repo_path=tmp_path,
        repo_commit="c" * 40,
        run_kind="initial",
        allow_test_keys=True,
        at=VALID_AT,
    )
    assert not res_unsigned.ok and res_unsigned.exit_code == 5

    # Automation/service account (z3_executor) cannot initiate a human run -> exit 5 (PolicyDenied)
    res_auto = start_run(
        state_dir=tmp_path / "s2",
        countersigner=_countersigner(tmp_path / "s2"),
        run_id="run-n24-auto",
        engagement_path=ENGAGEMENT,
        key_registry_path=KEY_REGISTRY,
        toolkit_path=TOOLKIT,
        root=ROOT,
        repo_path=tmp_path,
        repo_commit="c" * 40,
        run_kind="initial",
        signer_id="z3-executor",
        signer_key_path=Z3_KEY,
        allow_test_keys=True,
        at=VALID_AT,
    )
    assert not res_auto.ok and res_auto.exit_code == 5

    # lane_a is exempt from --sign
    res_lane_a = start_run(
        state_dir=tmp_path / "s3",
        countersigner=_countersigner(tmp_path / "s3"),
        run_id="run-n24-lane-a",
        engagement_path=ENGAGEMENT,
        key_registry_path=KEY_REGISTRY,
        toolkit_path=TOOLKIT,
        root=ROOT,
        repo_path=tmp_path,
        repo_commit="c" * 40,
        run_kind="lane_a",
        trigger="pull_request",
        pr_origin="same_repo",
        allow_test_keys=True,
        at=VALID_AT,
    )
    assert res_lane_a.ok and res_lane_a.exit_code == 0 and res_lane_a.status == "COMPLETED"


# ================================================================ 5. N-15 (LG-05): a forged approval at the gate
def test_n15_rejects_a_forged_or_unsigned_approval_on_resume(tmp_path: Path) -> None:
    """The gate a run waits at is G1 of a black_box run (#258 removed the G0a interrupt and `--gate-record-id`). What
    passes it is the signature of a G1 approver of the engagement, with their own key: a resume with anything else is
    refused (exit 5), writes nothing and does not reach m1_finish. A G1 approval only the checkpoint has is refused in
    tests/test_g1_checkpoint_forgery.py and, on both stores, in tests/test_lgapi_1121_compat.py (LG-05)."""
    graph = Graph(tmp_path)
    finish_calls: list[str] = []
    assert outcome(graph.start(on_m1_finish=lambda st: finish_calls.append(st.run_id))) == (True, "WAITING_GATE", 0)
    assert finish_calls == []
    lines = graph.events()

    for forged in (Approver("frank", "app_owner", key("alice")),       # signed with a key that is not frank's
                   Approver("mallory", "app_owner", key("frank"))):    # a person who is no G1 approver
        refused = graph.resume(EVENING_G1, invariants=INVARIANTS, approvers=[forged],
                               on_m1_finish=lambda st: finish_calls.append(st.run_id))
        assert outcome(refused) == (False, "WAITING_GATE", 5)
        assert (graph.events(), finish_calls) == (lines, [])
    refused = graph.resume(EVENING_G1, invariants=INVARIANTS, on_m1_finish=lambda st: finish_calls.append(st.run_id))
    assert outcome(refused) == (True, "WAITING_GATE", 0)           # no approver: the run waits on
    assert (graph.events(), finish_calls) == (lines, [])

    # a properly signed approval: the run goes on and completes, once
    done = graph.approve(on_m1_finish=lambda st: finish_calls.append(st.run_id))
    assert outcome(done) == (True, "COMPLETED", 0)
    assert finish_calls == [graph.common["run_id"]]
    assert graph.gates() == [("G0a", "VERIFIED"), ("G1", "APPROVED"), ("G0b", "VERIFIED")]


# ================================================================ 6. M1-X4: node-boundary kill & resume
def test_m1_x4_kill_at_every_node_boundary_matches_baseline_with_zero_duplicates(tmp_path: Path) -> None:
    commit = "e" * 40
    # Uninterrupted baseline run
    base_dir = tmp_path / "baseline"
    base_res = start_run(
        state_dir=base_dir,
        countersigner=_countersigner(base_dir),
        run_id="run-m1x4-001",
        engagement_path=ENGAGEMENT,
        key_registry_path=KEY_REGISTRY,
        toolkit_path=TOOLKIT,
        root=ROOT,
        repo_path=tmp_path,
        repo_commit=commit,
        run_kind="lane_a",
        trigger="pull_request",
        pr_origin="same_repo",
        allow_test_keys=True,
        at=VALID_AT,
    )
    assert base_res.ok and base_res.state is not None
    baseline_hash = base_res.state["final_artifact_hash"]
    assert baseline_hash and baseline_hash.startswith("sha256:")

    # Interrupted run: killed after run_init, resumed & killed after G0a_engagement_check, then resumed to m1_finish
    kill_dir = tmp_path / "killed"
    side_effect_runs: list[str] = []

    step1 = start_run(
        state_dir=kill_dir,
        countersigner=_countersigner(kill_dir),
        run_id="run-m1x4-001",
        engagement_path=ENGAGEMENT,
        key_registry_path=KEY_REGISTRY,
        toolkit_path=TOOLKIT,
        root=ROOT,
        repo_path=tmp_path,
        repo_commit=commit,
        run_kind="lane_a",
        trigger="pull_request",
        pr_origin="same_repo",
        allow_test_keys=True,
        at=VALID_AT,
        stop_after_node="run_init",
        on_m1_finish=lambda st: side_effect_runs.append(st.run_id),
    )
    assert step1.ok and step1.status == "RUNNING" and side_effect_runs == []

    step2 = resume_run(
        state_dir=kill_dir,
        countersigner=_countersigner(kill_dir),
        run_id="run-m1x4-001",
        engagement_path=ENGAGEMENT,
        key_registry_path=KEY_REGISTRY,
        toolkit_path=TOOLKIT,
        root=ROOT,
        allow_test_keys=True,
        at=VALID_AT,
        stop_after_node="G0a_engagement_check",
        on_m1_finish=lambda st: side_effect_runs.append(st.run_id),
    )
    assert step2.ok and step2.status == "RUNNING" and side_effect_runs == []

    step3 = resume_run(
        state_dir=kill_dir,
        countersigner=_countersigner(kill_dir),
        run_id="run-m1x4-001",
        engagement_path=ENGAGEMENT,
        key_registry_path=KEY_REGISTRY,
        toolkit_path=TOOLKIT,
        root=ROOT,
        allow_test_keys=True,
        at=VALID_AT,
        on_m1_finish=lambda st: side_effect_runs.append(st.run_id),
    )
    assert step3.ok and step3.status == "COMPLETED" and step3.state is not None
    assert step3.state["final_artifact_hash"] == baseline_hash
    assert side_effect_runs == ["run-m1x4-001"]

    ledger = open_run_ledger(kill_dir, "run-m1x4-001")
    # Simulate in-node crash replay: re-emitting an already-recorded audit event & side effect must deduplicate (LG-07/LG-13).
    # The status change to COMPLETED is the one _close_run wrote with the run_end anchor (#258: every run has it).
    assert ledger.append_audit("run_completed", "run-m1x4-001:END:close:COMPLETED",
                               {"from": "RUNNING", "final_artifact_hash": baseline_hash}) is False
    assert ledger.record_side_effect("run-m1x4-001:m1_finish:emit_artifact", {"artifact_hash": baseline_hash}) is False
    audit_events = ledger.read_audit_events()
    keys = [e["idempotency_key"] for e in audit_events]
    # run_created and its anchor; G0a's config_loaded, key_registry_loaded, engagement_verified, gate_decision and its
    # anchor (gates.writer, #258 second part); the status change and the run_end anchor
    assert [e["event_type"] for e in audit_events] == [
        "run_created", "audit_anchor", "config_loaded", "key_registry_loaded", "engagement_verified", "gate_decision",
        "audit_anchor", "run_status_changed", "audit_anchor"]
    assert len(keys) == len(set(keys)) == 9
    assert len(ledger.read_side_effects()) == 1


def test_m1_x4_a_white_box_run_killed_at_every_node_boundary_before_g1_matches_the_baseline(tmp_path: Path) -> None:
    """M1-X4 on the nodes of a white_box run (#258, second part): killed after run_init and after G0a, resumed to G1,
    approved: the same artifact as the run nobody stopped, each gate decided once, the side effect run once."""
    baseline = Graph(tmp_path / "baseline")
    assert outcome(baseline.start(plan="white_box")) == (True, "WAITING_GATE", 0)
    done = baseline.approve()
    assert outcome(done) == (True, "COMPLETED", 0)

    graph = Graph(tmp_path / "killed")
    finished: list[str] = []
    record_finish = {"on_m1_finish": lambda state: finished.append(state.run_id)}
    assert outcome(graph.start(plan="white_box", stop_after_node="run_init", **record_finish)) == (True, "RUNNING", 0)
    assert outcome(graph.resume(EVENING, stop_after_node="G0a_engagement_check", **record_finish)) == (True, "RUNNING", 0)
    assert outcome(graph.resume(EVENING, **record_finish)) == (True, "WAITING_GATE", 0)
    assert finished == []
    resumed = graph.approve(**record_finish)
    assert outcome(resumed) == (True, "COMPLETED", 0)
    assert resumed.state["final_artifact_hash"] == done.state["final_artifact_hash"]
    assert finished == [resumed.run_id]
    assert graph.gates() == [("G0a", "VERIFIED"), ("G1", "APPROVED")]
    assert (graph.count("gate_decision", gate="G0a"), graph.count("gate_decision", gate="G1")) == (1, 1)
    assert graph.count("initiator_claim") == 1 and graph.errors() == []


# ================================================================ 7. PostgresCheckpointer (pg_advisory_lock)
class _FakePgCursor:
    def __init__(self, store: _FakePgConnection) -> None:
        self._store = store
        self._last_row: tuple[Any, ...] | None = None

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        q = " ".join(sql.split())
        self._store.executed.append((q, params))
        if q.startswith("SELECT pg_advisory_lock"):
            self._store.locks.append(("lock", params[0]))
        elif q.startswith("SELECT pg_advisory_unlock"):
            self._store.locks.append(("unlock", params[0]))
        elif q.startswith("INSERT INTO vch_checkpoints"):
            self._store.checkpoints.append(params)
        elif q.startswith("INSERT INTO vch_checkpoint_metadata"):
            self._store.metadata[str(params[0])] = str(params[2])
        elif q.startswith("SELECT checkpoint_id, parent_checkpoint_id"):
            tid = params[0]
            matches = [r for r in self._store.checkpoints if r[2] == tid]
            self._last_row = matches[-1] if matches else None
        elif q.startswith("SELECT metadata_json FROM vch_checkpoint_metadata"):
            val = self._store.metadata.get(str(params[0]))
            self._last_row = (val,) if val is not None else None
        elif q.startswith("DELETE FROM vch_checkpoint_metadata"):
            self._store.metadata.clear()
        elif q.startswith("DELETE FROM vch_checkpoints"):
            self._store.checkpoints = [r for r in self._store.checkpoints if r[2] != params[0]]

    def fetchone(self) -> tuple[Any, ...] | None:
        return self._last_row

    def close(self) -> None:
        pass


class _FakePgConnection:
    def __init__(self) -> None:
        self.executed: list[tuple[str, tuple[Any, ...]]] = []
        self.locks: list[tuple[str, Any]] = []
        self.checkpoints: list[tuple[Any, ...]] = []
        self.metadata: dict[str, str] = {}
        self.commits = 0

    def cursor(self) -> _FakePgCursor:
        return _FakePgCursor(self)

    def commit(self) -> None:
        self.commits += 1


def test_postgres_checkpointer_uses_pg_advisory_lock_and_roundtrips(tmp_path: Path) -> None:
    conn = _FakePgConnection()
    pg = PostgresCheckpointer(conn, encryption_key=generate_checkpoint_key(), durability="sync")
    pg.setup()
    res = start_run(
        state_dir=tmp_path / "pg",
        countersigner=_countersigner(tmp_path / "pg"),
        run_id="run-pg-001",
        engagement_path=ENGAGEMENT,
        key_registry_path=KEY_REGISTRY,
        toolkit_path=TOOLKIT,
        root=ROOT,
        repo_path=tmp_path,
        repo_commit="f" * 40,
        run_kind="lane_a",
        trigger="pull_request",
        pr_origin="same_repo",
        allow_test_keys=True,
        at=VALID_AT,
        checkpointer=pg,
    )
    assert res.ok and res.status == "COMPLETED"
    expected_key = pg_advisory_lock_key("run-pg-001")
    assert ("lock", expected_key) in conn.locks
    assert ("unlock", expected_key) in conn.locks
    assert conn.commits >= 3


# ================================================================ 8. CLI: run start / status / abort / resume
def test_cli_run_start_status_abort_and_resume(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    state_dir = tmp_path / "cli-state"

    # CLI run start (completed)
    rc = cli.main([
        "run", "start",
        "--state-dir", str(state_dir),
        "--run-id", "run-cli-001",
        "--root", str(ROOT),
        "--engagement", str(ENGAGEMENT),
        "--key-registry", str(KEY_REGISTRY),
        "--toolkit", str(TOOLKIT),
        "--repo", str(tmp_path),
        "--commit", "1" * 40,
        *LANE_A_CLI,
        "--at", VALID_AT,
        "--allow-test-keys",
        "--json",
        "--z3-key", str(Z3_KEY), "--anchor-state", str(state_dir / "z3-anchors.json"),
    ])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["status"] == "COMPLETED"

    # CLI run status --exit-code (COMPLETED -> 0)
    rc_st = cli.main(["run", "status", "run-cli-001", "--state-dir", str(state_dir), "--exit-code", "--json"])
    assert rc_st == 0
    assert json.loads(capsys.readouterr().out)["status"] == "COMPLETED"

    # CLI run status missing run -> 6
    assert cli.main(["run", "status", "run-missing", "--state-dir", str(state_dir)]) == 6
    capsys.readouterr()

    # Start a run paused after run_init, then abort it via CLI
    start_run(
        state_dir=state_dir,
        countersigner=_countersigner(state_dir),
        run_id="run-cli-abort",
        engagement_path=ENGAGEMENT,
        key_registry_path=KEY_REGISTRY,
        toolkit_path=TOOLKIT,
        root=ROOT,
        repo_path=tmp_path,
        repo_commit="2" * 40,
        run_kind="initial",
        signer_id="alice",
        signer_key_path=ALICE_KEY,
        allow_test_keys=True,
        at=VALID_AT,
        stop_after_node="run_init",
    )
    assert get_run_status(state_dir=state_dir, run_id="run-cli-abort", use_status_exit_code=True).exit_code == 12

    ab = abort_run(
        state_dir=state_dir,
        run_id="run-cli-abort",
        reason="operator stop",
        signer_id="alice",
        signer_key_path=ALICE_KEY,
        key_registry_path=KEY_REGISTRY,
        allow_test_keys=True,
        at=VALID_AT,
    )
    assert ab.ok and ab.status == "ABORTED"

    # Status --exit-code for ABORTED -> 14
    rc_ab_st = cli.main(["run", "status", "run-cli-abort", "--state-dir", str(state_dir), "--exit-code"])
    assert rc_ab_st == 14
    capsys.readouterr()

    # Cannot resume an ABORTED run -> exit 7
    rc_res = cli.main([
        "run", "resume", "run-cli-abort",
        "--state-dir", str(state_dir),
        "--engagement", str(ENGAGEMENT),
        "--key-registry", str(KEY_REGISTRY),
        "--toolkit", str(TOOLKIT),
        "--allow-test-keys",
    ])
    assert rc_res == 7
    capsys.readouterr()
