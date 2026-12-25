# SPDX-License-Identifier: Apache-2.0
"""§11.21 compatibility suite executed directly against self-hosted `vibecheck.graph.lgapi` (ADR-0004; Closes #158)."""

from __future__ import annotations

import json
import os
import signal
import sqlite3
import subprocess
import sys
import uuid
from contextlib import nullcontext
from pathlib import Path
from typing import Any

import pytest
from pgtest import only_one
from test_audit_log import bundle_copy
from test_g0b_gate_writer import EVENING
from test_g1_checkpoint_forgery import approved_g1
from test_gate_writer import INVARIANTS, key
from test_graph_g1_g0b import EVENING_G1

from vibecheck.audit import LocalCountersigner
from vibecheck.gates import Approver
from vibecheck.errors import IntegrityError
from vibecheck.graph import (
    END,
    START,
    Command,
    EncryptedSerializer,
    PostgresCheckpointer,
    RunLedger,
    RunState,
    Send,
    SqliteCheckpointer,
    StateGraph,
    StrictJsonSerializer,
    abort_run,
    build_checkpoint_metadata,
    generate_checkpoint_key,
    get_run_status,
    interrupt,
    migrate_state_dict,
    new_run_state,
    pg_advisory_lock_key,
    resume_run,
    start_run,
    state_content_hash,
)
from vibecheck.graph.state import checkpoint_payload, run_record_content_hash, run_state_to_run_record
from vibecheck.runs.manifest import init_run
from vibecheck.keys import crypto


def _sample_state(run_id: str = "run-lgapi-001", status: str = "RUNNING") -> RunState:
    """A run of the example engagement at its first node: its run record is the one `run init` writes (#214)."""
    record = init_run(Path(__file__).resolve().parents[1], run_id=run_id, repo_commit="a" * 40, trigger="manual",
                      plan="white_box")
    return new_run_state(record, repo_path="/repo", at="2026-12-13T00:00:00Z").model_copy(
        update={"status": status, "current_node": "run_init"})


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
    """LG-13, LG-14, LG-15 & ADR-0004: audit idempotency, a state of an older schema_version is refused (the fallback
    08 section 11.21 gives for LG-14: no resume across versions), and ADR-0004 exists."""
    # LG-14: a payload written before schema_version 2 has no run record in it; it is refused, not guessed at
    for version in ("0", "1"):
        with pytest.raises(IntegrityError, match="cannot be resumed"):
            migrate_state_dict({
                "schema_version": version,
                "run_id": "run-old",
                "thread_id": "run-old",
                "engagement_id": "eng-1",
                "repo_path": "/repo",
                "repo_commit": "0" * 40,
                "created_at": "2026-12-13T00:00:00Z",
                "updated_at": "2026-12-13T00:00:00Z",
            })
    current = checkpoint_payload(_sample_state("run-lg14"))
    assert migrate_state_dict(current) == current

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
    assert snap_data == run_state_to_run_record(st)


# ====================================================================================================================
# Both checkpointers (issue #214, item 2). Until 2026-12-15 everything above ran on SqliteCheckpointer only, the
# PostgresCheckpointer had only ever met a fake connection, LG-05 was missing and a "crash" was `stop_after_node`.
#
# The PostgreSQL half runs when VCH_TEST_POSTGRES_DSN names a database (psycopg, requirements-pg.txt) and is skipped
# otherwise; with VCH_REQUIRE_POSTGRES=1 (the CI job) a missing DSN, driver or server is a failure, not a skip.
ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "docs" / "examples"
ALICE_KEY = ROOT / "tests" / "fixtures" / "TEST_ONLY_private_keys" / "alice.TEST_ONLY.pem"
Z3_KEY = ROOT / "tests" / "fixtures" / "TEST_ONLY_private_keys" / "z3_executor.TEST_ONLY.pem"
AT = "2026-10-15T12:00:00Z"
PG_DSN_ENV, PG_REQUIRED_ENV = "VCH_TEST_POSTGRES_DSN", "VCH_REQUIRE_POSTGRES"
NODES = ("run_init", "G0a_engagement_check", "m1_finish")


class Store:
    """One checkpoint store, opened as often as a test needs: every `open()` is a new connection, as a new process
    would make. Thread ids carry a random suffix, because a PostgreSQL database outlives the test."""

    def __init__(self, kind: str, tmp_path: Path) -> None:
        self.kind, self.tmp_path = kind, tmp_path
        self.key = generate_checkpoint_key()
        self.suffix = uuid.uuid4().hex[:10]
        self.threads: set[str] = set()
        self._connections: list[Any] = []

    def thread(self, name: str) -> str:
        thread_id = f"{name}-{self.suffix}"
        self.threads.add(thread_id)
        return thread_id

    def connect(self) -> Any:
        if self.kind == "sqlite":
            connection = sqlite3.connect(self.tmp_path / "checkpoints.sqlite")
        else:
            import psycopg

            connection = psycopg.connect(os.environ[PG_DSN_ENV])
        self._connections.append(connection)
        return connection

    def open(self, *, encrypted: bool = True) -> Any:
        key = self.key if encrypted else None
        if self.kind == "sqlite":
            return SqliteCheckpointer(self.tmp_path / "checkpoints.sqlite", encryption_key=key)
        checkpointer = PostgresCheckpointer(self.connect(), encryption_key=key)
        checkpointer.setup()
        return checkpointer

    def execute(self, sql: str, params: tuple[Any, ...]) -> None:
        """`sql` is written for PostgreSQL (vch_checkpoints, %s); the SQLite spelling is derived from it."""
        connection = self.connect()
        if self.kind == "sqlite":
            sql = sql.replace("vch_checkpoints", "checkpoints").replace("%s", "?")
        cursor = connection.cursor()
        cursor.execute(sql, params)
        connection.commit()

    def child_config(self) -> dict[str, Any]:
        return {"kind": self.kind, "key": self.key.hex(), "db": str(self.tmp_path / "checkpoints.sqlite"),
                "dsn": os.environ.get(PG_DSN_ENV)}

    def close(self) -> None:
        try:
            if self.kind == "postgres" and self.threads:
                cleaner = self.open()
                for thread_id in self.threads:
                    cleaner.delete_thread(thread_id)
        finally:
            for connection in self._connections:
                connection.close()


def postgres_unavailable() -> str | None:
    if not os.environ.get(PG_DSN_ENV):
        return f"{PG_DSN_ENV} is not set"
    try:
        import psycopg
    except ImportError:
        return "psycopg is not installed (requirements-pg.txt)"
    try:
        psycopg.connect(os.environ[PG_DSN_ENV], connect_timeout=5).close()
    except psycopg.Error as exc:
        return f"cannot connect to {PG_DSN_ENV}: {type(exc).__name__}"
    return None


@pytest.fixture(params=["sqlite", "postgres"])
def store(request, tmp_path):
    if request.param == "postgres":
        reason = postgres_unavailable()
        if reason is not None:
            if os.environ.get(PG_REQUIRED_ENV) == "1":
                pytest.fail(f"{PG_REQUIRED_ENV}=1 but {reason}")
            pytest.skip(reason)
    with only_one() if request.param == "postgres" else nullcontext():
        opened = Store(request.param, tmp_path)
        yield opened
        opened.close()


def run_arguments(state_dir: Path, run_id: str, **more: Any) -> dict[str, Any]:
    """With the anchor countersigner (#258: every run is started, and goes on, with it)."""
    countersigner = LocalCountersigner(state_dir / "z3-anchors.json", crypto.load_private_pem(Z3_KEY))
    return {"countersigner": countersigner, "state_dir": state_dir, "run_id": run_id, "engagement_path": EXAMPLES / "engagement.yaml",
            "key_registry_path": EXAMPLES / "key-registry.yaml", "toolkit_path": EXAMPLES / "toolkit.yaml",
            "allow_test_keys": True, "at": AT, "root": ROOT, **more}


# #258, second part: a white_box run waits at G1 for its approvers. The runs killed here go from run_init to m1_finish
# without a gate: they are Lane A runs, which nobody claims
LANE_A = {"run_kind": "lane_a", "trigger": "pull_request", "pr_origin": "same_repo"}


def start(state_dir: Path, run_id: str, **more: Any) -> Any:
    return start_run(**run_arguments(state_dir, run_id, repo_path=state_dir, repo_commit="a" * 40, **LANE_A, **more))


def events_of(state_dir: Path, run_id: str) -> list[dict[str, Any]]:
    path = state_dir / "runs" / run_id / "audit.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    return [json.loads(line) for line in lines if line.strip()]


def audit_types(state_dir: Path, run_id: str) -> list[str]:
    path = state_dir / "runs" / run_id / "audit.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    return [json.loads(line)["event_type"] for line in lines if line.strip()]


def record_hash(state_dir: Path, run_id: str) -> str | None:
    path = state_dir / "runs" / run_id / "run.json"
    return run_record_content_hash(json.loads(path.read_text(encoding="utf-8"))) if path.exists() else None


def stopped_at_g1(store: Any, tmp_path: Path, name: str, **more: Any) -> tuple[str, dict[str, Any]]:
    """A black_box run on a bundle copy (its invariants drafted for this thread), waiting at G1 (#258: G1 is the gate a
    run stops at; the G0a interrupt is gone). Returns the run id and what `resume_run` takes for it."""
    run_id = store.thread(name)
    root = bundle_copy(tmp_path)
    invariants = root / INVARIANTS
    invariants.write_text(invariants.read_text(encoding="utf-8").replace("run_id: run-2026-09-23-001", f"run_id: {run_id}"),
                          encoding="utf-8")
    examples = root / "docs" / "examples"
    arguments = {**run_arguments(tmp_path, run_id, engagement_path=examples / "engagement.yaml",
                                 key_registry_path=examples / "key-registry.yaml", toolkit_path=examples / "toolkit.yaml"),
                 "root": root}
    waiting = start_run(**{**arguments, "at": EVENING, "repo_path": tmp_path, "repo_commit": "a" * 40, "signer_id": "alice",
                           "signer_key_path": ALICE_KEY, "plan": "black_box", **more})
    assert (waiting.ok, waiting.status) == (True, "WAITING_GATE")
    return run_id, {**arguments, "at": EVENING_G1}


# ---------------------------------------------------------------- LG-04, LG-07, LG-09, LG-10, LG-11 on both stores
def test_both_stores_keep_every_checkpoint_and_its_metadata_across_connections(store):
    thread = store.thread("run-t-history")
    state = _sample_state(thread)
    first = store.open()
    saved = [first.put(thread_id=thread, node=f"n{i}", next_node=f"n{i + 1}",
                       state=state.model_copy(update={"current_node": f"n{i}"}),
                       parent_checkpoint_id=None) for i in (1, 2, 3)]
    second = store.open()  # another connection: what a restarted process sees
    latest = second.get_latest(thread)
    assert latest is not None
    assert (latest.checkpoint_id, latest.state["current_node"]) == (saved[2].checkpoint_id, "n3")
    assert [c.checkpoint_id for c in second.list_checkpoints(thread)] == [c.checkpoint_id for c in saved]
    for checkpoint in saved:
        metadata = second.get_metadata(checkpoint.checkpoint_id)
        assert metadata is not None
        assert (metadata["state_sha256"], metadata["thread_id"]) == (checkpoint.state_sha256, thread)
    second.delete_thread(thread)
    assert (second.get_latest(thread), second.list_checkpoints(thread)) == (None, [])


@pytest.mark.parametrize("encrypted", [True, False])
def test_the_metadata_says_whether_the_checkpoint_is_encrypted(store, encrypted):
    """Both checkpointers wrote `encrypted: true` whatever they did; E-CHECKPOINT reads that field for C-class runs."""
    thread = store.thread("run-t-encrypted")
    checkpointer = store.open(encrypted=encrypted)
    saved = checkpointer.put(thread_id=thread, node="n1", next_node=None, state=_sample_state(thread))
    assert (checkpointer.encrypted, saved.encrypted) == (encrypted, encrypted)
    assert checkpointer.get_metadata(saved.checkpoint_id)["encrypted"] is encrypted
    # and the row that repair_metadata writes for a checkpoint that lost its metadata
    lost = checkpointer.put(thread_id=thread, node="n2", next_node=None, state=_sample_state(thread), write_metadata=False)
    assert checkpointer.get_metadata(lost.checkpoint_id) is None
    assert checkpointer.repair_metadata(thread) == 1
    assert checkpointer.get_metadata(lost.checkpoint_id)["encrypted"] is encrypted


def test_a_changed_state_sha256_is_refused_by_both_stores(store):
    thread = store.thread("run-t-tamper")
    saved = store.open().put(thread_id=thread, node="n1", next_node=None, state=_sample_state(thread))
    store.execute("UPDATE vch_checkpoints SET state_sha256 = %s WHERE checkpoint_id = %s",
                  ("sha256:" + "0" * 64, saved.checkpoint_id))
    with pytest.raises(IntegrityError, match="state_sha256 mismatch"):
        store.open().get_latest(thread)


def test_an_encrypted_store_refuses_a_payload_written_in_the_clear(store):
    thread = store.thread("run-t-clear")
    state = _sample_state(thread)
    saved = store.open().put(thread_id=thread, node="n1", next_node=None, state=state)
    forged = json.dumps(state.model_dump(mode="json")).encode("utf-8")
    store.execute("UPDATE vch_checkpoints SET payload_type = %s, payload_blob = %s WHERE checkpoint_id = %s",
                  ("json", forged, saved.checkpoint_id))
    with pytest.raises(IntegrityError):
        store.open().get_latest(thread)


# ---------------------------------------------------------------- LG-05
def test_lg05_a_checkpoint_forged_in_the_database_does_not_pass_the_gate(store, tmp_path):
    """Someone who can write the checkpoint table puts a state in it that says G1 is approved, with a matching
    state_sha256 (the store is not encrypted, so nothing else stops the row from loading). The run still does not move:
    G1 is passed on the anchored decision in the run's audit log, not on the checkpoint (N-15; #258 moved this from the
    removed G0a interrupt to G1, tests/test_g1_checkpoint_forgery.py)."""
    finished: list[str] = []
    checkpointer = store.open(encrypted=False)
    run_id, arguments = stopped_at_g1(store, tmp_path, "run-lg05a", checkpointer=checkpointer)

    latest = checkpointer.get_latest(run_id)
    forged = approved_g1(RunState.model_validate(latest.state), "GR-G1-forged")
    store.execute("UPDATE vch_checkpoints SET payload_blob = %s, state_sha256 = %s WHERE checkpoint_id = %s",
                  (json.dumps(checkpoint_payload(forged), sort_keys=True).encode("utf-8"),
                   state_content_hash(forged), latest.checkpoint_id))
    reopened = store.open(encrypted=False)
    assert RunState.model_validate(reopened.get_latest(run_id).state).gate_refs == forged.gate_refs  # the forgery loads
    log = audit_types(tmp_path, run_id)

    result = resume_run(**{**arguments, "checkpointer": reopened, "on_m1_finish": lambda state: finished.append(state.run_id)})
    assert (result.ok, result.exit_code) == (False, 8)
    assert finished == []
    assert "m1_finish" not in store.open(encrypted=False).get_latest(run_id).state["completed_nodes"]
    assert audit_types(tmp_path, run_id) == log                 # no G0b, no status change: nothing was written


@pytest.mark.parametrize("approver", [("frank", "app_owner", "alice"), ("frank", "security_reviewer", "frank"),
                                      ("mallory", "app_owner", "frank")],
                         ids=["another person's key", "a role G1 does not take", "a person G1 does not name"])
def test_lg05_an_approval_that_is_not_signed_by_a_g1_approver_does_not_resume_the_run(store, tmp_path, approver):
    finished: list[str] = []
    run_id, arguments = stopped_at_g1(store, tmp_path, "run-lg05b", checkpointer=store.open())
    before = len(store.open().list_checkpoints(run_id))
    log = audit_types(tmp_path, run_id)

    def resume(person: str, role: str, signer: str) -> Any:
        return resume_run(**{**arguments, "checkpointer": store.open(), "invariants": INVARIANTS,
                             "approvers": [Approver(person, role, key(signer))],
                             "on_m1_finish": lambda state: finished.append(state.run_id)})

    refused = resume(*approver)
    assert (refused.ok, refused.exit_code) == (False, 5)
    # nothing after the gate ran, no checkpoint was added, nothing was written, and the run is where it was
    assert finished == []
    assert len(store.open().list_checkpoints(run_id)) == before
    assert audit_types(tmp_path, run_id) == log
    assert get_run_status(state_dir=tmp_path, run_id=run_id, checkpointer=store.open()).status == "WAITING_GATE"

    # the control: G1's approver, with their own key, resumes it, once
    done = resume("frank", "app_owner", "frank")
    assert (done.ok, done.status, finished) == (True, "COMPLETED", [run_id])
    assert [(event["event_type"], event["payload"].get("gate")) for event in events_of(tmp_path, run_id)
            if event["event_type"] == "gate_decision"] == [("gate_decision", "G0a"), ("gate_decision", "G1"),
                                                           ("gate_decision", "G0b")]


# ---------------------------------------------------------------- LG-07, LG-15: a process that is really killed
CHILD = r"""
import json, os, signal, sys
from pathlib import Path

config = json.loads(sys.argv[1])
from vibecheck.audit import LocalCountersigner
from vibecheck.graph import PostgresCheckpointer, SqliteCheckpointer, start_run
from vibecheck.keys import crypto

key = bytes.fromhex(config["key"])
if config["kind"] == "sqlite":
    inner = SqliteCheckpointer(Path(config["db"]), encryption_key=key)
else:
    import psycopg
    inner = PostgresCheckpointer(psycopg.connect(config["dsn"]), encryption_key=key)
    inner.setup()


def die():
    sys.stdout.flush()
    if os.name == "nt":
        os._exit(137)
    os.kill(os.getpid(), signal.SIGKILL)


class KilledAt:
    # the process dies right before, or right after, the commit of one node's checkpoint
    def __init__(self, node, when):
        self.node, self.when = node, when

    def put(self, **arguments):
        if arguments["node"] == self.node and self.when == "before":
            die()
        saved = inner.put(**arguments)
        if arguments["node"] == self.node and self.when == "after":
            die()
        return saved

    def __getattr__(self, name):
        return getattr(inner, name)


def effect(state):
    with open(config["effects"], "a", encoding="utf-8") as log:
        log.write(state.run_id + "\n")


start_run(checkpointer=KilledAt(config["node"], config["when"]), on_m1_finish=effect,
          root=Path(config["root"]), state_dir=Path(config["state_dir"]), run_id=config["run_id"],
          repo_path=Path(config["state_dir"]),
          repo_commit="a" * 40, run_kind="lane_a", trigger="pull_request", pr_origin="same_repo",
          engagement_path=Path(config["examples"]) / "engagement.yaml",
          key_registry_path=Path(config["examples"]) / "key-registry.yaml",
          toolkit_path=Path(config["examples"]) / "toolkit.yaml", allow_test_keys=True, at=config["at"],
          countersigner=LocalCountersigner(Path(config["state_dir"]) / "z3-anchors.json",
                                           crypto.load_private_pem(Path(config["z3"]))))
print("NOT KILLED")
"""


def killed_run(store: Store, tmp_path: Path, run_id: str, node: str, when: str) -> Path:
    """Start the run in a child process that is killed at (node, when); returns the file its side effect appends to."""
    effects = tmp_path / "effects.log"
    config = {**store.child_config(), "node": node, "when": when, "run_id": run_id, "state_dir": str(tmp_path),
              "effects": str(effects), "alice": str(ALICE_KEY), "z3": str(Z3_KEY), "examples": str(EXAMPLES), "at": AT,
              "root": str(ROOT)}
    environment = {**os.environ, "PYTHONPATH": os.pathsep.join([str(ROOT / "src"), os.environ.get("PYTHONPATH", "")])}
    child = subprocess.run([sys.executable, "-c", CHILD, json.dumps(config)], env=environment, capture_output=True,
                           text=True, timeout=120)
    expected = 137 if os.name == "nt" else -signal.SIGKILL
    assert (child.returncode, "NOT KILLED" in child.stdout) == (expected, False), child.stderr[-2000:]
    return effects


def uninterrupted_artifact(tmp_path: Path, run_id: str) -> str:
    """The final artifact hash of the same run when nothing kills it (it does not depend on the store)."""
    baseline = tmp_path / "baseline"
    baseline.mkdir()
    result = start(baseline, run_id)
    assert result.status == "COMPLETED"
    return result.state["final_artifact_hash"]


# all but (run_init, before) and (G0a_engagement_check, before): the tests after this one
KILL_POINTS = [(node, when) for node in NODES for when in ("before", "after")
               if (node, when) not in (("run_init", "before"), ("G0a_engagement_check", "before"))]
# run_created and the anchor of run_init, the gate decision of G0a and its anchor (gates.writer, #258 second part), the
# status change that ends the run and its run_end anchor
LOG = ["run_created", "audit_anchor", "config_loaded", "key_registry_loaded", "engagement_verified", "gate_decision",
       "audit_anchor", "run_status_changed", "audit_anchor"]


@pytest.mark.parametrize(("node", "when"), KILL_POINTS, ids=[f"{when}-{node}" for node, when in KILL_POINTS])
def test_a_run_killed_at_any_checkpoint_resumes_to_the_same_result(store, tmp_path, node, when):
    """LG-15 with a real kill, and LG-07: (m1_finish, before) is "the side effect happened, its checkpoint did not"."""
    run_id = store.thread("run-kill")
    effects = killed_run(store, tmp_path, run_id, node, when)
    finished_already = (node, when) == ("m1_finish", "after")

    resumed = resume_run(**run_arguments(
        tmp_path, run_id, checkpointer=store.open(),
        on_m1_finish=lambda state: effects.open("a", encoding="utf-8").write(state.run_id + "\n")))
    # (m1_finish, after): every node has run and its checkpoint was committed, with COMPLETED pending; the resume writes
    # the run_end anchor that closes the run (#258: every run has one), and runs nothing again
    assert (resumed.ok, resumed.status) == (True, "COMPLETED"), finished_already

    status = get_run_status(state_dir=tmp_path, run_id=run_id, checkpointer=store.open())
    assert status.status == "COMPLETED"
    assert status.state["final_artifact_hash"] == uninterrupted_artifact(tmp_path, run_id)
    assert status.state["completed_nodes"] == list(NODES)
    # the side effect ran once, and no audit event was written twice
    assert effects.read_text(encoding="utf-8").splitlines() == [run_id]
    assert audit_types(tmp_path, run_id) == LOG
    # the record on disk is the one the last checkpoint hashed
    assert record_hash(tmp_path, run_id) == store.open().get_latest(run_id).state_sha256


def test_a_run_killed_before_its_first_checkpoint_cannot_be_resumed_and_is_started_again(store, tmp_path):
    """Nothing durable says how far the run got, and run.json alone is not an authority to start from (N-24: a run
    starts with its initiator's signature): resume refuses, and nothing after run_init runs. #264: its log holds only
    what run_init writes with its anchors, so `run start` with the same run id runs run_init again (writing nothing it
    wrote already) and the run goes on to the result of a run nothing killed."""
    run_id = store.thread("run-kill-first")
    effects = killed_run(store, tmp_path, run_id, "run_init", "before")
    assert store.open().get_latest(run_id) is None
    assert get_run_status(state_dir=tmp_path, run_id=run_id, checkpointer=store.open()).status == "RUNNING"

    resumed = resume_run(**run_arguments(tmp_path, run_id, checkpointer=store.open()))
    assert (resumed.ok, resumed.exit_code) == (False, 8)
    assert not effects.exists()
    assert audit_types(tmp_path, run_id) == ["run_created", "audit_anchor"]

    again = start(tmp_path, run_id, checkpointer=store.open())
    assert (again.ok, again.status) == (True, "COMPLETED"), again.message
    assert audit_types(tmp_path, run_id) == LOG
    assert again.state["final_artifact_hash"] == uninterrupted_artifact(tmp_path, run_id)


def test_a_run_killed_between_its_g0a_decision_and_the_checkpoint_of_it_is_not_decided_again(store, tmp_path):
    """#258, second part: G0a is a gate of gates.writer, whose decision and anchor are in the log before the node's
    checkpoint is. A process killed in between leaves a decision the last checkpoint does not know, and the record it
    changed is gone: the resume does not decide G0a a second time (_hold_gate, as for G0b of a black_box run). Exit 8,
    nothing is written, and m1_finish does not run. Before, G0a wrote engagement_verified again under its idempotency
    key and the run went on."""
    run_id = store.thread("run-kill-g0a")
    effects = killed_run(store, tmp_path, run_id, "G0a_engagement_check", "before")
    log = audit_types(tmp_path, run_id)
    assert log == LOG[:7]                                       # decided and anchored, not checkpointed
    assert store.open().get_latest(run_id).node == "run_init"
    resumed = resume_run(**run_arguments(tmp_path, run_id, checkpointer=store.open()))
    assert (resumed.ok, resumed.status, resumed.exit_code) == (False, "FAILED", 8)
    assert f"GR-G0a-{run_id}-1 is decided in the audit log" in resumed.message
    assert (audit_types(tmp_path, run_id), effects.exists()) == (log, False)


def test_an_abort_sees_a_run_that_finished_while_its_record_was_behind(store, tmp_path):
    run_id = store.thread("run-kill-abort")
    killed_run(store, tmp_path, run_id, "m1_finish", "after")
    assert json.loads((tmp_path / "runs" / run_id / "run.json").read_text(encoding="utf-8"))["status"] == "RUNNING"
    refused = abort_run(state_dir=tmp_path, run_id=run_id, reason="operator stop", signer_id="alice",
                        signer_key_path=ALICE_KEY, key_registry_path=EXAMPLES / "key-registry.yaml",
                        allow_test_keys=True, at=AT, checkpointer=store.open())
    # the checkpoint says what run.json does not yet: every node has run and the run ends COMPLETED; only its run_end
    # anchor is pending, and an abort does not rewrite that end
    assert (refused.ok, refused.exit_code, refused.status) == (False, 7, "RUNNING")
    assert "ends COMPLETED" in refused.message
    assert "kill_switch" not in audit_types(tmp_path, run_id)
    assert not (tmp_path / "runs" / run_id / "kill_switch.json").exists()
    # the abort read the checkpoint and brought run.json up to it, before it refused
    assert record_hash(tmp_path, run_id) == store.open().get_latest(run_id).state_sha256
    closed = resume_run(**run_arguments(tmp_path, run_id, checkpointer=store.open()))
    assert (closed.ok, closed.status) == (True, "COMPLETED")


def test_without_a_dsn_the_postgres_half_reports_why_it_cannot_run(monkeypatch):
    """What the CI job relies on: VCH_REQUIRE_POSTGRES=1 without a usable database is reported, not skipped."""
    monkeypatch.delenv(PG_DSN_ENV, raising=False)
    assert postgres_unavailable() == f"{PG_DSN_ENV} is not set"
