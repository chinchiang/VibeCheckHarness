# SPDX-License-Identifier: Apache-2.0
"""Sole LangGraph integration seam (`lgapi`) for VibeCheck Harness (docs/08 §1.2, §7.1, T-09; #151).

Design rules:
1. This is the ONLY module in `src/vibecheck/` allowed to import `langgraph`.
2. StrictJsonSerializer forbids pickle/arbitrary deserialization (LG-09).
3. EncryptedSerializer wraps StrictJsonSerializer with AES-256-GCM for C-class runs (LG-10).
4. durability="sync" commits every step before advancing (LG-07).
5. SqliteCheckpointer uses cross-platform file locks; PostgresCheckpointer uses pg_advisory_lock (LG-06).
6. Checkpoint metadata rows are derived and auto-repaired if missing/orphaned (LG-04).
"""

from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import json
import os
import secrets
import sqlite3
import struct
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Protocol

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import BaseModel

from ..errors import IntegrityError
from ..keys.canonical import content_hash
from ..models import RecordInvalid, validate_record
from .state import TERMINAL_STATUSES, PendingInterrupt, RunState, checkpoint_payload, state_of_checkpoint_payload

# Sole langgraph import seam in the entire product codebase.
try:  # pragma: no cover - exercised when optional langgraph extras are installed
    import langgraph.types as _lg_types
    LANGGRAPH_AVAILABLE = hasattr(_lg_types, "Command")
except Exception:
    _lg_types = None
    LANGGRAPH_AVAILABLE = False

START = "__start__"
END = "__end__"

_ALLOWED_SERIALIZER_TYPES = frozenset({"json", "strict_json"})
_ENCRYPTED_TYPE = "aesgcm+json"


@dataclass(frozen=True)
class Command:
    """Resume/control command passed to a compiled graph."""

    resume: Any = None
    goto: str | None = None


@dataclass(frozen=True)
class Send:
    """Fan-out message targeting a node with an isolated payload."""

    node: str
    arg: dict[str, Any]


class InterruptSignal(Exception):
    """Raised by `interrupt(payload)` to suspend execution at a gate boundary."""

    def __init__(self, payload: dict[str, Any]) -> None:
        super().__init__("graph interrupted")
        self.payload = payload


def interrupt(payload: dict[str, Any]) -> Any:
    """Suspend graph execution at a pure interrupt boundary."""
    raise InterruptSignal(payload)


class SerializerProtocol(Protocol):
    def dumps_typed(self, obj: Any) -> tuple[str, bytes]: ...
    def loads_typed(self, data: tuple[str, bytes]) -> Any: ...


class StrictJsonSerializer:
    """JSON-only serializer that rejects pickle and all non-JSON payloads (LG-09)."""

    def dumps_typed(self, obj: Any) -> tuple[str, bytes]:
        if isinstance(obj, BaseModel):
            payload: Any = obj.model_dump(mode="json")
        else:
            payload = obj
        raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return ("json", raw)

    def loads_typed(self, data: tuple[str, bytes]) -> Any:
        type_tag, raw = data
        if type_tag not in _ALLOWED_SERIALIZER_TYPES:
            raise IntegrityError(f"disallowed checkpoint serialization type: {type_tag!r}")
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise IntegrityError(f"corrupt JSON checkpoint payload: {exc}") from exc


class EncryptedSerializer:
    """AES-256-GCM wrapper around StrictJsonSerializer for C-class runs (LG-10)."""

    def __init__(self, key: bytes, inner: StrictJsonSerializer | None = None) -> None:
        if len(key) != 32:
            raise ValueError("AES-256-GCM key must be 32 bytes")
        self._aes = AESGCM(key)
        self._inner = inner or StrictJsonSerializer()

    def dumps_typed(self, obj: Any) -> tuple[str, bytes]:
        inner_type, plaintext = self._inner.dumps_typed(obj)
        nonce = secrets.token_bytes(12)
        aad = f"{_ENCRYPTED_TYPE}:{inner_type}".encode("ascii")
        ct = self._aes.encrypt(nonce, plaintext, aad)
        return (_ENCRYPTED_TYPE, nonce + ct)

    def loads_typed(self, data: tuple[str, bytes]) -> Any:
        type_tag, blob = data
        if type_tag != _ENCRYPTED_TYPE:
            raise IntegrityError(f"expected encrypted checkpoint payload {_ENCRYPTED_TYPE!r}, got {type_tag!r}")
        if len(blob) < 28:
            raise IntegrityError("encrypted checkpoint payload is truncated")
        nonce, ct = blob[:12], blob[12:]
        aad = f"{_ENCRYPTED_TYPE}:json".encode("ascii")
        try:
            plaintext = self._aes.decrypt(nonce, ct, aad)
        except Exception as exc:
            raise IntegrityError(f"checkpoint decryption/authentication failed: {exc}") from exc
        return self._inner.loads_typed(("json", plaintext))


def pg_advisory_lock_key(run_id: str) -> int:
    """Derive a deterministic signed 64-bit integer key for pg_advisory_lock(run_id)."""
    digest = hashlib.sha256(f"vibecheck:run_lock:{run_id}".encode("utf-8")).digest()
    return int(struct.unpack(">q", digest[:8])[0])


@contextlib.contextmanager
def file_run_lock(lock_dir: Path, run_id: str) -> Iterator[None]:
    """Cross-platform per-run exclusive file lock for single-host SqliteCheckpointer (LG-06)."""
    lock_dir.mkdir(parents=True, exist_ok=True)
    safe = hashlib.sha256(run_id.encode("utf-8")).hexdigest()[:24]
    lock_path = lock_dir / f".runlock-{safe}.lock"
    fh = lock_path.open("a+b")
    try:
        if sys.platform == "win32":  # pragma: no cover
            import msvcrt
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        try:
            if sys.platform == "win32":  # pragma: no cover
                import msvcrt
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        finally:
            fh.close()


@dataclass(frozen=True)
class CheckpointTuple:
    checkpoint_id: str
    parent_checkpoint_id: str | None
    thread_id: str
    node: str
    next_node: str | None
    state: dict[str, Any]
    state_sha256: str
    created_at: str
    encrypted: bool


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def build_checkpoint_metadata(
    *,
    checkpoint_id: str,
    parent_checkpoint_id: str | None,
    node: str,
    state: RunState,
    state_sha256: str,
    created_at: str,
    encrypted: bool = True,
) -> dict[str, Any]:
    """Build a checkpoint-metadata.schema.json-conformant metadata dict (authoritative=False)."""
    return {
        "checkpoint_id": checkpoint_id,
        "run_id": state.run_id,
        "thread_id": state.thread_id,
        "parent_checkpoint_id": parent_checkpoint_id,
        "node": node,
        "created_at": created_at,
        "state_sha256": state_sha256,
        "schema_version": state.schema_version,
        "run_status": state.status,
        "pending_interrupt": state.pending_interrupt.model_dump(mode="json") if state.pending_interrupt else None,
        "encrypted": encrypted,
        "authoritative": False,
    }


def _payload_of(state: RunState) -> tuple[dict[str, Any], str]:
    """What a checkpoint of `state` stores, and its state_sha256: the content hash of the run record in it (08 section
    7.1). A state whose run record is not a valid one (run.schema.json) is never checkpointed (#214)."""
    payload = checkpoint_payload(state)
    try:
        validate_record("run", payload["record"])
    except RecordInvalid as exc:
        raise IntegrityError(f"the run record of {state.run_id} at {state.current_node} is not valid: {exc}") from exc
    return payload, content_hash(payload["record"])


def _state_of(raw: Any, expected_sha: str, checkpoint_id: str) -> dict[str, Any]:
    """The state a stored payload holds, as RunState dumps it. IntegrityError unless the run record in it hashes to the
    checkpoint's state_sha256 and its runtime part to runtime_sha256."""
    if not isinstance(raw, dict):
        raise IntegrityError("checkpoint state payload must be a JSON object")
    state = state_of_checkpoint_payload(raw)
    actual_sha = content_hash(raw["record"])
    if actual_sha != expected_sha:
        raise IntegrityError(f"checkpoint state_sha256 mismatch for {checkpoint_id}: expected {expected_sha}, got {actual_sha}")
    return state.model_dump(mode="json")


class Checkpointer(Protocol):
    @property
    def encrypted(self) -> bool: ...
    @contextlib.contextmanager
    def run_lock(self, run_id: str) -> Iterator[None]: ...
    def put(
        self,
        *,
        thread_id: str,
        node: str,
        next_node: str | None,
        state: RunState,
        parent_checkpoint_id: str | None = None,
        write_metadata: bool = True,
    ) -> CheckpointTuple: ...
    def get_latest(self, thread_id: str) -> CheckpointTuple | None: ...
    def list_checkpoints(self, thread_id: str) -> list[CheckpointTuple]: ...
    def get_metadata(self, checkpoint_id: str) -> dict[str, Any] | None: ...
    def repair_metadata(self, thread_id: str) -> int: ...
    def delete_thread(self, thread_id: str) -> None: ...


class SqliteCheckpointer:
    """SQLite checkpointer with durability='sync', strict/encrypted serialization, file locks, and metadata repair."""

    def __init__(
        self,
        db_path: Path,
        *,
        serializer: SerializerProtocol | None = None,
        encryption_key: bytes | None = None,
        durability: str = "sync",
    ) -> None:
        if durability != "sync":
            raise ValueError("VibeCheck requires durability='sync'")
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.durability = durability
        if serializer is not None:
            self._serializer: SerializerProtocol = serializer
            self._encrypted = isinstance(serializer, EncryptedSerializer)
        elif encryption_key is not None:
            self._serializer = EncryptedSerializer(encryption_key)
            self._encrypted = True
        else:
            self._serializer = StrictJsonSerializer()
            self._encrypted = False
        self._init_schema()

    @property
    def encrypted(self) -> bool:
        return self._encrypted

    @contextlib.contextmanager
    def _connect(self, *, readonly: bool = False) -> Iterator[sqlite3.Connection]:
        """A connection for one operation: committed when the block ends, rolled back when it raises, and closed either
        way. `with sqlite3.connect(...)` alone only does the first two, and left one open descriptor per operation."""
        if readonly:
            uri = f"file:{self.db_path.as_posix()}?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=30.0)
        else:
            conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        try:
            if not readonly:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA synchronous=FULL")
            conn.row_factory = sqlite3.Row
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS checkpoints (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    checkpoint_id TEXT UNIQUE NOT NULL,
                    parent_checkpoint_id TEXT,
                    thread_id TEXT NOT NULL,
                    node TEXT NOT NULL,
                    next_node TEXT,
                    payload_type TEXT NOT NULL,
                    payload_blob BLOB NOT NULL,
                    state_sha256 TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS checkpoint_metadata (
                    checkpoint_id TEXT PRIMARY KEY,
                    thread_id TEXT NOT NULL,
                    metadata_json TEXT NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_cp_thread_seq ON checkpoints(thread_id, seq)")
            conn.commit()

    @contextlib.contextmanager
    def run_lock(self, run_id: str) -> Iterator[None]:
        with file_run_lock(self.db_path.parent, run_id):
            yield

    def put(
        self,
        *,
        thread_id: str,
        node: str,
        next_node: str | None,
        state: RunState,
        parent_checkpoint_id: str | None = None,
        write_metadata: bool = True,
    ) -> CheckpointTuple:
        checkpoint_id = f"cp-{uuid.uuid4().hex[:16]}"
        created_at = _now_iso()
        payload, state_sha = _payload_of(state)
        ptype, blob = self._serializer.dumps_typed(payload)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO checkpoints (
                    checkpoint_id, parent_checkpoint_id, thread_id, node, next_node,
                    payload_type, payload_blob, state_sha256, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (checkpoint_id, parent_checkpoint_id, thread_id, node, next_node, ptype, blob, state_sha, created_at),
            )
            conn.commit()
            if write_metadata:
                meta = build_checkpoint_metadata(
                    checkpoint_id=checkpoint_id,
                    parent_checkpoint_id=parent_checkpoint_id,
                    node=node,
                    state=state,
                    state_sha256=state_sha,
                    created_at=created_at,
                    encrypted=self._encrypted,
                )
                conn.execute(
                    "INSERT OR REPLACE INTO checkpoint_metadata (checkpoint_id, thread_id, metadata_json) VALUES (?, ?, ?)",
                    (checkpoint_id, thread_id, json.dumps(meta, ensure_ascii=False, sort_keys=True)),
                )
                conn.commit()
        return CheckpointTuple(
            checkpoint_id=checkpoint_id,
            parent_checkpoint_id=parent_checkpoint_id,
            thread_id=thread_id,
            node=node,
            next_node=next_node,
            state=state.model_dump(mode="json"),
            state_sha256=state_sha,
            created_at=created_at,
            encrypted=self._encrypted,
        )

    def _row_to_tuple(self, row: sqlite3.Row) -> CheckpointTuple:
        raw_state = self._serializer.loads_typed((str(row["payload_type"]), bytes(row["payload_blob"])))
        expected_sha = str(row["state_sha256"])
        migrated = _state_of(raw_state, expected_sha, str(row["checkpoint_id"]))
        return CheckpointTuple(
            checkpoint_id=str(row["checkpoint_id"]),
            parent_checkpoint_id=str(row["parent_checkpoint_id"]) if row["parent_checkpoint_id"] is not None else None,
            thread_id=str(row["thread_id"]),
            node=str(row["node"]),
            next_node=str(row["next_node"]) if row["next_node"] is not None else None,
            state=migrated,
            state_sha256=expected_sha,
            created_at=str(row["created_at"]),
            encrypted=self._encrypted,
        )

    def get_latest(self, thread_id: str, *, readonly: bool = False) -> CheckpointTuple | None:
        if readonly and not self.db_path.exists():
            return None
        with self._connect(readonly=readonly) as conn:
            row = conn.execute(
                "SELECT * FROM checkpoints WHERE thread_id = ? ORDER BY seq DESC LIMIT 1",
                (thread_id,),
            ).fetchone()
            return self._row_to_tuple(row) if row is not None else None

    def list_checkpoints(self, thread_id: str) -> list[CheckpointTuple]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM checkpoints WHERE thread_id = ? ORDER BY seq ASC",
                (thread_id,),
            ).fetchall()
            return [self._row_to_tuple(r) for r in rows]

    def get_metadata(self, checkpoint_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT metadata_json FROM checkpoint_metadata WHERE checkpoint_id = ?",
                (checkpoint_id,),
            ).fetchone()
            return json.loads(str(row["metadata_json"])) if row is not None else None

    def repair_metadata(self, thread_id: str) -> int:
        """Detect missing or orphaned checkpoint_metadata rows and rebuild from checkpoints (LG-04)."""
        repaired = 0
        with self._connect() as conn:
            cp_rows = conn.execute(
                "SELECT * FROM checkpoints WHERE thread_id = ? ORDER BY seq ASC",
                (thread_id,),
            ).fetchall()
            valid_ids = {str(r["checkpoint_id"]) for r in cp_rows}
            meta_rows = conn.execute(
                "SELECT checkpoint_id FROM checkpoint_metadata WHERE thread_id = ?",
                (thread_id,),
            ).fetchall()
            existing_ids = {str(r["checkpoint_id"]) for r in meta_rows}
            # Remove orphaned metadata rows
            for orphan in existing_ids - valid_ids:
                conn.execute("DELETE FROM checkpoint_metadata WHERE checkpoint_id = ?", (orphan,))
                repaired += 1
            # Rebuild missing metadata rows
            for row in cp_rows:
                cid = str(row["checkpoint_id"])
                if cid not in existing_ids:
                    cp = self._row_to_tuple(row)
                    st = RunState.model_validate(cp.state)
                    meta = build_checkpoint_metadata(
                        checkpoint_id=cid,
                        parent_checkpoint_id=cp.parent_checkpoint_id,
                        node=cp.node,
                        state=st,
                        state_sha256=cp.state_sha256,
                        created_at=cp.created_at,
                        encrypted=self._encrypted,
                    )
                    conn.execute(
                        "INSERT OR REPLACE INTO checkpoint_metadata (checkpoint_id, thread_id, metadata_json) VALUES (?, ?, ?)",
                        (cid, thread_id, json.dumps(meta, ensure_ascii=False, sort_keys=True)),
                    )
                    repaired += 1
            conn.commit()
        return repaired

    def delete_thread(self, thread_id: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM checkpoint_metadata WHERE thread_id = ?", (thread_id,))
            conn.execute("DELETE FROM checkpoints WHERE thread_id = ?", (thread_id,))
            conn.commit()


class PostgresCheckpointer:
    """PostgreSQL checkpointer adapter enforcing pg_advisory_lock(run_id), durability='sync', and metadata repair."""

    def __init__(
        self,
        conn: Any,
        *,
        serializer: SerializerProtocol | None = None,
        encryption_key: bytes | None = None,
        durability: str = "sync",
    ) -> None:
        if durability != "sync":
            raise ValueError("VibeCheck requires durability='sync'")
        self._conn = conn
        self.durability = durability
        if serializer is not None:
            self._serializer: SerializerProtocol = serializer
            self._encrypted = isinstance(serializer, EncryptedSerializer)
        elif encryption_key is not None:
            self._serializer = EncryptedSerializer(encryption_key)
            self._encrypted = True
        else:
            self._serializer = StrictJsonSerializer()
            self._encrypted = False

    @property
    def encrypted(self) -> bool:
        return self._encrypted

    @contextlib.contextmanager
    def run_lock(self, run_id: str) -> Iterator[None]:
        key = pg_advisory_lock_key(run_id)
        cur = self._conn.cursor()
        try:
            cur.execute("SELECT pg_advisory_lock(%s)", (key,))
            yield
        finally:
            cur.execute("SELECT pg_advisory_unlock(%s)", (key,))
            if hasattr(cur, "close"):
                cur.close()

    def setup(self) -> None:
        cur = self._conn.cursor()
        try:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS vch_checkpoints (
                    seq BIGSERIAL PRIMARY KEY,
                    checkpoint_id TEXT UNIQUE NOT NULL,
                    parent_checkpoint_id TEXT,
                    thread_id TEXT NOT NULL,
                    node TEXT NOT NULL,
                    next_node TEXT,
                    payload_type TEXT NOT NULL,
                    payload_blob BYTEA NOT NULL,
                    state_sha256 TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS vch_checkpoint_metadata (
                    checkpoint_id TEXT PRIMARY KEY,
                    thread_id TEXT NOT NULL,
                    metadata_json TEXT NOT NULL
                )
                """
            )
            self._conn.commit()
        finally:
            if hasattr(cur, "close"):
                cur.close()

    def put(
        self,
        *,
        thread_id: str,
        node: str,
        next_node: str | None,
        state: RunState,
        parent_checkpoint_id: str | None = None,
        write_metadata: bool = True,
    ) -> CheckpointTuple:
        checkpoint_id = f"cp-{uuid.uuid4().hex[:16]}"
        created_at = _now_iso()
        payload, state_sha = _payload_of(state)
        ptype, blob = self._serializer.dumps_typed(payload)
        cur = self._conn.cursor()
        try:
            cur.execute(
                """
                INSERT INTO vch_checkpoints (
                    checkpoint_id, parent_checkpoint_id, thread_id, node, next_node,
                    payload_type, payload_blob, state_sha256, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (checkpoint_id, parent_checkpoint_id, thread_id, node, next_node, ptype, blob, state_sha, created_at),
            )
            if write_metadata:
                meta = build_checkpoint_metadata(
                    checkpoint_id=checkpoint_id,
                    parent_checkpoint_id=parent_checkpoint_id,
                    node=node,
                    state=state,
                    state_sha256=state_sha,
                    created_at=created_at,
                    encrypted=self._encrypted,
                )
                cur.execute(
                    """
                    INSERT INTO vch_checkpoint_metadata (checkpoint_id, thread_id, metadata_json)
                    VALUES (%s, %s, %s)
                    ON CONFLICT (checkpoint_id) DO UPDATE SET metadata_json = EXCLUDED.metadata_json
                    """,
                    (checkpoint_id, thread_id, json.dumps(meta, ensure_ascii=False, sort_keys=True)),
                )
            self._conn.commit()
        finally:
            if hasattr(cur, "close"):
                cur.close()
        return CheckpointTuple(
            checkpoint_id=checkpoint_id,
            parent_checkpoint_id=parent_checkpoint_id,
            thread_id=thread_id,
            node=node,
            next_node=next_node,
            state=state.model_dump(mode="json"),
            state_sha256=state_sha,
            created_at=created_at,
            encrypted=self._encrypted,
        )

    def get_latest(self, thread_id: str) -> CheckpointTuple | None:
        cur = self._conn.cursor()
        try:
            cur.execute(
                """
                SELECT checkpoint_id, parent_checkpoint_id, thread_id, node, next_node,
                       payload_type, payload_blob, state_sha256, created_at
                FROM vch_checkpoints WHERE thread_id = %s ORDER BY seq DESC LIMIT 1
                """,
                (thread_id,),
            )
            row = cur.fetchone()
        finally:
            if hasattr(cur, "close"):
                cur.close()
        return self._row_to_tuple(row) if row is not None else None

    def _row_to_tuple(self, row: Any) -> CheckpointTuple:
        raw_state = self._serializer.loads_typed((str(row[5]), bytes(row[6])))
        migrated = _state_of(raw_state, str(row[7]), str(row[0]))
        return CheckpointTuple(
            checkpoint_id=str(row[0]),
            parent_checkpoint_id=str(row[1]) if row[1] is not None else None,
            thread_id=str(row[2]),
            node=str(row[3]),
            next_node=str(row[4]) if row[4] is not None else None,
            state=migrated,
            state_sha256=str(row[7]),
            created_at=str(row[8]),
            encrypted=self._encrypted,
        )

    def list_checkpoints(self, thread_id: str) -> list[CheckpointTuple]:
        """Every checkpoint of the thread, oldest first, as SqliteCheckpointer does (it returned only the last one)."""
        cur = self._conn.cursor()
        try:
            cur.execute(
                """
                SELECT checkpoint_id, parent_checkpoint_id, thread_id, node, next_node,
                       payload_type, payload_blob, state_sha256, created_at
                FROM vch_checkpoints WHERE thread_id = %s ORDER BY seq ASC
                """,
                (thread_id,),
            )
            rows = cur.fetchall()
        finally:
            if hasattr(cur, "close"):
                cur.close()
        return [self._row_to_tuple(row) for row in rows]

    def get_metadata(self, checkpoint_id: str) -> dict[str, Any] | None:
        cur = self._conn.cursor()
        try:
            cur.execute("SELECT metadata_json FROM vch_checkpoint_metadata WHERE checkpoint_id = %s", (checkpoint_id,))
            row = cur.fetchone()
            return json.loads(str(row[0])) if row is not None else None
        finally:
            if hasattr(cur, "close"):
                cur.close()

    def repair_metadata(self, thread_id: str) -> int:
        latest = self.get_latest(thread_id)
        if latest is None or self.get_metadata(latest.checkpoint_id) is not None:
            return 0
        st = RunState.model_validate(latest.state)
        meta = build_checkpoint_metadata(
            checkpoint_id=latest.checkpoint_id,
            parent_checkpoint_id=latest.parent_checkpoint_id,
            node=latest.node,
            state=st,
            state_sha256=latest.state_sha256,
            created_at=latest.created_at,
            encrypted=self._encrypted,
        )
        cur = self._conn.cursor()
        try:
            cur.execute(
                """
                INSERT INTO vch_checkpoint_metadata (checkpoint_id, thread_id, metadata_json)
                VALUES (%s, %s, %s)
                ON CONFLICT (checkpoint_id) DO UPDATE SET metadata_json = EXCLUDED.metadata_json
                """,
                (latest.checkpoint_id, thread_id, json.dumps(meta, ensure_ascii=False, sort_keys=True)),
            )
            self._conn.commit()
        finally:
            if hasattr(cur, "close"):
                cur.close()
        return 1

    def delete_thread(self, thread_id: str) -> None:
        cur = self._conn.cursor()
        try:
            cur.execute("DELETE FROM vch_checkpoint_metadata WHERE thread_id = %s", (thread_id,))
            cur.execute("DELETE FROM vch_checkpoints WHERE thread_id = %s", (thread_id,))
            self._conn.commit()
        finally:
            if hasattr(cur, "close"):
                cur.close()


NodeFn = Callable[[RunState, Any], RunState]


class StateGraph:
    """Minimal deterministic StateGraph over the lgapi seam with durability='sync' checkpointing."""

    def __init__(self, state_schema: type[RunState]) -> None:
        self.state_schema = state_schema
        self._nodes: dict[str, NodeFn] = {}
        self._edges: dict[str, str] = {}

    def add_node(self, name: str, fn: NodeFn) -> None:
        self._nodes[name] = fn

    def add_edge(self, src: str, dst: str) -> None:
        self._edges[src] = dst

    def compile(self, *, checkpointer: Checkpointer) -> CompiledGraph:
        return CompiledGraph(
            state_schema=self.state_schema,
            nodes=dict(self._nodes),
            edges=dict(self._edges),
            checkpointer=checkpointer,
        )


class CompiledGraph:
    """Compiled graph executing with durability='sync', run locks, and kill-boundary hooks."""

    def __init__(
        self,
        *,
        state_schema: type[RunState],
        nodes: dict[str, NodeFn],
        edges: dict[str, str],
        checkpointer: Checkpointer,
    ) -> None:
        self._state_schema = state_schema
        self._nodes = nodes
        self._edges = edges
        self._checkpointer = checkpointer

    def invoke(
        self,
        input_or_command: RunState | Command,
        *,
        thread_id: str,
        durability: str = "sync",
        stop_after_node: str | None = None,
        kill_check: Callable[[], str | None] | None = None,
        on_checkpoint: Callable[[RunState], None] | None = None,
        on_kill: Callable[[RunState, str], RunState] | None = None,
    ) -> RunState:
        """`on_checkpoint` is called with the state of every checkpoint right after it is committed, so that the run
        record on disk is the one the last checkpoint's state_sha256 was computed from (08 section 7.1; #214).

        `on_kill`: the state of a run the kill switch stopped, from its state and the kill switch's reason, which is
        checkpointed as the run's last (#260: a run whose end is anchored keeps its status, with the end pending, as a
        gate's end is). Without it the run is ABORTED in the checkpoint."""
        if durability != "sync":
            raise ValueError("VibeCheck requires durability='sync'")
        with self._checkpointer.run_lock(thread_id):
            self._checkpointer.repair_metadata(thread_id)
            resume_val: Any = None
            if isinstance(input_or_command, Command):
                resume_val = input_or_command.resume
                latest = self._checkpointer.get_latest(thread_id)
                if latest is None:
                    raise IntegrityError(f"no checkpoint found for thread_id={thread_id!r}")
                state = self._state_schema.model_validate(latest.state)
                parent_id: str | None = latest.checkpoint_id
                current: str | None = input_or_command.goto or latest.next_node
            else:
                state = input_or_command
                parent_id = None
                current = self._edges.get(START)

            while current is not None and current != END:
                if kill_check is not None:
                    reason = kill_check()
                    if reason is not None:
                        state = on_kill(state, reason) if on_kill is not None else state.model_copy(
                            update={"status": "ABORTED", "abort_reason": reason, "current_node": None,
                                    "updated_at": _now_iso()}
                        )
                        self._checkpointer.put(
                            thread_id=thread_id,
                            node=current,
                            next_node=END,
                            state=state,
                            parent_checkpoint_id=parent_id,
                        )
                        if on_checkpoint is not None:
                            on_checkpoint(state)
                        return state

                node_fn = self._nodes[current]
                try:
                    state = node_fn(state, resume_val)
                    resume_val = None
                except InterruptSignal as sig:
                    pending = PendingInterrupt.model_validate(sig.payload) if "kind" in sig.payload else None
                    state = state.model_copy(
                        update={
                            "status": "WAITING_GATE",
                            "current_node": current,
                            "pending_interrupt": pending,
                            "updated_at": _now_iso(),
                        }
                    )
                    cp = self._checkpointer.put(
                        thread_id=thread_id,
                        node=current,
                        next_node=current,
                        state=state,
                        parent_checkpoint_id=parent_id,
                    )
                    parent_id = cp.checkpoint_id
                    if on_checkpoint is not None:
                        on_checkpoint(state)
                    return state

                nxt = self._edges.get(current, END)
                completed = list(state.completed_nodes)
                if current not in completed:
                    completed.append(current)
                # a run that has ended is at no node: its record names none (E-RUN-STATUS, #251); the checkpoint
                # keeps the node it ended at
                state = state.model_copy(
                    update={
                        "current_node": None if state.status in TERMINAL_STATUSES else current,
                        "completed_nodes": completed,
                        "updated_at": _now_iso(),
                    }
                )
                cp = self._checkpointer.put(
                    thread_id=thread_id,
                    node=current,
                    next_node=nxt,
                    state=state,
                    parent_checkpoint_id=parent_id,
                )
                parent_id = cp.checkpoint_id
                if on_checkpoint is not None:
                    on_checkpoint(state)
                if stop_after_node is not None and current == stop_after_node:
                    # Simulate process exit/kill right after synced checkpoint commit.
                    return state
                current = nxt

            return state


def generate_checkpoint_key() -> bytes:
    """Generate a fresh 32-byte AES-256-GCM key for C-class checkpoint encryption."""
    return os.urandom(32)
