# SPDX-License-Identifier: Apache-2.0
"""Top-level RunState model, status exit codes, and schema migrations (docs/08 §7.1, T-09; #151).

Per docs/evidence/langgraph-spike-2026-12-11.md (U-24 constraint #1), RunState MUST be
defined at module top level so forward-ref resolution never raises NameError on conditional edges.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from ..errors import IntegrityError
from ..keys.canonical import content_hash

# "2" (#214): a checkpoint holds the run record (run.schema.json) and the runtime state apart. A checkpoint of version
# "1" held one flat object, with no run record in it; it cannot be resumed (08 section 11.21, LG-14: a run reaches a
# terminal state before an upgrade).
RUN_STATE_SCHEMA_VERSION = "2"

RunStatus = Literal[
    "RUNNING",
    "WAITING_GATE",
    "SUSPENDED",
    "STOPPED",
    "ABORTED",
    "FAILED",
    "COMPLETED",
    "COMPLETED_WITH_GAPS",
]

TERMINAL_STATUSES: frozenset[str] = frozenset({"ABORTED", "FAILED", "COMPLETED", "COMPLETED_WITH_GAPS"})

# docs/08 §4.1: run status --exit-code mapping
STATUS_EXIT_CODES: dict[str, int] = {
    "COMPLETED": 0,
    "COMPLETED_WITH_GAPS": 11,
    "RUNNING": 12,
    "WAITING_GATE": 12,
    "SUSPENDED": 12,
    "STOPPED": 13,
    "ABORTED": 14,
    "FAILED": 15,
}


class PendingInterrupt(BaseModel):
    """Schema-compatible pending_interrupt payload (checkpoint-metadata.schema.json)."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["gate", "claim_run", "suspended_wait", "stopped_wait"]
    gate: str | None = None
    subject_hash: str | None = None
    deadline: str | None = None


# What a checkpoint keeps beside the run record: run.schema.json has no such field (additionalProperties: false), so
# none of it is in run.json, and state_sha256 does not cover it (08 section 7.1); runtime_sha256 does.
RUNTIME_FIELDS: tuple[str, ...] = (
    "schema_version", "thread_id", "repo_path", "completed_nodes", "initiator_claim", "engagement_hash", "gate_records",
    "pending_interrupt", "audit_event_ids", "executed_side_effects", "final_artifact_hash", "created_at", "updated_at",
    "pending_close",
)


class RunState(BaseModel):
    """Top-level orchestration state: refs and small metadata only (never code/prompts/logs).

    Persisted in two parts (#214). The run record is `base_record` (what `vibecheck.runs.manifest.init_run` made at
    run_init) with the fields a node changes written over it: run.json is exactly that, and state_sha256 is its content
    hash. The fields of RUNTIME_FIELDS exist in the checkpoint only."""

    model_config = ConfigDict(extra="forbid")

    base_record: dict[str, Any]
    gate_refs: list[dict[str, Any]] = Field(default_factory=list)          # the record's gate_records ($defs/gate_ref)
    audit_anchors: list[dict[str, Any]] = Field(default_factory=list)
    schema_version: str = RUN_STATE_SCHEMA_VERSION
    run_id: str
    thread_id: str
    engagement_id: str
    run_kind: Literal["initial", "followup", "regression", "lane_a"] = "initial"
    data_class: Literal["P", "C"] = "C"
    repo_path: str
    repo_commit: str
    status: RunStatus = "RUNNING"
    # None once the run has ended: a run record in a terminal status names no node (E-RUN-STATUS, #251)
    current_node: str | None = "run_init"
    completed_nodes: list[str] = Field(default_factory=list)
    initiator_claim: dict[str, Any] | None = None
    engagement_hash: str | None = None
    gate_records: dict[str, str] = Field(default_factory=dict)
    pending_interrupt: PendingInterrupt | None = None
    audit_event_ids: list[str] = Field(default_factory=list)
    executed_side_effects: list[str] = Field(default_factory=list)
    final_artifact_hash: str | None = None
    # The terminal status a run is to get once its run_end anchor is countersigned (runner._close_run): {status, reason,
    # artifact_sha256, ts}, and {resume: {signer, ts}} while a resume of it is being written. Until then the status
    # change that ends the run is not in the audit log (docs/08 section 11.19), and the record's status is not terminal.
    pending_close: dict[str, Any] | None = None
    abort_reason: str | None = None
    errors: list[dict[str, Any]] = Field(default_factory=list)
    created_at: str
    updated_at: str


def new_run_state(record: dict[str, Any], *, repo_path: str, at: str, initiator_claim: dict[str, Any] | None = None) -> RunState:
    """The state of a run that has its run record and has run no node yet."""
    return state_from_parts(record, {"thread_id": record["run_id"], "repo_path": repo_path, "created_at": at,
                                     "updated_at": at, "initiator_claim": initiator_claim})


def state_from_parts(record: dict[str, Any], runtime: dict[str, Any]) -> RunState:
    """The state whose run record is `record`: run_state_to_run_record of the result gives `record` back."""
    return RunState(
        base_record=record, run_id=record["run_id"], engagement_id=record["engagement_id"], run_kind=record["run_kind"],
        data_class=record["data_class"], repo_commit=record["repo_commit"], status=record["status"],
        current_node=record["current_node"], abort_reason=record["status_reason"], gate_refs=record["gate_records"],
        errors=record["errors"], audit_anchors=record["audit_anchors"], **runtime,
    )


def run_state_to_run_record(state: RunState | dict[str, Any]) -> dict[str, Any]:
    """The run record of a state: the persisted form whose content_hash is the checkpoint's state_sha256 (08 section
    7.1; #158, #214). A dict is a run record already, or the dump of a RunState (it has `base_record`)."""
    if not isinstance(state, BaseModel):
        if "base_record" not in state:
            return dict(state)
        state = RunState.model_validate(state)
    dumped = state.model_dump(mode="json")
    record = dict(dumped["base_record"])
    record.update({key: dumped[key] for key in ("run_id", "engagement_id", "run_kind", "data_class", "repo_commit",
                                                "status", "current_node", "errors", "audit_anchors")})
    record["status_reason"] = dumped["abort_reason"]
    record["gate_records"] = dumped["gate_refs"]
    return record


def run_record_content_hash(run_record: dict[str, Any]) -> str:
    """Compute canonical JCS sha256 content hash of a persisted run record (aligned with validator E-DERIVED; #158)."""
    return content_hash(run_record)


def state_content_hash(state: RunState | dict[str, Any]) -> str:
    """Compute checkpoint_metadata.state_sha256 as content_hash(run_state_to_run_record(state)) (08 §7.1; #158)."""
    return run_record_content_hash(run_state_to_run_record(state))


def checkpoint_payload(state: RunState) -> dict[str, Any]:
    """What a checkpoint stores: the run record, the runtime state and the hash of the latter. state_sha256, in the
    checkpoint's own column and its metadata, is the hash of the record alone, as 08 section 7.1 defines it."""
    runtime = state.model_dump(mode="json", include=set(RUNTIME_FIELDS))
    return {"record": run_state_to_run_record(state), "runtime": runtime, "runtime_sha256": content_hash(runtime)}


def state_of_checkpoint_payload(raw: dict[str, Any]) -> RunState:
    """The state a checkpoint payload holds. IntegrityError: the payload is of an older schema version, its runtime
    part does not hash to runtime_sha256, or the two parts are of different runs. The caller checks the record against
    state_sha256."""
    if not isinstance(raw.get("record"), dict) or not isinstance(raw.get("runtime"), dict):
        raise IntegrityError(
            f"checkpoint payload of schema_version {raw.get('schema_version', 'unknown')!r} has no run record: a run "
            f"started before schema_version {RUN_STATE_SCHEMA_VERSION} cannot be resumed (docs/08 section 11.21, LG-14)")
    record, runtime = raw["record"], raw["runtime"]
    if content_hash(runtime) != raw.get("runtime_sha256"):
        raise IntegrityError("checkpoint runtime_sha256 mismatch")
    if runtime.get("schema_version") != RUN_STATE_SCHEMA_VERSION:
        raise IntegrityError(f"checkpoint schema_version {runtime.get('schema_version')!r} is not {RUN_STATE_SCHEMA_VERSION!r}")
    if runtime.get("thread_id") != record.get("run_id"):
        raise IntegrityError("checkpoint runtime state belongs to another run than its run record")
    try:
        return state_from_parts(record, runtime)
    except (KeyError, TypeError, ValueError) as exc:
        raise IntegrityError(f"checkpoint payload is not a run state: {exc}") from exc


def migrate_state_dict(raw: dict[str, Any]) -> dict[str, Any]:
    """The checkpoint payload of this schema version for a payload of an older one (docs/08 section 7.1, LG-14).
    No older version can be migrated: versions "0" and "1" hold no run record, and one cannot be made up from what
    they hold (the configuration the run was started with is not in them). IntegrityError says so."""
    state_of_checkpoint_payload(raw)
    return raw
