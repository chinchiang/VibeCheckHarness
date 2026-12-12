# SPDX-License-Identifier: Apache-2.0
"""Top-level RunState model, status exit codes, and schema migrations (docs/08 §7.1, T-09; #151).

Per docs/evidence/langgraph-spike-2026-12-11.md (U-24 constraint #1), RunState MUST be
defined at module top level so forward-ref resolution never raises NameError on conditional edges.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from ..keys.canonical import content_hash

RUN_STATE_SCHEMA_VERSION = "1"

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


class RunState(BaseModel):
    """Top-level orchestration state: refs and small metadata only (never code/prompts/logs)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = RUN_STATE_SCHEMA_VERSION
    run_id: str
    thread_id: str
    engagement_id: str
    run_kind: Literal["initial", "followup", "regression", "lane_a"] = "initial"
    data_class: Literal["P", "C"] = "C"
    repo_path: str
    repo_commit: str
    status: RunStatus = "RUNNING"
    current_node: str = "run_init"
    completed_nodes: list[str] = Field(default_factory=list)
    initiator_claim: dict[str, Any] | None = None
    engagement_hash: str | None = None
    gate_records: dict[str, str] = Field(default_factory=dict)
    pending_interrupt: PendingInterrupt | None = None
    audit_event_ids: list[str] = Field(default_factory=list)
    executed_side_effects: list[str] = Field(default_factory=list)
    final_artifact_hash: str | None = None
    abort_reason: str | None = None
    errors: list[dict[str, Any]] = Field(default_factory=list)
    created_at: str
    updated_at: str


def run_state_to_run_record(state: RunState | dict[str, Any]) -> dict[str, Any]:
    """Convert RunState into the persisted run-record dict whose content_hash equals checkpoint state_sha256 (08 §7.1; #158)."""
    return state.model_dump(mode="json") if isinstance(state, BaseModel) else dict(state)


def run_record_content_hash(run_record: dict[str, Any]) -> str:
    """Compute canonical JCS sha256 content hash of a persisted run record (aligned with validator E-DERIVED; #158)."""
    return content_hash(run_record)


def state_content_hash(state: RunState | dict[str, Any]) -> str:
    """Compute checkpoint_metadata.state_sha256 as content_hash(run_state_to_run_record(state)) (08 §7.1; #158)."""
    return run_record_content_hash(run_state_to_run_record(state))


def migrate_state_dict(raw: dict[str, Any]) -> dict[str, Any]:
    """Pure migration function for older RunState checkpoints (docs/08 §7.1, LG-14)."""
    data = dict(raw)
    ver = str(data.get("schema_version", "0"))
    if ver == "0":
        data.setdefault("completed_nodes", [])
        data.setdefault("audit_event_ids", [])
        data.setdefault("executed_side_effects", [])
        data.setdefault("errors", [])
        data["schema_version"] = RUN_STATE_SCHEMA_VERSION
    return data
