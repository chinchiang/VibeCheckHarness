# SPDX-License-Identifier: Apache-2.0
"""M2 LangGraph/lgapi white-box orchestration wiring (Phase 3A C-4: run_init -> m2_whitebox -> m2_finish)."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..gateway import ModelGateway
from ..gateway.client import DataClass
from ..nodes.whitebox_llm import AgentBinding, WhiteboxLlmResult, run_m2_whitebox_pipeline
from ..toolresult import ToolResult
from .lgapi import END, START, Checkpointer, StateGraph
from .runner import RunLedger, default_sqlite_checkpointer
from .state import RunState


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class M2GraphRunResult:
    """Result of running the M2 orchestration graph end-to-end."""

    run_id: str
    status: str
    run_dir: Path
    pipeline_result: WhiteboxLlmResult
    final_state: RunState


def build_m2_graph(
    *,
    state_dir: Path,
    gateway: ModelGateway,
    max_cost_usd: float,
    data_class: DataClass,
    redaction_map_ref: str,
    inventory_summary: dict[str, Any],
    slices: list[dict[str, Any]],
    drafter: AgentBinding,
    reviewers: list[AgentBinding],
    verifiers: list[AgentBinding],
    checkpointer: Checkpointer,
    tool_results: list[ToolResult] | None = None,
    calibration: dict[str, Any] | None = None,
    lane_a: bool = False,
) -> tuple[Any, dict[str, WhiteboxLlmResult]]:
    """Build and compile the M2 white-box StateGraph: run_init -> m2_whitebox -> m2_finish."""
    captured: dict[str, WhiteboxLlmResult] = {}

    def node_run_init(state: RunState, _resume: Any) -> RunState:
        ledger = RunLedger(state_dir, state.run_id)
        ev_key = f"{state.run_id}:run_init"
        ledger.append_audit("run_created", ev_key, {"run_kind": state.run_kind, "repo_commit": state.repo_commit})
        audit_ids = list(state.audit_event_ids)
        if ev_key not in audit_ids:
            audit_ids.append(ev_key)
        updated = state.model_copy(
            update={"status": "RUNNING", "audit_event_ids": audit_ids, "updated_at": _utc_now()}
        )
        ledger.write_snapshot(updated)
        return updated

    def node_m2_whitebox(state: RunState, _resume: Any) -> RunState:
        ledger = RunLedger(state_dir, state.run_id)
        wb_res = run_m2_whitebox_pipeline(
            gateway=gateway,
            max_cost_usd=max_cost_usd,
            engagement_id=state.engagement_id,
            run_id=state.run_id,
            data_class=data_class,
            redaction_map_ref=redaction_map_ref,
            inventory_summary=inventory_summary,
            slices=slices,
            drafter=drafter,
            reviewers=reviewers,
            verifiers=verifiers,
            tool_results=tool_results,
            calibration=calibration,
            lane_a=lane_a,
        )
        captured["result"] = wb_res
        run_dir = ledger.run_dir
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / "clusters.json").write_text(
            json.dumps(wb_res.clusters, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        verdicts_text = json.dumps(wb_res.verdicts, ensure_ascii=False, indent=2) + "\n"
        (run_dir / "verdicts.json").write_text(verdicts_text, encoding="utf-8")
        (run_dir / "seed_threats.json").write_text(
            json.dumps(wb_res.seed_threats, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        (run_dir / "gaps.json").write_text(
            json.dumps(wb_res.missing_votes, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        ev_key = f"{state.run_id}:m2_whitebox"
        verdicts_sha = "sha256:" + hashlib.sha256(verdicts_text.encode("utf-8")).hexdigest()
        ledger.append_audit(
            "policy_decision",
            ev_key,
            {
                "detail": (
                    f"m2_whitebox run_status={wb_res.run_status} "
                    f"clusters={len(wb_res.clusters)} verdicts={len(wb_res.verdicts)} "
                    f"verdicts_sha256={verdicts_sha}"
                ),
            },
            node="W3",
        )
        audit_ids = list(state.audit_event_ids)
        if ev_key not in audit_ids:
            audit_ids.append(ev_key)
        next_status = "WAITING_GATE" if wb_res.run_status == "WAITING_GATE" else "RUNNING"
        updated = state.model_copy(
            update={
                "status": next_status,
                "audit_event_ids": audit_ids,
                "updated_at": _utc_now(),
            }
        )
        ledger.write_snapshot(updated)
        return updated

    def node_m2_finish(state: RunState, _resume: Any) -> RunState:
        ledger = RunLedger(state_dir, state.run_id)
        final_status = "WAITING_GATE" if state.status == "WAITING_GATE" else "COMPLETED"
        ev_key = f"{state.run_id}:m2_finish"
        ledger.append_audit("run_status_changed", ev_key, {"final_artifact_hash": state.final_artifact_hash})
        audit_ids = list(state.audit_event_ids)
        if ev_key not in audit_ids:
            audit_ids.append(ev_key)
        updated = state.model_copy(
            update={"status": final_status, "audit_event_ids": audit_ids, "updated_at": _utc_now()}
        )
        ledger.write_snapshot(updated)
        return updated

    builder = StateGraph(RunState)
    builder.add_node("run_init", node_run_init)
    builder.add_node("m2_whitebox", node_m2_whitebox)
    builder.add_node("m2_finish", node_m2_finish)
    builder.add_edge(START, "run_init")
    builder.add_edge("run_init", "m2_whitebox")
    builder.add_edge("m2_whitebox", "m2_finish")
    builder.add_edge("m2_finish", END)
    return builder.compile(checkpointer=checkpointer), captured


def run_m2_graph(
    *,
    state_dir: Path,
    run_id: str,
    engagement_id: str,
    repo_commit: str,
    repo_path: str = ".",
    gateway: ModelGateway,
    max_cost_usd: float,
    data_class: DataClass,
    redaction_map_ref: str,
    inventory_summary: dict[str, Any],
    slices: list[dict[str, Any]],
    drafter: AgentBinding,
    reviewers: list[AgentBinding],
    verifiers: list[AgentBinding],
    tool_results: list[ToolResult] | None = None,
    calibration: dict[str, Any] | None = None,
    lane_a: bool = False,
    at: str | None = None,
    checkpointer: Checkpointer | None = None,
) -> M2GraphRunResult:
    """Execute the compiled M2 white-box graph and persist report-compatible artifacts under `state_dir/runs/<run_id>`."""
    cp = checkpointer if checkpointer is not None else default_sqlite_checkpointer(state_dir, encrypted=False)
    graph, captured = build_m2_graph(
        state_dir=state_dir,
        gateway=gateway,
        max_cost_usd=max_cost_usd,
        data_class=data_class,
        redaction_map_ref=redaction_map_ref,
        inventory_summary=inventory_summary,
        slices=slices,
        drafter=drafter,
        reviewers=reviewers,
        verifiers=verifiers,
        checkpointer=cp,
        tool_results=tool_results,
        calibration=calibration,
        lane_a=lane_a,
    )
    now = at or _utc_now()
    initial_state = RunState(
        run_id=run_id,
        thread_id=run_id,
        engagement_id=engagement_id,
        repo_path=repo_path,
        repo_commit=repo_commit,
        run_kind="lane_a" if lane_a else "initial",
        data_class=data_class,
        status="RUNNING",
        created_at=now,
        updated_at=now,
    )
    final_state: RunState = graph.invoke(initial_state, thread_id=run_id)
    run_dir = RunLedger(state_dir, run_id).run_dir
    return M2GraphRunResult(
        run_id=run_id,
        status=str(final_state.status),
        run_dir=run_dir,
        pipeline_result=captured["result"],
        final_state=final_state,
    )
