# SPDX-License-Identifier: Apache-2.0
"""Deterministic Commander coverage floor and value-add metrics (docs/07 M2-X12; #161)."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from ..errors import PolicyDenied
from .prompts import MANDATORY_FACETS


@dataclass(frozen=True)
class DispatchTask:
    slice_id: str
    facet: str
    source: str  # "floor" | "commander_extra" | "cmd2_followup"
    round_num: int = 1


@dataclass(frozen=True)
class CommanderPlan:
    floor_tasks: tuple[DispatchTask, ...]
    extra_tasks: tuple[DispatchTask, ...]
    cmd2_rounds: int

    def all_tasks(self) -> list[DispatchTask]:
        return list(self.floor_tasks) + list(self.extra_tasks)

    def to_dict(self) -> dict[str, Any]:
        return {
            "floor_tasks": [asdict(t) for t in self.floor_tasks],
            "extra_tasks": [asdict(t) for t in self.extra_tasks],
            "cmd2_rounds": self.cmd2_rounds,
        }


def build_commander_plan(
    *,
    slices: list[dict[str, Any]],
    mandatory_facets: tuple[str, ...] = MANDATORY_FACETS,
    extra_dispatches: list[tuple[str, str]] | None = None,
    cmd2_rounds: int = 0,
) -> CommanderPlan:
    """Build a Commander plan guaranteeing every slice covers all mandatory facets (E-PLAN-FACETS, M2-X12)."""
    if not mandatory_facets:
        raise PolicyDenied("E-PLAN-FACETS: mandatory coverage floor cannot be empty")
    floor: list[DispatchTask] = []
    floor_keys: set[tuple[str, str]] = set()
    slice_ids: set[str] = set()

    for sl in slices:
        sid = str(sl["slice_id"])
        slice_ids.add(sid)
        sl_facets = set(sl.get("facets") or [])
        required = sorted(set(mandatory_facets) | sl_facets)
        for facet in required:
            floor.append(DispatchTask(slice_id=sid, facet=facet, source="floor", round_num=1))
            floor_keys.add((sid, facet))

    extras: list[DispatchTask] = []
    for sid, facet in extra_dispatches or []:
        if sid not in slice_ids:
            continue
        if (sid, facet) in floor_keys:
            continue
        extras.append(DispatchTask(slice_id=sid, facet=facet, source="commander_extra", round_num=1))

    return CommanderPlan(
        floor_tasks=tuple(floor),
        extra_tasks=tuple(extras),
        cmd2_rounds=max(0, int(cmd2_rounds)),
    )


def compute_commander_value_add(
    *,
    plan: CommanderPlan,
    verdicts: list[dict[str, Any]],
    extra_cluster_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Report Commander dispatches beyond the deterministic floor and ratio yielding >= LIKELY (M2-X12)."""
    extra_count = len(plan.extra_tasks)
    extra_cids = extra_cluster_ids or set()
    effective = sum(
        1
        for v in verdicts
        if v.get("cluster_id") in extra_cids
        and v.get("status") in ("LIKELY", "CONFIRMED_CORROBORATED", "CONFIRMED_EXECUTABLE")
    )
    ratio = round(effective / extra_count, 4) if extra_count > 0 else 0.0
    return {
        "floor_task_count": len(plan.floor_tasks),
        "extra_dispatch_count": extra_count,
        "cmd2_rounds": plan.cmd2_rounds,
        "extra_effective_clusters": effective,
        "extra_effective_ratio": ratio,
    }
