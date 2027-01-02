# SPDX-License-Identifier: Apache-2.0
"""#372, the third part: a regression run is made from a draft of its parent.

The report of a run that proved a defect writes a CMD-5 plan with a regression draft for it (runs.b6). Once the defect
is fixed, a person starts the regression run of a draft (`run init --kind regression`): the run record is made with its
parent, its baseline (the parent; run_created pins it, E-RUN-COMMIT), the plan of the draft (E-RUN-FOLLOWUP) and what
it reuses of the parent: its invariants (E-W4-COVERAGE) and that plan, each by its hash. The parent's files are read,
never written. The run's log pins the plan as well (E-AUDIT-ARTIFACT), after its G0a (E-GATE-ORDER): `gate verify`
does it, with the plan the record reuses and no other.

The fourth part (c): the B5 of a regression run reads the clusters of its parent and the latest verdict of each
(runs.b5 parent_clusters), for the cluster of a threat the parent has already is carried from it (runs.b5).

Not here yet (docs/08 section 2.3): a carried cluster no test ran on, one with a white-box source (R15), the report of
a regression run."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ..audit import AnchorCountersigner, AuditWriter
from ..keys.canonical import content_hash
from .b6 import _drafts_in_log, _pin_plan, plan_path
from .execute_job import _read_log
from .manifest import init_run, note_anchor


def regression_run(root: Path, *, run_id: str, repo_commit: str, trigger: str, plan: str, config_dir: str,
                   parent: dict[str, Any], parent_log: Path, plans_dir: Path, draft_id: str,
                   allow_test_keys: bool = False) -> tuple[dict[str, Any], str]:
    """The run record of the regression run `run_id` of the draft `draft_id` of the run `parent` (its record), and the
    time of the last line of the parent's log: the new run starts after it (started_after).
    `parent_log` is the parent's audit log and `plans_dir` the directory its report wrote the plan to.

    Refused (ValueError; IntegrityError when the parent's log does not verify), with nothing written: the parent did
    not end COMPLETED, or its log does not end with its report and its run_end anchor; it has no such draft, or the draft is not a regression draft; the plan
    its log pins is not the file (runs.b6); the parent is of another engagement; the new run has no budget of its own
    for the plan (E-PLAN-BUDGET)."""
    pid = parent["run_id"]
    if parent.get("status") != "COMPLETED":
        raise ValueError(f"run {pid} is {parent.get('status')}: a regression run is started from a run that ended COMPLETED")
    if draft_id not in (parent.get("followup_drafts") or []):
        raise ValueError(f"run {pid} has no draft {draft_id}: its drafts are {parent.get('followup_drafts') or []}")
    writer = AuditWriter(parent_log, run_id=pid, engagement_id=parent["engagement_id"], data_class=parent["data_class"])
    log = _read_log(root, writer, parent, allow_test_keys)
    last = log.events[-1] if log.events else {}
    if not (last.get("event_type") == "audit_anchor" and last["payload"].get("reason") == "run_end"
            and any(e["event_type"] == "report_published" for e in log.events)):
        # the report, the end of the run and the run_end anchor are written together (runs.b6): a log that does not end
        # with that anchor is of a run that did not end, or has lost its end
        raise ValueError(f"the log of run {pid} does not end with its report and its run_end anchor: a regression run is "
                         "started from a run that ended with its report")
    # the plan's pin counts with the anchor the report wrote for it (runs.b6 `cmd5_plan`) right after it: a line some
    # later anchor covers is anybody's
    anchored = [e for e, then in zip(log.events, log.events[1:]) if e.get("node") != "CMD-5" or (
        then["event_type"] == "audit_anchor" and then.get("node") == "CMD-5" and then["payload"].get("reason") == "cmd5_plan")]
    held = _drafts_in_log(anchored, plans_dir, pid)
    if held is None or held["plan_id"] not in (parent.get("plan_ids") or []):
        raise ValueError(f"the log of run {pid} pins no CMD-5 plan of the run: it has no draft a regression run can come from")
    draft = next((d for d in held["followup_drafts"] if d["draft_id"] == draft_id), None)
    if draft is None or draft["run_kind"] != "regression":
        raise ValueError(f"{draft_id} is not a regression draft of the plan {held['plan_id']} of run {pid}")
    record = init_run(root, run_id=run_id, repo_commit=repo_commit, trigger=trigger, plan=plan, config_dir=config_dir,
                      run_kind="regression", parent_run_id=pid, baseline_run_id=pid, plan_ids=[held["plan_id"]],
                      reuse=[ref for ref in (parent.get("invariants_ref"), content_hash(held)) if ref is not None])
    if record["engagement_id"] != parent["engagement_id"]:
        raise ValueError(f"run {pid} is of engagement {parent['engagement_id']}, not {record['engagement_id']}")
    cap = record["budgets"]["run_total"].get("max_input_tokens")
    if cap is None or held["budget_tokens"] > cap:
        raise ValueError(f"the plan {held['plan_id']} asks for {held['budget_tokens']} tokens and the run's total is {cap} "
                         "(budgets.run_total.max_input_tokens of the engagement, E-PLAN-BUDGET)")
    return record, str(last["ts"])


def started_after(at: str, parent_ended: str, parent_run_id: str) -> None:
    """ValueError unless `at`, the time the regression run starts at, is after the last line of its parent's log. The
    baseline of a run started earlier than it (E-RUN-BASELINE), and run_created pins the baseline: a run made with an
    earlier time could never be valid (review of PR 375)."""
    if datetime.fromisoformat(at) <= datetime.fromisoformat(parent_ended):
        raise ValueError(f"a regression run starts after its parent has ended: run {parent_run_id} ended at {parent_ended}, "
                         f"and this run would start at {at}")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def plan_to_pin(record: dict[str, Any], plans_dir: Path | None) -> dict[str, Any] | None:
    """The plan a regression run's log pins after its G0a: the plan of its parent in `plans_dir`, which must be the one
    the run was made from (its hash is in reuse[]). None for a run of another kind, which is given no `plans_dir`."""
    if record.get("run_kind") != "regression":
        if plans_dir is not None:
            raise ValueError(f"--plans-dir is for the G0a of a regression run; run {record['run_id']} is a {record.get('run_kind')} run")
        return None
    if plans_dir is None:
        raise ValueError(f"run {record['run_id']} is a regression run: its G0a needs --plans-dir, the directory of the plan of its parent")
    kept = plan_path(plans_dir, record["parent_run_id"])
    plan = json.loads(kept.read_text(encoding="utf-8")) if kept.is_file() else None
    if plan is None or plan.get("plan_id") not in record["plan_ids"] or content_hash(plan) not in record["reuse"]:
        raise ValueError(f"{kept} is not the plan run {record['run_id']} was made from ({record['plan_ids']}, by its hash in reuse)")
    return plan


def pin_plan(writer: AuditWriter, record: dict[str, Any], plan: dict[str, Any], *, at: str,
             countersigner: AnchorCountersigner) -> None:
    """The run's log pins the plan of its draft, with an anchor of its own; held again, nothing is written twice. `at`
    is the time G0a was decided at: the plan is pinned the second after, for what follows G0a is later than it
    (E-GATE-ORDER reads the times). When that second has not passed yet (G0a was decided now), it is waited for: a log
    whose last line is ahead of the clock refuses the next step of the run (E-AUDIT-TS; review of PR 375)."""
    pinned_at = datetime.fromisoformat(at) + timedelta(seconds=1)
    ahead = (pinned_at - _now()).total_seconds()
    if 0 < ahead <= 1:
        time.sleep(ahead)
    note_anchor(record, _pin_plan(writer, record["run_id"], plan, pinned_at.isoformat(), countersigner, None))
