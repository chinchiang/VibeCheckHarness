# SPDX-License-Identifier: Apache-2.0
"""`run init`: the run record at run_init, with the manifest of docs/08 section 11.13 (BL-22/23; issue #100).

Configuration files that exist at run_init are referenced as {path, sha256}. invariants are produced at G1 and the seed
manifest before G0b, so they start as {state: pending, expected_node}; a run without any B stage marks the seed manifest
not_applicable. Everything a later node produces starts empty. The record is checked with validate_record (model, schema and formats)
before it is written.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from typing import Any

from ..aggregator.rules import RULE_VERSION
from ..audit import AnchorCountersigner, AuditConflict, AuditUnavailable, AuditWriter, PendingEvent
from ..audit.writer import _try_lock, _unlock
from ..keys import jsonstrict, yamlstrict
from ..keys.canonical import content_hash
from ..keys.registry import test_only_private_name
from ..models import validate_record
from .atomic import write_text_atomic

CONFIG_DIR = "docs/examples"
CONFIG_FILES = {"models": "models.yaml", "agents": "agents.yaml", "tools": "tools.yaml", "calibration": "calibration.yaml"}
PLANS = ("white_box", "black_box")
RUN_KINDS = ("initial", "followup", "regression", "lane_a")
PR_ORIGINS = ("same_repo", "fork")

_EMPTY_REFS = (
    "inventory_ref", "sbom_ref", "tool_results_ref", "redaction_map_ref", "invariants_ref", "w1_sarif_ref", "deps_check_ref",
    "whitebox_report_ref", "w_sarif_ref", "dfd_ref", "seed_threats_ref", "egress_allowlist_ref", "b1_external_ref",
    "b1_merged_ref", "b1_diff_ref", "taxonomy_plan_id", "threat_model_ref", "b1_diff_dispositions_ref", "testplan_ref",
    "restore_drill_ref", "report_manifest_ref", "roe_ref", "pr_origin",
)
_EMPTY_LISTS = (
    "reuse", "prompt_templates", "tool_versions", "w4_manual_requirements", "slice_refs", "plan_ids", "findings", "cluster_ids",
    "verdicts", "missing_votes", "diversity_flags", "g2_queue", "w4_results", "lane_a_advisories", "disputed_after_g2",
    "ownership_results", "testcase_ids", "approved_testcase_ids", "executed_jobs", "stop_events", "testresults",
    "manual_review_clusters", "followup_drafts", "gate_records", "gaps", "audit_anchors", "errors",
)
_ZERO_COUNTERS = ("g1_round", "cmd2_rounds", "w4_iteration", "g3_round", "g4_round")


def config_path(root: Path, config_dir: str) -> Path:
    """The configuration directory: a relative path that, with links resolved, stays inside `root` (the run record
    stores it relative to the root, and a path that leaves the root would read someone else's files)."""
    path = (root / config_dir).resolve()
    if Path(config_dir).is_absolute() or not path.is_relative_to(root.resolve()):
        raise ValueError(f"{config_dir!r} is not a directory inside {root}")
    if not path.is_dir():
        raise ValueError(f"{config_dir!r} is not a directory inside {root}: it does not exist")
    return path


def config_dir_of(record: dict[str, Any]) -> str:
    """The configuration directory a run was started with: where its pinned config files are (config_refs)."""
    paths = {str(PurePosixPath(record["config_refs"][key]["path"]).parent) for key in CONFIG_FILES}
    if len(paths) != 1:
        raise ValueError(f"run {record.get('run_id')}: config_refs name more than one configuration directory: {sorted(paths)}")
    return paths.pop()


def _load(root: Path, name: str, config_dir: str = CONFIG_DIR) -> Any:
    return yamlstrict.load((config_path(root, config_dir) / name).read_text(encoding="utf-8"))


def _phase_budget(caps: dict[str, Any]) -> dict[str, Any]:
    return {**caps, "spent_input_tokens": 0, "spent_output_tokens": 0, "spent_cost_usd": 0, "compute_minutes": 0}


def init_run(root: Path, *, run_id: str, repo_commit: str, trigger: str, plan: str, config_dir: str = CONFIG_DIR,
             run_kind: str = "initial", pr_origin: str | None = None, parent_run_id: str | None = None,
             baseline_run_id: str | None = None, plan_ids: Sequence[str] = (), reuse: Sequence[str] = ()) -> dict[str, Any]:
    """The run record of a new run of the engagement whose configuration is in `config_dir` under `root`: an initial
    Lane B run unless `run_kind` says otherwise. A Lane A run declares where its pull request comes from (`pr_origin`,
    E-RUN-LANE-A), has no G1 and no B stage; no other run kind has a `pr_origin`. A regression run (#372) is made with
    its parent, its baseline (run_created pins it, E-RUN-COMMIT), the plan with the draft it comes from and what it
    reuses of its parent (runs.regression); no initial or Lane A run has any of them (E-RUN-FOLLOWUP, E-RUN-BASELINE)."""
    if plan not in PLANS:
        raise ValueError(f"plan must be one of {PLANS}")
    if run_kind not in RUN_KINDS:
        raise ValueError(f"run_kind must be one of {RUN_KINDS}")
    lane_a = run_kind == "lane_a"
    if lane_a and (pr_origin not in PR_ORIGINS or plan != "white_box"):
        raise ValueError(f"a lane_a run needs pr_origin, one of {PR_ORIGINS}, and has no B stage")
    if not lane_a and pr_origin is not None:
        raise ValueError("pr_origin is for a lane_a run only")
    if run_kind == "regression" and (parent_run_id is None or baseline_run_id is None or not plan_ids):
        raise ValueError("a regression run is made with its parent, its baseline and the plan of the draft it comes from")
    if run_kind not in ("followup", "regression") and (parent_run_id is not None or baseline_run_id is not None or plan_ids or reuse):
        raise ValueError(f"a {run_kind} run has no parent, baseline, plan of a draft or reuse")
    if run_id in (parent_run_id, baseline_run_id):
        raise ValueError(f"run {run_id} is not its own parent or baseline")
    engagement = _load(root, "engagement.yaml", config_dir)
    toolkit = _load(root, "toolkit.yaml", config_dir)
    calibration = _load(root, "calibration.yaml", config_dir)
    recorded = PurePosixPath(Path(config_dir).as_posix()).as_posix()      # as given, with forward slashes, no trailing slash
    config_refs: dict[str, Any] = {
        key: {"path": f"{recorded}/{name}", "sha256": content_hash(_load(root, name, config_dir))}
        for key, name in CONFIG_FILES.items()
    }
    config_refs["invariants"] = (
        {"state": "not_applicable", "reason": "Lane A run: no G1, so no invariants are produced"} if lane_a
        else {"state": "pending", "expected_node": "G1"}
    )
    config_refs["seed_manifest"] = (
        {"state": "pending", "expected_node": "G0b"} if plan == "black_box"
        else {"state": "not_applicable", "reason": "white-box only run: no G0b, job or G3-G5 is planned"}
    )
    budgets = engagement["budgets"]
    record: dict[str, Any] = {
        "run_id": run_id,
        "engagement_id": engagement["engagement_id"],
        "run_kind": run_kind,
        "parent_run_id": parent_run_id,
        "baseline_run_id": baseline_run_id,
        "trigger": trigger,
        "run_owner": engagement["run_owner"],
        "initiators": [],            # claim_run adds each person, with an initiator_claim signed by that person (E-RUN-CLAIM)
        "status": "RUNNING",
        "status_reason": None,
        "current_node": "run_init",
        "resume_node": None,
        "resume_deadline": None,
        "data_class": engagement["data_class"],
        "toolkit_config_ref": content_hash(toolkit),
        "key_registry_ref": content_hash(_load(root, "key-registry.yaml", config_dir)),
        "engagement_ref": content_hash(engagement),
        "config_refs": config_refs,
        "rule_version": RULE_VERSION,
        "repo_commit": repo_commit,
        # the engagement's OWASP LLM version, else the toolkit default (the validator asks it of every Lane B run, E-RUN-OWASP)
        "owasp_llm_version": engagement.get("owasp_llm_version") or toolkit.get("owasp_llm_default"),
        "calibration_version": calibration.get("calibration_version"),
        "invariants_changed": False,
        "artifact_hashes": {},
        "jobs": {},
        "kill_switch": False,
        "budgets": {
            "run_total": _phase_budget(budgets["run_total"]), "W": _phase_budget(budgets["W"]), "B": _phase_budget(budgets["B"]),
            "upstream_llm_spend_usd": 0, "relay_spend_usd": 0, "gb_return_node": None,
        },
    }
    record.update({key: None for key in _EMPTY_REFS})
    record["pr_origin"] = pr_origin
    record.update({key: [] for key in _EMPTY_LISTS})
    record.update({key: 0 for key in _ZERO_COUNTERS})
    record["plan_ids"], record["reuse"] = list(plan_ids), list(reuse)
    validate_record("run", record)
    return record


def start_audit_log(writer: AuditWriter, record: dict[str, Any], *, at: str, countersigner: AnchorCountersigner,
                    allow_test_keys: bool = False) -> None:
    """Write run_created (it pins the commit and the baseline, E-RUN-COMMIT) together with its anchor, or nothing if the
    countersigner fails (#264); the run record names the anchor."""
    if not allow_test_keys:
        z3_key = getattr(countersigner, "key", None)
        if z3_key is not None:
            name = test_only_private_name(z3_key)
            if name is not None:
                raise ValueError(f"z3_key is the published TEST ONLY key {name!r}: it proves nothing (allow_test_keys is for tests)")
    rid = record["run_id"]
    created = PendingEvent("run_created", at, {"kind": "system", "id": "run-controller"}, "START", "Z1",
                           f"{rid}:START:run_created:1",
                           {"run_kind": record["run_kind"], "trigger": record["trigger"], "repo_commit": record["repo_commit"],
                            "baseline_run_id": record["baseline_run_id"]})
    note_anchor(record, writer.anchor_after([created], ts=at, node="START", zone="Z1", reason="run_created",
                                            countersigner=countersigner))


def note_anchor(record: dict[str, Any], anchor: dict[str, Any]) -> None:
    """Name `anchor` in the run record's audit_anchors, once: a node that runs again gets the anchor it wrote before."""
    if anchor not in record["audit_anchors"]:
        record["audit_anchors"].append(anchor)


def write_run(path: Path, record: dict[str, Any]) -> None:
    """Write the run record, after validate_record (model, schema and formats; #117): an invalid record is never
    written, whichever node produced it."""
    validate_record("run", record)
    write_text_atomic(path, json.dumps(record, ensure_ascii=False, indent=2) + "\n")


class RunBusy(AuditConflict):
    """Another command holds the run record: nothing was read or written."""


@contextmanager
def run_to_write(path: Path) -> Iterator[dict[str, Any]]:
    """The run record at `path`, held until the command has written it back (docs/03 section 5.8: one lock per run). A
    command that reads the record and writes it later would otherwise write over what another command wrote between.
    RunBusy at once when another command holds it; `run abort` never takes it. The lock works on one host only."""
    if not path.is_file():
        raise FileNotFoundError(f"{path}: no such run record")
    try:
        handle = path.with_name(path.name + ".lock").open("a+b")
    except OSError as error:
        raise AuditUnavailable(f"{path}: cannot open its lock file: {error}") from error
    with handle:
        try:
            _try_lock(handle)
        except OSError as error:
            raise RunBusy(f"{path}: another command is working on this run: run this one again when it has finished") from error
        try:
            yield dict(jsonstrict.loads(path.read_text(encoding="utf-8")))
        finally:
            _unlock(handle)
