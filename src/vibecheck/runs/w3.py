# SPDX-License-Identifier: Apache-2.0
"""W3 in a run: adjudicate tool_only clusters using the ported decision table (issue #128).

Each tool_only cluster from W1 gets an initial W3 verdict derived via `vibecheck.aggregator.adjudicate`, validated
against the verdict schema, logged as a `verdict_changed` event pinning `verdict_sha256` (`E-AUDIT-VERDICT`), and
anchored. A tool_only cluster's own `tool_report_refs` are its report, not corroboration or a weak signal.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ..aggregator import RULE_VERSION, Inputs, adjudicate
from ..audit import AnchorCountersigner, AuditWriter, PendingEvent
from ..keys import yamlstrict
from ..keys.canonical import content_hash
from ..models import validate_record
from .manifest import config_dir_of, config_path, note_anchor

AGGREGATOR_ACTOR = {"kind": "system", "id": "aggregator"}


def _load(root: Path, record: dict[str, Any], name: str) -> dict[str, Any]:
    data = yamlstrict.load((config_path(root, config_dir_of(record)) / name).read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def _eligible_verifiers(agents: dict[str, Any], models: dict[str, Any], engagement: dict[str, Any],
                        data_class: str | None) -> dict[str, dict[str, Any]]:
    """model_key -> model entry of every verifier-role agent allowed for the run's data_class (tool_only has no LLM members)."""
    allowed = set(((engagement.get("allowed_models") or {}).get(data_class)) or []) if data_class else set()
    out: dict[str, dict[str, Any]] = {}
    for a in agents.values():
        if not isinstance(a, dict) or a.get("role") != "verifier":
            continue
        mk = a.get("model")
        if not isinstance(mk, str) or (allowed and mk not in allowed):
            continue
        m = models.get(mk)
        if isinstance(m, dict) and isinstance(m.get("family"), str):
            out[mk] = m
    return out


def _thresholds(calibration: dict[str, Any], bucket: str | None, cal_version: int | None) -> tuple[float | None, float | None]:
    if not calibration or cal_version is None or calibration.get("calibration_version") != cal_version:
        return None, None
    th = (calibration.get("result") or {}).get("thresholds") or {}

    def value(name: str) -> float | None:
        t = ((th.get(name) or {}).get("by_bucket") or {}).get(bucket) or {}
        val = t.get("value")
        return float(val) if t.get("feasible") is True and t.get("generalised") is True and isinstance(val, (int, float)) else None

    return value("theta_confirm"), value("theta_reject")


def _weight(calibration: dict[str, Any], models: dict[str, Any], record: dict[str, Any],
            model_key: str, bucket: str | None, cal_version: int | None, stance: str) -> float:
    if not calibration or cal_version is None or calibration.get("calibration_version") != cal_version:
        return 0.0
    cm = next((m for m in (calibration.get("config") or {}).get("models") or []
               if isinstance(m, dict) and m.get("model_key") == model_key), None)
    reg = models.get(model_key)
    if cm is None or not isinstance(reg, dict):
        return 0.0
    if str(reg.get("litellm") or "").rsplit("/", 1)[-1] != cm.get("version"):
        return 0.0
    tpl = next((t for t in (record.get("prompt_templates") or []) if isinstance(t, dict)
                and t.get("template_id") == "w3-verify"), None)
    if tpl is not None and tpl.get("sha256") != cm.get("prompt_template_sha256"):
        return 0.0
    res = calibration.get("result") or {}
    valid_for = res.get("valid_for_model_keys") or []
    if any(isinstance(x, dict) and x.get("model_key") == model_key and x.get("reproduced") is not False
           for x in (res.get("contamination") or {}).get("canary_results") or []):
        return 0.0
    if model_key not in valid_for or any(
            isinstance(x, dict) and x.get("model_key") == model_key for x in res.get("invalidated_by") or []):
        return 0.0
    side_key = "refute" if stance == "REFUTE" else "support"
    for row in res.get("weights") or []:
        if isinstance(row, dict) and row.get("model_key") == model_key and row.get("cwe_bucket") == bucket:
            side = row.get(side_key) or {}
            return 0.0 if side.get("near_zero") else float(side.get("w", 0.0))
    return 0.0


def _rule_trace(rules: list[str], status: str) -> list[str]:
    out: list[str] = []
    for r in rules:
        if r == "R9":
            out.append(f"R9:lane_a tool-only cluster->{status}")
        elif r == "R2":
            out.append("R2:weighted_support=0,score=0,independent_sources=0 (tool-only report is not a signal)")
        elif r == "R7":
            out.append(f"R7:independent_sources=0 (tool-only cluster, no LLM member)->{status}")
        else:
            out.append(f"{r}:->{status}")
    return out


def adjudicate_w3_tool_only(root: Path, writer: AuditWriter, record: dict[str, Any], clusters: Sequence[dict[str, Any]], *,
                            at: str, countersigner: AnchorCountersigner) -> list[dict[str, Any]]:
    """Adjudicate tool_only clusters at W3, log anchored `verdict_changed` events, update `record`, and return verdicts."""
    if not clusters:
        return []
    rid = record["run_id"]
    agents = _load(root, record, "agents.yaml")
    models = _load(root, record, "models.yaml")
    engagement = _load(root, record, "engagement.yaml")
    calibration = _load(root, record, "calibration.yaml")
    eligible = _eligible_verifiers(agents, models, engagement, record.get("data_class"))
    no_eligible = not bool(eligible)
    cal_ver = record.get("calibration_version")
    lane_a = record.get("run_kind") == "lane_a"
    diversity_degraded = (not lane_a) and (not no_eligible)

    verdicts: list[dict[str, Any]] = []
    events: list[PendingEvent] = []
    for cluster in clusters:
        if cluster.get("origin") != "tool_only":
            raise ValueError(f"cluster {cluster.get('cluster_id')!r} has origin {cluster.get('origin')!r}, expected 'tool_only'")
        if cluster.get("run_id") != rid:
            raise ValueError(f"cluster {cluster.get('cluster_id')!r} belongs to run {cluster.get('run_id')!r}, not {rid!r}")
        cid = str(cluster["cluster_id"])
        bucket = cluster.get("cwe_bucket")
        theta_confirm, theta_reject = _thresholds(calibration, bucket, cal_ver)
        x = Inputs(
            lane_a=lane_a,
            theta_confirm=theta_confirm,
            theta_reject=theta_reject,
            diversity_degraded=diversity_degraded,
            phase="W3",
            high_severity=cluster.get("severity") in ("critical", "high") or bucket == "other",
        )
        outcome = adjudicate(x)
        if outcome.row in (1, 2, 3, 4, 5, 10, 14, 15, 16, 17):
            provisional = False
        elif cal_ver is None or theta_confirm is None:
            provisional = True
        else:
            provisional = all(
                _weight(calibration, models, record, mk, bucket, cal_ver, st) == 0.0
                for mk in eligible for st in ("SUPPORT", "REFUTE")
            )
        vid = f"V-{cid[2:]}-1"
        verdict: dict[str, Any] = {
            "verdict_id": vid,
            "cluster_id": cid,
            "readjudicated_by": "W3_adjudicate",
            "supersedes_verdict_id": None,
            "votes": [],
            "missing_votes": [],
            "tool_corroboration": [],
            "tool_signal": [],
            "independent_sources": outcome.sources,
            "executable_proof": None,
            "test_evidence": {"class": None, "results": []},
            "diversity_degraded": diversity_degraded,
            "no_eligible_verifier": no_eligible,
            "calibration_version": cal_ver,
            "theta_confirm": theta_confirm,
            "theta_reject": theta_reject,
            "provisional": provisional,
            "score": 0.0,
            "g2_decision_ref": None,
            "status": outcome.status,
            "status_cap": outcome.status_cap,
            "advisory": outcome.advisory,
            "annotations": [],
            "decided_by": "aggregator",
            "rule_version": RULE_VERSION,
            "rule_trace": _rule_trace(outcome.rules, outcome.status),
            "cluster_sha256": content_hash(cluster),
        }
        validate_record("verdict", verdict)
        verdict_sha = content_hash(verdict)
        events.append(PendingEvent("verdict_changed", at, AGGREGATOR_ACTOR, "W3", "Z1", f"{rid}:W3:verdict_changed:{vid}",
                                   {"verdict_id": vid, "status": outcome.status, "verdict_sha256": verdict_sha}))
        verdicts.append(verdict)

    # the verdicts and their anchor are written together or not at all, and only then does the record name them (#264)
    note_anchor(record, writer.anchor_after(events, ts=at, node="W3", zone="Z1", reason="w3_verdicts",
                                            countersigner=countersigner))
    record["verdicts"].extend(v["verdict_id"] for v in verdicts if v["verdict_id"] not in record["verdicts"])
    return verdicts
