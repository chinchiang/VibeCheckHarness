# SPDX-License-Identifier: Apache-2.0
"""W5 in a run: white-box SARIF 2.1.0 export, report manifest, baseline diff, and run completion (issue #129).

Produces a SARIF 2.1.0 document from the run's clusters and head verdicts (with normative kind/level: non-`fail`
results always carry `level: "none"`), computes `baseline_state` / `absent_fingerprints` against a baseline run's
clusters, writes the validated `report-manifest`, logs `report_published`, transitions the run to `COMPLETED` (or
`COMPLETED_WITH_GAPS`), and closes the log with a `run_end` anchor.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .. import __version__
from ..audit import AnchorCountersigner, AuditWriter, PendingEvent
from ..audit.trust import verified_tail
from ..keys import yamlstrict
from ..keys.canonical import content_hash, sha256_ref
from ..models import validate_record
from .manifest import config_dir_of, config_path, note_anchor

RUN_CONTROLLER = {"kind": "system", "id": "run-controller"}
SARIF_SCHEMA_URI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
FINAL_STATUSES = (
    "CONFIRMED_EXECUTABLE", "CONFIRMED_CORROBORATED", "LIKELY",
    "UNCORROBORATED", "DISPUTED", "REJECTED", "FIXED",
)
_FAIL_STATUSES = frozenset({"CONFIRMED_EXECUTABLE", "CONFIRMED_CORROBORATED", "LIKELY"})
_FAIL_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_ANCHOR_LABEL = {"single_host": "local", "three_zone": "countersigned"}


def apply_baseline(clusters: Sequence[dict[str, Any]],
                   baseline_clusters: Sequence[dict[str, Any]] | None) -> list[str]:
    """Set `baseline_state` on each cluster (None without a baseline) and return sorted `absent_fingerprints`."""
    if baseline_clusters is None:
        for k in clusters:
            k["baseline_state"] = None
        return []
    old_fps = {str(k["fingerprint"]) for k in baseline_clusters}
    cur_fps: set[str] = set()
    for k in clusters:
        fp = str(k["fingerprint"])
        cur_fps.add(fp)
        k["baseline_state"] = "unchanged" if fp in old_fps else "new"
    return sorted(old_fps - cur_fps)


def _head_verdicts(verdicts: Sequence[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    superseded = {v.get("supersedes_verdict_id") for v in verdicts if v.get("supersedes_verdict_id")}
    return {str(v["cluster_id"]): v for v in verdicts if v.get("verdict_id") not in superseded}


def render_whitebox_sarif(record: dict[str, Any], clusters: Sequence[dict[str, Any]],
                          verdicts: Sequence[dict[str, Any]],
                          unclustered_results: Sequence[Any] = ()) -> dict[str, Any]:
    """Render a SARIF 2.1.0 document from the run's clusters and head verdicts."""
    heads = _head_verdicts(verdicts)
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for cluster in clusters:
        cid = str(cluster["cluster_id"])
        verdict = heads.get(cid)
        status = str(verdict["status"]) if verdict else "UNCORROBORATED"
        severity = str(cluster.get("severity") or "medium")
        bucket = str(cluster.get("cwe_bucket") or "other")
        rule_id = f"vibecheck/{bucket}"
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": f"VibeCheck white-box finding ({bucket})"},
            }
        if status in _FAIL_STATUSES:
            kind = "fail"
            level = _FAIL_LEVELS.get(severity, "warning")
        elif status == "FIXED":
            kind, level = "pass", "none"
        elif status == "REJECTED":
            kind, level = "notApplicable", "none"
        else:
            kind, level = "review", "none"
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "kind": kind,
            "level": level,
            "message": {"text": f"{cid} ({bucket}, {severity}): {status}"},
            "partialFingerprints": {"vibecheck/v1": str(cluster["fingerprint"])},
            "properties": {
                "vc_cluster_id": cid,
                "vc_verdict_id": verdict["verdict_id"] if verdict else None,
                "vc_status": status,
                "vc_severity": severity,
                "vc_provisional": bool(verdict.get("provisional")) if verdict else True,
            },
        }
        if cluster.get("baseline_state") is not None:
            result["baselineState"] = cluster["baseline_state"]
        loc = cluster.get("canonical_location") or {}
        file_path = loc.get("file")
        if isinstance(file_path, str) and file_path:
            sink = loc.get("sink") or {}
            raw_line = sink.get("line")
            line = raw_line if isinstance(raw_line, int) and raw_line >= 1 else 1
            result["locations"] = [{
                "physicalLocation": {
                    "artifactLocation": {"uri": quote(file_path, safe="/")},
                    "region": {"startLine": line},
                },
            }]
        results.append(result)
    for item in unclustered_results:
        rule_id = f"vibecheck-tool/{item.adapter}/{item.rule_id}"
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": f"VibeCheck W1 tool result ({item.adapter} {item.rule_id})"},
            }
        entry: dict[str, Any] = {
            "ruleId": rule_id,
            "kind": "review",
            "level": "none",
            "message": {"text": f"{item.adapter} {item.rule_id}"},
            "partialFingerprints": {"vibecheck/v1": str(item.sarif_ref)},
            "properties": {
                "vc_adapter": item.adapter,
                "vc_rule_id": item.rule_id,
                "vc_sarif_ref": item.sarif_ref,
                "vc_tool_only_unclustered": True,
            },
        }
        loc = item.location
        if loc is not None and isinstance(loc.file, str) and loc.file:
            line = loc.line_start if isinstance(loc.line_start, int) and loc.line_start >= 1 else 1
            entry["locations"] = [{
                "physicalLocation": {
                    "artifactLocation": {"uri": quote(loc.file, safe="/")},
                    "region": {"startLine": line},
                },
            }]
        results.append(entry)
    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "VibeCheck Harness",
                    "version": __version__,
                    "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
                },
            },
            "results": results,
            "properties": {
                "vc_run_id": record["run_id"],
                "vc_repo_commit": record["repo_commit"],
            },
        }],
    }


def _access_matrix_cells(invariants: dict[str, Any] | None) -> int:
    if not invariants:
        return 0
    cells: set[tuple[Any, Any, Any]] = set()
    for row in invariants.get("access_matrix") or []:
        if not isinstance(row, dict):
            continue
        for action in row.get("actions") or []:
            cells.add((row.get("role"), row.get("resource"), action))
    return len(cells)


def _ratio(num: int, den: int) -> float | None:
    return round(num / den, 4) if den else None


def publish_w5_report(
    root: Path, writer: AuditWriter, record: dict[str, Any], *,
    report_id: str, at: str, countersigner: AnchorCountersigner,
    clusters: Sequence[dict[str, Any]], verdicts: Sequence[dict[str, Any]],
    gate_records: Sequence[dict[str, Any]], audit_log_ref: str,
    inventory: dict[str, Any] | None = None, invariants: dict[str, Any] | None = None,
    baseline_clusters: Sequence[dict[str, Any]] | None = None,
    sarif_ref: str | None = None, whitebox_report_ref: str | None = None,
    limitations_ref: str | None = None, unclustered_results: Sequence[Any] = (),
    allow_test_keys: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Produce white-box SARIF 2.1.0 and report-manifest, publish and close the run with a `run_end` anchor."""
    rid = record["run_id"]
    engagement = yamlstrict.load((config_path(root, config_dir_of(record)) / "engagement.yaml").read_text(encoding="utf-8"))
    absent = apply_baseline(clusters, baseline_clusters)
    sarif_doc = render_whitebox_sarif(record, clusters, verdicts, unclustered_results=unclustered_results)
    sarif_bytes = (json.dumps(sarif_doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    sarif_sha = sha256_ref(sarif_bytes)

    heads = _head_verdicts(verdicts)
    verdict_counts = {s: sum(1 for v in heads.values() if v.get("status") == s) for s in FINAL_STATUSES}
    report_only = [
        str(k["cluster_id"]) for k in clusters
        if k.get("origin") != "black_box" and (heads.get(str(k["cluster_id"])) or {}).get("status") == "UNCORROBORATED"
    ]
    sarif_path = sarif_ref or f"reports/{rid}/whitebox.sarif"
    wb_path = whitebox_report_ref or f"reports/{rid}/whitebox.md"
    lim_path = limitations_ref or f"reports/{rid}/limitations.md"
    wb_sha = sha256_ref(f"# White-box report for {rid}\n".encode("utf-8"))

    # The manifest's audit_log entry pins `report_published.prev_hash` (expectations.py).
    audit_prev_hash = writer.tail_hash()
    artifacts: list[dict[str, str]] = [
        {"kind": "whitebox_report", "ref": wb_path, "sha256": wb_sha},
        {"kind": "sarif", "ref": sarif_path, "sha256": sarif_sha},
        *[{"kind": "verdict", "ref": str(v["verdict_id"]), "sha256": content_hash(v)} for v in verdicts],
        *[{"kind": "gate_record", "ref": str(g["gate_record_id"]), "sha256": content_hash(g)} for g in gate_records],
        {"kind": "audit_log", "ref": audit_log_ref, "sha256": audit_prev_hash},
    ]
    cell_count = _access_matrix_cells(invariants)
    ep_count = len([e for e in (inventory or {}).get("endpoints") or [] if isinstance(e, dict)])
    metrics = {
        "results_total": 0,
        "results_invalid": 0,
        "control_pass_rate": None,
        "planned_access_matrix_coverage": _ratio(0, cell_count),
        "executed_access_matrix_coverage": _ratio(0, cell_count),
        "endpoint_slice_coverage": _ratio(0, ep_count),
        "planned_endpoint_test_coverage": _ratio(0, ep_count),
        "executed_endpoint_test_coverage": _ratio(0, ep_count),
    }
    profile = engagement.get("assurance_profile")
    deploy = engagement.get("deployment_profile") or "three_zone"
    manifest: dict[str, Any] = {
        "report_id": report_id,
        "run_id": rid,
        "generated_at": at,
        "advisory": record.get("run_kind") == "lane_a",
        "artifacts": artifacts,
        "verdict_counts": verdict_counts,
        "gaps": list(record.get("gaps") or []),
        "manual_review_clusters": list(record.get("manual_review_clusters") or []),
        "limitations_ref": lim_path,
        "metrics": metrics,
        "build_unverified_targets": [],
        "absent_fingerprints": absent,
        "over_cap_items": [],
        "report_only_clusters": report_only,
        "evidential": "self_attested" if profile == "lite" else "separated",
        "audit_anchor": _ANCHOR_LABEL.get(str(deploy), "countersigned"),
    }
    validate_record("report-manifest", manifest)
    manifest_sha = content_hash(manifest)

    terminal = "COMPLETED_WITH_GAPS" if record.get("gaps") else "COMPLETED"
    # the run's end and its anchor are written together or not at all (docs/08 section 11.19, #264)
    events = [PendingEvent("report_published", at, RUN_CONTROLLER, "W5", "Z1", f"{rid}:W5:report_published:{report_id}",
                           {"report_id": report_id, "report_manifest_sha256": manifest_sha}),
              PendingEvent("run_status_changed", at, RUN_CONTROLLER, "END", "Z1", f"{rid}:END:run_status_changed:1",
                           {"from": record["status"], "to": terminal})]
    # the log is verified before Z3 countersigns its run_end, and Z3 is asked about the log that was verified (#281, #277):
    # IntegrityError otherwise, and nothing is written
    config = config_path(root, config_dir_of(record))
    tail = verified_tail(writer.path, run_id=writer.run_id, engagement_id=writer.engagement_id,
                         registry=yamlstrict.load((config / "key-registry.yaml").read_text(encoding="utf-8")),
                         toolkit=yamlstrict.load((config / "toolkit.yaml").read_text(encoding="utf-8")),
                         allow_test_keys=allow_test_keys)
    note_anchor(record, writer.anchor_after(events, ts=at, node="END", zone="Z1", reason="run_end",
                                            countersigner=countersigner, verified_tail=tail))
    record["w_sarif_ref"] = sarif_sha
    record["whitebox_report_ref"] = wb_sha
    record["report_manifest_ref"] = manifest_sha
    record["status"] = terminal
    record["current_node"] = None
    return sarif_doc, manifest
