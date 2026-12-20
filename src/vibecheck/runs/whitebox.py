# SPDX-License-Identifier: Apache-2.0
"""End-to-end deterministic white-box run without LLMs (issue #130; MVP-0).

Runs the full white-box sequence on a target snapshot:
  run_init -> claim_run -> G0a -> W0 -> G1 -> W1 -> W3 -> W5 -> END

The W0/W1 scanner callbacks are injected so `src/vibecheck` stays independent of `tools/vchlib`.
"""

from __future__ import annotations

import datetime as dt
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..audit import AnchorCountersigner, AuditWriter, PendingEvent
from ..gates import Approver, decide_g1, verify_g0a
from ..keys import yamlstrict
from .atomic import write_text_atomic
from .claim import claim_run
from .manifest import CONFIG_DIR, init_run, note_anchor, start_audit_log, write_run
from .w0 import W0Output, record_w0
from .w1 import ToolResult, record_w1
from .w3 import adjudicate_w3_tool_only
from .w5 import publish_w5_report


@dataclass(frozen=True)
class WhiteboxRunResult:
    record: dict[str, Any]
    inventory: dict[str, Any]
    redaction_map: dict[str, Any]
    clusters: list[dict[str, Any]]
    verdicts: list[dict[str, Any]]
    sarif: dict[str, Any]
    manifest: dict[str, Any]


def _write_json(path: Path, data: Any) -> None:
    write_text_atomic(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def run_whitebox(
    root: Path, *,
    out_dir: Path,
    run_id: str,
    repo_commit: str,
    trigger: str,
    invariants: str,
    at: str,
    claimant_id: str,
    claimant_role: str,
    claimant_key: Ed25519PrivateKey,
    approvers: list[Approver],
    countersigner: AnchorCountersigner,
    scan_w0: Callable[[dict[str, Any]], W0Output],
    scan_w1: Callable[[W0Output], tuple[Sequence[ToolResult], Sequence[Any]]],
    config_dir: str = CONFIG_DIR,
    report_id: str | None = None,
    next_cluster_number: int = 1,
    allow_test_keys: bool = False,
) -> WhiteboxRunResult:
    """Execute a complete deterministic white-box run and write all bundle artefacts into `out_dir`."""
    base_dt = dt.datetime.fromisoformat(at.replace("Z", "+00:00"))

    def _step(seconds: int) -> str:
        return (base_dt + dt.timedelta(seconds=seconds)).isoformat(timespec="seconds")

    out_dir.mkdir(parents=True, exist_ok=True)
    record = init_run(root, run_id=run_id, repo_commit=repo_commit, trigger=trigger, plan="white_box", config_dir=config_dir)
    audit_path = out_dir / f"audit-event.{run_id}.example.jsonl"
    writer = AuditWriter(audit_path, run_id=run_id, engagement_id=record["engagement_id"], data_class=record["data_class"])
    start_audit_log(writer, record, at=_step(0), countersigner=countersigner, allow_test_keys=allow_test_keys)

    claim_run(writer, record, person_id=claimant_id, role=claimant_role, key=claimant_key, at=_step(1),
              countersigner=countersigner, allow_test_keys=allow_test_keys)

    g0a_rec = verify_g0a(root, writer, record, gate_record_id=f"GR-G0a-{run_id}", opened_at=_step(2), at=_step(3),
                         countersigner=countersigner, allow_test_keys=allow_test_keys)
    _write_json(out_dir / f"gate-record.{g0a_rec['gate_record_id'].lower()}.example.json", g0a_rec)
    if g0a_rec["outcome"] != "VERIFIED":
        raise ValueError(f"G0a verification failed for {run_id}")

    w0_out = scan_w0(record)
    inventory, redaction_map = record_w0(writer, record, w0_out, at=_step(4), countersigner=countersigner)
    _write_json(out_dir / "inventory.example.json", inventory)
    _write_json(out_dir / "redaction-map.example.json", redaction_map)

    g1_rec = decide_g1(root, writer, record, invariants=invariants, approvers=approvers,
                       gate_record_id=f"GR-G1-{run_id}", opened_at=_step(5), at=_step(6),
                       countersigner=countersigner, allow_test_keys=allow_test_keys)
    _write_json(out_dir / f"gate-record.{g1_rec['gate_record_id'].lower()}.example.json", g1_rec)
    invariants_doc = yamlstrict.load((root / invariants).read_text(encoding="utf-8"))

    w1_results, w1_gaps = scan_w1(w0_out)
    for gap in w1_gaps:
        record["gaps"].append({"kind": "tool_failed", "ref": str(gap.check), "reason": str(gap.reason)})

    clusters = record_w1(writer, record, w1_results, at=_step(7), countersigner=countersigner,
                         next_cluster_number=next_cluster_number, inventory=inventory, invariants=invariants_doc,
                         allow_test_keys=allow_test_keys)
    if not w1_results:
        # W1 ran cleanly with 0 findings: record the invocation so W5 satisfies E-GATE-ORDER (W1 before W2-W5).
        inv_id = "inv-w1-rules-rls"
        w1_actor = {"kind": "system", "id": "run-controller"}
        # written together with its anchor or not at all (#264)
        invocation = [PendingEvent("tool_invocation_start", _step(7), w1_actor, "W1", "Z2", f"{run_id}:W1:{inv_id}:start",
                                   {"adapter": "rules:rls", "tool_version": "1.0.0", "invocation_id": inv_id}),
                      PendingEvent("tool_invocation_end", _step(7), w1_actor, "W1", "Z2", f"{run_id}:W1:{inv_id}:end",
                                   {"adapter": "rules:rls", "tool_version": "1.0.0", "invocation_id": inv_id, "ok": True,
                                    "results": 0, "format": "sarif-2.1.0", "sarif_results": []})]
        note_anchor(record, writer.anchor_after(invocation, ts=_step(7), node="W1", zone="Z2", reason="w1_tool_results",
                                                countersigner=countersigner))
        record["tool_versions"].append({"adapter": "rules:rls", "version": "1.0.0", "image_digest": None})
    clustered_refs = {ref for k in clusters for ref in k.get("tool_report_refs") or []}
    unclustered = [r for r in w1_results if r.sarif_ref not in clustered_refs]
    for cluster in clusters:
        _write_json(out_dir / f"cluster.{cluster['cluster_id'].lower()}.example.json", cluster)

    verdicts = adjudicate_w3_tool_only(root, writer, record, clusters, at=_step(8), countersigner=countersigner)
    for verdict in verdicts:
        _write_json(out_dir / f"verdict.{verdict['verdict_id'].lower()}.example.json", verdict)

    audit_rel = audit_path.resolve().relative_to(root.resolve()).as_posix()
    rid_report = report_id or f"RPT-{run_id}"
    sarif_doc, manifest = publish_w5_report(
        root, writer, record,
        report_id=rid_report, at=_step(9), countersigner=countersigner,
        clusters=clusters, verdicts=verdicts, gate_records=[g0a_rec, g1_rec],
        audit_log_ref=audit_rel, inventory=inventory, invariants=invariants_doc,
        unclustered_results=unclustered, allow_test_keys=allow_test_keys,
    )
    _write_json(out_dir / "whitebox.sarif", sarif_doc)
    _write_json(out_dir / "report-manifest.example.json", manifest)
    write_run(out_dir / f"run.{run_id}.example.json", record)
    return WhiteboxRunResult(record, inventory, redaction_map, clusters, verdicts, sarif_doc, manifest)
