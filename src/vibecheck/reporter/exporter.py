# SPDX-License-Identifier: Apache-2.0
"""Deterministic white-box report skeleton and JSON/SARIF/Markdown exporter (docs/08 §4.2, §11.16; #162)."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from ..aggregator import RULE_VERSION
from ..errors import PolicyDenied
from ..runs.w5 import FINAL_STATUSES, render_whitebox_sarif
from .html_report import render_static_html_report
from .linter import lint_narrative

_ACTIONABLE_STATUSES = frozenset({"CONFIRMED_EXECUTABLE", "CONFIRMED_CORROBORATED", "LIKELY"})


@dataclass(frozen=True)
class ReportOpResult:
    ok: bool
    run_id: str
    exit_code: int
    message: str
    summary: dict[str, Any] | None = None
    output_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_whitebox_report_skeleton(
    *,
    run_record: dict[str, Any],
    clusters: list[dict[str, Any]],
    verdicts: list[dict[str, Any]],
    seed_threats: list[dict[str, Any]] | None = None,
    gaps: list[dict[str, Any]] | None = None,
    include_rejected: bool = False,
    include_pass: bool = False,
) -> dict[str, Any]:
    """Build deterministic report data structure (numbers are strictly code-computed, never LLM-written)."""
    verdict_by_cluster = {str(v["cluster_id"]): v for v in verdicts}
    counts: dict[str, int] = {s: 0 for s in FINAL_STATUSES}
    entries: list[dict[str, Any]] = []

    for cl in clusters:
        cid = str(cl["cluster_id"])
        v = verdict_by_cluster.get(cid, {})
        status = str(v.get("status", "UNCORROBORATED"))
        if status in counts:
            counts[status] += 1
        if status == "REJECTED" and not include_rejected:
            continue
        if status == "FIXED" and not include_pass:
            continue
        entries.append({
            "cluster_id": cid,
            "origin": cl.get("origin", "white_box"),
            "cwe_bucket": cl.get("cwe_bucket", "other"),
            "canonical_location": cl.get("canonical_location"),
            "fingerprint": cl.get("fingerprint"),
            "status": status,
            "provisional": bool(v.get("provisional", True)),
            "rules": list(v.get("rules", [])),
        })

    return {
        "run_id": run_record.get("run_id"),
        "engagement_id": run_record.get("engagement_id"),
        "repo_commit": run_record.get("repo_commit"),
        "run_status": run_record.get("status"),
        "rule_version": RULE_VERSION,
        "counts": counts,
        "total_clusters": len(clusters),
        "included_entries": entries,
        "seed_threats": list(seed_threats or []),
        "gaps": list(gaps or []),
    }


def render_whitebox_markdown(
    skeleton: dict[str, Any],
    *,
    narrative: str | None = None,
    valid_cluster_ids: set[str] | None = None,
    valid_finding_ids: set[str] | None = None,
    valid_verdict_ids: set[str] | None = None,
) -> str:
    """Render normative 7-section `whitebox-report.md` (docs/08 §11.16), enforcing narrative linter."""
    if narrative:
        lint = lint_narrative(
            narrative,
            valid_cluster_ids=valid_cluster_ids,
            valid_finding_ids=valid_finding_ids,
            valid_verdict_ids=valid_verdict_ids,
        )
        if not lint.ok:
            raise PolicyDenied("narrative linter rejected report text: " + "; ".join(lint.violations))

    counts = skeleton["counts"]
    actionable = [e for e in skeleton["included_entries"] if e["status"] in _ACTIONABLE_STATUSES]
    pending = [e for e in skeleton["included_entries"] if e["status"] not in _ACTIONABLE_STATUSES]

    lines = [
        f"# White-Box Security Report — {skeleton['run_id']}",
        "",
        "## 1. 報告首頁與摘要",
        f"- **Run ID**: `{skeleton['run_id']}`",
        f"- **Engagement**: `{skeleton['engagement_id']}`",
        f"- **Commit**: `{skeleton['repo_commit']}`",
        f"- **Rule Version**: `{skeleton['rule_version']}`",
        f"- **CONFIRMED_EXECUTABLE**: {counts['CONFIRMED_EXECUTABLE']} | **CONFIRMED_CORROBORATED**: {counts['CONFIRMED_CORROBORATED']} | **LIKELY**: {counts['LIKELY']} | **DISPUTED**: {counts['DISPUTED']} | **UNCORROBORATED**: {counts['UNCORROBORATED']}",
        "",
    ]
    if narrative:
        lines.extend([narrative.strip(), ""])

    lines.append("## 2. 確認與高度可能發現（CONFIRMED / LIKELY）")
    if actionable:
        for e in actionable:
            loc = e.get("canonical_location") or {}
            lines.append(f"- `{e['cluster_id']}` [{e['status']}] `{e['cwe_bucket']}` — `{loc.get('file')}`::{loc.get('symbol')} (fingerprint: `{e.get('fingerprint')}`)")
    else:
        lines.append("- 在測試條件下未重現確認或高度可能之弱點。")
    lines.append("")

    lines.append("## 3. 待複核與未佐證項（DISPUTED / UNCORROBORATED）")
    if pending:
        for e in pending:
            lines.append(f"- `{e['cluster_id']}` [{e['status']}] `{e['cwe_bucket']}`")
    else:
        lines.append("- 無待複核項目。")
    lines.append("")

    lines.append("## 4. 種子威脅（Seed Threats）")
    for st in skeleton["seed_threats"]:
        lines.append(f"- `{st.get('seed_threat_id')}` (from `{st.get('source_cluster_id')}`): `{st.get('cwe_bucket')}`")
    if not skeleton["seed_threats"]:
        lines.append("- 無種子威脅。")
    lines.append("")

    lines.append("## 5. 缺口與盲點（Gaps）")
    for g in skeleton["gaps"]:
        lines.append(f"- {g}")
    if not skeleton["gaps"]:
        lines.append("- 無記錄缺口。")
    lines.append("")

    lines.extend([
        "## 6. 覆蓋與成本摘要",
        f"- 總叢集數：{skeleton['total_clusters']}",
        "",
        "## 7. 方法與限制",
        f"- 裁決規則版本：`{skeleton['rule_version']}`。結果為 PASS 時僅代表「在測試條件下未重現」（docs/06 §3 #28）。",
        "",
    ])
    return "\n".join(lines)


def export_whitebox_report(
    *,
    run_record: dict[str, Any],
    clusters: list[dict[str, Any]],
    verdicts: list[dict[str, Any]],
    fmt: str,
    out_dir: Path,
    seed_threats: list[dict[str, Any]] | None = None,
    gaps: list[dict[str, Any]] | None = None,
    include_rejected: bool = False,
    include_pass: bool = False,
    narrative: str | None = None,
) -> Path:
    """Export a white-box report in `json`, `sarif`, or `markdown` format to `out_dir` (§4.2, §11.16)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    skeleton = build_whitebox_report_skeleton(
        run_record=run_record,
        clusters=clusters,
        verdicts=verdicts,
        seed_threats=seed_threats,
        gaps=gaps,
        include_rejected=include_rejected,
        include_pass=include_pass,
    )
    if fmt == "json":
        dest = out_dir / "whitebox-report.json"
        dest.write_text(json.dumps(skeleton, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        return dest
    if fmt == "sarif":
        sarif = render_whitebox_sarif(run_record, clusters, verdicts)
        dest = out_dir / "whitebox-report.sarif"
        dest.write_text(json.dumps(sarif, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return dest
    if fmt == "markdown":
        valid_cids = {str(c["cluster_id"]) for c in clusters if c.get("cluster_id")}
        valid_fids = {str(fid) for c in clusters for fid in c.get("member_finding_ids", [])}
        valid_vids = {str(v["verdict_id"]) for v in verdicts if v.get("verdict_id")}
        md = render_whitebox_markdown(
            skeleton,
            narrative=narrative,
            valid_cluster_ids=valid_cids,
            valid_finding_ids=valid_fids,
            valid_verdict_ids=valid_vids,
        )
        dest = out_dir / "whitebox-report.md"
        dest.write_text(md, encoding="utf-8")
        return dest
    if fmt == "html":
        html_doc = render_static_html_report(skeleton)
        dest = out_dir / "whitebox-report.html"
        dest.write_text(html_doc, encoding="utf-8")
        return dest
    raise ValueError(f"unsupported export format: {fmt!r} (expected json, sarif, markdown, or html)")


def _load_run_bundle(state_dir: Path, run_id: str) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]] | None:
    base = Path(state_dir)
    run_dir = base / "runs" / run_id
    snap = run_dir / "run.json"
    if snap.is_file():
        rec = dict(json.loads(snap.read_text(encoding="utf-8")))
        def _read_list(name: str) -> list[dict[str, Any]]:
            p = run_dir / name
            return list(json.loads(p.read_text(encoding="utf-8"))) if p.is_file() else []
        return (
            rec,
            _read_list("clusters.json"),
            _read_list("verdicts.json"),
            _read_list("seed_threats.json"),
            _read_list("gaps.json"),
        )

    # Also support `vibecheck run whitebox` bundle layout (`run.<run_id>.example.json` + per-item JSONs; Phase 2 H-1)
    for candidate_dir in (base, run_dir):
        wb_run = candidate_dir / f"run.{run_id}.example.json"
        if wb_run.is_file():
            rec = dict(json.loads(wb_run.read_text(encoding="utf-8")))
            clusters = [dict(json.loads(p.read_text(encoding="utf-8"))) for p in sorted(candidate_dir.glob("cluster.*.example.json"))]
            verdicts = [dict(json.loads(p.read_text(encoding="utf-8"))) for p in sorted(candidate_dir.glob("verdict.*.example.json"))]
            seed_threats = [dict(json.loads(p.read_text(encoding="utf-8"))) for p in sorted(candidate_dir.glob("seed-threat*.json"))]
            gaps = list(rec.get("gaps") or [])
            return (rec, clusters, verdicts, seed_threats, gaps)
    return None


def show_report_for_run(state_dir: Path, run_id: str) -> ReportOpResult:
    loaded = _load_run_bundle(state_dir, run_id)
    if loaded is None:
        return ReportOpResult(ok=False, run_id=run_id, exit_code=6, message=f"run {run_id!r} not found")
    rec, clusters, verdicts, seed_threats, gaps = loaded
    skel = build_whitebox_report_skeleton(
        run_record=rec, clusters=clusters, verdicts=verdicts, seed_threats=seed_threats, gaps=gaps,
    )
    return ReportOpResult(
        ok=True,
        run_id=run_id,
        exit_code=0,
        message=f"report {run_id}: {skel['total_clusters']} cluster(s), status={skel['run_status']}",
        summary=skel,
    )


def export_report_for_run(
    *,
    state_dir: Path,
    run_id: str,
    fmt: str,
    out_dir: Path,
    include_rejected: bool = False,
    include_pass: bool = False,
) -> ReportOpResult:
    loaded = _load_run_bundle(state_dir, run_id)
    if loaded is None:
        return ReportOpResult(ok=False, run_id=run_id, exit_code=6, message=f"run {run_id!r} not found")
    rec, clusters, verdicts, seed_threats, gaps = loaded
    try:
        dest = export_whitebox_report(
            run_record=rec,
            clusters=clusters,
            verdicts=verdicts,
            fmt=fmt,
            out_dir=out_dir,
            seed_threats=seed_threats,
            gaps=gaps,
            include_rejected=include_rejected,
            include_pass=include_pass,
        )
    except ValueError as exc:
        return ReportOpResult(ok=False, run_id=run_id, exit_code=7, message=str(exc))
    except PolicyDenied as exc:
        return ReportOpResult(ok=False, run_id=run_id, exit_code=5, message=str(exc))
    return ReportOpResult(
        ok=True,
        run_id=run_id,
        exit_code=0,
        message=f"exported {fmt} report to {dest}",
        output_path=str(dest),
    )
