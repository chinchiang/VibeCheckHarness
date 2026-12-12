# SPDX-License-Identifier: Apache-2.0
"""M3 offline pytm partial exporter and G-08 B2-vs-pytm recall comparison report (docs/07 M3-X2; #169)."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from typing import Any

from ..nodes.b1_modeling import TRUSTED_PROVENANCES

# docs/02 §4 B2: ASI, MAESTRO, and LINDDUN exist only in our canonical schema, not in pytm.
PYTM_UNSUPPORTED_SCHEMES: frozenset[str] = frozenset({"owasp-asi@2026", "maestro", "linddun"})

_IDENT_RE = re.compile(r"[^a-zA-Z0-9_]+")


def _py_ident(element_id: str) -> str:
    cleaned = _IDENT_RE.sub("_", element_id).strip("_")
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"el_{cleaned}"
    return cleaned


@dataclass(frozen=True)
class PytmExportResult:
    """Offline partial export of a DFD (and optional threat list) to pytm format (M3-X2)."""

    dfd_id: str
    python_source: str
    boundaries: tuple[str, ...]
    actors: tuple[str, ...]
    processes: tuple[str, ...]
    datastores: tuple[str, ...]
    dataflows: tuple[str, ...]
    omitted_unaccepted_llm_elements: tuple[str, ...]
    omitted_schemes: tuple[str, ...]
    partial_export: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def export_dfd_to_pytm(
    dfd: dict[str, Any],
    *,
    threats: Sequence[dict[str, Any]] = (),
    g3_accepted_element_ids: set[str] | None = None,
) -> PytmExportResult:
    """Export a schema-valid DFD to an offline pytm Python model script (partial export; M3-X2).

    Unaccepted `llm_proposed` DFD elements are omitted unless listed in `g3_accepted_element_ids`.
    Schemes unsupported by pytm (ASI, MAESTRO, LINDDUN) are reported in `omitted_schemes`.
    """
    accepted = g3_accepted_element_ids or set()
    dfd_id = str(dfd.get("dfd_id", "DFD-unknown"))
    elements = list(dfd.get("elements") or ())

    boundaries: list[str] = []
    actors: list[str] = []
    processes: list[str] = []
    datastores: list[str] = []
    dataflows: list[str] = []
    omitted_llm: list[str] = []

    included_ids: set[str] = set()
    viewpoint = dfd.get("viewpoint")
    desc = f"Partial pytm export for {dfd_id} (viewpoint={viewpoint})"
    lines: list[str] = [
        "# Auto-generated partial pytm export by VibeCheckHarness (M3-X2; offline, no network).",
        "# Note: owasp-asi@2026, maestro, and linddun threats exist only in canonical threat.schema.json.",
        "from pytm import TM, Actor, Boundary, Dataflow, Datastore, Process",
        "",
        f"tm = TM({json.dumps(dfd_id)})",
        f"tm.description = {json.dumps(desc)}",
        "",
    ]

    # Pass 1: trust boundaries, actors, processes, datastores
    for el in elements:
        eid = str(el["element_id"])
        prov = str(el.get("provenance", ""))
        if prov not in TRUSTED_PROVENANCES and eid not in accepted:
            omitted_llm.append(eid)
            continue
        etype = str(el["type"])
        if etype == "data_flow":
            continue
        var = _py_ident(eid)
        name = str(el.get("name", eid))
        included_ids.add(eid)
        if etype == "trust_boundary":
            boundaries.append(eid)
            lines.append(f"{var} = Boundary({json.dumps(name)})")
        elif etype == "external_entity":
            actors.append(eid)
            lines.append(f"{var} = Actor({json.dumps(name)})")
        elif etype == "process":
            processes.append(eid)
            lines.append(f"{var} = Process({json.dumps(name)})")
        elif etype == "data_store":
            datastores.append(eid)
            lines.append(f"{var} = Datastore({json.dumps(name)})")

    # Pass 2: data flows (only when both endpoints are included)
    for el in elements:
        if el.get("type") != "data_flow":
            continue
        eid = str(el["element_id"])
        prov = str(el.get("provenance", ""))
        if prov not in TRUSTED_PROVENANCES and eid not in accepted:
            if eid not in omitted_llm:
                omitted_llm.append(eid)
            continue
        src = el.get("from")
        dst = el.get("to")
        if src not in included_ids or dst not in included_ids:
            continue
        var = _py_ident(eid)
        name = str(el.get("name", eid))
        dataflows.append(eid)
        lines.append(f"{var} = Dataflow({_py_ident(str(src))}, {_py_ident(str(dst))}, {json.dumps(name)})")

    lines.extend(["", "if __name__ == '__main__':", "    tm.process()", ""])

    omitted_schemes = sorted({
        str(t["scheme"])
        for th in threats
        for t in (th.get("taxonomy") or ())
        if str(t.get("scheme", "")) in PYTM_UNSUPPORTED_SCHEMES
    })

    return PytmExportResult(
        dfd_id=dfd_id,
        python_source="\n".join(lines),
        boundaries=tuple(boundaries),
        actors=tuple(actors),
        processes=tuple(processes),
        datastores=tuple(datastores),
        dataflows=tuple(dataflows),
        omitted_unaccepted_llm_elements=tuple(omitted_llm),
        omitted_schemes=tuple(omitted_schemes),
        partial_export=True,
    )


@dataclass(frozen=True)
class G08ComparisonReport:
    """G-08 recall comparison report between B2 output and pytm rule output (M3-X2; design reference only, no gate threshold)."""

    app_id: str
    labeled_count: int
    b2_matched_ids: tuple[str, ...]
    b2_missed_ids: tuple[str, ...]
    b2_recall: float
    pytm_matched_ids: tuple[str, ...]
    pytm_missed_ids: tuple[str, ...]
    pytm_recall: float
    both_matched_ids: tuple[str, ...]
    b2_only_ids: tuple[str, ...]
    pytm_only_ids: tuple[str, ...]
    design_reference_only: bool
    raw_data: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_markdown(self) -> str:
        lines = [
            f"# G-08 Recall Comparison Report: {self.app_id}",
            "",
            "> Design reference only (M3-X2): no pass/fail threshold or tool ranking is implied.",
            "",
            "| Source | Matched | Total Labeled | Recall |",
            "|---|---:|---:|---:|",
            f"| B2 Threat Modeling | {len(self.b2_matched_ids)} | {self.labeled_count} | {self.b2_recall:.4f} |",
            f"| pytm Rule Baseline | {len(self.pytm_matched_ids)} | {self.labeled_count} | {self.pytm_recall:.4f} |",
            "",
            f"- Both matched: {', '.join(self.both_matched_ids) or '(none)'}",
            f"- B2 only: {', '.join(self.b2_only_ids) or '(none)'}",
            f"- pytm only: {', '.join(self.pytm_only_ids) or '(none)'}",
            f"- Missed by B2: {', '.join(self.b2_missed_ids) or '(none)'}",
            f"- Missed by pytm: {', '.join(self.pytm_missed_ids) or '(none)'}",
            "",
        ]
        return "\n".join(lines)


def _extract_cwe_set(items: Sequence[dict[str, Any]]) -> set[str]:
    out: set[str] = set()
    for it in items:
        for cid in it.get("cwe_ids") or ():
            out.add(str(cid).upper())
        for lk in it.get("crosswalk") or ():
            if str(lk.get("target_scheme", "")).lower() == "cwe":
                out.add(str(lk.get("target_id", "")).upper())
    return out


def compare_b2_and_pytm_recall(
    *,
    app_id: str,
    labeled_threats: Sequence[dict[str, Any]],
    b2_threats: Sequence[dict[str, Any]],
    pytm_findings: Sequence[dict[str, Any]],
) -> G08ComparisonReport:
    """Compare recall of B2 threats vs pytm rule findings against human-labeled threats (M3-X2 / G-08)."""
    if not labeled_threats:
        raise ValueError("G-08 comparison requires at least one human-labeled threat")

    b2_cwes = _extract_cwe_set(b2_threats)
    pytm_cwes = _extract_cwe_set(pytm_findings)

    b2_matched: list[str] = []
    b2_missed: list[str] = []
    pytm_matched: list[str] = []
    pytm_missed: list[str] = []

    for gt in labeled_threats:
        gt_id = str(gt["label_id"])
        gt_cwes = {str(c).upper() for c in (gt.get("cwe_ids") or ())}
        if gt_cwes & b2_cwes:
            b2_matched.append(gt_id)
        else:
            b2_missed.append(gt_id)
        if gt_cwes & pytm_cwes:
            pytm_matched.append(gt_id)
        else:
            pytm_missed.append(gt_id)

    total = len(labeled_threats)
    b2_set = set(b2_matched)
    pytm_set = set(pytm_matched)

    return G08ComparisonReport(
        app_id=app_id,
        labeled_count=total,
        b2_matched_ids=tuple(sorted(b2_matched)),
        b2_missed_ids=tuple(sorted(b2_missed)),
        b2_recall=round(len(b2_matched) / total, 4),
        pytm_matched_ids=tuple(sorted(pytm_matched)),
        pytm_missed_ids=tuple(sorted(pytm_missed)),
        pytm_recall=round(len(pytm_matched) / total, 4),
        both_matched_ids=tuple(sorted(b2_set & pytm_set)),
        b2_only_ids=tuple(sorted(b2_set - pytm_set)),
        pytm_only_ids=tuple(sorted(pytm_set - b2_set)),
        design_reference_only=True,
        raw_data={
            "labeled_threats": [dict(x) for x in labeled_threats],
            "b2_cwe_ids": sorted(b2_cwes),
            "pytm_cwe_ids": sorted(pytm_cwes),
        },
    )
