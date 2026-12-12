# SPDX-License-Identifier: Apache-2.0
"""M4 G-07 pilot report: ZAP, Nuclei, Schemathesis detection & FP rates on 3 vibe-coded apps (docs/07 M4-X6; #175)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import asdict, dataclass
from typing import Any

G07_REQUIRED_APPS: tuple[str, ...] = ("invoices-app", "support-agent-app", "notes-rls-app")
G07_REQUIRED_TOOLS: tuple[str, ...] = ("zap", "nuclei", "schemathesis")


@dataclass(frozen=True)
class G07CellMetric:
    app_id: str
    tool: str
    seeded_vulns: int
    detected_vulns: int
    false_positives: int
    detection_rate: float


@dataclass(frozen=True)
class G07PilotReport:
    """G-07 pilot comparison across 3 required apps x 3 required tools with raw data (M4-X6)."""

    cells: tuple[G07CellMetric, ...]
    per_tool_detection_rate: dict[str, float]
    per_tool_false_positives: dict[str, int]
    raw_data: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_markdown(self) -> str:
        lines = [
            "# G-07 Pilot Report (ZAP, Nuclei, Schemathesis)",
            "",
            "| App | Tool | Detected / Seeded | Detection Rate | False Positives |",
            "|---|---|---:|---:|---:|",
        ]
        for c in self.cells:
            lines.append(f"| {c.app_id} | {c.tool} | {c.detected_vulns}/{c.seeded_vulns} | {c.detection_rate:.4f} | {c.false_positives} |")
        lines.append("")
        return "\n".join(lines)


def build_g07_pilot_report(app_tool_runs: Sequence[dict[str, Any]]) -> G07PilotReport:
    """Build M4-X6 G-07 pilot report; raises ValueError if any required app or tool is missing."""
    present_pairs: set[tuple[str, str]] = set()
    cells: list[G07CellMetric] = []
    tool_det: dict[str, int] = {t: 0 for t in G07_REQUIRED_TOOLS}
    tool_seed: dict[str, int] = {t: 0 for t in G07_REQUIRED_TOOLS}
    tool_fp: dict[str, int] = {t: 0 for t in G07_REQUIRED_TOOLS}

    for entry in app_tool_runs:
        app_id = str(entry["app_id"])
        tool = str(entry["tool"]).lower()
        seeded = int(entry["seeded_vulns"])
        detected = int(entry["detected_vulns"])
        fps = int(entry["false_positives"])
        if seeded <= 0:
            raise ValueError(f"G-07 entry ({app_id}, {tool}) must have seeded_vulns > 0")
        present_pairs.add((app_id, tool))
        rate = round(detected / seeded, 4)
        cells.append(G07CellMetric(app_id, tool, seeded, detected, fps, rate))
        if tool in tool_det:
            tool_det[tool] += detected
            tool_seed[tool] += seeded
            tool_fp[tool] += fps

    missing_pairs = [
        f"{a}:{t}"
        for a in G07_REQUIRED_APPS
        for t in G07_REQUIRED_TOOLS
        if (a, t) not in present_pairs
    ]
    if missing_pairs:
        raise ValueError(f"G-07 pilot report missing required app:tool coverage: {missing_pairs}")

    per_tool_rate = {
        t: round(tool_det[t] / tool_seed[t], 4) if tool_seed[t] > 0 else 0.0
        for t in G07_REQUIRED_TOOLS
    }
    return G07PilotReport(
        cells=tuple(sorted(cells, key=lambda c: (c.app_id, c.tool))),
        per_tool_detection_rate=per_tool_rate,
        per_tool_false_positives=tool_fp,
        raw_data=[dict(x) for x in app_tool_runs],
    )
