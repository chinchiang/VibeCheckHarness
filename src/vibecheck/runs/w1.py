# SPDX-License-Identifier: Apache-2.0
"""W1 in a run: tool results enter the audit log, the run record and tool_only clusters (BL-13; issue #103).

W1 itself is MVP-0a's (run_w1, and export_sarif binding each result's sarif_ref); this module takes its results by
their shape and does not import tools/vchlib. Each adapter is one invocation: a tool_invocation_start and a
tool_invocation_end at node W1, zone Z2, whose payload_refs list the results' SARIF refs and whose payload.sarif_results
record each result's location (the validator binds a cluster to it, E-SARIF-REF). An anchor follows, because only
anchored lines back a cluster. run.tool_results_ref is derived from those events and every result stays traceable
through them; a result with a file, a symbol and a CWE bucket also forms an origin tool_only cluster, whose own result
is its report (tool_report_refs), not corroboration.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Any, Protocol


from ..aggregator.rules import base_severity, cluster_fingerprint, rubric_severity
from ..audit import AnchorCountersigner, AuditWriter, PendingEvent
from ..keys.canonical import jcs, sha256_ref
from ..keys.registry import test_only_private_name
from ..models import validate_record
from .manifest import note_anchor

W1_ACTOR = {"kind": "system", "id": "run-controller"}
SARIF_FORMAT = "sarif-2.1.0"


class ToolLocation(Protocol):
    @property
    def file(self) -> str: ...
    @property
    def line_start(self) -> int: ...
    @property
    def symbol(self) -> str | None: ...


class ToolResult(Protocol):
    """The fields of an MVP-0a W1 ToolResult that a run needs (after export_sarif bound sarif_ref)."""

    @property
    def adapter(self) -> str: ...
    @property
    def tool_version(self) -> str: ...
    @property
    def rule_id(self) -> str: ...
    @property
    def cwe(self) -> tuple[str, ...]: ...
    @property
    def cwe_bucket(self) -> str | None: ...
    @property
    def location(self) -> ToolLocation | None: ...
    @property
    def sarif_ref(self) -> str | None: ...


def _sarif_result(result: ToolResult) -> dict[str, str]:
    entry = {"ref": _ref(result), "rule_id": result.rule_id}
    loc = result.location
    for key, value in (("file", loc.file if loc else None), ("symbol", loc.symbol if loc else None),
                       ("cwe_bucket", result.cwe_bucket)):
        if value is not None:
            entry[key] = value
    return entry


def _ref(result: ToolResult) -> str:
    if result.sarif_ref is None:
        raise ValueError(f"{result.adapter} {result.rule_id}: the result has no sarif_ref (bind it with export_sarif first)")
    return result.sarif_ref


def _clusterable(result: ToolResult) -> bool:
    return result.location is not None and result.location.symbol is not None and result.cwe_bucket is not None


def _cluster(record: dict[str, Any], result: ToolResult, number: int, *,
             inventory: dict[str, Any] | None = None, merged_dfd: dict[str, Any] | None = None,
             invariants: dict[str, Any] | None = None) -> dict[str, Any]:
    loc = result.location
    assert loc is not None and loc.symbol is not None and result.cwe_bucket is not None
    cluster: dict[str, Any] = {
        "cluster_id": f"K-{number:03d}",
        "run_id": record["run_id"],
        "origin": "tool_only",
        "threat_id": None,
        "canonical_location": {"file": loc.file, "symbol": loc.symbol, "source": None,
                               "sink": {"file": loc.file, "line": loc.line_start}},
        "cwe_bucket": result.cwe_bucket,
        "cwes": list(result.cwe),
        "member_finding_ids": [],
        "families": [],
        "lineages": [],
        "independent_families": [],
        "sarif_refs": [],
        "tool_report_refs": [_ref(result)],
        "linked_cluster_ids": [],
        "baseline_state": None,
        "reopened": False,
        "carried_from": None,
        "member_finding_sha256": [],
    }
    cluster["fingerprint"] = cluster_fingerprint(cluster)
    cluster["severity"] = base_severity(result.cwe_bucket)
    if inventory is not None or merged_dfd is not None or invariants is not None:
        cluster["severity"] = rubric_severity(cluster, inventory=inventory, merged_dfd=merged_dfd, invariants=invariants)
    validate_record("cluster", cluster)
    return cluster


def _by_adapter(results: Iterable[ToolResult]) -> dict[str, list[ToolResult]]:
    groups: dict[str, list[ToolResult]] = {}
    for result in sorted(results, key=_ref):
        groups.setdefault(result.adapter, []).append(result)
    return dict(sorted(groups.items()))


def record_w1(writer: AuditWriter, record: dict[str, Any], results: Sequence[ToolResult], *, at: str,
              countersigner: AnchorCountersigner, next_cluster_number: int,
              inventory: dict[str, Any] | None = None, merged_dfd: dict[str, Any] | None = None,
              invariants: dict[str, Any] | None = None, allow_test_keys: bool = False) -> list[dict[str, Any]]:
    """Log W1's results in the run's audit log, anchor them, update `record` and return the run's tool_only clusters."""
    if not allow_test_keys:
        z3_key = getattr(countersigner, "key", None)
        if z3_key is not None:
            name = test_only_private_name(z3_key)
            if name is not None:
                raise ValueError(f"z3_key is the published TEST ONLY key {name!r}: it proves nothing (allow_test_keys is for tests)")
    rid = record["run_id"]
    groups = _by_adapter(results)
    events: list[PendingEvent] = []
    versions_used: list[dict[str, Any]] = []
    for adapter, group in groups.items():
        versions = {r.tool_version for r in group}
        if len(versions) != 1:
            raise ValueError(f"{adapter}: one invocation ran as several versions {sorted(versions)}")
        version = versions.pop()
        invocation = f"inv-w1-{adapter.replace(':', '-').replace('_', '-')}"
        events.append(PendingEvent("tool_invocation_start", at, W1_ACTOR, "W1", "Z2", f"{rid}:W1:{invocation}:start",
                                   {"adapter": adapter, "tool_version": version, "invocation_id": invocation}))
        events.append(PendingEvent("tool_invocation_end", at, W1_ACTOR, "W1", "Z2", f"{rid}:W1:{invocation}:end",
                                   {"adapter": adapter, "tool_version": version, "invocation_id": invocation, "ok": True,
                                    "results": len(group), "format": SARIF_FORMAT,
                                    "sarif_results": [_sarif_result(r) for r in group]},
                                   payload_refs=tuple(_ref(r) for r in group)))
        # the toolkit's own W1 checks run in process, not from a container image
        versions_used.append({"adapter": adapter, "version": version, "image_digest": None})
    if not groups:
        return []
    # the invocations and their anchor are written together or not at all, and only then does the record name them (#264)
    note_anchor(record, writer.anchor_after(events, ts=at, node="W1", zone="Z2", reason="w1_tool_results",
                                            countersigner=countersigner))
    record["tool_versions"].extend(v for v in versions_used if v not in record["tool_versions"])
    refs = sorted({_ref(r) for group in groups.values() for r in group})
    record["tool_results_ref"] = sha256_ref(jcs(refs))
    clusters = [_cluster(record, result, next_cluster_number + i, inventory=inventory, merged_dfd=merged_dfd, invariants=invariants)
                for i, result in enumerate(r for group in groups.values() for r in group if _clusterable(r))]
    record["cluster_ids"].extend(k["cluster_id"] for k in clusters)
    return clusters
