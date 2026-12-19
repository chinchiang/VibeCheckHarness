# SPDX-License-Identifier: Apache-2.0
"""W0 in a run: inventory and redaction map enter the audit log and run record (issue #125).

W0 itself is MVP-0a's (`vchlib.w0_inventory.scan_inventory`); this module takes its result by shape (`W0Output`) and does
not import `tools/vchlib`. In the MVP-0 order, W0 runs after G0a and before G1: it validates the inventory and redaction
map, logs `redaction_map_created` (zone Z2) and one `artifact_stored` event (zone Z1) for each artefact, anchors them so
both pins are durable (`E-AUDIT-ARTIFACT`), and sets `run.inventory_ref`, `run.redaction_map_ref`, and `run.sbom_ref`.
"""

from __future__ import annotations

from typing import Any, Protocol

from ..audit import AnchorCountersigner, AuditWriter, PendingEvent
from ..keys.canonical import content_hash
from ..models import validate_record
from .manifest import note_anchor

W0_ACTOR = {"kind": "system", "id": "run-controller"}


class W0Output(Protocol):
    """The fields of an MVP-0a W0 InventoryResult that a run needs."""

    @property
    def inventory(self) -> dict[str, Any]: ...
    @property
    def redaction_map(self) -> dict[str, Any]: ...


def record_w0(writer: AuditWriter, record: dict[str, Any], result: W0Output, *, at: str,
              countersigner: AnchorCountersigner) -> tuple[dict[str, Any], dict[str, Any]]:
    """Log W0's inventory and redaction map in the run's audit log, anchor them, and update `record`."""
    inventory, redaction_map = result.inventory, result.redaction_map
    rid, commit = record["run_id"], record["repo_commit"]
    if inventory.get("run_id") != rid or redaction_map.get("run_id") != rid:
        raise ValueError(f"W0 output run_id mismatch: expected {rid!r}")
    if inventory.get("repo_commit") != commit or redaction_map.get("repo_commit") != commit:
        raise ValueError(f"W0 output repo_commit mismatch: expected {commit!r}")
    rm_hash = content_hash(redaction_map)
    if inventory.get("redaction_map_ref") != rm_hash:
        raise ValueError(f"inventory.redaction_map_ref {inventory.get('redaction_map_ref')!r} != redaction map hash {rm_hash!r}")
    validate_record("redaction-map", redaction_map)
    validate_record("inventory", inventory)
    inv_hash = content_hash(inventory)

    # the events and their anchor are written together or not at all (#264)
    events = [PendingEvent("redaction_map_created", at, W0_ACTOR, "W0", "Z2", f"{rid}:W0:redaction_map_created:1",
                           {"entries": len(redaction_map["entries"])}),
              PendingEvent("artifact_stored", at, W0_ACTOR, "W0", "Z1", f"{rid}:W0:artifact_stored:1",
                           {"artifact": "inventory", "sha256": inv_hash}),
              PendingEvent("artifact_stored", at, W0_ACTOR, "W0", "Z1", f"{rid}:W0:artifact_stored:2",
                           {"artifact": "redaction-map", "sha256": rm_hash})]
    note_anchor(record, writer.anchor_after(events, ts=at, node="W0", zone="Z1", reason="w0_artifacts",
                                            countersigner=countersigner))
    record["inventory_ref"] = inv_hash
    record["redaction_map_ref"] = rm_hash
    record["sbom_ref"] = inventory.get("sbom_ref")
    return inventory, redaction_map
