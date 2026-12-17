# SPDX-License-Identifier: Apache-2.0
"""The consuming side of a run's artifact lifecycle (docs/08 section 11.13, BL-22; issue #102).

Every artifact a node consumes is in one of four states: Pending (its producing node has not finished), NotApplicable
(outside the run's phase plan), Produced (readable, hash equal) or Missing (should exist but does not). A node may only
use a Produced artifact (require); resume re-checks every artifact against the nodes the run completed (check_resume).
Neither changes the run record: a missing artifact is reported, never downgraded nor replaced by an empty one.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..keys import yamlstrict
from ..keys.canonical import content_hash

ARTIFACTS = ("models", "agents", "tools", "calibration", "invariants", "seed_manifest")
COMPLETED_RUN_STATES = ("COMPLETED", "COMPLETED_WITH_GAPS")


@dataclass(frozen=True)
class Pending:
    expected_node: str


@dataclass(frozen=True)
class NotApplicable:
    reason: str


@dataclass(frozen=True)
class Produced:
    path: str
    sha256: str


@dataclass(frozen=True)
class Missing:
    reason: str


ArtifactState = Pending | NotApplicable | Produced | Missing


class ArtifactBlocked(Exception):
    """A node may not consume `key` in its current state."""

    def __init__(self, key: str, state: ArtifactState, consumer: str) -> None:
        super().__init__(f"{consumer} may not consume {key}: {state}")
        self.key, self.state, self.consumer = key, state, consumer


def _produced(root: Path, ref: dict[str, Any]) -> ArtifactState:
    """Produced when the file is readable and its content hash is the pinned one (E-DERIVED), else Missing."""
    try:
        actual = content_hash(yamlstrict.load((root / ref["path"]).read_text(encoding="utf-8")))
    except (OSError, ValueError) as exc:
        return Missing(f"{ref['path']} cannot be read: {exc}")
    if actual != ref["sha256"]:
        return Missing(f"{ref['path']} hashes to {actual}, the run pinned {ref['sha256']}")
    return Produced(ref["path"], ref["sha256"])


def _gates(record: dict[str, Any], *names: str) -> list[dict[str, Any]]:
    return [g for g in record.get("gate_records") or [] if g.get("gate") in names]


def producer_finished(record: dict[str, Any], key: str) -> bool:
    """What the run's own record shows it reached (the validator's _run_reached, read from the record): for the
    invariants an approved G1 or W2 content (slices, findings); for the seed manifest a VERIFIED G0b (the one that pins
    it: a G0b that failed or expired produced nothing, docs/08 section 11.13), a job or a G3-G5 record."""
    if key == "invariants":
        return (any(g.get("outcome") == "APPROVED" for g in _gates(record, "G1"))
                or bool(record.get("slice_refs")) or bool(record.get("findings")))
    return (any(g.get("outcome") == "VERIFIED" for g in _gates(record, "G0b"))
            or bool(_gates(record, "G3", "G4", "G5")) or bool(record.get("jobs")))


def artifact_state(root: Path, record: dict[str, Any], key: str) -> ArtifactState:
    ref = record["config_refs"][key]
    if "path" in ref:
        return _produced(root, ref)
    if ref.get("state") == "not_applicable":
        # only a Lane A run has no G1; only a run without any B-phase content has no seed manifest
        if key == "invariants" and record.get("run_kind") != "lane_a":
            return Missing("invariants are not_applicable only in a Lane A run (every other run has G1)")
        if key == "seed_manifest" and (producer_finished(record, key) or _gates(record, "G0b")):
            return Missing("seed_manifest is not_applicable but the run has black-box content (G0b, G3-G5, jobs)")
        return NotApplicable(ref.get("reason", ""))
    if producer_finished(record, key) or record.get("status") in COMPLETED_RUN_STATES:
        # never downgraded: a finished producer (or a completed run) without the artifact is missing, not pending
        return Missing(f"{key} is still pending although its producing node {ref.get('expected_node')} finished "
                       f"or the run is {record.get('status')}")
    return Pending(ref["expected_node"])


def require(root: Path, record: dict[str, Any], key: str, *, consumer: str, planned: bool = True) -> dict[str, Any] | None:
    """The reference of a Produced artifact, or None when the artifact is NotApplicable and `consumer` is outside the
    run's phase plan (it is skipped). Everything else raises ArtifactBlocked: a Pending artifact, a Missing one, and a
    NotApplicable one whose consumer is planned after all (the plan grew: the precondition is checked again)."""
    state = artifact_state(root, record, key)
    if isinstance(state, Produced):
        return dict(record["config_refs"][key])
    if isinstance(state, NotApplicable) and not planned:
        return None
    raise ArtifactBlocked(key, state, consumer)


class ResumeBlocked(Exception):
    """A run may not resume: artifacts its completed nodes produced (or run_init needs) are missing."""

    def __init__(self, missing: dict[str, Missing]) -> None:
        super().__init__("resume blocked: " + "; ".join(f"{k}: {m.reason}" for k, m in missing.items()))
        self.missing = missing


def check_resume(root: Path, record: dict[str, Any]) -> dict[str, ArtifactState]:
    """Re-check every artifact against the nodes the run completed. Returns the states, or raises ResumeBlocked when
    any is Missing; the record is left as it is (nothing is downgraded, nothing empty is put in its place)."""
    states = {key: artifact_state(root, record, key) for key in ARTIFACTS}
    missing = {key: state for key, state in states.items() if isinstance(state, Missing)}
    if missing:
        raise ResumeBlocked(missing)
    return states
