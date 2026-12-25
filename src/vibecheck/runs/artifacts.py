# SPDX-License-Identifier: Apache-2.0
"""The consuming side of a run's artifact lifecycle (docs/08 section 11.13, BL-22; issue #102).

Every artifact a node consumes is in one of four states: Pending (its producing node has not finished), NotApplicable
(outside the run's phase plan), Produced (readable, hash equal) or Missing (should exist but does not). A node may only
use a Produced artifact (require); resume re-checks every artifact against the nodes the run completed (check_resume).
Neither changes the run record: a missing artifact is reported, never downgraded nor replaced by an empty one.

The seed manifest is more than a reference: it decides which requests count as reads, where objects may be created and
which values a leak detector looks for, and the infrastructure owner signed its hash with the ROE. What the B stage uses
is therefore a PinnedSeedManifest, the document load_pinned_seed_manifest read from the reference G0b pinned, hashed as
it was read; the consumers (B3_validate_artifacts, the seed lifecycle, the PII stop condition) take that and no dict
(issue #238).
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


@dataclass(frozen=True)
class Withheld:
    """The artifact is there, and the run is not in a state to use it (load_pinned_seed_manifest)."""

    reason: str


class ArtifactBlocked(Exception):
    """A node may not consume `key` in its current state."""

    def __init__(self, key: str, state: ArtifactState | Withheld, consumer: str) -> None:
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


B_STAGE_STATES = ("RUNNING", "WAITING_GATE")               # the states in which a run works or decides a gate


@dataclass(frozen=True)
class PinnedSeedManifest:
    """A seed manifest and where it came from. In a run it is made by load_pinned_seed_manifest and by nothing else."""

    doc: dict[str, Any]
    path: str
    sha256: str

    @classmethod
    def unverified_for_test(cls, doc: dict[str, Any]) -> PinnedSeedManifest:
        """A manifest no G0b verified and no run pinned: for the self-test's fixtures and for unit tests, never for a
        run (tests/test_pinned_seed_manifest.py keeps the name out of the rest of src/)."""
        return cls(doc, "<unverified>", content_hash(doc))


def seed_manifest_doc(manifest: PinnedSeedManifest | None) -> dict[str, Any] | None:
    """The document of a pinned seed manifest (None stays None). Anything else is a TypeError: a consumer that took a
    plain dict would take whatever its caller read from wherever."""
    if manifest is None:
        return None
    if not isinstance(manifest, PinnedSeedManifest):
        raise TypeError(f"a seed manifest is used as a PinnedSeedManifest (runs.artifacts.load_pinned_seed_manifest), "
                        f"not as {type(manifest).__name__}")
    return manifest.doc


def load_pinned_seed_manifest(root: Path, record: dict[str, Any], *, consumer: str,
                              cleanup: bool = False) -> PinnedSeedManifest:
    """The seed manifest the run's G0b pinned, for `consumer` to use, or ArtifactBlocked.

    The file is read once: the document that is returned is the one whose content hash was compared with the pinned
    one. Blocked: nothing is pinned (Pending, Missing, NotApplicable); the file cannot be read or hashes to something
    else; the run is not RUNNING or WAITING_GATE; the run's last G0b is not VERIFIED (a later verification that
    failed or expired takes the B stage away again).

    `cleanup`: the caller removes what the run set up (seed teardown in abort_handler). That is done with the manifest
    the seeds were made from, whatever the run's status and its last G0b are; the hash is compared all the same."""
    ref = record["config_refs"]["seed_manifest"]
    if "path" not in ref:
        raise ArtifactBlocked("seed_manifest", artifact_state(root, record, "seed_manifest"), consumer)
    if not cleanup:
        if record.get("status") not in B_STAGE_STATES:
            raise ArtifactBlocked("seed_manifest", Withheld(f"the run is {record.get('status')}"), consumer)
        g0b = _gates(record, "G0b")
        if not g0b or g0b[-1].get("outcome") != "VERIFIED":
            raise ArtifactBlocked("seed_manifest", Withheld("the run's last G0b is not VERIFIED"), consumer)
    try:
        doc = yamlstrict.load((root / ref["path"]).read_text(encoding="utf-8"))
        actual = content_hash(doc)
    except (OSError, ValueError) as exc:
        raise ArtifactBlocked("seed_manifest", Missing(f"{ref['path']} cannot be read: {exc}"), consumer) from exc
    if ref["sha256"] != actual:
        raise ArtifactBlocked("seed_manifest", Missing(f"{ref['path']} hashes to {actual}, the run pinned {ref['sha256']}"),
                              consumer)
    return PinnedSeedManifest(doc, ref["path"], actual)


def refuse_unsigned(manifest: PinnedSeedManifest, roe: dict[str, Any]) -> None:
    """ValueError unless the seed manifest in use is the one the ROE signs: the run record, which names it, is not signed, and
    a check of the ROE reads the file once more. A ROE without db_access signs none."""
    access = roe.get("db_access")
    if access and access["seed_manifest_sha256"] != manifest.sha256:
        raise ValueError(f"the seed manifest in use hashes to {manifest.sha256}, not to what the ROE signs (E-ROE-SEED-MANIFEST)")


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
