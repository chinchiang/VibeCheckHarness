# SPDX-License-Identifier: Apache-2.0
"""M3 G3_gate threat model policy checks, seed dismissal guard, and DFD/oracle bindings (M3-X1, §11.5; #168)."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from ..errors import PolicyDenied
from ..keys.canonical import content_hash
from ..models import validate_record
from ..nodes.b1_modeling import high_risk_boundary_crossings

_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


@dataclass(frozen=True)
class G3ApprovalResult:
    """Validated outcome of G3 threat model sign-off."""

    gate_record_id: str
    accepted_threat_ids: tuple[str, ...]
    rejected_threat_ids: tuple[str, ...]
    rejected_seed_threat_ids: tuple[str, ...]
    approved_oracle_hashes: dict[str, str]
    accepted_llm_dfd_ids: tuple[str, ...]
    updated_threats: tuple[dict[str, Any], ...]
    high_risk_flows: tuple[dict[str, Any], ...]


def assert_g3_can_open(
    *,
    merged_dfd: dict[str, Any],
    seed_threats: Sequence[dict[str, Any]],
    threats: Sequence[dict[str, Any]],
) -> None:
    """Verify M3-X1 pre-conditions before opening G3: all b1_diff disposed and all seed threats modeled."""
    diffs = merged_dfd.get("b1_diff")
    if diffs is None:
        raise PolicyDenied("G3 requires a merged DFD with b1_diff list (got null)")

    for diff in diffs:
        did = str(diff.get("diff_id", "<unknown>"))
        disp = str(diff.get("disposition", "pending"))
        if disp == "pending":
            raise PolicyDenied(f"cannot open G3: b1_diff item {did} is still pending")
        if disp == "accepted":
            tids = diff.get("threat_ids") or []
            if not tids:
                raise PolicyDenied(f"cannot open G3: accepted b1_diff item {did} must reference >= 1 threat_id")
        elif disp == "dismissed":
            reason = diff.get("reason")
            if not isinstance(reason, str) or not reason.strip():
                raise PolicyDenied(f"cannot open G3: dismissed b1_diff item {did} requires a non-empty reason")
        else:
            raise PolicyDenied(f"cannot open G3: b1_diff item {did} has invalid disposition {disp!r}")

    known_threat_ids = {str(t["threat_id"]) for t in threats}
    for seed in seed_threats:
        sid = str(seed.get("seed_id", "<unknown>"))
        tid = seed.get("threat_id")
        if tid is None or str(tid) not in known_threat_ids:
            raise PolicyDenied(f"cannot open G3: seed threat {sid} is not modeled in threats (threat_id={tid!r})")


def evaluate_g3_approval(
    *,
    gate_record_id: str,
    merged_dfd: dict[str, Any],
    seed_threats: Sequence[dict[str, Any]],
    threats: Sequence[dict[str, Any]],
    decisions: Sequence[dict[str, Any]],
    oracle_approvals: Sequence[dict[str, Any]] = (),
    accepted_dfd_elements: Sequence[dict[str, Any]] = (),
) -> G3ApprovalResult:
    """Validate and apply G3 human decisions on threats, seed dismissals, W4 oracle hashes, and llm_proposed DFD elements."""
    assert_g3_can_open(merged_dfd=merged_dfd, seed_threats=seed_threats, threats=threats)

    seed_threat_ids = {str(s["threat_id"]) for s in seed_threats if s.get("threat_id") is not None}
    for t in threats:
        if t.get("source_cluster_id") is not None:
            seed_threat_ids.add(str(t["threat_id"]))

    decision_by_tid: dict[str, dict[str, Any]] = {}
    for dec in decisions:
        tid = str(dec["threat_id"])
        decision_by_tid[tid] = dict(dec)

    accepted_tids: list[str] = []
    rejected_tids: list[str] = []
    rejected_seed_tids: list[str] = []
    updated_threats: list[dict[str, Any]] = []

    for threat in threats:
        tid = str(threat["threat_id"])
        dec_opt = decision_by_tid.get(tid)
        if dec_opt is None:
            raise PolicyDenied(f"G3 decision missing for threat {tid}")
        action = str(dec_opt.get("action", "")).lower()
        reason = dec_opt.get("reason")

        if action == "accept":
            new_status = "ACCEPTED"
            accepted_tids.append(tid)
        elif action == "reject":
            if tid in seed_threat_ids:
                if not isinstance(reason, str) or not reason.strip():
                    raise PolicyDenied(f"G3 rejection of seed threat {tid} requires a non-empty reason (M3-X1)")
                rejected_seed_tids.append(tid)
            new_status = "REJECTED"
            rejected_tids.append(tid)
        else:
            raise PolicyDenied(f"G3 decision for {tid} has invalid action {action!r} (expected 'accept' or 'reject')")

        t_copy = dict(threat)
        t_copy["review"] = {"status": new_status, "gate_record_id": gate_record_id}
        validate_record("threat", t_copy)
        updated_threats.append(t_copy)

    # Validate W4 oracle_approvals hash bindings (docs/06 #45)
    approved_oracles: dict[str, str] = {}
    for oa in oracle_approvals:
        tc_id = str(oa.get("testcase_id", "")).strip()
        tc_hash = str(oa.get("testcase_sha256", "")).strip()
        if not tc_id or not _SHA256_RE.match(tc_hash):
            raise PolicyDenied(
                f"G3 oracle_approvals entry must bind testcase_id and sha256 digest, got {oa!r}"
            )
        if oa.get("approved") is True:
            approved_oracles[tc_id] = tc_hash

    # Validate llm_proposed DFD element acceptance with item_sha256 binding (§11.5)
    dfd_by_id = {str(el["element_id"]): el for el in (merged_dfd.get("elements") or ())}
    accepted_llm_ids: list[str] = []
    for item in accepted_dfd_elements:
        eid = str(item.get("element_id", ""))
        item_sha = str(item.get("item_sha256", ""))
        el = dfd_by_id.get(eid)
        if el is None:
            raise PolicyDenied(f"G3 accepted_dfd_elements references unknown element_id {eid!r}")
        expected_sha = content_hash(el)
        if item_sha != expected_sha:
            raise PolicyDenied(
                f"G3 accepted_dfd_elements item_sha256 mismatch for {eid}: {item_sha} != {expected_sha}"
            )
        accepted_llm_ids.append(eid)

    hr_flows = high_risk_boundary_crossings(merged_dfd, g3_accepted_element_ids=set(accepted_llm_ids))
    return G3ApprovalResult(
        gate_record_id=gate_record_id,
        accepted_threat_ids=tuple(accepted_tids),
        rejected_threat_ids=tuple(rejected_tids),
        rejected_seed_threat_ids=tuple(rejected_seed_tids),
        approved_oracle_hashes=approved_oracles,
        accepted_llm_dfd_ids=tuple(accepted_llm_ids),
        updated_threats=tuple(updated_threats),
        high_risk_flows=tuple(hr_flows),
    )
