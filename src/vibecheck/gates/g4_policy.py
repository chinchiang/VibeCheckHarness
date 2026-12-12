# SPDX-License-Identifier: Apache-2.0
"""M4 G4_gate policy enforcement and G3/G4 ASI09 spot-check selection (M4-X5, M4-X8; #174)."""

from __future__ import annotations

import hashlib
import math
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from typing import Any

from ..errors import PolicyDenied
from ..keys.registry import REQUIRED_AUTOMATION, parse_dt
from ..nodes.b3_artifacts import ArtifactValidationResult
from ..policy import SafetyClassifier
from .service import add_business_days

G3_G4_SPOT_CHECK_RATIO: float = 0.10
G3_G4_SPOT_CHECK_MIN: int = 2
G3_G4_SPOT_CHECK_SLA_DAYS: int = 5


@dataclass(frozen=True)
class GateSpotCheckAssignment:
    """ASI09 spot-check assignment for G3 or G4 (10%, min 2 items; M4-X8)."""

    run_id: str
    gate: str
    sampled_item_ids: tuple[str, ...]
    reviewer_id: str
    created_at: str
    deadline: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def assert_g4_can_open(
    *,
    validation_results: Sequence[ArtifactValidationResult],
    roe: dict[str, Any],
) -> None:
    """Enforce M4-X5: S3 and failed B3 artifacts MUST NEVER enter G4."""
    if not validation_results:
        raise PolicyDenied("cannot open G4: at least one validated testcase is required")
    for res in validation_results:
        if res.safety_class == "S3":
            raise PolicyDenied(f"cannot open G4: testcase {res.testcase_id} classified as S3 (M4-X5)")
        if not SafetyClassifier.is_admissible(res.safety_class, roe):
            raise PolicyDenied(
                f"cannot open G4: testcase {res.testcase_id} class {res.safety_class} not admissible under ROE"
            )
        if not res.ok:
            raise PolicyDenied(
                f"cannot open G4: testcase {res.testcase_id} failed artifact validation: {'; '.join(res.violations)}"
            )


def select_g3_g4_spot_checks(
    *,
    run_id: str,
    gate: str,
    item_ids: Sequence[str],
    reviewer_id: str,
    original_approvers: set[str],
    initiators: set[str],
    created_at: str,
) -> GateSpotCheckAssignment:
    """Select >= 10% (min 2) of G3 or G4 items for ASI09 independent spot-check (M4-X8)."""
    if gate not in ("G3", "G4"):
        raise ValueError(f"expected gate 'G3' or 'G4', got {gate!r}")
    if reviewer_id.strip().lower() in REQUIRED_AUTOMATION:
        raise PolicyDenied(f"automation account {reviewer_id!r} cannot be an ASI09 spot-check reviewer")
    if reviewer_id in original_approvers:
        raise PolicyDenied(f"ASI09 reviewer {reviewer_id!r} cannot be an original {gate} approver")
    if reviewer_id in initiators:
        raise PolicyDenied(f"ASI09 reviewer {reviewer_id!r} cannot be a run initiator")

    created_dt = parse_dt(created_at)
    if created_dt is None:
        raise ValueError(f"invalid RFC 3339 created_at: {created_at!r}")
    deadline_dt = add_business_days(created_dt, G3_G4_SPOT_CHECK_SLA_DAYS)

    pool = sorted(set(str(i) for i in item_ids))
    if not pool:
        sampled: tuple[str, ...] = ()
    else:
        target = min(len(pool), max(G3_G4_SPOT_CHECK_MIN, math.ceil(len(pool) * G3_G4_SPOT_CHECK_RATIO)))
        ranked = sorted(
            pool,
            key=lambda it: hashlib.sha256(f"{run_id}:{gate}:{it}".encode("utf-8")).hexdigest(),
        )
        sampled = tuple(sorted(ranked[:target]))

    return GateSpotCheckAssignment(
        run_id=run_id,
        gate=gate,
        sampled_item_ids=sampled,
        reviewer_id=reviewer_id,
        created_at=created_at,
        deadline=deadline_dt.isoformat().replace("+00:00", "Z"),
    )
