# SPDX-License-Identifier: Apache-2.0
"""Gate records and their gate_decision events (docs/02 section 1.4, docs/03 section 5; issue #111).

G0a is a system verification: the Gate Service checks every signature of engagement.yaml against the key registry and
records the result (signatures [], signer_results, E-GATE-G0-VERIFY). G0b is the same kind of verification of roe.yaml at the entry of the B stage (policy.check_roe gives the verdict; a
run that cannot go on is suspended or aborted there). G1 is decided by people: its approvers sign the record. Each decision is a gate_decision event that pins the record's content hash (E-AUDIT-GATE), and an anchor
follows it right away. The keys and the anchor counter are injected by the caller.
"""

from .decisions import validate_decisions
from .g3_policy import G3ApprovalResult, assert_g3_can_open, evaluate_g3_approval
from .g4_policy import (
    G3_G4_SPOT_CHECK_MIN,
    G3_G4_SPOT_CHECK_RATIO,
    GateSpotCheckAssignment,
    assert_g4_can_open,
    select_g3_g4_spot_checks,
)
from .g5_policy import (
    G5_SPOT_CHECK_RATIO,
    G5_SPOT_CHECK_SLA_DAYS,
    G5SpotCheckAssignment,
    S2ResumeDisposition,
    assert_s2_can_execute,
    reconcile_s2_on_resume,
    select_g5_spot_checks,
    verify_g5_gate_record,
)
from .service import (
    DEFAULT_GATE_TIMEOUT_HOURS,
    GateOpResult,
    GateService,
    SpotCheckSelection,
    add_business_days,
    compute_approval_hash,
    select_asi09_spot_checks,
    sort_presentation_items,
)
from .decide import decide_gate
from .writer import Approver, G0bEnding, anchored_decision_time, decide_g0b, decide_g1, end_run_after_g0b, open_gate, verify_g0a, verify_g0b

__all__ = [
    "Approver",
    "DEFAULT_GATE_TIMEOUT_HOURS",
    "G0bEnding",
    "anchored_decision_time",
    "G3ApprovalResult",
    "G3_G4_SPOT_CHECK_MIN",
    "G3_G4_SPOT_CHECK_RATIO",
    "G5_SPOT_CHECK_RATIO",
    "G5_SPOT_CHECK_SLA_DAYS",
    "G5SpotCheckAssignment",
    "GateOpResult",
    "GateService",
    "GateSpotCheckAssignment",
    "S2ResumeDisposition",
    "SpotCheckSelection",
    "add_business_days",
    "assert_g3_can_open",
    "assert_g4_can_open",
    "assert_s2_can_execute",
    "compute_approval_hash",
    "decide_g0b",
    "decide_g1",
    "decide_gate",
    "end_run_after_g0b",
    "evaluate_g3_approval",
    "open_gate",
    "reconcile_s2_on_resume",
    "select_asi09_spot_checks",
    "select_g3_g4_spot_checks",
    "select_g5_spot_checks",
    "sort_presentation_items",
    "validate_decisions",
    "verify_g0a",
    "verify_g0b",
    "verify_g5_gate_record",
]
