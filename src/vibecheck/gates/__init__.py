# SPDX-License-Identifier: Apache-2.0
"""Gate records and their gate_decision events (docs/02 section 1.4, docs/03 section 5; issue #111).

G0a is a system verification: the Gate Service checks every signature of engagement.yaml against the key registry and
records the result (signatures [], signer_results, E-GATE-G0-VERIFY). G1 is decided by people: its approvers sign the
record. Each decision is a gate_decision event that pins the record's content hash (E-AUDIT-GATE), and an anchor
follows it right away. The keys and the anchor counter are injected by the caller.
"""

from .decisions import validate_decisions
from .writer import Approver, decide_g1, verify_g0a

__all__ = ["Approver", "decide_g1", "validate_decisions", "verify_g0a"]
