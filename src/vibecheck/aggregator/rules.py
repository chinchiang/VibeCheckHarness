# SPDX-License-Identifier: Apache-2.0
"""Adjudication rules (docs/05 section 4.2). The port of the decision table itself comes later (docs/08 section 2.4).

RULE_VERSION is the version a run records and every verdict must carry; tests/contract/test_vchlib_parity.py keeps it
equal to the reference implementation's constant (tools/vchlib/adjudicate.py).
"""

RULE_VERSION = "05-v0.17"
