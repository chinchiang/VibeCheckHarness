# SPDX-License-Identifier: Apache-2.0
"""The TEST ONLY keys of the example registry end together.

Before: the key of the Z3 executor ended on 2026-12-31, a year before the others. Every test that has Z3 countersign an
anchor at the time of the clock (the commands, as a person types them) failed from that day on, 40 of them, on any
commit."""
from conftest import doc


def test_no_key_in_use_ends_before_the_others(b):
    keys = [k for k in doc(b, "key-registry.yaml").data["entries"] if k["revoked_at"] is None]
    ends = {k["person_id"]: k["not_after"] for k in keys}
    assert "z3-executor" in ends and len(set(ends.values())) == 1, ends
