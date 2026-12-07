# SPDX-License-Identifier: Apache-2.0
"""#119: the G1 artifact hash is the hash of the invariants' approval view, which leaves out the top-level signoff and
the signoff of every invariants[] item (docs/03 section 6.3: an approval hash has no review status, signoff or
signature). Signing the items off at G1 therefore does not change what G1 approved; editing an item does.
"""

from conftest import doc
from vchlib.checks import run_all


def g1_artifact_errors(bundle):
    return [i for i in run_all(bundle).errors if i.code == "E-DERIVED" and "G1 artifact hash" in i.msg]


def test_signing_an_item_off_does_not_change_what_g1_approved(b):
    assert g1_artifact_errors(b) == []
    item = doc(b, "invariants.yaml").data["invariants"][0]
    item["signoff"] = {**item["signoff"], "gate_record_id": "GR-G1-0002"}
    assert g1_artifact_errors(b) == []


def test_editing_an_item_changes_what_g1_approved(b):
    assert g1_artifact_errors(b) == []          # the edit below, not the hash rule, is what the validator reports
    doc(b, "invariants.yaml").data["invariants"][0]["text"] += " (edited)"
    assert g1_artifact_errors(b)
