# SPDX-License-Identifier: Apache-2.0
"""A run resumed under a new ROE cannot be validated as a whole (#252; docs/02 and docs/06, the ROE running out while
a run is under way).

A run whose ROE runs out is SUSPENDED; it goes on under a newly signed ROE that G0b verifies again. One run can thus be
covered by two ROEs one after the other. The bundle has one roe.yaml (tools/vchlib/bundle.py), and the validator checks
every gate record of the run against it:

- the G0b records written under the first ROE name its hash, and the validator expects the hash of the one there now
  (E-DERIVED, three times each);
- a G3 decided under the first ROE is judged by the second: outside its validity (E-GATE-ROE-VALIDITY), or by an approver
  it no longer names (E-GATE-ROE-APPROVER).

These tests reproduce it. They are expected to fail (strict) until the model is decided: a bundle that holds several
ROEs by their hash, or a rule for how a resume under a new ROE is archived. Then the expectation is removed and they are
the regression tests. The runtime, which takes the ROE the last G0b verified (gates.writer._verified_roe), is not shown
wrong here: it decides G4 under the second ROE as that ROE says.
"""

import pytest
from test_g0b_gate_writer import new_bundle, reason_of, rewrite, summary
from test_issue_232_roe_rules import set_in
from test_roe_gate_approver_check import ERIN, FRANK, decide, verified
from test_run_unsuspend import ROE, ROE_SIGNERS, resume

FIRST_ENDS = "2026-10-12T23:59:59+08:00"               # the first ROE runs out on Monday night
G3_AT = "2026-10-12T22:00:00+08:00"                    # Monday, in the window, under the first ROE
TUESDAY_G0A, TUESDAY_G0B = "2026-10-13T20:10:00+08:00", "2026-10-13T20:20:00+08:00"
RESUME, AGAIN_G0A, AGAIN_G0B = "2026-10-13T20:30:00+08:00", "2026-10-13T20:31:00+08:00", "2026-10-13T20:40:00+08:00"
GAP = pytest.mark.xfail(strict=True, reason="#252: the bundle holds one ROE; the model is not decided yet")


def resumed_under_a_new_roe(tmp_path, change=lambda doc: None):
    """G3 under the first ROE; G0b on Tuesday finds it run out (SUSPENDED); the second ROE is signed, the run resumed,
    G0a and G0b verified again. The errors the validator reports now that it did not before the ROE changed."""
    root = new_bundle(tmp_path)
    rewrite(root / ROE, set_in("validity", "not_after", value=FIRST_ENDS), ROE_SIGNERS)
    run = verified(tmp_path, root=root)
    first = run.record["roe_ref"]
    g3 = decide(run, "G3", ERIN, FRANK, at=G3_AT)
    assert not isinstance(g3, Exception), g3
    before = set(run.errors())                         # the G3 fixture's own (no threat model, no testcase)

    run.g0a_again(TUESDAY_G0A, gate_record_id="GR-G0a-tue")
    expired = run.g0b(at=TUESDAY_G0B, gate_record_id="GR-G0b-tue")
    assert summary(run, expired) == ("EXPIRED", "needs_info", "SUSPENDED"), reason_of(expired)

    def second(doc):
        doc["validity"]["not_after"] = "2026-10-31T23:59:59+08:00"
        change(doc)
    rewrite(root / ROE, second, ROE_SIGNERS)
    resume(run, at=RESUME)
    run.g0a_again(AGAIN_G0A, gate_record_id="GR-G0a-v2")
    again = run.g0b(at=AGAIN_G0B, gate_record_id="GR-G0b-v2")
    assert summary(run, again) == ("VERIFIED", "accept", "RUNNING"), reason_of(again)
    assert run.record["roe_ref"] != first
    return [e for e in run.errors() if e not in before]


@GAP
def test_the_g0b_records_of_the_first_roe_still_validate(tmp_path):
    """The second ROE changes only the validity: nothing written under the first is wrong."""
    assert resumed_under_a_new_roe(tmp_path) == []


@GAP
def test_a_g3_decided_under_the_first_roe_is_judged_by_its_validity(tmp_path):
    """The second ROE starts on Tuesday; G3 was decided on Monday, inside the first ROE's validity."""
    errors = resumed_under_a_new_roe(
        tmp_path, lambda doc: doc["validity"].__setitem__("not_before", "2026-10-13T00:00:00+08:00"))
    assert errors == []


@GAP
def test_a_g3_decided_under_the_first_roe_is_judged_by_its_approvers(tmp_path):
    """The second ROE no longer names erin, who approved G3 under the first."""
    errors = resumed_under_a_new_roe(
        tmp_path, lambda doc: doc.__setitem__("gate_approvers", [a for a in doc["gate_approvers"] if a["person_id"] != "erin"]))
    assert errors == []


def test_what_the_validator_reports_today(tmp_path):
    """The gap as it is (2026-12-22): pinned so that a change to it is seen. Remove with the expectation above."""
    codes = [code for code, *_ in resumed_under_a_new_roe(
        tmp_path, lambda doc: doc.__setitem__("gate_approvers", [a for a in doc["gate_approvers"] if a["person_id"] != "erin"]))]
    assert sorted(codes) == ["E-DERIVED"] * 6 + ["E-GATE-ROE-APPROVER"]
