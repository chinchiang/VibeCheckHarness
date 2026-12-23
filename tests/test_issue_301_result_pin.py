# SPDX-License-Identifier: Apache-2.0
"""sandbox_job_end pins the result without B5's interpretation (#301, BL-59; docs/08 section 11.18).

Before: execution_pins pinned the whole testresult (content_hash), but sandbox_job_end is written when the job ends,
before B5's Result Analyst fills interpreted_by / interpretation. Once B5 interpreted a result it no longer matched the
sandbox_job_end that ran it: E-JOB-AUDIT, and pinned_job_end found no execution, so the result was not evidence. Now
the pin is result_pin_hash: the result without those two fields (rule_version 05-v0.19). Anything else edited after
the run still breaks the pin.
"""
import copy

import pytest

from conftest import doc, rederive
from vchlib import adjudicate, derive
from vchlib.canonical import content_hash
from vchlib.checks import run_all

from vibecheck.aggregator import rules
from vibecheck.keys import canonical as src_canonical

RESULT = "testresult.zap-active.example.json"


def errors(b, code):
    return [i for i in run_all(b).errors if i.code == code]


def as_z3_anchored(b, keys):
    """Re-derive every unsigned document (B5 rewriting its result, the run record following), but keep the audit log
    as Z3 anchored it when the job ended."""
    saved = {d.path: copy.deepcopy(d.data) for d in b.docs if d.kind == "audit-event"}
    rederive(b, keys)
    for d in b.docs:
        if d.path in saved:
            d.data[:] = saved[d.path]


def test_b5_interpreting_a_result_after_its_job_ended_keeps_the_pin(b, keys):
    tr = doc(b, RESULT).data
    tr["interpreted_by"] = {"agent_id": "result_analyst", "family": "anthropic"}
    tr["interpretation"] = {"agrees": False, "rationale": "B5 read the alerts again after the job ended"}
    as_z3_anchored(b, keys)
    assert errors(b, "E-JOB-AUDIT") == []
    assert derive.pinned_job_end(derive.Index(b), doc(b, RESULT).data) is not None


@pytest.mark.parametrize("field, value", [("request_count", 9999), ("oracle_observations", ["edited after the run"])])
def test_anything_else_edited_after_the_run_still_breaks_the_pin(b, keys, field, value):
    rid = doc(b, RESULT).data["result_id"]
    end = derive.pinned_job_end(derive.Index(b), doc(b, RESULT).data)        # the job end that ran it, as shipped
    assert end is not None, "the shipped result does not match the sandbox_job_end that ran it"
    seq = end["seq"]
    doc(b, RESULT).data[field] = value
    as_z3_anchored(b, keys)
    found = errors(b, "E-JOB-AUDIT")
    # this result, and only this one: the others still match the pins Z3 anchored
    assert any(f"(seq {seq}) pins result_sha256" in i.msg for i in found), found
    assert all(f"(seq {seq})" in i.msg or rid in i.msg for i in found), found


def test_the_pin_is_the_result_without_its_interpretation():
    tr = {"result_id": "r", "outcome": "PASS", "interpreted_by": {"agent_id": "a"}, "interpretation": {"agrees": True}}
    bare = {"result_id": "r", "outcome": "PASS"}
    pin = derive.execution_pins({"testcase_id": "t"}, tr)["result_sha256"]
    assert pin == content_hash(bare) != content_hash(tr)
    assert src_canonical.result_pin_hash(tr) == pin                 # the runtime pins as the validator checks


def test_the_rule_version_is_05_v0_19():
    assert adjudicate.RULE_VERSION == rules.RULE_VERSION == "05-v0.19"
