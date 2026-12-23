# SPDX-License-Identifier: Apache-2.0
"""A G3 writes each threat's review (#298).

Before: decide_gate decided the threats one by one (#295) but left each threat file's review as B2 wrote it (PENDING,
no gate record), so the validator said E-TRACE-THREAT-REVIEW on every G3 the runtime wrote, and B3_derive (which takes
ACCEPTED threats only) never saw a G3's accept. Now the G3, once its record is anchored, sets each threat's review:
accept ACCEPTED, reject / over_cap REJECTED, anything else NEEDS_INFO, by that G3 record (checks_gates). review is
outside the approval hash, so the G3's item hashes and artifact are those of the files as they are now.
"""

import json

import yaml
from s2chain import THREAT, THREAT_S0
from test_gate_timing_check import MON, t
from test_issue_295_s2_job_chain import doc_of, g3, g4, gate, ok, planning
from test_roe_gate_approver_check import ERIN, FRANK, verified, written

from vibecheck.keys import yamlstrict
from vibecheck.keys.canonical import approval_hash, set_digest


def review(run, rel=THREAT):
    return doc_of(run.root, rel)["review"]


def g3_decisions(run, gate_record_id, *rows):
    return {"gate": "G3", "run_id": run.record["run_id"], "gate_id": gate_record_id, "answers": [],
            "decisions": [{"item_id": i, "decision": d, "note": None if d == "accept" else "not this one",
                           "risk_override": None, "carried_from": None, "edited_item": None} for i, d in rows]}


def test_a_g3_writes_the_review_of_each_threat_it_accepts(tmp_path):
    run = verified(tmp_path, threat_accepted=False)
    gate_record = ok(g3(run))
    for rel in (THREAT, THREAT_S0):
        assert review(run, rel) == {"status": "ACCEPTED", "gate_record_id": "GR-G3-chain"}, rel
    # the threats as they are now are the ones the G3 approved: review is outside the approval hash
    hashes = {x["item_id"]: x["item_sha256"] for x in gate_record["decisions"]}
    assert hashes == {"T-027": approval_hash(doc_of(run.root, THREAT)), "T-033": approval_hash(doc_of(run.root, THREAT_S0))}
    assert gate_record["artifact"]["sha256"] == set_digest([{"id": i, "sha256": s} for i, s in hashes.items()])
    assert run.record["threat_model_ref"] == gate_record["artifact"]["sha256"]


def test_a_threat_the_g3_rejects_or_leaves_open_is_reviewed_so(tmp_path):
    run = verified(tmp_path, threat_accepted=False)
    ok(g3(run, decisions_doc=g3_decisions(run, "GR-G3-chain", ("T-027", "reject"), ("T-033", "needs_info"))))
    assert review(run, THREAT) == {"status": "REJECTED", "gate_record_id": "GR-G3-chain"}
    assert review(run, THREAT_S0) == {"status": "NEEDS_INFO", "gate_record_id": "GR-G3-chain"}


def test_the_validator_finds_each_threat_reviewed_by_its_g3(tmp_path):
    run = verified(tmp_path, threat_accepted=False)
    ok(g3(run, decisions_doc=g3_decisions(run, "GR-G3-chain", ("T-033", "reject"))))
    ok(g4(run))
    ok(planning(run))
    assert [(c, m) for c, _, m in run.own_errors() if c == "E-TRACE-THREAT-REVIEW"] == []
    assert (review(run, THREAT)["status"], review(run, THREAT_S0)["status"]) == ("ACCEPTED", "REJECTED")


def test_a_yaml_threat_stays_yaml(tmp_path):
    run = verified(tmp_path, threat_accepted=False)
    rel = THREAT.replace(".json", ".yaml")
    (run.root / rel).write_text(yaml.safe_dump(doc_of(run.root, THREAT), allow_unicode=True, sort_keys=False),
                                encoding="utf-8")
    ok(g3(run, items=(rel,)))
    text = (run.root / rel).read_text(encoding="utf-8")
    try:
        json.loads(text)
    except ValueError:
        pass
    else:
        raise AssertionError("the YAML threat file was written as JSON")
    assert yamlstrict.load(text)["review"] == {"status": "ACCEPTED", "gate_record_id": "GR-G3-chain"}


def test_a_g3_refused_changes_no_threat_file(tmp_path):
    run = verified(tmp_path, threat_accepted=False)
    files = {rel: (run.root / rel).read_bytes() for rel in (THREAT, THREAT_S0)}
    before = written(run)
    refused_ = g3(run, outcome="REJECTED", decisions_doc=g3_decisions(run, "GR-G3-chain", ("T-027", "accept")))
    assert isinstance(refused_, ValueError) and "not REJECTED" in str(refused_), refused_
    assert written(run) == before
    assert {rel: (run.root / rel).read_bytes() for rel in files} == files


def test_a_later_g3_reviews_the_threat_anew(tmp_path):
    run = verified(tmp_path, threat_accepted=False)
    ok(g3(run, items=(THREAT,)))
    ok(gate(run, "G3", ERIN, FRANK, at=t(MON, "21:12:00"), gate_record_id="GR-G3-again", items=[THREAT],
            decisions_doc=g3_decisions(run, "GR-G3-again", ("T-027", "reject"))))
    assert review(run, THREAT) == {"status": "REJECTED", "gate_record_id": "GR-G3-again"}
