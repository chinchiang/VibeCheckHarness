# SPDX-License-Identifier: Apache-2.0
"""#372, the fourth part (b): the G3 of a regression run carries the accepts of its parent's G3.

Before: a G3 wrote carried_from as null for every threat (gates.decide.item_decisions), so the threats of a regression
run could only be reviewed anew."""
import json

import pytest
from s2chain import THREAT, THREAT_S0
from test_audit_log import Z3_KEY, z3
from test_g0b_gate_writer import key
from test_gate_timing_check import MON, t
from test_gate_writer import KEYS, semantic_errors
from test_issue_310_job_proxy import pytestmark  # noqa: F401 -- the mark skips this file without a proxy
from test_issue_372_regression_g1 import after_g0a, g1
from test_issue_372_regression_start import NEW, files, lines, new_files, typed

from vibecheck import __main__ as cli
from vibecheck.keys import crypto

CLAIM_AT, G0B_AT, G3_AT = t(MON, "22:21:00"), t(MON, "22:25:00"), t(MON, "22:30:00")
SOURCE = "GR-G3-threat"


def common(run):
    return ["--audit-log", str(new_files(run)[1]), "--z3-key", str(Z3_KEY), "--anchor-state", str(z3(run.root)._path),
            "--allow-test-keys"]


def pem(who):
    return str(KEYS / f"{who}.TEST_ONLY.pem")


def after_g0b(tmp_path, monkeypatch, capfd):
    """The regression run with its G1 carried, its second initiator and its G0b: G3 is next."""
    run = after_g0a(tmp_path, monkeypatch, capfd)
    out = str(new_files(run)[0])
    assert g1(run) == 0, capfd.readouterr().err
    assert typed(["run", "claim", "--run", out, *common(run), "--claimant", f"erin:security_reviewer:{pem('erin')}",
                  "--at", CLAIM_AT]) == 0, capfd.readouterr().err
    assert typed(["gate", "verify", "--gate", "G0b", "--root", str(run.root), "--run", out, *common(run),
                  "--gate-record-id", "GR-G0b-reg", "--out", str(run.examples / "gate-record.gr-g0b-reg.example.json"),
                  "--at", G0B_AT]) == 0, capfd.readouterr().err
    capfd.readouterr()
    return run


def source_path(run):
    return run.examples / "gate-record.gr-g3-threat.example.json"


def parent_path(run):
    return run.examples / "run.newg0b.example.json"


def argv(run, *, gate="G3", source=None, parent=None, items=(THREAT, THREAT_S0), more=()):
    out = ["gate", "approve", "--gate", gate, "--root", str(run.root), "--run", str(new_files(run)[0]), *common(run),
           "--gate-record-id", "GR-G3-reg", "--approver", f"erin:security_reviewer:{pem('erin')}",
           "--approver", f"frank:app_owner:{pem('frank')}", "--out", str(run.examples / "gate-record.gr-g3-reg.example.json"),
           "--at", G3_AT]
    for item in items:
        out += ["--item", item]
    if source is not False:
        out += ["--carry-from", str(source or source_path(run))]
    if parent is not False:
        out += ["--parent-run", str(parent or parent_path(run))]
    return out + list(more)


def g3(run, **how):
    """`vibecheck gate approve --gate G3 --carry-from --parent-run` on the new run, as a person types it: its exit code."""
    return typed(argv(run, **how))


def changed(run, path, change, signers=()):
    """A copy of the JSON file `path` with `change` made to it; signed again by `signers`: a record they could have given."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    change(doc)
    if signers:
        del doc["signatures"]
        doc["signatures"] = [crypto.sign_document(doc, who, key(who)) for who in signers]
    copy = run.root / f"changed-{path.name}"
    copy.write_text(json.dumps(doc), encoding="utf-8")
    return copy


def resigned(run, change):
    return changed(run, source_path(run), change, signers=("erin", "frank"))


def refused(run, capfd, message, **how):
    before, log = files(run), lines(run)
    assert g3(run, **how) == 3
    assert message in capfd.readouterr().err
    assert files(run) == before and lines(run) == log


# ------------------------------------------------------------------ the accepts of the parent

def test_the_g3_of_a_regression_run_carries_the_accepts_of_its_parent(tmp_path, monkeypatch, capfd):
    run = after_g0b(tmp_path, monkeypatch, capfd)
    threats = {rel: (run.root / rel).read_bytes() for rel in (THREAT, THREAT_S0)}
    source = json.loads(source_path(run).read_text(encoding="utf-8"))
    assert g3(run) == 0, capfd.readouterr().err
    assert semantic_errors(run.root) == []                                      # E-GATE-CARRY (the same ROE too), E-TRACE-THREAT-REVIEW
    assert {rel: (run.root / rel).read_bytes() for rel in threats} == threats   # reviewed by the parent's record, as before
    record = json.loads((run.examples / "gate-record.gr-g3-reg.example.json").read_text(encoding="utf-8"))
    assert record["run_id"] == NEW and record["outcome"] == "APPROVED"
    assert sorted(s["signer"] for s in record["signatures"]) == ["erin", "frank"]
    assert record["decisions"] and [(d["item_id"], d["decision"], d["carried_from"]) for d in record["decisions"]] == [
        (d["item_id"], "accept", {"run_id": run.record["run_id"], "gate_record_id": SOURCE, "item_sha256": d["item_sha256"]})
        for d in source["decisions"]]
    new = json.loads(new_files(run)[0].read_text(encoding="utf-8"))
    assert new["threat_model_ref"] == record["artifact"]["sha256"] == source["artifact"]["sha256"]
    decided = [e for e in lines(run) if e["event_type"] == "gate_decision" and e["payload"]["gate"] == "G3"]
    assert [e["payload"]["outcome"] for e in decided] == ["APPROVED"]


def test_one_threat_of_the_parent_is_carried_alone(tmp_path, monkeypatch, capfd):
    """Which threats: the ones the person names (a testcase of a threat that was left out is refused at G4)."""
    run = after_g0b(tmp_path, monkeypatch, capfd)
    assert g3(run, items=(THREAT,)) == 0, capfd.readouterr().err
    assert semantic_errors(run.root) == []
    record = json.loads((run.examples / "gate-record.gr-g3-reg.example.json").read_text(encoding="utf-8"))
    assert [d["item_id"] for d in record["decisions"]] == ["T-027"]


# ------------------------------------------------------------------ what is not carried

def test_only_the_g3_record_of_the_parent_is_carried(tmp_path, monkeypatch, capfd):
    run = after_g0b(tmp_path, monkeypatch, capfd)
    refused(run, capfd, f"GR-G1-newg0b is the G1 record of run {run.record['run_id']!r}: run {NEW} carries the G3 record",
            source=run.examples / "gate-record.gr-g1-newg0b.example.json")
    refused(run, capfd, f"{SOURCE} is the G3 record of run 'run-2026-01-01-other'",
            source=resigned(run, lambda record: record.update(run_id="run-2026-01-01-other")))


def test_a_source_record_that_does_not_verify_is_not_carried(tmp_path, monkeypatch, capfd):
    run = after_g0b(tmp_path, monkeypatch, capfd)
    tampered = changed(run, source_path(run), lambda record: record["decisions"][0].update(note="written after it was signed"))
    refused(run, capfd, f"the source record {SOURCE} does not verify", source=tampered)


def test_a_threat_the_parent_did_not_accept_is_not_carried(tmp_path, monkeypatch, capfd):
    """Nothing is half carried: a changed threat is reviewed in a run of its own."""
    run = after_g0b(tmp_path, monkeypatch, capfd)

    def turned_down(record):
        record["decisions"][0].update(decision="reject", note="not a threat of this app")
        record["outcome"] = "PARTIALLY_APPROVED"

    def another_item(record):
        record["decisions"][0]["item_sha256"] = "sha256:" + "0" * 64

    for change in (turned_down, another_item):
        refused(run, capfd, f"T-027 is not what {SOURCE} accepted", source=resigned(run, change))


def test_only_a_record_the_parent_holds_is_carried(tmp_path, monkeypatch, capfd):
    run = after_g0b(tmp_path, monkeypatch, capfd)
    refused(run, capfd, f"GR-G3-never is not a G3 record run {run.record['run_id']} holds",
            source=resigned(run, lambda record: record.update(gate_record_id="GR-G3-never")))

    def expired(parent):
        next(g for g in parent["gate_records"] if g["gate_record_id"] == SOURCE)["outcome"] = "EXPIRED"
    refused(run, capfd, f"{SOURCE} is not a G3 record run {run.record['run_id']} holds (or it expired)",
            parent=changed(run, parent_path(run), expired))


def test_only_the_record_that_reviewed_a_threat_last_is_carried(tmp_path, monkeypatch, capfd):
    """An earlier G3 record of the parent accepted, with the same item hash, what a later one may have turned down."""
    run = after_g0b(tmp_path, monkeypatch, capfd)
    path = run.root / THREAT
    threat = json.loads(path.read_text(encoding="utf-8"))
    for review, said in (({"status": "ACCEPTED", "gate_record_id": "GR-G3-later"}, "GR-G3-later as ACCEPTED"),
                         ({"status": "REJECTED", "gate_record_id": SOURCE}, f"{SOURCE} as REJECTED")):
        path.write_text(json.dumps({**threat, "review": review}), encoding="utf-8")
        refused(run, capfd, f"T-027 was reviewed last by {said}: run {NEW} carries the record that accepted it last")


def test_a_g3_is_carried_only_under_the_same_roe(tmp_path, monkeypatch, capfd):
    run = after_g0b(tmp_path, monkeypatch, capfd)
    refused(run, capfd, "a G3 approval carries only under the same ROE",
            parent=changed(run, parent_path(run), lambda parent: parent.update(roe_ref="sha256:" + "1" * 64)))

    def g0b_failed(parent):
        [g for g in parent["gate_records"] if g["gate"] == "G0b"][-1]["outcome"] = "VERIFY_FAILED"
    refused(run, capfd, "a G3 approval carries only under the same ROE", parent=changed(run, parent_path(run), g0b_failed))


def test_the_run_record_given_is_the_one_of_the_parent(tmp_path, monkeypatch, capfd):
    run = after_g0b(tmp_path, monkeypatch, capfd)
    refused(run, capfd, f"the run record given is the one of run 'run-2026-01-01-other': the parent of run {NEW} is",
            parent=changed(run, parent_path(run), lambda parent: parent.update(run_id="run-2026-01-01-other")))


def test_a_carried_g3_takes_no_decisions_file(tmp_path, monkeypatch, capfd):
    run = after_g0b(tmp_path, monkeypatch, capfd)
    decisions = run.root / "decisions.json"
    decisions.write_text("{}", encoding="utf-8")
    refused(run, capfd, "and decides nothing anew: it takes no decisions file", more=["--decisions", str(decisions)])


def test_only_a_regression_run_carries_a_g3(tmp_path, monkeypatch, capfd):
    from vibecheck.audit import AuditWriter
    from vibecheck.gates import Approver, decide_gate

    run = after_g0b(tmp_path, monkeypatch, capfd)
    out, log = new_files(run)
    record = {**json.loads(out.read_text(encoding="utf-8")), "run_kind": "followup"}
    writer = AuditWriter(log, run_id=NEW, engagement_id=record["engagement_id"], data_class=record["data_class"])
    before = lines(run)
    with pytest.raises(ValueError, match="is a followup run: only a regression run carries the G3 of its parent"):
        decide_gate(run.root, writer, record, gate="G3", items=[THREAT],
                    approvers=[Approver("erin", "security_reviewer", key("erin")), Approver("frank", "app_owner", key("frank"))],
                    gate_record_id="GR-G3-reg", opened_at=G3_AT, at=G3_AT, countersigner=z3(run.root), allow_test_keys=True,
                    carry_from=json.loads(source_path(run).read_text(encoding="utf-8")),
                    parent=json.loads(parent_path(run).read_text(encoding="utf-8")))
    assert lines(run) == before


@pytest.mark.parametrize("how, said", [({"parent": False}, "takes --carry-from and --parent-run together"),
                                       ({"source": False}, "takes --carry-from and --parent-run together"),
                                       ({"gate": "G4"}, "--carry-from is for --gate G1 and --gate G3")])
def test_the_command_takes_the_record_and_the_run_of_the_parent_together(tmp_path, monkeypatch, capfd, how, said):
    run = after_g0b(tmp_path, monkeypatch, capfd)
    before = lines(run)
    with pytest.raises(SystemExit):
        cli.main(argv(run, **how))
    assert said in capfd.readouterr().err and lines(run) == before


def test_parent_run_is_not_for_g1(tmp_path, monkeypatch, capfd):
    run = after_g0a(tmp_path, monkeypatch, capfd)
    with pytest.raises(SystemExit):
        g1(run, more=["--parent-run", str(parent_path(run))])
    assert "--parent-run is for --gate G3 with --carry-from" in capfd.readouterr().err
