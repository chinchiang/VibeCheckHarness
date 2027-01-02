# SPDX-License-Identifier: Apache-2.0
"""#372, the fourth part (a): the G1 of a regression run carries the approvals of its parent's G1.

Before: `gate approve --gate G1` on the invariants of the parent was refused ("was drafted for run"), and on a draft
of its own the run could not be valid (one invariants.yaml a folder, owned by the run it names): a regression run
stopped after G0a."""
import json

import pytest
from test_audit_log import Z3_KEY, z3
from test_g0b_gate_writer import INVARIANTS, key
from test_gate_timing_check import MON, t
from test_gate_writer import KEYS, semantic_errors
from test_issue_310_job_proxy import pytestmark  # noqa: F401 -- the mark skips this file without a proxy
from test_issue_372_regression_start import NEW, claimed, ended, files, g0a, lines, new_files, start, typed

from vibecheck import __main__ as cli
from vibecheck.keys import crypto
from vibecheck.keys.canonical import content_hash

G1_AT = t(MON, "22:20:00")


def after_g0a(tmp_path, monkeypatch, capfd):
    """The regression run of the draft of the run that proved a defect, claimed, its G0a verified."""
    run = ended(tmp_path, monkeypatch, capfd)
    assert start(run) == 0, capfd.readouterr().err
    claimed(run)
    assert g0a(run) == 0, capfd.readouterr().err
    capfd.readouterr()
    return run


def source_path(run):
    return run.examples / "gate-record.gr-g1-newg0b.example.json"


def g1(run, *, source=None, who="frank", role="app_owner", at=G1_AT, more=()):
    """`vibecheck gate approve --gate G1 --carry-from` on the new run, as a person types it: its exit code."""
    out, log = new_files(run)
    argv = ["gate", "approve", "--gate", "G1", "--root", str(run.root), "--run", str(out), "--audit-log", str(log),
            "--z3-key", str(Z3_KEY), "--anchor-state", str(z3(run.root)._path), "--gate-record-id", "GR-G1-reg",
            "--invariants", INVARIANTS, "--approver", f"{who}:{role}:{KEYS / (who + '.TEST_ONLY.pem')}",
            "--out", str(run.examples / "gate-record.gr-g1-reg.example.json"), "--at", at, "--allow-test-keys"]
    if source is not False:
        argv += ["--carry-from", str(source or source_path(run))]
    return typed(argv + list(more))


def resigned(run, change, signer="frank"):
    """The parent's G1 record with `change` made to it and signed again: a record its signer could have given."""
    record = json.loads(source_path(run).read_text(encoding="utf-8"))
    change(record)
    del record["signatures"]
    record["signatures"] = [crypto.sign_document(record, signer, key(signer))]
    path = run.root / "another-g1.json"
    path.write_text(json.dumps(record), encoding="utf-8")
    return path


def invariants_changed(run, change):
    path = run.root / INVARIANTS
    doc = json.loads(path.read_text(encoding="utf-8"))
    change(doc)
    path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def refused(run, capfd, message, **how):
    before, log = files(run), lines(run)
    invariants = (run.root / INVARIANTS).read_bytes()
    assert g1(run, **how) == 3
    assert message in capfd.readouterr().err
    assert files(run) == before and lines(run) == log and (run.root / INVARIANTS).read_bytes() == invariants


# ------------------------------------------------------------------ the approvals of the parent

def test_the_g1_of_a_regression_run_carries_the_approvals_of_its_parent(tmp_path, monkeypatch, capfd):
    run = after_g0a(tmp_path, monkeypatch, capfd)
    invariants = (run.root / INVARIANTS).read_bytes()
    source = json.loads(source_path(run).read_text(encoding="utf-8"))
    assert g1(run) == 0, capfd.readouterr().err
    assert semantic_errors(run.root) == []                                      # E-GATE-CARRY, E-RUN-CONFIG, E-RUN-G1 among them
    assert (run.root / INVARIANTS).read_bytes() == invariants                   # the parent's, with the signoffs of its G1
    record = json.loads((run.examples / "gate-record.gr-g1-reg.example.json").read_text(encoding="utf-8"))
    assert record["run_id"] == NEW and record["outcome"] == "APPROVED" and [s["signer"] for s in record["signatures"]] == ["frank"]
    assert record["decisions"] and [(d["item_id"], d["decision"], d["carried_from"]) for d in record["decisions"]] == [
        (d["item_id"], "accept", {"run_id": run.record["run_id"], "gate_record_id": "GR-G1-newg0b", "item_sha256": d["item_sha256"]})
        for d in source["decisions"]]
    new = json.loads(new_files(run)[0].read_text(encoding="utf-8"))
    assert new["invariants_ref"] is None                                        # the invariants are the parent's
    assert new["config_refs"]["invariants"] == {"path": INVARIANTS, "sha256": new["reuse"][0]}
    decided = [e for e in lines(run) if e["event_type"] == "gate_decision" and e["payload"]["gate"] == "G1"]
    assert [e["payload"]["outcome"] for e in decided] == ["APPROVED"]


def test_without_the_record_of_the_parent_the_invariants_are_not_this_runs(tmp_path, monkeypatch, capfd):
    run = after_g0a(tmp_path, monkeypatch, capfd)
    refused(run, capfd, f"was drafted for run {run.record['run_id']!r}, not {NEW!r}", source=False)


# ------------------------------------------------------------------ what is not carried

def test_a_requirement_the_parent_did_not_accept_is_not_carried(tmp_path, monkeypatch, capfd):
    """Nothing is half carried: a changed requirement is reviewed in a run of its own."""
    run = after_g0a(tmp_path, monkeypatch, capfd)

    def turned_down(record):
        record["decisions"][0]["decision"] = "reject"
        record["outcome"] = "REJECTED"

    def another_item(record):
        record["decisions"][0]["item_sha256"] = "sha256:" + "0" * 64

    first = json.loads(source_path(run).read_text(encoding="utf-8"))["decisions"][0]["item_id"]
    for change in (turned_down, another_item):
        refused(run, capfd, f"{first} is not what GR-G1-newg0b accepted", source=resigned(run, change))


def test_invariants_written_to_since_are_not_carried(tmp_path, monkeypatch, capfd):
    run = after_g0a(tmp_path, monkeypatch, capfd)
    invariants_changed(run, lambda doc: doc["invariants"][0].update(statement="another requirement"))
    refused(run, capfd, "is not the invariants run run-2026-12-18-reg was made from (reuse[])")


def test_the_invariants_of_another_run_are_not_carried(tmp_path, monkeypatch, capfd):
    run = after_g0a(tmp_path, monkeypatch, capfd)
    invariants_changed(run, lambda doc: doc.update(run_id="run-2026-01-01-other"))
    refused(run, capfd, "was drafted for run 'run-2026-01-01-other': run run-2026-12-18-reg carries the approvals of the "
                        f"invariants of its parent {run.record['run_id']!r}")


def test_only_the_g1_record_of_the_parent_is_carried(tmp_path, monkeypatch, capfd):
    run = after_g0a(tmp_path, monkeypatch, capfd)
    refused(run, capfd, f"GR-G0a-newg0b is the G0a record of run {run.record['run_id']!r}",
            source=run.examples / "gate-record.gr-g0a-newg0b.example.json")
    refused(run, capfd, "GR-G1-newg0b is the G1 record of run 'run-2026-01-01-other'",
            source=resigned(run, lambda record: record.update(run_id="run-2026-01-01-other")))


def test_only_the_record_that_signed_the_invariants_off_last_is_carried(tmp_path, monkeypatch, capfd):
    """An earlier G1 record of the parent accepted, with the same item hashes, what a later one may have turned down."""
    run = after_g0a(tmp_path, monkeypatch, capfd)
    refused(run, capfd, f"{INVARIANTS} was signed off by GR-G1-newg0b as ACCEPTED: run {NEW} carries the record that accepted "
                        "them last, and GR-G1-earlier is not that one",
            source=resigned(run, lambda record: record.update(gate_record_id="GR-G1-earlier")))
    # signed off, and not as accepted: the file the run was made from (reuse[]), so that nothing else refuses it
    invariants_changed(run, lambda doc: doc["signoff"].update(status="REJECTED"))
    out = new_files(run)[0]
    new = json.loads(out.read_text(encoding="utf-8"))
    new["reuse"][0] = content_hash(json.loads((run.root / INVARIANTS).read_text(encoding="utf-8")))
    out.write_text(json.dumps(new), encoding="utf-8")
    refused(run, capfd, f"{INVARIANTS} was signed off by GR-G1-newg0b as REJECTED")


def test_a_source_record_that_does_not_verify_is_not_carried(tmp_path, monkeypatch, capfd):
    run = after_g0a(tmp_path, monkeypatch, capfd)
    tampered = json.loads(source_path(run).read_text(encoding="utf-8"))
    tampered["decisions"][0]["note"] = "written after it was signed"
    path = run.root / "tampered.json"
    path.write_text(json.dumps(tampered), encoding="utf-8")
    refused(run, capfd, "the source record GR-G1-newg0b does not verify", source=path)
    refused(run, capfd, "the source record GR-G1-newg0b does not verify",           # signed by someone who did not approve it
            source=resigned(run, lambda record: None, signer="alice"))


def test_a_carried_g1_takes_no_decisions_file(tmp_path, monkeypatch, capfd):
    run = after_g0a(tmp_path, monkeypatch, capfd)
    decisions = run.root / "decisions.json"
    decisions.write_text("{}", encoding="utf-8")
    refused(run, capfd, "decides nothing anew: it takes no decisions file", more=["--decisions", str(decisions)])


def test_the_approver_of_the_carried_g1_is_one_of_this_engagement(tmp_path, monkeypatch, capfd):
    """The carrying record is signed by the people of this run, as any G1."""
    run = after_g0a(tmp_path, monkeypatch, capfd)
    refused(run, capfd, "G1 cannot be decided by these approvers", who="alice", role="test_lead")


def test_only_a_regression_run_carries(tmp_path, monkeypatch, capfd):
    from vibecheck.audit import AuditWriter
    from vibecheck.gates import Approver, decide_g1

    run = after_g0a(tmp_path, monkeypatch, capfd)
    out, log = new_files(run)
    record = {**json.loads(out.read_text(encoding="utf-8")), "run_kind": "followup"}
    writer = AuditWriter(log, run_id=NEW, engagement_id=record["engagement_id"], data_class=record["data_class"])
    before = lines(run)
    with pytest.raises(ValueError, match="is a followup run: only a regression run carries the G1 of its parent"):
        decide_g1(run.root, writer, record, invariants=INVARIANTS, approvers=[Approver("frank", "app_owner", key("frank"))],
                  gate_record_id="GR-G1-reg", opened_at=G1_AT, at=G1_AT, countersigner=z3(run.root), allow_test_keys=True,
                  carry_from=json.loads(source_path(run).read_text(encoding="utf-8")))
    assert lines(run) == before


def test_carry_from_is_for_g1(tmp_path, monkeypatch, capfd):
    run = after_g0a(tmp_path, monkeypatch, capfd)
    out, log = new_files(run)
    with pytest.raises(SystemExit):
        cli.main(["gate", "approve", "--gate", "G4", "--root", str(run.root), "--run", str(out), "--audit-log", str(log),
                  "--z3-key", str(Z3_KEY), "--anchor-state", str(z3(run.root)._path), "--gate-record-id", "GR-G4-reg",
                  "--approver", f"frank:app_owner:{KEYS / 'frank.TEST_ONLY.pem'}", "--out", str(run.root / "g3.json"),
                  "--at", G1_AT, "--allow-test-keys", "--item", "TC-001", "--carry-from", str(source_path(run))])
    assert "--carry-from is for --gate G1 and --gate G3" in capfd.readouterr().err
