# SPDX-License-Identifier: Apache-2.0
"""runs.resume.resume_suspended_run and `vibecheck run unsuspend` (docs/03 section 5.6, docs/02 sections 1.4 and 1.6; #238).

G0b suspends a run it verified outside the ROE's testing window, or whose ROE ran out. A person lets it go on: their
signed, anchored run_resume, the change back to RUNNING, then G0a and G0b again. The oracle is the reference validator
on the bundle the run was written into (tests/test_g0b_gate_writer.py), which checks the signature, who signed, when,
the anchor, and that the engagement and the ROE were verified again before anything else happened.
"""

import copy
import json

import pytest
from test_audit_log import Z3_KEY, z3
from test_g0b_gate_writer import (EVENING, EVENING_G0A, EVENING_G0B, G1_AT, KEYS, MORNING, MORNING_G0A, MORNING_G0B, RUN_ID,
                                  SEED, Run, another_seed_manifest, new_bundle, reason_of, rewrite, summary,
                                  validates_with_the_earlier_roe_kept)
from test_gate_writer import INVARIANTS, key, semantic_errors
from test_issue_232_roe_rules import set_in

from vibecheck import __main__ as cli
from vibecheck.keys import crypto
from vibecheck.runs.resume import resume_suspended_run

NIGHT = "2026-10-12T23:30:00+08:00"                        # Monday, after the testing window closed at 23:00
TUESDAY, TUESDAY_G0A, TUESDAY_G0B = "2026-10-13T20:10:00+08:00", "2026-10-13T20:11:00+08:00", "2026-10-13T20:20:00+08:00"
AFTER_VALIDITY = "2026-11-01T09:00:00+08:00"               # the engagement's validity ends 2026-10-31
ROE = "docs/examples/roe.yaml"
ROE_SIGNERS = ("alice", "carol", "dave", "grace")


def suspended(tmp_path):
    """A run G0b verified on Monday morning, outside the testing window: SUSPENDED."""
    run = Run(new_bundle(tmp_path), start=MORNING, g0a=MORNING_G0A)
    assert summary(run, run.g0b(at=MORNING_G0B)) == ("VERIFIED", "accept", "SUSPENDED")
    return run


def resume(run, at=EVENING, who="alice", signing_key=None, refusal=None, **options):
    """Resume the run; with `refusal`, the message of the ValueError that refused to."""
    try:
        resume_suspended_run(run.root, run.writer, run.record, person_id=who, key=key(signing_key or who), at=at,
                             countersigner=z3(run.root), **{"allow_test_keys": True, **options})
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        if refusal is not None and isinstance(error, ValueError):
            return str(error)
        pytest.fail(f"resume_suspended_run raised {error!r}")
    assert refusal is None, f"the run was resumed, expected a refusal: {refusal}"
    return None


def refused(run, why, **options):
    before, record = run.log.read_text(encoding="utf-8"), json.dumps(run.record, sort_keys=True)
    assert why in resume(run, refusal=why, **options)
    assert run.log.read_text(encoding="utf-8") == before and json.dumps(run.record, sort_keys=True) == record


# ------------------------------------------------------------------ the resume

def test_a_suspended_run_is_resumed_and_verified_again(tmp_path):
    run = suspended(tmp_path)
    anchors = len(run.record["audit_anchors"])
    resume(run)

    assert run.record["status"] == "RUNNING" and run.record["status_reason"] is None
    assert run.record["current_node"] == "run_init"        # the run stands where it stood
    events = run.events()
    resumed, change, anchor = events[-3:]
    assert [e["event_type"] for e in events[-3:]] == ["run_resume", "run_status_changed", "audit_anchor"]
    assert {e["node"] for e in events[-3:]} == {"resume"} and {e["ts"] for e in events[-3:]} == {EVENING}
    assert resumed["actor"] == {"kind": "human", "id": "alice"} and resumed["payload"] == {"from_status": "SUSPENDED"}
    signature = resumed["signature"] or {}
    assert signature.get("signer") == "alice"
    assert signature.get("key_fingerprint") == crypto.fingerprint(crypto.raw_public(key("alice")))
    assert change["payload"] == {"from": "SUSPENDED", "to": "RUNNING"} and change["actor"]["kind"] == "system"
    assert change["signature"] is None and anchor["payload"]["reason"] == "run_resume"
    assert len(run.record["audit_anchors"]) == anchors + 1 and run.record["audit_anchors"][-1]["seq"] == anchor["seq"]
    assert run.errors() == []

    run.g0a_again(EVENING_G0A)
    again = run.g0b(at=EVENING_G0B, gate_record_id="GR-G0b-again")
    assert summary(run, again) == ("VERIFIED", "accept", "RUNNING"), reason_of(again)
    assert [(g["gate"], g["outcome"]) for g in run.record["gate_records"]] == [
        ("G0a", "VERIFIED"), ("G1", "APPROVED"), ("G0b", "VERIFIED"), ("G0a", "VERIFIED"), ("G0b", "VERIFIED")]
    assert run.errors() == []


def test_the_resume_does_not_touch_the_gates_or_the_pinned_configuration(tmp_path):
    run = suspended(tmp_path)
    gates, refs = copy.deepcopy(run.record["gate_records"]), copy.deepcopy(run.record["config_refs"])
    resume(run)
    assert run.record["gate_records"] == gates and run.record["config_refs"] == refs


def test_every_suspension_has_its_own_resume(tmp_path):
    run = suspended(tmp_path)
    resume(run)
    run.g0a_again(EVENING_G0A)
    assert summary(run, run.g0b(at=NIGHT, gate_record_id="GR-G0b-night")) == ("VERIFIED", "accept", "SUSPENDED")
    resume(run, at=TUESDAY)
    run.g0a_again(TUESDAY_G0A, gate_record_id="GR-G0a-tuesday")
    assert summary(run, run.g0b(at=TUESDAY_G0B, gate_record_id="GR-G0b-tuesday")) == ("VERIFIED", "accept", "RUNNING")

    resumes = [e for e in run.events() if e["event_type"] == "run_resume"]
    assert [e["idempotency_key"] for e in resumes] == [f"{RUN_ID}:resume:run_resume:1", f"{RUN_ID}:resume:run_resume:2"]
    assert [e["ts"] for e in resumes] == [EVENING, TUESDAY]
    assert run.errors() == []


def test_a_resume_written_twice_is_written_once(tmp_path):
    # the command ran, wrote the log and died before it saved the run record: it runs again on the record as it was
    run = suspended(tmp_path)
    as_it_was = copy.deepcopy(run.record)
    resume(run)
    log, anchors = run.log.read_text(encoding="utf-8"), run.record["audit_anchors"]
    run.record = as_it_was
    resume(run, at="2026-10-12T20:50:30+08:00")

    assert run.log.read_text(encoding="utf-8") == log
    assert run.record["status"] == "RUNNING" and run.record["audit_anchors"] == anchors
    assert run.errors() == []


def test_a_new_roe_and_seed_manifest_after_the_old_roe_ran_out(tmp_path):
    root = new_bundle(tmp_path)
    rewrite(root / ROE, set_in("validity", "not_after", value="2026-10-11T23:59:59+08:00"), ROE_SIGNERS)
    run = Run(root)
    expired = run.g0b()
    assert summary(run, expired) == ("EXPIRED", "needs_info", "SUSPENDED") and "sha256" not in run.seed()

    # the ROE is signed again: valid to the end of the month, for another seed manifest
    changed = another_seed_manifest(run)

    def renew(doc):
        doc["validity"]["not_after"] = "2026-10-31T23:59:59+08:00"
        doc["db_access"]["seed_manifest_sha256"] = changed
    rewrite(root / ROE, renew, ROE_SIGNERS)
    resume(run, at="2026-10-12T21:30:00+08:00")
    run.g0a_again("2026-10-12T21:31:00+08:00")
    again = run.g0b(at="2026-10-12T21:40:00+08:00", gate_record_id="GR-G0b-again")

    assert summary(run, again) == ("VERIFIED", "accept", "RUNNING"), reason_of(again)
    assert run.seed() == {"path": SEED, "sha256": changed}
    assert run.record["roe_ref"] == again["artifact"]["sha256"] != expired["artifact"]["sha256"]
    assert validates_with_the_earlier_roe_kept(run, expired)


# ------------------------------------------------------------------ who may resume, and when

def test_the_run_owner_resumes_a_run_they_did_not_claim(tmp_path):
    run = suspended(tmp_path)
    run.record["initiators"] = ["bob"]
    resume(run)                                            # alice is the engagement's run_owner
    assert run.record["status"] == "RUNNING"


def test_an_initiator_resumes_a_run_they_do_not_own(tmp_path):
    run = suspended(tmp_path)
    run.record["run_owner"] = "carol"
    resume(run)                                            # alice claimed the run
    assert run.record["status"] == "RUNNING"


def test_nobody_else_resumes_the_run(tmp_path):
    refused(suspended(tmp_path), "frank is neither the run_owner nor an initiator", who="frank")


def test_the_key_must_be_the_persons_own(tmp_path):
    refused(suspended(tmp_path), "not a key the registry holds for them", who="alice", signing_key="frank")


def test_a_running_run_is_not_resumed(tmp_path):
    refused(Run(new_bundle(tmp_path)), "is RUNNING, not SUSPENDED")


def test_an_aborted_run_is_not_resumed(tmp_path):
    root = new_bundle(tmp_path)
    (root / SEED).unlink()
    run = Run(root)
    assert run.g0b()["outcome"] == "VERIFY_FAILED" and run.record["status"] == "ABORTED"
    refused(run, "is ABORTED, not SUSPENDED")


def test_a_stopped_run_is_left_to_the_test_lead(tmp_path):
    run = suspended(tmp_path)
    run.record["status"] = "STOPPED"
    refused(run, "resumed by the ROE's test lead")


def test_a_run_is_not_resumed_after_the_engagements_validity(tmp_path):
    refused(suspended(tmp_path), "the engagement's validity ended", at=AFTER_VALIDITY)


def test_the_last_moment_of_the_validity_still_resumes(tmp_path):
    run = suspended(tmp_path)
    resume(run, at="2026-10-31T23:59:59+08:00")            # engagement.yaml validity.not_after, to the second
    assert run.record["status"] == "RUNNING"
    assert [e for e in run.errors() if e[0] == "E-RUN-RESUME"] == []


def test_published_test_keys_are_refused_unless_told(tmp_path):
    refused(suspended(tmp_path), "TEST ONLY", allow_test_keys=False)


# ------------------------------------------------------------------ vibecheck run unsuspend

def cli_suspended(root):
    """run init, run claim, gate verify, gate approve and gate verify --gate G0b, on Monday morning: SUSPENDED."""
    examples = root / "docs" / "schemas" / "examples"
    run_path, log = examples / "run.newg0b.example.json", examples / f"audit-event.{RUN_ID}.example.jsonl"
    common = ["--audit-log", str(log), "--z3-key", str(Z3_KEY), "--anchor-state", str(z3(root)._path), "--allow-test-keys"]
    pem = lambda who: str(KEYS / f"{who}.TEST_ONLY.pem")  # noqa: E731

    def verify(gate, gate_record_id, at):
        out = examples / f"gate-record.{gate_record_id.lower()}.example.json"
        return cli.main(["gate", "verify", "--gate", gate, "--root", str(root), "--run", str(run_path),
                         "--gate-record-id", gate_record_id, "--out", str(out), "--at", at, *common])

    def unsuspend(at, signer="alice", signer_key=None, extra=()):
        return cli.main(["run", "unsuspend", "--root", str(root), "--run", str(run_path),
                         "--signer", f"{signer}:{pem(signer_key or signer)}", "--at", at, *extra, *common])

    assert cli.main(["run", "init", "--root", str(root), "--run-id", RUN_ID, "--repo-commit", "0123456789abcdef0123456789abcdef01234567",
                     "--trigger", "manual", "--plan", "black_box", "--out", str(run_path), "--at", MORNING, *common]) == 0
    assert cli.main(["run", "claim", "--run", str(run_path), "--claimant", f"alice:test_lead:{pem('alice')}", "--at", MORNING, *common]) == 0
    assert verify("G0a", "GR-G0a-newg0b", MORNING_G0A) == 0
    assert cli.main(["gate", "approve", "--root", str(root), "--run", str(run_path), "--invariants", INVARIANTS,
                     "--gate-record-id", "GR-G1-newg0b", "--approver", f"frank:app_owner:{pem('frank')}",
                     "--out", str(examples / "gate-record.gr-g1-newg0b.example.json"), "--at", G1_AT[MORNING][1], *common]) == 0
    assert verify("G0b", "GR-G0b-newg0b", MORNING_G0B) == 5                 # VERIFIED, and the run is SUSPENDED
    return verify, unsuspend, run_path, log


def status(run_path):
    return json.loads(run_path.read_text(encoding="utf-8"))["status"]


def test_cli_resumes_the_run_and_the_bundle_validates(tmp_path):
    root = new_bundle(tmp_path)
    verify, unsuspend, run_path, log = cli_suspended(root)

    assert verify("G0a", "GR-G0a-again", EVENING_G0A) == 3 and status(run_path) == "SUSPENDED"   # resume first
    assert unsuspend(EVENING) == 0 and status(run_path) == "RUNNING"
    assert verify("G0b", "GR-G0b-again", EVENING_G0B) == 3                  # G0a first
    assert verify("G0a", "GR-G0a-again", EVENING_G0A) == 0
    assert verify("G0b", "GR-G0b-again", EVENING_G0B) == 0 and status(run_path) == "RUNNING"
    assert semantic_errors(root) == []


def test_cli_exits_3_when_the_run_cannot_be_resumed(tmp_path, capsys):
    root = new_bundle(tmp_path)
    verify, unsuspend, run_path, log = cli_suspended(root)
    before = log.read_text(encoding="utf-8")

    assert unsuspend(EVENING, signer="frank") == 3
    assert "neither the run_owner nor an initiator" in capsys.readouterr().err
    assert unsuspend(AFTER_VALIDITY) == 3 and "run expire" in capsys.readouterr().err
    assert log.read_text(encoding="utf-8") == before and status(run_path) == "SUSPENDED"
    assert unsuspend(EVENING) == 0
    assert unsuspend(EVENING) == 3 and "is RUNNING, not SUSPENDED" in capsys.readouterr().err


def test_cli_refuses_test_keys_unless_told(tmp_path, capsys):
    root = new_bundle(tmp_path)
    verify, unsuspend, run_path, log = cli_suspended(root)
    code = cli.main(["run", "unsuspend", "--root", str(root), "--run", str(run_path), "--audit-log", str(log), "--z3-key", str(Z3_KEY),
                     "--anchor-state", str(z3(root)._path), "--signer", f"alice:{KEYS / 'alice.TEST_ONLY.pem'}", "--at", EVENING])
    assert code == 3 and "TEST ONLY" in capsys.readouterr().err and status(run_path) == "SUSPENDED"


def test_cli_exits_6_without_the_run_record(tmp_path):
    root = new_bundle(tmp_path)
    verify, unsuspend, run_path, log = cli_suspended(root)
    run_path.unlink()
    assert unsuspend(EVENING) == 6


def test_cli_wants_a_person_and_a_key(tmp_path, capsys):
    root = new_bundle(tmp_path)
    with pytest.raises(SystemExit) as exit_:
        cli.main(["run", "unsuspend", "--root", str(root), "--run", "run.json", "--audit-log", "log.jsonl", "--z3-key", str(Z3_KEY),
                  "--anchor-state", str(z3(root)._path), "--signer", "alice"])
    assert exit_.value.code == 2 and "--signer must be person_id:key_pem" in capsys.readouterr().err
