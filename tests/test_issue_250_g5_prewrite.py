# SPDX-License-Identifier: Apache-2.0
"""The G4 a G5 names, the redraft limit and the G5 escalation after an overturned spot check are checked before a gate
record is written (#250).

Before: decide_gate wrote and anchored a G5 whose g4_gate_record_id named no G4 of the run, a G4 decided after the G5
opened, a G4 that rejected or that a later G4 replaced, or a G4 one of the G5's approvers also approved; and a G5 of a
`team` engagement with one security reviewer after a spot check of another run had overturned a G5. Only the reference
validator said so afterwards (E-G5-G4, E-G5-TWO-PERSON). Now the writer keeps every gate record beside the run's audit
log (gates/<id>.json, pinned by its gate_decision), a G5 reads its G4 from there, and these are refused with the other
problems of the decision, before anything is written. The redraft limit (E-GATE-ROUND) is checked on every record; the
runtime writes round 1 only, so it is tested on the check itself.
"""

import json
import shutil

import pytest
from s2chain import EXAMPLES, TESTCASE_ID, plan
from test_audit_log import ROOT, z3
from test_g0b_gate_writer import EVENING, RUN_ID
from test_gate_timing_check import MON, t
from test_roe_gate_approver_check import ERIN, FRANK, HEIDI, SUBJECT, decide, g4, people, verified, written

from vibecheck.audit import AuditWriter
from vibecheck.gates import decide_gate, open_gate
from vibecheck.keys.canonical import content_hash

JOB = "job-s2-001"
OTHER = EXAMPLES + "testcase.idor.example.json"          # another testcase, which a later G4 may decide


def g5(run, *specs, at=t(MON, "22:10:00"), g4_id="GR-G4-roe"):
    """The stored G5 record, or the ValueError decide_gate refused it with. Its S2 job is planned first when a G4
    approves the testcase now and the job is not planned yet (#295)."""
    if JOB not in run.record["jobs"] and TESTCASE_ID in run.record["approved_testcase_ids"]:
        plan(run)
    try:
        record = decide_gate(run.root, run.writer, run.record, gate="G5", approvers=people(*specs),
                             gate_record_id="GR-G5-roe", opened_at=at, at=at, countersigner=z3(run.root),
                             allow_test_keys=True, job_id=JOB, g4_gate_record_id=g4_id)
    except ValueError as refused:
        return refused
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"deciding G5 raised {error!r}")
    return run.store(record)


def refused(run, before, outcome, *reasons):
    assert isinstance(outcome, ValueError), f"G5 was decided: {outcome}"
    assert str(outcome).startswith("G5 cannot be decided by these approvers: "), outcome
    for reason in reasons:
        assert reason in str(outcome), outcome
    assert written(run) == before


def kept(run, gate_record_id):
    from vibecheck.gates.writer import kept_gate_record_path
    return kept_gate_record_path(run.writer, gate_record_id)


def g4_as(run, outcome="APPROVED", at=t(MON, "21:20:00"), gate_record_id="GR-G4-roe", item=SUBJECT):
    gate_record = decide_gate(run.root, run.writer, run.record, gate="G4", items=[item], approvers=people(ERIN),
                              gate_record_id=gate_record_id, opened_at=at, at=at, countersigner=z3(run.root),
                              allow_test_keys=True, outcome=outcome)
    return run.store(gate_record)


# ------------------------------------------------------------------ every gate record is kept, pinned by the log

def test_each_gate_record_is_kept_beside_the_log_as_the_log_pins_it(tmp_path):
    run = verified(tmp_path)
    gate_record = g4(run)
    path = kept(run, "GR-G4-roe")
    assert path.is_file(), "the G4 is not kept beside the audit log"
    pinned = [e["payload"]["gate_record_sha256"] for e in run.writer.events()
              if e["event_type"] == "gate_decision" and e["payload"]["gate_record_id"] == "GR-G4-roe"]
    assert pinned == [content_hash(json.loads(path.read_text(encoding="utf-8")))] == [content_hash(gate_record)]
    assert kept(run, "GR-G0b-newg0b").is_file() and kept(run, "GR-G1-newg0b").is_file()
    assert path == run.log.parent / "gates" / RUN_ID / "GR-G4-roe.json"


# ------------------------------------------------------------------ E-G5-G4

def test_a_g5_that_names_its_g4_is_decided_and_the_run_record_mirrors_its_job(tmp_path):
    run = verified(tmp_path)
    g4(run, at=t(MON, "21:20:00"))
    gate_record = g5(run, HEIDI, FRANK)
    assert not isinstance(gate_record, ValueError), f"G5 refused: {gate_record}"
    assert [g["job_id"] for g in run.record["gate_records"] if g["gate"] == "G5"] == [JOB]
    assert not [m for c, _, m in run.errors() if c == "E-DERIVED" and "GR-G5-roe" in m]


def test_a_g5_naming_no_g4_of_the_run_is_refused(tmp_path):
    run = verified(tmp_path)
    decide(run, "G3", ERIN, FRANK, at=t(MON, "21:10:00"), gate_record_id="GR-G3-roe")
    before = written(run)
    refused(run, before, g5(run, HEIDI, FRANK), "g4_gate_record_id 'GR-G4-roe' is not a G4 run")
    refused(run, before, g5(run, HEIDI, FRANK, g4_id="GR-G3-roe"), "g4_gate_record_id 'GR-G3-roe' is not a G4 run")


def test_a_g4_decided_after_the_g5_opened_is_refused(tmp_path):
    run = verified(tmp_path)
    g4_as(run, at=t(MON, "21:20:00"), gate_record_id="GR-G4-first")      # the job is planned on an approved testcase
    plan(run)
    assert open_gate(run.writer, run.record, gate="G5", gate_record_id="GR-G5-roe", at=t(MON, "21:30:00"),
                     job_id=JOB) == t(MON, "21:30:00")
    g4(run, at=t(MON, "21:40:00"))
    before = written(run)
    refused(run, before, g5(run, HEIDI, FRANK),
            f"GR-G4-roe was decided at {t(MON, '21:40:00')}, after this G5 opened at {t(MON, '21:30:00')}")


def test_a_g4_that_rejected_is_refused(tmp_path):
    run = verified(tmp_path)
    g4_as(run, at=t(MON, "21:15:00"), gate_record_id="GR-G4-first")      # the job is planned on an approved testcase
    plan(run)
    g4_as(run, outcome="REJECTED")
    before = written(run)
    refused(run, before, g5(run, HEIDI, FRANK), f"GR-G4-roe is not the latest G4 decision on testcase {TESTCASE_ID}",
            "('GR-G4-roe', 'reject')")


def test_a_g4_a_later_g4_replaced_is_refused(tmp_path):
    run = verified(tmp_path)
    g4_as(run)
    g4_as(run, at=t(MON, "21:25:00"), gate_record_id="GR-G4-again")
    before = written(run)
    refused(run, before, g5(run, HEIDI, FRANK), f"GR-G4-roe is not the latest G4 decision on testcase {TESTCASE_ID}",
            "('GR-G4-again', 'accept')")
    assert not isinstance(g5(run, HEIDI, FRANK, g4_id="GR-G4-again"), ValueError)


def test_the_latest_decision_is_the_one_on_the_jobs_testcase(tmp_path):
    run = verified(tmp_path)
    shutil.copy(ROOT / OTHER, run.root / OTHER)
    g4_as(run)
    plan(run)
    g4_as(run, at=t(MON, "21:25:00"), gate_record_id="GR-G4-other", item=OTHER)
    assert not isinstance(g5(run, HEIDI, FRANK), ValueError)     # the later G4 decides another testcase

    run = verified(tmp_path / "again")
    g4_as(run)
    plan(run)
    g4_as(run, at=t(MON, "21:25:00"), gate_record_id="GR-G4-same", outcome="REJECTED")
    before = written(run)
    refused(run, before, g5(run, HEIDI, FRANK), f"GR-G4-roe is not the latest G4 decision on testcase {TESTCASE_ID}",
            "('GR-G4-same', 'reject')")


def test_one_person_approving_both_the_g4_and_the_g5_is_refused(tmp_path):
    run = verified(tmp_path)
    g4(run, at=t(MON, "21:20:00"))
    run.record["initiators"] = ["alice"]           # erin is no initiator now: the refusal is the separation's alone
    before = written(run)
    outcome = g5(run, HEIDI, ERIN)
    refused(run, before, outcome, "['erin'] approved both the G4 GR-G4-roe and this G5")
    assert str(outcome).count("(E-G5-G4)") == 1


def test_a_kept_g4_changed_after_its_decision_is_refused(tmp_path):
    run = verified(tmp_path)
    g4(run, at=t(MON, "21:20:00"))
    path = kept(run, "GR-G4-roe")
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc["approvers"][0]["person_id"] = "mallory"
    path.write_text(json.dumps(doc), encoding="utf-8")
    before = written(run)
    refused(run, before, g5(run, HEIDI, FRANK), "is not the gate record GR-G4-roe the log pins", "it was changed")
    path.unlink()
    refused(run, before, g5(run, HEIDI, FRANK), "GR-G4-roe is not kept at")


# ------------------------------------------------------------------ the escalation after an overturned spot check

ENGAGEMENT = "eng-acme-invoices-2026q4"


def in_state_dir(run, tmp_path):
    """Move the run's log (and the gate records kept beside it) to <state>/runs/<run_id>/, the runtime's layout."""
    target = tmp_path / "state" / "runs" / RUN_ID
    target.mkdir(parents=True)
    shutil.move(str(run.log), target / "audit.jsonl")
    shutil.move(str(run.log.parent / "gates"), target / "gates")
    run.log = target / "audit.jsonl"
    run.writer = AuditWriter(run.log, run_id=RUN_ID, engagement_id=run.record["engagement_id"],
                             data_class=run.record["data_class"])
    return target.parent


def other_run(runs, *, ts="2026-10-11T10:00:00+08:00", anchored=True, engagement=ENGAGEMENT, outcome="overturned"):
    log = runs / "run-earlier" / "audit.jsonl"
    log.parent.mkdir(parents=True, exist_ok=True)
    base = {"run_id": "run-earlier", "engagement_id": engagement}
    lines = [{**base, "seq": 1, "ts": "2026-10-10T10:00:00+08:00", "event_type": "run_created", "payload": {}},
             {**base, "seq": 2, "ts": ts, "event_type": "spot_check_result",
              "payload": {"item_kind": "g5", "outcome": outcome}}]
    if anchored:
        lines.append({**base, "seq": 3, "ts": ts, "event_type": "audit_anchor", "payload": {}})
    log.write_text("".join(json.dumps(e) + "\n" for e in lines), encoding="utf-8")
    return log


def escalation(run):
    try:
        from vibecheck.gates.writer import g5_escalation
        return g5_escalation(run.writer, run.record)
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"g5_escalation raised {error!r}")


def test_after_an_overturned_g5_a_team_g5_needs_two_security_reviewers(tmp_path):
    run = verified(tmp_path / "b")
    g4(run, at=t(MON, "21:20:00"))
    runs = in_state_dir(run, tmp_path)
    assert run.record["engagement_id"] == ENGAGEMENT and run.writer.events()[0]["ts"] == EVENING
    assert escalation(run) is None
    other_run(runs)
    assert escalation(run) == "run-earlier#2"
    before = written(run)
    refused(run, before, g5(run, HEIDI, FRANK), "spot check run-earlier#2 overturned a G5 decision of an earlier run: "
            "G5 needs two distinct security_reviewer approvers, got ['heidi']")
    from vibecheck.gates.writer import approver_problems
    run.record["initiators"] = ["alice"]
    assert approver_problems(run.root, run.record, "G5", people(HEIDI, ERIN), t(MON, "22:10:00"), run.writer) == []
    assert approver_problems(run.root, run.record, "G5", people(HEIDI, FRANK), t(MON, "22:10:00")) == []  # no writer


@pytest.mark.parametrize("options", [
    {"ts": "2026-10-12T21:00:00+08:00"},          # received after this run started
    {"anchored": False},                          # no anchor covers it
    {"engagement": "eng-other"},                  # another engagement
    {"outcome": "upheld"},                        # the G5 decision stood
])
def test_a_spot_check_that_does_not_escalate(tmp_path, options):
    run = verified(tmp_path / "b")
    runs = in_state_dir(run, tmp_path)
    other_run(runs, **options)
    assert escalation(run) is None


# ------------------------------------------------------------------ the redraft limit

def round_problems(gate, round_):
    try:
        from vibecheck.gates.writer import round_problems as check
        return check(gate, round_)
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"round_problems raised {error!r}")


@pytest.mark.parametrize("gate, limit", [("G0a", 1), ("G0b", 1), ("G1", 3), ("G2", 1), ("G3", 3), ("G4", 2), ("G5", 1)])
def test_each_gate_has_its_redraft_limit(gate, limit):
    assert round_problems(gate, 1) == [] and round_problems(gate, limit) == []
    for bad in (0, limit + 1, "1", True, None):
        assert round_problems(gate, bad) == [
            f"{gate} round {bad!r} is outside 1..{limit}, the redraft limit of docs/02 section 1.4 (E-GATE-ROUND)"]


def test_the_writer_and_the_validator_have_the_same_limits():
    from vchlib.checks_gates import GATE_MAX_ROUNDS as validator

    from vibecheck.gates.writer import GATE_MAX_ROUNDS as writer
    assert writer == validator


def test_a_record_past_its_limit_is_not_written(tmp_path):
    """No path of the runtime writes another round yet: the record is handed to _decide, where every gate passes."""
    run = verified(tmp_path)
    gate_record = g4(run, at=t(MON, "21:20:00"))
    before = written(run)
    try:
        from vibecheck.gates.writer import _decide
        _decide(run.writer, run.record, {**gate_record, "gate_record_id": "GR-G4-round3", "round": 3}, node="G4",
                at=t(MON, "21:30:00"), countersigner=z3(run.root))
    except ValueError as refusal:
        assert str(refusal) == "G4 round 3 is outside 1..2, the redraft limit of docs/02 section 1.4 (E-GATE-ROUND)"
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"_decide raised {error!r}")
    else:
        pytest.fail("a G4 of round 3 was written")
    assert written(run) == before and not kept(run, "GR-G4-round3").exists()


# ------------------------------------------------------------------ code review of PR #293

def test_a_g4_whose_record_cannot_be_kept_is_not_decided(tmp_path, monkeypatch):
    """The record is kept before the decision is anchored: a write that fails leaves the log as it was, and the G4 is
    decided again; before, the decision was anchored with no record kept, and every later G5 of the run was refused."""
    from vibecheck.gates import writer as module
    run = verified(tmp_path)
    before = written(run)
    real = module.write_text_atomic

    def full_disk(path, text):
        if "gates" in path.parts:
            raise OSError(28, "No space left on device")
        return real(path, text)

    monkeypatch.setattr(module, "write_text_atomic", full_disk)
    with pytest.raises(OSError):
        g4_as(run)
    # decide_gate's implicit gate_opened is written first, as when Z3 refuses the anchor; the decision is not
    assert not [e for e in run.writer.events() if e["event_type"] == "gate_decision"
                and e["payload"]["gate_record_id"] == "GR-G4-roe"], "the G4 was anchored with no record kept"
    assert written(run)[1:] == before[1:]
    monkeypatch.setattr(module, "write_text_atomic", real)
    g4_as(run)
    assert not isinstance(g5(run, HEIDI, FRANK), ValueError)


def test_a_g4_decided_before_its_record_was_kept_is_kept_by_holding_it_again(tmp_path):
    """A G4 decided before #250 has no kept record: holding the step again at its logged time keeps the same record,
    and the run record does not list it twice (docs/08 section 3)."""
    run = verified(tmp_path)
    first = g4_as(run)
    kept(run, "GR-G4-roe").unlink()                             # as a run decided before #250 left it
    before = written(run)
    refused(run, before, g5(run, HEIDI, FRANK), "GR-G4-roe is not kept at")
    log = run.log.read_bytes()
    again = g4_as(run)                                          # the same step, at the time the log holds
    assert again == first and run.log.read_bytes() == log
    assert [g["gate_record_id"] for g in run.record["gate_records"]].count("GR-G4-roe") == 1
    assert kept(run, "GR-G4-roe").is_file()
    assert not isinstance(g5(run, HEIDI, FRANK), ValueError)


def test_an_overturned_spot_check_in_a_log_beside_this_one_escalates(tmp_path):
    """The step-by-step commands take any --audit-log path: the logs of an engagement's runs may share one folder."""
    run = verified(tmp_path)
    assert escalation(run) is None
    other = other_run(tmp_path / "elsewhere")
    shutil.move(str(other), run.log.parent / "audit-event.run-earlier.example.jsonl")
    assert escalation(run) == "run-earlier#2"


def test_runs_whose_logs_share_a_folder_keep_their_records_apart(tmp_path):
    from vibecheck.gates.writer import kept_gate_record_path
    one = AuditWriter(tmp_path / "audit-run-one.jsonl", run_id="run-one", engagement_id=ENGAGEMENT, data_class="C")
    two = AuditWriter(tmp_path / "audit-run-two.jsonl", run_id="run-two", engagement_id=ENGAGEMENT, data_class="C")
    assert kept_gate_record_path(one, "GR-G4-001") != kept_gate_record_path(two, "GR-G4-001")
