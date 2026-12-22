# SPDX-License-Identifier: Apache-2.0
"""A G5 is opened for its S2 job: its gate_opened names the job_id, as the validator looks for the opening of the same
gate and job before a G5 decision (E-GATE-OPENED, #255).

Before: open_gate and decide_gate wrote a G5 gate_opened with the gate alone, so the validator found no opening for
any G5 the runtime decided, and the one-open-round rule (#249 review, F3) held one G5 open for the whole run where it
is one for each job. Now a G5 is opened for its job (`vibecheck gate open --job-id`), a G5 opened for another job is
not decided or opened again for this one, and a G5 of one job opens beside the G5 of another.
"""

import pytest
from s2chain import plan
from test_gate_open_guards import refused
from test_gate_opening_time import openings
from test_gate_timing_check import MON, t
from test_roe_gate_approver_check import FRANK, HEIDI, decide, g4, verified, written

from vibecheck import __main__ as cli
from vibecheck.runs.manifest import write_run

JOB = "job-s2-001"          # the job_id test_roe_gate_approver_check.decide decides a G5 for


def open_g5(run, gate_record_id, at, job_id=JOB, gate="G5"):
    try:
        from vibecheck.gates import open_gate
        return open_gate(run.writer, run.record, gate=gate, gate_record_id=gate_record_id, at=at, job_id=job_id)
    except ValueError as refusal:
        return refusal
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"open_gate raised {error!r}")


def planned(run, *jobs):
    """The run with its G4 approving the example S2 testcase and `jobs` planned on it: a G5 is opened for an S2 job
    the run record holds (E-G5-JOB, #295)."""
    g4(run, at=t(MON, "21:20:00"))
    for job in jobs:
        plan(run, job)
    return run


def opened_jobs(run, gate_record_id):
    return [e["payload"].get("job_id") for e in run.writer.events() if e["event_type"] == "gate_opened"
            and e["idempotency_key"].endswith(f":gate_opened:{gate_record_id}")]


def not_found(run, gate_record_id):
    """What the validator says of the G5 opening it measures `gate_record_id` from: the whole report."""
    return [message for code, _, message in run.errors() if code == "E-GATE-OPENED" and message.startswith(gate_record_id)]


# ------------------------------------------------------------------ the validator finds the opening

def test_a_g5_opened_by_its_decision_names_its_job(tmp_path):
    run = verified(tmp_path)
    g4(run, at=t(MON, "21:20:00"))
    gate_record = decide(run, "G5", HEIDI, FRANK, at=t(MON, "22:10:00"))
    assert not isinstance(gate_record, ValueError), f"G5 refused: {gate_record}"
    assert opened_jobs(run, "GR-G5-roe") == [JOB]
    assert not_found(run, "GR-G5-roe") == []


def test_a_g5_opened_for_its_job_is_decided_from_that_opening(tmp_path):
    run = planned(verified(tmp_path), JOB)
    assert open_g5(run, "GR-G5-roe", t(MON, "21:30:00")) == t(MON, "21:30:00")
    assert open_g5(run, "GR-G5-roe", t(MON, "21:40:00")) == t(MON, "21:30:00")      # opened already: its time
    gate_record = decide(run, "G5", HEIDI, FRANK, at=t(MON, "22:10:00"))
    assert not isinstance(gate_record, ValueError), f"G5 refused: {gate_record}"
    assert gate_record["opened_at"] == t(MON, "21:30:00")
    assert opened_jobs(run, "GR-G5-roe") == [JOB]
    assert not_found(run, "GR-G5-roe") == []


# ------------------------------------------------------------------ a G5 has a job, the other gates none

def test_a_g5_is_opened_for_a_job_and_the_other_gates_for_none(tmp_path):
    run = verified(tmp_path)
    before = written(run)
    refused(open_g5(run, "GR-G5-nojob", t(MON, "21:30:00"), job_id=None), "G5 is opened for its S2 job")
    refused(open_g5(run, "GR-G4-job", t(MON, "21:30:00"), gate="G4"), "G4 got job_id='job-s2-001'")
    assert written(run) == before
    assert open_g5(run, "GR-G4-nojob", t(MON, "21:30:00"), job_id=None, gate="G4") == t(MON, "21:30:00")
    assert opened_jobs(run, "GR-G4-nojob") == [None]


def test_a_g5_opened_for_another_job_is_not_taken_on_for_this_one(tmp_path):
    run = planned(verified(tmp_path), "job-other", JOB)
    assert open_g5(run, "GR-G5-roe", t(MON, "21:30:00"), job_id="job-other") == t(MON, "21:30:00")
    before = written(run)
    refused(decide(run, "G5", HEIDI, FRANK, at=t(MON, "22:10:00")), "GR-G5-roe is opened for job 'job-other', not "
            "'job-s2-001'", "E-GATE-OPENED")
    refused(open_g5(run, "GR-G5-roe", t(MON, "22:20:00")), "GR-G5-roe is opened for job 'job-other'")
    assert written(run) == before


# ------------------------------------------------------------------ one open G5 for each job

def test_the_g5_of_two_jobs_open_beside_each_other(tmp_path):
    run = planned(verified(tmp_path), "job-a", "job-b")
    assert open_g5(run, "GR-G5-a", t(MON, "21:30:00"), job_id="job-a") == t(MON, "21:30:00")
    assert open_g5(run, "GR-G5-b", t(MON, "21:40:00"), job_id="job-b") == t(MON, "21:40:00")
    assert openings(run, "GR-G5-b") == [t(MON, "21:40:00")]


def test_a_second_g5_of_the_same_job_is_not_opened(tmp_path):
    run = planned(verified(tmp_path), "job-a")
    assert open_g5(run, "GR-G5-a", t(MON, "21:30:00"), job_id="job-a") == t(MON, "21:30:00")
    before = written(run)
    refused(open_g5(run, "GR-G5-b", t(MON, "21:40:00"), job_id="job-a"), "G5 is open already as GR-G5-a", "E-GATE-OPENED")
    assert written(run) == before


def test_the_other_gates_stay_one_open_round_whatever_the_job(tmp_path):
    run = verified(tmp_path)
    assert open_g5(run, "GR-G4-a", t(MON, "21:30:00"), job_id=None, gate="G4") == t(MON, "21:30:00")
    before = written(run)
    refused(open_g5(run, "GR-G4-b", t(MON, "21:40:00"), job_id=None, gate="G4"), "G4 is open already as GR-G4-a",
            "E-GATE-OPENED")
    assert written(run) == before


# ------------------------------------------------------------------ the step-by-step command

def test_gate_open_takes_the_job_of_a_g5(tmp_path, capsys):
    run = planned(verified(tmp_path), "job-cli")
    run_path = tmp_path / "run.json"
    write_run(run_path, run.record)
    common = ["gate", "open", "--gate", "G5", "--run", str(run_path), "--audit-log", str(run.log),
              "--gate-record-id", "GR-G5-cli", "--at", t(MON, "21:30:00")]
    before = run.log.read_bytes()
    assert cli.main(common) == 3
    assert "G5 is opened for its S2 job" in capsys.readouterr().err
    assert run.log.read_bytes() == before
    assert cli.main([*common, "--job-id", "job-cli"]) == 0
    assert capsys.readouterr().out.strip() == t(MON, "21:30:00")
    assert opened_jobs(run, "GR-G5-cli") == ["job-cli"]
