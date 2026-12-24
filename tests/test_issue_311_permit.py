# SPDX-License-Identifier: Apache-2.0
"""#311: the permit a job sends under, without the proxy (test_issue_311_egress.py has it), and what `run execute-job`
does with a job whose run is stopped meanwhile (docs/03 section 5.8)."""
import contextlib
import json
import sqlite3

import pytest
from test_issue_303_execute_job import (JOB, Target, done, execute, ledger_of, out_of, s2_ready,
                                        types_since)

from vibecheck.executor import DispatchJournal, SendPermit, SendRefused, SqliteJobLedger


@pytest.fixture
def permit(tmp_path):
    ledger = SqliteJobLedger(tmp_path / "ledger #1 %41.sqlite", lease_seconds=600)    # a path that is not a plain URI
    DispatchJournal(ledger._path)
    (tmp_path / "run").mkdir()
    return SendPermit(str(ledger._path), ledger.claim("run-1", "job-1", "w", None), str(tmp_path / "run" / "kill_switch.json"))


def rule(call):
    try:
        call()
    except SendRefused as refused:
        return refused.rule
    return None


def intents(permit):
    with contextlib.closing(sqlite3.connect(permit.ledger)) as db:
        return db.execute("SELECT count(*) FROM dispatch_journal").fetchone()[0]


def test_a_refused_write_leaves_no_intent(permit, tmp_path):
    (tmp_path / "run" / "kill_switch.json").write_text("{}")
    assert rule(permit.check) == "stopped"
    assert rule(lambda: permit.begin_write("op-1", ())) == "stopped" and intents(permit) == 0


def test_the_same_write_is_not_begun_twice(permit):
    assert rule(lambda: permit.begin_write("op-1", ())) is None
    assert rule(lambda: permit.begin_write("op-1", ("op-1",))) == "outcome_unknown"
    permit.end_write("op-1", "http:200")
    assert rule(lambda: permit.begin_write("op-1", ())) == "outcome_unknown"
    assert rule(lambda: permit.begin_write("op-2", ())) is None


def test_only_the_writes_in_flight_may_have_no_outcome(permit):
    assert rule(lambda: permit.begin_write("op-1", ())) is None
    assert rule(lambda: permit.begin_write("op-2", ())) == "outcome_unknown"
    assert rule(lambda: permit.begin_write("op-2", ("op-1",))) is None
    assert rule(lambda: permit.begin_write("op-3", ("op-2",))) == "outcome_unknown"


def test_a_job_is_run_under_its_live_lease(tmp_path):
    run, seen = s2_ready(tmp_path), []
    target = Target(in_run=lambda: seen.append((rule(target.permit.check), target.permit.lease.job_id)))
    done(execute(run, target))
    assert seen == [(None, JOB)] and target.permit.stop_file == str(run.log.parent / "kill_switch.json")
    assert rule(target.permit.check) == "lease"                              # the job is over: nothing goes out under it


def test_a_run_that_is_stopped_during_the_job(tmp_path):
    """The requests that were refused may look like the answer a testcase wants: such a PASS is not kept. The target is
    put back and the job closed all the same."""
    run, seen = s2_ready(tmp_path), []

    def stop():
        (run.log.parent / "kill_switch.json").write_text(json.dumps({"reason": "x", "signer": "y"}))
        seen.append(rule(target.permit.check))
    target, before = Target(in_run=stop), len(run.writer.events())
    job = done(execute(run, target))
    assert seen == ["stopped"] and target.row == "seed" and "restore" in target.calls
    assert "snapshot_restored" in types_since(run, before) and not out_of(run, JOB).exists(), job
    assert ledger_of(run).lookup(run.record["run_id"], JOB).finished_at is not None
