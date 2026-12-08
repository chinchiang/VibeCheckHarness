# SPDX-License-Identifier: Apache-2.0
"""#101: dispatch intents and outcome-unknown handling for Z3 jobs (docs/03 section 5.8, BL-31).

A crash is simulated with a BaseException raised from `send`, before or after its side effect, and a fresh journal
opened on the same file afterwards (a restarted process).
"""

import sqlite3
import threading
import time

import pytest

from vibecheck.executor.dispatch import (DispatchJournal, Executed, NeedsHuman, NotExecuted, NotReconcilable, Operation,
                                         OutcomeUnknown, Sent)
from vibecheck.executor.ledger import SqliteJobLedger, StaleLease

LONG = 3600


def test_an_operation_is_journalled_before_it_is_sent_and_its_result_is_reused(tmp_path):
    path = tmp_path / "ledger.sqlite"
    lease = SqliteJobLedger(path, lease_seconds=LONG).claim("run-1", "job-1", "worker-a", None)
    journal = DispatchJournal(path)
    calls = []

    def send(_lease):
        # the intent and its budget reservation are durable before anything leaves the worker
        calls.append(getattr(DispatchJournal(path).status("op-1"), "state", None))
        return Sent(response_ref="cas://response-1", cost_usd=0.25)

    operation = Operation("op-1", idempotent=False, reserved_usd=1.0)
    assert journal.dispatch(lease, operation, send).response_ref == "cas://response-1"
    assert calls == ["outcome_unknown"]

    status = DispatchJournal(path).status("op-1")
    assert (status.state, status.response_ref, status.cost_usd, status.reserved_usd, status.cost_uncertain) == (
        "completed", "cas://response-1", 0.25, 1.0, False)

    # dispatching the same operation again returns the recorded result and does not send it a second time
    again = journal.dispatch(lease, operation, send)
    assert (again.response_ref, len(calls)) == ("cas://response-1", 1)


class Crash(BaseException):
    """The worker process dies; nothing after this point runs."""


def crash_while_sending(path, operation, *, after_side_effect, job="job-1"):
    lease = SqliteJobLedger(path, lease_seconds=LONG).claim("run-1", job, "worker-a", None)
    effects = []

    def send(_lease):
        if after_side_effect:
            effects.append("written")          # the external service has done the work ...
        raise Crash()                          # ... and the worker dies before the result is recorded

    try:
        DispatchJournal(path).dispatch(lease, operation, send)
    except Crash:
        pass
    return lease, effects


def attempt(journal, lease, operation, send):
    try:
        return journal.dispatch(lease, operation, send)
    except OutcomeUnknown as refused:
        return refused


@pytest.mark.parametrize("after_side_effect", [False, True])
def test_a_non_idempotent_operation_with_an_unknown_outcome_is_not_sent_again(tmp_path, after_side_effect):
    path = tmp_path / "ledger.sqlite"
    operation = Operation("op-write", idempotent=False, reserved_usd=2.0)
    lease, effects = crash_while_sending(path, operation, after_side_effect=after_side_effect)
    assert effects == (["written"] if after_side_effect else [])

    journal = DispatchJournal(path)                                     # the restarted worker
    status = journal.status("op-write")
    assert status is not None
    assert (status.state, status.response_ref, status.cost_usd, status.reserved_usd, status.cost_uncertain) == (
        "outcome_unknown", None, None, 2.0, True)
    resent = []
    outcome = attempt(journal, lease, operation, lambda _lease: resent.append("again") or Sent("cas://dup", 0.0))
    assert isinstance(outcome, OutcomeUnknown), outcome
    assert resent == []


def test_an_idempotent_operation_with_an_unknown_outcome_may_be_sent_again(tmp_path):
    path = tmp_path / "ledger.sqlite"
    operation = Operation("op-read", idempotent=True, reserved_usd=0.5)
    lease, _ = crash_while_sending(path, operation, after_side_effect=True)

    journal = DispatchJournal(path)
    outcome = attempt(journal, lease, operation, lambda _lease: Sent("cas://read-again", 0.1))
    assert isinstance(outcome, Sent), outcome
    status = journal.status("op-read")
    assert status is not None and (status.state, status.response_ref) == ("completed", "cas://read-again")


def test_reconciling_an_unknown_outcome_decides_what_happens_next(tmp_path):
    path = tmp_path / "ledger.sqlite"
    found = Operation("op-found", idempotent=False, reserved_usd=1.0)
    absent = Operation("op-absent", idempotent=False, reserved_usd=1.0)
    unclear = Operation("op-unclear", idempotent=False, reserved_usd=1.0)
    # one job each, so the three reconciliations do not hold one another back
    crash_while_sending(path, found, after_side_effect=True, job="job-found")
    lease, _ = crash_while_sending(path, absent, after_side_effect=False, job="job-absent")
    unclear_lease, _ = crash_while_sending(path, unclear, after_side_effect=True, job="job-unclear")
    journal = DispatchJournal(path)

    # looked up by operation ID: it did run, so its result is the recorded one and nothing is sent
    journal.resolve("op-found", Executed(Sent("cas://found-by-operation-id", 0.4)))
    status = journal.status("op-found")
    assert status is not None and (status.state, status.response_ref, status.cost_usd, status.cost_uncertain) == (
        "completed", "cas://found-by-operation-id", 0.4, False)

    # proven not to have run and authorised again: only then is it dispatched once more
    journal.resolve("op-absent", NotExecuted(reauthorized_by="gate-g5-2"))
    outcome = attempt(journal, lease, absent, lambda _lease: Sent("cas://absent-second-try", 0.3))
    assert isinstance(outcome, Sent), outcome
    status = journal.status("op-absent")
    assert status is not None and (status.state, status.response_ref) == ("completed", "cas://absent-second-try")

    # cannot be settled: a person takes it over, the cost stays uncertain and it is still not resent
    journal.resolve("op-unclear", NeedsHuman("provider has no status lookup"))
    status = journal.status("op-unclear")
    assert status is not None and (status.state, status.cost_uncertain) == ("needs_human", True)
    resent = []
    outcome = attempt(journal, unclear_lease, unclear, lambda _lease: resent.append("again") or Sent("cas://dup", 0.0))
    assert isinstance(outcome, OutcomeUnknown) and resent == [], outcome


def test_a_worker_whose_lease_was_taken_over_cannot_dispatch(tmp_path):
    path = tmp_path / "ledger.sqlite"
    old = SqliteJobLedger(path, lease_seconds=0).claim("run-1", "job-1", "worker-a", None)
    SqliteJobLedger(path, lease_seconds=LONG).claim("run-1", "job-1", "worker-b", None)
    sent = []
    try:
        outcome: object = DispatchJournal(path).dispatch(old, Operation("op-1", idempotent=True, reserved_usd=0.1),
                                                         lambda _lease: sent.append("sent") or Sent("cas://late", 0.0))
    except StaleLease as refused:
        outcome = refused
    assert isinstance(outcome, StaleLease), outcome
    assert sent == [] and DispatchJournal(path).status("op-1") is None


def test_an_unreconciled_write_on_a_job_holds_back_its_other_writes(tmp_path):
    # Before a conflicting operation starts, the effect of an earlier in-flight one must be settled (docs/03 section 5.8).
    # The rule is per job, whoever holds it now.
    path = tmp_path / "ledger.sqlite"
    first = Operation("op-first-write", idempotent=False, reserved_usd=1.0)
    lease, _ = crash_while_sending(path, first, after_side_effect=True)
    journal = DispatchJournal(path)

    second = Operation("op-second-write", idempotent=False, reserved_usd=1.0)
    blocked = attempt(journal, lease, second, lambda _lease: Sent("cas://second", 0.1))
    assert isinstance(blocked, OutcomeUnknown), blocked
    assert journal.status("op-second-write") is None

    read = attempt(journal, lease, Operation("op-read", idempotent=True, reserved_usd=0.1), lambda _lease: Sent("cas://read", 0.0))
    assert isinstance(read, Sent), read

    journal.resolve("op-first-write", Executed(Sent("cas://first-found", 0.2)))
    allowed = attempt(journal, lease, second, lambda _lease: Sent("cas://second", 0.1))
    assert isinstance(allowed, Sent), allowed


def test_the_same_operation_dispatched_twice_at_once_is_sent_once(tmp_path):
    # The decision to send and the intent are one transaction, so two concurrent calls cannot both see "not sent yet".
    path = tmp_path / "ledger.sqlite"
    lease = SqliteJobLedger(path, lease_seconds=LONG).claim("run-1", "job-1", "worker-a", None)
    DispatchJournal(path)
    operation = Operation("op-write", idempotent=False, reserved_usd=1.0)
    sends, outcomes, entered = [], [], []
    lock = threading.Lock()
    other_returned = threading.Event()

    def send(_lease):
        with lock:
            sends.append("sent")
        # stay in flight until the other call has returned, so it meets the intent and not a finished result
        other_returned.wait(timeout=5)
        return Sent("cas://written", 0.1)

    def worker():
        entered.append(True)
        outcomes.append(attempt(DispatchJournal(path), lease, operation, send))
        other_returned.set()

    holder = sqlite3.connect(path, isolation_level=None)
    holder.execute("BEGIN IMMEDIATE")                  # both workers queue behind this writer
    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    while len(entered) < 2:
        time.sleep(0.01)
    time.sleep(0.5)                                    # let both reach the point where they wait for the writer
    holder.execute("ROLLBACK")
    holder.close()
    for thread in threads:
        thread.join(timeout=60)

    assert sends == ["sent"], sends
    assert sorted(type(outcome).__name__ for outcome in outcomes) == ["OutcomeUnknown", "Sent"], outcomes


# --- R6: only an unknown outcome can be reconciled ---

def rows_of(path, operation_id):
    with sqlite3.connect(path) as db:
        return db.execute("SELECT event FROM dispatch_journal WHERE operation_id = ? ORDER BY seq", (operation_id,)).fetchall()


@pytest.mark.parametrize("resolution", [NotExecuted(reauthorized_by="gate-g5-9"), NeedsHuman("looked odd"),
                                        Executed(Sent("cas://another-result", 9.0))])
def test_a_completed_operation_cannot_be_reconciled_into_being_sent_again(tmp_path, resolution):
    # resolve(NotExecuted) on an operation that completed would make dispatch send it, and repeat its side effect
    path = tmp_path / "ledger.sqlite"
    lease = SqliteJobLedger(path, lease_seconds=LONG).claim("run-1", "job-1", "worker-a", None)
    journal = DispatchJournal(path)
    operation = Operation("op-done", idempotent=False, reserved_usd=1.0)
    sent = []
    journal.dispatch(lease, operation, lambda _lease: sent.append("sent") or Sent("cas://done", 0.5))

    with pytest.raises(NotReconcilable):
        journal.resolve("op-done", resolution)
    assert rows_of(path, "op-done") == [("intent",), ("outcome",)]
    again = journal.dispatch(lease, operation, lambda _lease: sent.append("again") or Sent("cas://dup", 0.5))
    status = journal.status("op-done")
    assert (again.response_ref, sent, status.state, status.response_ref, status.cost_usd) == (
        "cas://done", ["sent"], "completed", "cas://done", 0.5)


def test_an_operation_proven_not_executed_is_not_reconciled_twice(tmp_path):
    # after NotExecuted the operation is authorised to be dispatched again; calling it Executed now would record a
    # result for a send that never happened
    path = tmp_path / "ledger.sqlite"
    crash_while_sending(path, Operation("op-absent", idempotent=False, reserved_usd=1.0), after_side_effect=False)
    journal = DispatchJournal(path)
    journal.resolve("op-absent", NotExecuted(reauthorized_by="gate-g5-2"))
    with pytest.raises(NotReconcilable):
        journal.resolve("op-absent", Executed(Sent("cas://made-up", 0.1)))
    assert journal.status("op-absent").state == "not_executed"
    assert rows_of(path, "op-absent") == [("intent",), ("not_executed",)]


def test_an_operation_a_person_took_over_can_still_be_settled(tmp_path):
    path = tmp_path / "ledger.sqlite"
    crash_while_sending(path, Operation("op-unclear", idempotent=False, reserved_usd=1.0), after_side_effect=True)
    journal = DispatchJournal(path)
    journal.resolve("op-unclear", NeedsHuman("provider has no status lookup"))
    try:
        refused = journal.resolve("op-unclear", Executed(Sent("cas://found-by-hand", 0.7)))
    except NotReconcilable as error:
        refused = error
    assert refused is None
    status = journal.status("op-unclear")
    assert (status.state, status.response_ref, status.cost_uncertain) == ("completed", "cas://found-by-hand", False)


def test_an_operation_that_was_never_dispatched_cannot_be_reconciled(tmp_path):
    with pytest.raises(KeyError):
        DispatchJournal(tmp_path / "ledger.sqlite").resolve("op-unknown", NeedsHuman("no such operation"))

