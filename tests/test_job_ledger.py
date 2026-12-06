# SPDX-License-Identifier: Apache-2.0
"""#98: the Z3 job ledger on SQLite -- atomic claim, lease and fencing (docs/03 section 5.8, docs/08 section 2.3)."""

import threading

import pytest

from vibecheck.executor.ledger import JobAlreadyExecuted, JobLease, SqliteJobLedger, StaleLease

LONG = 3600     # a lease that cannot expire during a test


def test_a_claimed_job_is_held_by_its_claimant(tmp_path):
    ledger = SqliteJobLedger(tmp_path / "ledger.sqlite", lease_seconds=LONG)
    lease = ledger.claim("run-1", "job-1", "worker-a", None)
    assert (lease.run_id, lease.job_id, lease.holder, lease.fencing_token) == ("run-1", "job-1", "worker-a", 1)

    entry = ledger.lookup("run-1", "job-1")
    assert entry is not None
    assert (entry.holder, entry.fencing_token, entry.finished_at, entry.result_ref) == ("worker-a", 1, None, None)
    assert entry.lease_expires_at == lease.lease_expires_at
    assert ledger.lookup("run-1", "job-2") is None


def test_a_job_held_under_a_live_lease_cannot_be_claimed_again(tmp_path):
    ledger = SqliteJobLedger(tmp_path / "ledger.sqlite", lease_seconds=LONG)
    ledger.claim("run-1", "job-1", "worker-a", None)
    with pytest.raises(StaleLease):
        ledger.claim("run-1", "job-1", "worker-b", None)
    entry = ledger.lookup("run-1", "job-1")
    assert entry is not None and (entry.holder, entry.fencing_token) == ("worker-a", 1)


def test_two_workers_claiming_at_once_get_one_lease(tmp_path):
    path = tmp_path / "ledger.sqlite"
    SqliteJobLedger(path, lease_seconds=LONG)
    start = threading.Barrier(2)
    outcomes: dict[str, object] = {}

    def worker(name):
        ledger = SqliteJobLedger(path, lease_seconds=LONG)     # each worker has its own connection
        start.wait()
        try:
            outcomes[name] = ledger.claim("run-1", "job-1", name, None)
        except StaleLease as refused:
            outcomes[name] = refused

    threads = [threading.Thread(target=worker, args=(name,)) for name in ("worker-a", "worker-b")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    leases = [value for value in outcomes.values() if isinstance(value, JobLease)]
    refused = [value for value in outcomes.values() if isinstance(value, StaleLease)]
    assert (len(leases), len(refused)) == (1, 1), outcomes
    entry = SqliteJobLedger(path, lease_seconds=LONG).lookup("run-1", "job-1")
    assert entry is not None and (entry.holder, entry.fencing_token) == (leases[0].holder, 1)


def test_after_a_lease_expires_the_new_holder_fences_out_the_old_one(tmp_path):
    path = tmp_path / "ledger.sqlite"
    expiring = SqliteJobLedger(path, lease_seconds=0)          # worker-a's lease has lapsed as soon as it is taken
    lasting = SqliteJobLedger(path, lease_seconds=LONG)
    old = expiring.claim("run-1", "job-1", "worker-a", None)
    try:
        new: object = lasting.claim("run-1", "job-1", "worker-b", None)
    except StaleLease as refused:
        new = refused
    assert isinstance(new, JobLease), f"the lapsed lease still blocks a new claim: {new}"
    assert (old.fencing_token, new.fencing_token) == (1, 2)

    # the old worker comes back: it can neither extend its lease nor write its result over the new holder's state
    with pytest.raises(StaleLease):
        lasting.renew(old)
    with pytest.raises(StaleLease):
        lasting.complete(old, "cas://late-result-of-worker-a")
    entry = lasting.lookup("run-1", "job-1")
    assert entry is not None
    assert (entry.holder, entry.fencing_token, entry.finished_at, entry.result_ref) == ("worker-b", 2, None, None)

    renewed = lasting.renew(new)
    assert (renewed.holder, renewed.fencing_token) == ("worker-b", 2)
    assert renewed.lease_expires_at >= new.lease_expires_at


@pytest.mark.parametrize("lease_seconds", [LONG, 0])
def test_a_finished_job_is_not_run_again(tmp_path, lease_seconds):
    # whether or not the finishing lease has lapsed since, a later claim gets the recorded result instead of a new lease
    path = tmp_path / "ledger.sqlite"
    SqliteJobLedger(path, lease_seconds=LONG).complete(
        SqliteJobLedger(path, lease_seconds=LONG).claim("run-1", "job-1", "worker-a", "gate-g5-1"), "cas://result-of-worker-a")
    try:
        outcome: object = SqliteJobLedger(path, lease_seconds=lease_seconds).claim("run-1", "job-1", "worker-b", "gate-g5-1")
    except (JobAlreadyExecuted, StaleLease) as refused:
        outcome = refused
    assert isinstance(outcome, JobAlreadyExecuted), outcome
    assert outcome.result_ref == "cas://result-of-worker-a"
    entry = SqliteJobLedger(path, lease_seconds=LONG).lookup("run-1", "job-1")
    assert entry is not None
    assert (entry.holder, entry.fencing_token, entry.result_ref, entry.g5_gate_record_id) == (
        "worker-a", 1, "cas://result-of-worker-a", "gate-g5-1")
    assert entry.finished_at is not None
