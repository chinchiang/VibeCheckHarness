# SPDX-License-Identifier: Apache-2.0
"""The Z3 job ledger on SQLite: atomic claim, lease and fencing token (docs/03 section 5.8, docs/08 section 2.3).

The table is append-only (docs/08 section 7.2): every claim, renewal and completion adds a row, and a job's state is
its latest row. Each operation reads that row and appends the next one inside one immediate transaction, which is the
conditional update docs/08 section 2.3 asks for. Lease deadlines use the database clock, never the worker's.
Not here yet: z3_executor signatures on each row and PostgreSQL (issue #98).
"""

from __future__ import annotations

import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS job_ledger (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    g5_gate_record_id TEXT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    result_ref TEXT,
    holder TEXT NOT NULL,
    fencing_token INTEGER NOT NULL,
    lease_expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS job_ledger_job ON job_ledger (run_id, job_id, seq);
CREATE TRIGGER IF NOT EXISTS job_ledger_no_update BEFORE UPDATE ON job_ledger
    BEGIN SELECT RAISE(ABORT, 'job_ledger is append-only'); END;
CREATE TRIGGER IF NOT EXISTS job_ledger_no_delete BEFORE DELETE ON job_ledger
    BEGIN SELECT RAISE(ABORT, 'job_ledger is append-only'); END;
"""
_NOW = "strftime('%Y-%m-%dT%H:%M:%fZ', 'now')"


class StaleLease(Exception):
    """The job is held under a live lease by someone else, or this lease is no longer the ledger's current one."""


class JobAlreadyExecuted(Exception):
    """Not a failure: the job finished before, and `result_ref` is the recorded result to use instead of running it again."""

    def __init__(self, run_id: str, job_id: str, result_ref: str | None) -> None:
        super().__init__(f"{run_id}/{job_id} already finished")
        self.result_ref = result_ref


@dataclass(frozen=True)
class JobLease:
    run_id: str
    job_id: str
    holder: str
    fencing_token: int
    lease_expires_at: str


@dataclass(frozen=True)
class JobLedgerEntry:
    run_id: str
    job_id: str
    g5_gate_record_id: str | None
    started_at: str
    finished_at: str | None
    result_ref: str | None
    holder: str
    fencing_token: int
    lease_expires_at: str


def _lease_of(entry: JobLedgerEntry) -> JobLease:
    return JobLease(entry.run_id, entry.job_id, entry.holder, entry.fencing_token, entry.lease_expires_at)


class SqliteJobLedger:
    def __init__(self, path: Path, *, lease_seconds: int) -> None:
        # bool is an int and 1.9 would be truncated to 1: neither is a lease length anyone meant
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int) or lease_seconds < 0:
            raise ValueError(f"lease_seconds must be a non-negative whole number of seconds, not {lease_seconds!r}")
        self._path = path
        self._lease = f"+{lease_seconds} seconds"
        with closing(self._connect()) as db:
            db.executescript(_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._path, isolation_level=None, timeout=30)

    def claim(self, run_id: str, job_id: str, holder: str, g5_gate_record_id: str | None) -> JobLease:
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            current = self._latest(db, run_id, job_id)
            if current is not None and current.finished_at is not None:
                db.execute("ROLLBACK")
                raise JobAlreadyExecuted(run_id, job_id, current.result_ref)
            if current is not None and self._live(db, current):
                db.execute("ROLLBACK")
                raise StaleLease(f"{run_id}/{job_id} is held by {current.holder}")
            token = 1 if current is None else current.fencing_token + 1
            db.execute(
                f"INSERT INTO job_ledger (run_id, job_id, g5_gate_record_id, started_at, holder, fencing_token, lease_expires_at)"
                f" VALUES (?, ?, ?, {_NOW}, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?))",
                (run_id, job_id, g5_gate_record_id, holder, token, self._lease),
            )
            entry = self._latest(db, run_id, job_id)
            db.execute("COMMIT")
        assert entry is not None
        return _lease_of(entry)

    def renew(self, lease: JobLease) -> JobLease:
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            current = self._current_for(db, lease)
            self._append(db, current, finished=False, result_ref=None)
            entry = self._latest(db, lease.run_id, lease.job_id)
            db.execute("COMMIT")
        assert entry is not None
        return _lease_of(entry)

    def complete(self, lease: JobLease, result_ref: str) -> JobLedgerEntry:
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            current = self._current_for(db, lease)
            self._append(db, current, finished=True, result_ref=result_ref)
            entry = self._latest(db, lease.run_id, lease.job_id)
            db.execute("COMMIT")
        assert entry is not None
        return entry

    def check(self, lease: JobLease) -> None:
        """The egress check of docs/08 section 2.3: raise StaleLease unless `lease` is the ledger's live lease on its job.
        A component that is about to let a new request out calls this with the token it was handed."""
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            self._current_for(db, lease)
            db.execute("ROLLBACK")

    def _current_for(self, db: sqlite3.Connection, lease: JobLease) -> JobLedgerEntry:
        """The latest row, if `lease` is still the ledger's live lease on the job; otherwise roll back and refuse."""
        current = self._latest(db, lease.run_id, lease.job_id)
        if (current is None or current.finished_at is not None or (current.holder, current.fencing_token) != (lease.holder, lease.fencing_token)
                or not self._live(db, current)):
            db.execute("ROLLBACK")
            raise StaleLease(f"{lease.run_id}/{lease.job_id}: token {lease.fencing_token} of {lease.holder} is not the live lease")
        return current

    def _append(self, db: sqlite3.Connection, current: JobLedgerEntry, *, finished: bool, result_ref: str | None) -> None:
        db.execute(
            f"INSERT INTO job_ledger (run_id, job_id, g5_gate_record_id, started_at, finished_at, result_ref, holder, fencing_token,"
            f" lease_expires_at) VALUES (?, ?, ?, ?, {_NOW if finished else 'NULL'}, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?))",
            (current.run_id, current.job_id, current.g5_gate_record_id, current.started_at, result_ref, current.holder,
             current.fencing_token, self._lease),
        )

    def lookup(self, run_id: str, job_id: str) -> JobLedgerEntry | None:
        with closing(self._connect()) as db:
            return self._latest(db, run_id, job_id)

    @staticmethod
    def _live(db: sqlite3.Connection, entry: JobLedgerEntry) -> bool:
        return bool(db.execute(f"SELECT ? > {_NOW}", (entry.lease_expires_at,)).fetchone()[0])

    @staticmethod
    def _latest(db: sqlite3.Connection, run_id: str, job_id: str) -> JobLedgerEntry | None:
        row = db.execute(
            "SELECT run_id, job_id, g5_gate_record_id, started_at, finished_at, result_ref, holder, fencing_token,"
            " lease_expires_at FROM job_ledger WHERE run_id = ? AND job_id = ? ORDER BY seq DESC LIMIT 1",
            (run_id, job_id),
        ).fetchone()
        return None if row is None else JobLedgerEntry(*row)
