# SPDX-License-Identifier: Apache-2.0
"""Dispatch intents and outcome-unknown handling for Z3 jobs (docs/03 section 5.8, BL-31; issue #101).

Before an operation leaves the worker, its intent, operation ID and budget reservation are made durable; afterwards
the response and cost are recorded. An intent without a recorded outcome is "outcome unknown". The journal is an
append-only table in the job ledger's SQLite file.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from .ledger import JobLease, StaleLease

_SCHEMA = """
CREATE TABLE IF NOT EXISTS dispatch_journal (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    operation_id TEXT NOT NULL,
    event TEXT NOT NULL,
    run_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    holder TEXT NOT NULL,
    fencing_token INTEGER NOT NULL,
    idempotent INTEGER NOT NULL,
    reserved_usd REAL NOT NULL,
    response_ref TEXT,
    cost_usd REAL,
    note TEXT,                      -- who authorised a resend, or why a person took it over
    recorded_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS dispatch_journal_operation ON dispatch_journal (operation_id, seq);
CREATE TRIGGER IF NOT EXISTS dispatch_journal_no_update BEFORE UPDATE ON dispatch_journal
    BEGIN SELECT RAISE(ABORT, 'dispatch_journal is append-only'); END;
CREATE TRIGGER IF NOT EXISTS dispatch_journal_no_delete BEFORE DELETE ON dispatch_journal
    BEGIN SELECT RAISE(ABORT, 'dispatch_journal is append-only'); END;
"""


class OutcomeUnknown(Exception):
    """An earlier dispatch may have taken effect and its result was never recorded; it is not sent again automatically."""


class OperationMismatch(ValueError):
    """The operation ID is already recorded for another job, or with other terms; its record is not this operation's."""


class NotReconcilable(ValueError):
    """The operation has no unknown outcome to reconcile: it completed, or was already proven not executed."""


@dataclass(frozen=True)
class Operation:
    operation_id: str
    idempotent: bool
    reserved_usd: float


@dataclass(frozen=True)
class Sent:
    response_ref: str
    cost_usd: float


@dataclass(frozen=True)
class Executed:
    """Reconciled: the operation did take effect (found by operation ID or a read-only check); this is its result."""

    sent: Sent


@dataclass(frozen=True)
class NotExecuted:
    """Reconciled: proven not to have taken effect, and authorised again; only now may it be dispatched once more."""

    reauthorized_by: str


@dataclass(frozen=True)
class NeedsHuman:
    """Could not be reconciled; a person takes it over and the cost stays uncertain."""

    reason: str


Resolution = Executed | NotExecuted | NeedsHuman


@dataclass(frozen=True)
class OperationStatus:
    state: str                     # "completed", "outcome_unknown", "not_executed" or "needs_human"
    reserved_usd: float
    response_ref: str | None
    cost_usd: float | None
    cost_uncertain: bool


class DispatchJournal:
    def __init__(self, path: Path) -> None:
        self._path = path
        with closing(self._connect()) as db:
            db.executescript(_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._path, isolation_level=None, timeout=30)

    def dispatch(self, lease: JobLease, operation: Operation, send: Callable[[JobLease], Sent]) -> Sent:
        """`send` is handed the lease the intent was recorded under: the side effect carries its fencing token, so the
        component that lets the request out can refuse a superseded one (docs/08 section 2.3, SqliteJobLedger.check)."""
        # Deciding whether to send and recording the intent are one immediate transaction, so two concurrent calls for
        # the same operation cannot both find it unsent.
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            current = _status(db, operation.operation_id)
            recorded = _terms(db, operation.operation_id)
            if recorded is not None and recorded != (lease.run_id, lease.job_id, int(operation.idempotent)):
                # an ID reused by another run or job would be answered with that job's result, or blocked by its unknowns
                db.execute("ROLLBACK")
                raise OperationMismatch(f"{operation.operation_id}: already recorded for {recorded[0]}/{recorded[1]}"
                                        f" (idempotent={bool(recorded[2])}); it is not this operation")
            if current is not None and current.state == "completed":
                db.execute("ROLLBACK")
                assert current.response_ref is not None and current.cost_usd is not None
                return Sent(current.response_ref, current.cost_usd)
            if current is not None and current.state != "not_executed" and not operation.idempotent:
                db.execute("ROLLBACK")
                raise OutcomeUnknown(f"{operation.operation_id}: outcome unknown; reconcile it before dispatching again")
            if not _holds(db, lease):
                # a new side effect needs the ledger's live lease; a result that already happened is still recorded
                db.execute("ROLLBACK")
                raise StaleLease(f"{lease.run_id}/{lease.job_id}: token {lease.fencing_token} of {lease.holder} is not the live lease")
            if not operation.idempotent:
                pending = _unsettled_writes(db, lease, operation.operation_id)
                if pending:
                    db.execute("ROLLBACK")
                    raise OutcomeUnknown(f"{lease.run_id}/{lease.job_id}: reconcile {pending} before another write")
            _insert(db, lease, operation, "intent", None, None)
            db.execute("COMMIT")
        sent = send(lease)
        with closing(self._connect()) as db:
            _insert(db, lease, operation, "outcome", sent.response_ref, sent.cost_usd)
        return sent

    def status(self, operation_id: str) -> OperationStatus | None:
        with closing(self._connect()) as db:
            return _status(db, operation_id)

    def resolve(self, operation_id: str, resolution: Resolution) -> None:
        """Record how an outcome-unknown operation was reconciled.

        Only an operation whose outcome is unknown, or that a person took over, can be reconciled. One that completed
        or was already proven not executed is refused (NotReconcilable): resolving a completed operation as
        NotExecuted would have it dispatched, and its side effect made, a second time."""
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            intent = db.execute(
                "SELECT run_id, job_id, holder, fencing_token, idempotent, reserved_usd FROM dispatch_journal"
                " WHERE operation_id = ? AND event = 'intent' ORDER BY seq DESC LIMIT 1",
                (operation_id,),
            ).fetchone()
            if intent is None:
                db.execute("ROLLBACK")
                raise KeyError(operation_id)
            current = _status(db, operation_id)
            if current is None or current.state not in ("outcome_unknown", "needs_human"):
                db.execute("ROLLBACK")
                raise NotReconcilable(f"{operation_id}: it is {getattr(current, 'state', None)}; there is no unknown outcome to reconcile")
            response_ref: str | None = None
            cost: float | None = None
            note: str | None = None
            if isinstance(resolution, Executed):
                event, response_ref, cost = "executed", resolution.sent.response_ref, resolution.sent.cost_usd
            elif isinstance(resolution, NotExecuted):
                event, note = "not_executed", resolution.reauthorized_by
            else:
                event, note = "needs_human", resolution.reason
            db.execute(
                "INSERT INTO dispatch_journal (operation_id, event, run_id, job_id, holder, fencing_token, idempotent, reserved_usd,"
                " response_ref, cost_usd, note) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (operation_id, event, *intent, response_ref, cost, note),
            )
            db.execute("COMMIT")


def _status(db: sqlite3.Connection, operation_id: str) -> OperationStatus | None:
    rows = db.execute(
        "SELECT event, reserved_usd, response_ref, cost_usd FROM dispatch_journal WHERE operation_id = ? ORDER BY seq",
        (operation_id,),
    ).fetchall()
    if not rows:
        return None
    reserved = rows[0][1]
    event, _, response_ref, cost = rows[-1]
    if event in ("outcome", "executed"):
        return OperationStatus("completed", reserved, response_ref, cost, False)
    if event == "not_executed":
        return OperationStatus("not_executed", reserved, None, None, False)
    if event == "needs_human":
        return OperationStatus("needs_human", reserved, None, None, True)
    return OperationStatus("outcome_unknown", reserved, None, None, True)


def _terms(db: sqlite3.Connection, operation_id: str) -> tuple[str, str, int] | None:
    """The job and the kind the operation ID was first recorded with."""
    row = db.execute("SELECT run_id, job_id, idempotent FROM dispatch_journal WHERE operation_id = ? ORDER BY seq LIMIT 1",
                     (operation_id,)).fetchone()
    return None if row is None else (row[0], row[1], row[2])


def _insert(db: sqlite3.Connection, lease: JobLease, operation: Operation, event: str, response_ref: str | None,
            cost: float | None) -> None:
    db.execute(
        "INSERT INTO dispatch_journal (operation_id, event, run_id, job_id, holder, fencing_token, idempotent, reserved_usd,"
        " response_ref, cost_usd) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (operation.operation_id, event, lease.run_id, lease.job_id, lease.holder, lease.fencing_token,
         int(operation.idempotent), operation.reserved_usd, response_ref, cost),
    )


def _unsettled_writes(db: sqlite3.Connection, lease: JobLease, operation_id: str) -> list[str]:
    """Other non-idempotent operations of the job whose outcome is still unknown or left to a person."""
    rows = db.execute(
        "SELECT operation_id, event FROM dispatch_journal AS d WHERE run_id = ? AND job_id = ? AND idempotent = 0"
        " AND operation_id != ? AND seq = (SELECT MAX(seq) FROM dispatch_journal WHERE operation_id = d.operation_id)",
        (lease.run_id, lease.job_id, operation_id),
    ).fetchall()
    return sorted(op for op, event in rows if event in ("intent", "needs_human"))


def _holds(db: sqlite3.Connection, lease: JobLease) -> bool:
    """`lease` is the job ledger's latest, unfinished and unexpired lease on its job (by the database clock)."""
    row = db.execute(
        "SELECT holder, fencing_token, finished_at IS NULL, lease_expires_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')"
        " FROM job_ledger WHERE run_id = ? AND job_id = ? ORDER BY seq DESC LIMIT 1",
        (lease.run_id, lease.job_id),
    ).fetchone()
    return row is not None and (row[0], row[1]) == (lease.holder, lease.fencing_token) and bool(row[2]) and bool(row[3])
