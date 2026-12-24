# SPDX-License-Identifier: Apache-2.0
"""Dispatch intents and outcome-unknown handling for Z3 jobs (docs/03 section 5.8, BL-31; issue #101).

Before an operation leaves the worker, its intent, operation ID and budget reservation are made durable; afterwards
the response and cost are recorded. An intent without a recorded outcome is "outcome unknown". The journal is an
append-only table in the job ledger's SQLite file. SendPermit is the check the component that lets a request out makes
before each one (#311).
"""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Callable, Collection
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
        with closing(self._connect()) as db:
            done = _begin(db, lease, operation)
        if done is not None:
            return done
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


def _begin(db: sqlite3.Connection, lease: JobLease, operation: Operation, in_flight: Collection[str] = (),
           last_check: Callable[[], None] = lambda: None) -> Sent | None:
    """Make the intent durable. None: it may be sent now; otherwise it was sent before and this is its result.
    `in_flight`: writes the caller sent and still waits for; every other one without an outcome blocks a new write.
    What `last_check` raises leaves no intent behind: closing the connection rolls the transaction back."""
    # Deciding whether to send and recording the intent are one immediate transaction, so two concurrent calls for
    # the same operation cannot both find it unsent.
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
        pending = _unsettled_writes(db, lease, {operation.operation_id, *in_flight})
        if pending:
            db.execute("ROLLBACK")
            raise OutcomeUnknown(f"{lease.run_id}/{lease.job_id}: reconcile {pending} before another write")
    last_check()
    _insert(db, lease, operation, "intent", None, None)
    db.execute("COMMIT")
    return None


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


def _unsettled_writes(db: sqlite3.Connection, lease: JobLease, except_for: Collection[str]) -> list[str]:
    """Other non-idempotent operations of the job whose outcome is still unknown or left to a person."""
    rows = db.execute(
        "SELECT operation_id, event FROM dispatch_journal AS d WHERE run_id = ? AND job_id = ? AND idempotent = 0"
        " AND seq = (SELECT MAX(seq) FROM dispatch_journal WHERE operation_id = d.operation_id)",
        (lease.run_id, lease.job_id),
    ).fetchall()
    return sorted(op for op, event in rows if event in ("intent", "needs_human") and op not in except_for)


def _holds(db: sqlite3.Connection, lease: JobLease) -> bool:
    """`lease` is the job ledger's latest, unfinished and unexpired lease on its job (by the database clock)."""
    row = db.execute(
        "SELECT holder, fencing_token, finished_at IS NULL, lease_expires_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')"
        " FROM job_ledger WHERE run_id = ? AND job_id = ? ORDER BY seq DESC LIMIT 1",
        (lease.run_id, lease.job_id),
    ).fetchone()
    return row is not None and (row[0], row[1]) == (lease.holder, lease.fencing_token) and bool(row[2]) and bool(row[3])


class SendRefused(StaleLease):
    """Nothing may be sent. `rule`: "stopped", "lease", "ledger" (it cannot be asked) or "outcome_unknown"."""

    def __init__(self, rule: str, message: str) -> None:
        super().__init__(message)
        self.rule = rule


LEDGER_SECONDS = 2.0                     # how long a request waits for the ledger before it is refused


@dataclass(frozen=True)
class SendPermit:
    """What lets a job send to its targets: its live lease, and no stop file. Asked before every request, by the process
    that lets it out (docs/03 section 5.8). Plain values: it is handed to another process.

    It says nothing about the job's own clean-up: a job of a stopped run still puts its target back."""

    ledger: str                          # the job ledger's SQLite file
    lease: JobLease
    stop_file: str                       # the kill_switch.json that `run abort` writes

    def check(self) -> None:
        """SendRefused unless a request that changes nothing may go out now."""
        try:
            with closing(self._connect()) as db:
                held = _holds(db, self.lease)
        except sqlite3.Error as exc:
            raise SendRefused("ledger", f"the job ledger cannot be asked: {exc}") from exc
        if not held:
            raise SendRefused("lease", f"{self._name}: token {self.lease.fencing_token} is not the live lease")
        self._not_stopped()

    def begin_write(self, operation_id: str, in_flight: Collection[str]) -> None:
        """SendRefused unless this write may go out now; its intent is durable then. `in_flight`: the writes the caller sent
        and still waits for. One that got no answer is not among them: its outcome is unknown, and no write follows it."""
        try:
            with closing(self._connect()) as db:
                done = _begin(db, self.lease, _write(operation_id), in_flight, self._not_stopped)
        except SendRefused:
            raise
        except StaleLease as exc:
            raise SendRefused("lease", str(exc)) from exc
        except OutcomeUnknown as exc:
            raise SendRefused("outcome_unknown", str(exc)) from exc
        except sqlite3.Error as exc:
            raise SendRefused("ledger", f"the job ledger cannot be asked: {exc}") from exc
        if done is not None:
            raise SendRefused("outcome_unknown", f"{operation_id} was sent before")

    def end_write(self, operation_id: str, answer: str) -> None:
        with closing(self._connect()) as db:
            _insert(db, self.lease, _write(operation_id), "outcome", answer, 0.0)

    @property
    def _name(self) -> str:
        return f"{self.lease.run_id}/{self.lease.job_id}"

    def _connect(self) -> sqlite3.Connection:
        # mode=rw: a wrong path is an error, not a new and empty ledger
        return sqlite3.connect(f"{Path(self.ledger).absolute().as_uri()}?mode=rw", uri=True, isolation_level=None, timeout=LEDGER_SECONDS)

    def _not_stopped(self) -> None:
        stop = Path(self.stop_file)
        try:
            stopped = stop.name in os.listdir(stop.parent)      # a directory that is gone is an error, not "no stop file"
        except OSError as exc:
            raise SendRefused("stopped", f"{self._name}: whether the run was stopped is not known: {exc}") from exc
        if stopped:
            raise SendRefused("stopped", f"{self._name}: the run was stopped ({stop.name} is set)")


def _write(operation_id: str) -> Operation:
    return Operation(operation_id, idempotent=False, reserved_usd=0.0)
