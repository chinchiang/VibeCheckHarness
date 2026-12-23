# SPDX-License-Identifier: Apache-2.0
"""The exclusive lease on what a whole-database restore puts back (docs/03 section 5.8, BL-28; #316).

A `snapshot_restore` undoes every write to the database since its snapshot, whoever made it. Whoever snapshots, restores
or writes to it as a job therefore holds the database first, across jobs and runs, until it is known to be as it was.

The key is the database itself as its driver names it (resource_of), never a ROE target id or an endpoint: two names of
one database are one lock. The leases stand in a table of the Z3 job ledger's SQLite file. It is append-only, the time is
the database's, and each row is written with its Z3 signature in one transaction.

A lease that ran out is not a lease that was released. Whoever held it may have left the database changed, so only the
same step of the same run gets it again (`again`), to finish its restore; every other caller waits for that, or for the
release a person signs (override, runs.release_scope).

What this cannot see: a runner that uses another ledger file (one host, one file), rows cut off the end of the table or a
deleted file, and a writer that connects after other_writers was asked.
"""

from __future__ import annotations

import re
import sqlite3
import threading
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..errors import IntegrityError, StaleLease
from ..keys import crypto
from ..keys.canonical import jcs

RESTORE_SCOPE_DOMAIN = "vibecheck/restore_scope/v1"
RELEASED = ("release", "override")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS restore_scope (
    seq INTEGER PRIMARY KEY,
    resource TEXT NOT NULL,
    run_id TEXT NOT NULL,
    step_id TEXT NOT NULL,
    event TEXT NOT NULL CHECK (event IN ('claim', 'renew', 'release', 'override')),
    holder TEXT NOT NULL,
    fencing_token INTEGER NOT NULL,
    lease_expires_at TEXT NOT NULL,
    at TEXT NOT NULL,
    detail TEXT NOT NULL,
    signer_fingerprint TEXT NOT NULL,
    signature TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS restore_scope_resource ON restore_scope (resource, seq);
CREATE TRIGGER IF NOT EXISTS restore_scope_no_update BEFORE UPDATE ON restore_scope
    BEGIN SELECT RAISE(ABORT, 'restore_scope is append-only'); END;
CREATE TRIGGER IF NOT EXISTS restore_scope_no_delete BEFORE DELETE ON restore_scope
    BEGIN SELECT RAISE(ABORT, 'restore_scope is append-only'); END;
"""
_COLUMNS = "seq, resource, run_id, step_id, event, holder, fencing_token, lease_expires_at, at, detail"
_NOW = "strftime('%Y-%m-%dT%H:%M:%fZ', 'now')"
_RESOURCE = re.compile(r"[\x21-\x7e]{1,200}")


class RestoreScopeHeld(StaleLease):
    """Another step holds the database, or held it and never said that it is as it was."""


class ScopedDriver(Protocol):
    """What a driver of a database says about it, for the lease on it."""

    def resource(self) -> str:
        """The database (or cluster) a snapshot of this driver takes: the same text for every name and address it has."""

    def other_writers(self) -> list[str]:
        """Who else can write to it now (sessions, background jobs), without a credential. An exception: it cannot be told."""


@dataclass(frozen=True)
class ScopeLease:
    resource: str
    run_id: str
    step_id: str
    holder: str
    fencing_token: int


@dataclass(frozen=True)
class ScopeRow:
    seq: int
    resource: str
    run_id: str
    step_id: str
    event: str
    holder: str
    fencing_token: int
    lease_expires_at: str
    at: str
    detail: str

    @property
    def lease(self) -> ScopeLease:
        return ScopeLease(self.resource, self.run_id, self.step_id, self.holder, self.fencing_token)


def resource_of(driver: ScopedDriver) -> str:
    """The database `driver` works on, or ValueError: one that is not known cannot be locked."""
    try:
        name = driver.resource()
    except Exception as error:
        raise ValueError(f"it cannot be told which database this is ({type(error).__name__}: {error}): it is not touched") from error
    if not isinstance(name, str) or not _RESOURCE.fullmatch(name):
        raise ValueError(f"{name!r} does not name a database (printable ASCII without spaces, at most 200): it is not touched")
    return name


def not_alone(driver: ScopedDriver, resource: str) -> str | None:
    """Why the whole of `resource` may not be snapshotted or restored now, or None. An answer that is unknown is a reason."""
    try:
        now, others = resource_of(driver), driver.other_writers()
    except Exception as error:  # noqa: BLE001 -- not known is refused, whatever was raised
        return f"it cannot be told who else writes to {resource} ({type(error).__name__}: {error})"
    if now != resource:
        return f"the driver is on {now} now, the lease is on {resource}"
    if not isinstance(others, (list, tuple)) or not all(isinstance(o, str) and o for o in others):
        return f"it cannot be told who else writes to {resource} (the driver said {others!r})"
    return f"others write to {resource}: {list(others)}" if others else None


@contextmanager
def renewed(renew: Callable[[], object], seconds: float) -> Iterator[None]:
    """Call `renew` every quarter of `seconds` while the target is worked on. One the ledger could not answer (locked, an
    I/O error) is tried again at the next turn; only a lease that is lost ends it."""
    stop = threading.Event()

    def turns() -> None:
        while not stop.wait(seconds / 4):
            try:
                renew()
            except StaleLease:                      # the check before the next write says so
                return
            except Exception:  # noqa: BLE001 -- three more turns before the lease runs out
                continue

    thread = threading.Thread(target=turns, daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()
        thread.join()


class SignedRestoreScopes:
    def __init__(self, path: Path, *, lease_seconds: int, z3_key: Ed25519PrivateKey) -> None:
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int) or lease_seconds < 0:
            raise ValueError(f"lease_seconds must be a non-negative whole number of seconds, not {lease_seconds!r}")
        self._path, self._lease, self._key = path, f"+{lease_seconds} seconds", z3_key
        public = crypto.raw_public(z3_key)
        self._public, self._fingerprint = crypto.b64(public), crypto.fingerprint(public)
        with closing(self._connect()) as db:
            db.executescript(_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._path, isolation_level=None, timeout=30)

    @contextmanager
    def _writing(self) -> Iterator[sqlite3.Connection]:
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
            except BaseException:
                db.execute("ROLLBACK")
                raise
            db.execute("COMMIT")

    # -- the operations

    def claim(self, resource: str, run_id: str, step_id: str, holder: str, *, again: bool = False) -> ScopeLease:
        """Hold `resource`. `again`: the step may take up its own lease that ran out."""
        with self._writing() as db:
            self._verify_all(db)
            last = self._latest(db, resource)
            if last is not None and last.event not in RELEASED:
                live = self._live(db, last)
                if live or not again or (last.run_id, last.step_id) != (run_id, step_id):
                    raise RestoreScopeHeld(
                        f"{resource} is held by {last.step_id} of run {last.run_id} until {last.lease_expires_at}" if live else
                        f"{resource} was held by {last.step_id} of run {last.run_id} until {last.lease_expires_at} and never "
                        "released: it may still be changed. Finish that step, or let its owner release it (run release-scope)")
            token = 1 if last is None else last.fencing_token + 1
            return self._append(db, "claim", ScopeLease(resource, run_id, step_id, holder, token)).lease

    def renew(self, lease: ScopeLease) -> None:
        with self._writing() as db:
            self._current(db, lease)
            self._append(db, "renew", lease)

    def check(self, lease: ScopeLease) -> None:
        """StaleLease unless `lease` is the live lease on its database."""
        with self._writing() as db:
            self._current(db, lease)

    def release(self, lease: ScopeLease) -> None:
        """The database is as it was: others may have it. Also after the lease ran out, as nobody else had it since."""
        with self._writing() as db:
            self._current(db, lease, live=False)
            self._append(db, "release", lease)

    def override(self, lease: ScopeLease, detail: str) -> ScopeRow:
        """Release a lease that ran out, on what a person signed (`detail`). The step that held it restores nothing any more."""
        with self._writing() as db:
            last = self._current(db, lease, live=False)
            if self._live(db, last):
                raise RestoreScopeHeld(f"{lease.resource} is held by {lease.step_id} of run {lease.run_id} until "
                                       f"{last.lease_expires_at}: a step that may be running is not released")
            return self._append(db, "override", lease, detail)

    def unreleased(self, resource: str) -> ScopeRow | None:
        """The last row of `resource` when it is not released (its lease may have run out), or None."""
        with self._writing() as db:
            last = self._latest(db, resource)
        return None if last is None or last.event in RELEASED else last

    def held_by(self, run_id: str, step_id: str) -> list[ScopeRow]:
        """The last row of each database this step holds, or held and never released."""
        with self._writing() as db:
            names = db.execute("SELECT DISTINCT resource FROM restore_scope WHERE run_id = ? AND step_id = ? ORDER BY resource",
                               (run_id, step_id)).fetchall()
            last = [self._latest(db, name) for (name,) in names]
        return [row for row in last if row is not None and row.event not in RELEASED and (row.run_id, row.step_id) == (run_id, step_id)]

    def overridden(self, resource: str, run_id: str, step_id: str, token: int) -> str | None:
        """What a person signed to release the lease `token` of this step, or one the step had after it; None: nobody did."""
        with closing(self._connect()) as db:
            row = db.execute(f"SELECT {_COLUMNS}, signer_fingerprint, signature FROM restore_scope WHERE resource = ? AND run_id = ?"
                             " AND step_id = ? AND event = 'override' AND fencing_token >= ? ORDER BY seq DESC LIMIT 1",
                             (resource, run_id, step_id, token)).fetchone()
        return None if row is None else self._verified(row).detail

    def verify_all(self) -> int:
        """The number of rows; IntegrityError when one is missing, changed or not signed with this Z3 key."""
        with self._writing() as db:
            return self._verify_all(db)

    # -- the rows

    def _payload(self, row: ScopeRow) -> bytes:
        return jcs({"domain": RESTORE_SCOPE_DOMAIN, **asdict(row)})

    def _verified(self, raw: tuple[Any, ...]) -> ScopeRow:
        row = ScopeRow(*raw[:10])
        if raw[10] != self._fingerprint or not crypto.verify_bytes(self._public, self._payload(row), str(raw[11])):
            raise IntegrityError(f"restore_scope row {row.seq} is not signed with this Z3 key: the lease on {row.resource} is not known")
        return row

    def _verify_all(self, db: sqlite3.Connection) -> int:
        rows = db.execute(f"SELECT {_COLUMNS}, signer_fingerprint, signature FROM restore_scope ORDER BY seq").fetchall()
        for number, raw in enumerate(rows, 1):
            if self._verified(raw).seq != number:
                raise IntegrityError(f"restore_scope row {number} is missing: the leases are not known")
        return len(rows)

    def _latest(self, db: sqlite3.Connection, resource: str) -> ScopeRow | None:
        raw = db.execute(f"SELECT {_COLUMNS}, signer_fingerprint, signature FROM restore_scope WHERE resource = ?"
                         " ORDER BY seq DESC LIMIT 1", (resource,)).fetchone()
        return None if raw is None else self._verified(raw)

    @staticmethod
    def _live(db: sqlite3.Connection, row: ScopeRow) -> bool:
        return bool(db.execute(f"SELECT ? > {_NOW}", (row.lease_expires_at,)).fetchone()[0])

    def _current(self, db: sqlite3.Connection, lease: ScopeLease, *, live: bool = True) -> ScopeRow:
        last = self._latest(db, lease.resource)
        if last is None or last.event in RELEASED or last.lease != lease or (live and not self._live(db, last)):
            raise StaleLease(f"{lease.resource}: token {lease.fencing_token} of {lease.step_id} (run {lease.run_id}) is not the "
                             "live lease")
        return last

    def _append(self, db: sqlite3.Connection, event: str, lease: ScopeLease, detail: str = "") -> ScopeRow:
        now, expires, seq = db.execute(f"SELECT {_NOW}, strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?),"
                                       " (SELECT coalesce(max(seq), 0) + 1 FROM restore_scope)", (self._lease,)).fetchone()
        row = ScopeRow(seq, lease.resource, lease.run_id, lease.step_id, event, lease.holder, lease.fencing_token,
                       now if event in RELEASED else expires, now, detail)
        db.execute(f"INSERT INTO restore_scope ({_COLUMNS}, signer_fingerprint, signature) VALUES ({', '.join('?' * 12)})",
                   (*asdict(row).values(), self._fingerprint, crypto.sign_bytes(self._key, self._payload(row))))
        return row
