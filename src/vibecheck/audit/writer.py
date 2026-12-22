# SPDX-License-Identifier: Apache-2.0
"""AuditWriter: append events to a run's audit log and anchor them (issue #109; docs/08 section 2.3).

Each line is the compact JSON of one event. seq counts from 1; prev_hash is sha256(run_id) on the first line and the
sha256 of the previous raw line after that (the validator's E-AUDIT-CHAIN). An audit_anchor carries the Z3 executor's
countersignature over {domain, run_id, seq, prev_hash, event_sha256} (keys.crypto.anchor_payload). The countersigner
(audit.countersign; docs/08 section 11.19) numbers the anchor and signs it: the writer sends it the draft event and the
lines since the run's last anchor, and writes the anchor only after it answers. The number is Z3 state, counted across
all runs of the engagement and kept on disk (E-AUDIT-ANCHOR-GAP); until 2026-12-09 the caller passed it in.

Every write holds the log's lock file (docs/08 section 7.4), re-reads the chain from the file and is flushed to disk
before the lock is released, so two writers extend one chain instead of forking it. A log that does not end in a
newline, or whose numbering or chain is already broken, is not written to and not repaired: the writer raises
AuditUnavailable (docs/08 section 6.1; fail-closed) and the evidence stays as it was found.

Deduplication is on the writing side (docs/03 section 5.8, docs/08 section 6.3; BL-37): an event whose idempotency_key is
already in the log is not written again, and the caller gets the line that is there. A node that runs again with the
same inputs therefore leaves the log as it was. The same key with other content is refused (AuditConflict): returning
the old line would let the caller go on with content the log does not hold.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import sys
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..errors import IntegrityError
from ..keys import crypto, jsonstrict
from ..keys.registry import parse_dt
from ..models import validate_record
from ..runs.atomic import write_text_atomic
from .countersign import AnchorCountersigner, AnchorRejected, CountersignRequest, Z3Unavailable, complete, request_key
from .countersign import event_line as _line
from .countersign import sha256_text as _sha256

Z3_ACTOR = {"kind": "system", "id": crypto.ANCHOR_SIGNER}


class AuditUnavailable(Exception):
    """The audit log cannot be written (lock held, log damaged or I/O error); the node fails rather than go on unaudited."""


class AnchorInFlight(AuditUnavailable):
    """An anchor Z3 was sent (and may have signed) is not in the log, and is the next thing to write: the writer writes
    nothing else, and that anchor only as it was sent (#266). Holding the step again at its time writes it."""


class AuditConflict(Exception):
    """The idempotency_key is already in the log with other content; nothing is written."""


class AuditOutOfOrder(AuditConflict):
    """A line whose time is before the log's last line (E-AUDIT-TS): nothing is written and Z3 is not asked (#287).
    Who can write the state directory cannot hold a step at a time of their choosing before what the log holds."""


def _content(event: dict[str, Any]) -> dict[str, Any]:
    """What an event says, without what depends on its place in the log or on when it was written: seq, prev_hash, ts
    and the signatures over them (the event's own, and an anchor's Z3 number and countersignature)."""
    payload = event.get("payload")
    if event.get("event_type") == "audit_anchor" and isinstance(payload, dict):
        payload = {key: value for key, value in payload.items() if key not in ("z3_countersignature", "anchor_counter")}
    return {"payload": payload, **{key: event.get(key) for key in ("event_type", "actor", "node", "zone", "payload_refs")}}


if sys.platform == "win32":
    import msvcrt

    def _try_lock(handle: Any) -> None:
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)

    def _unlock(handle: Any) -> None:
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
else:
    import fcntl

    def _try_lock(handle: Any) -> None:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    def _unlock(handle: Any) -> None:
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


@contextmanager
def _locked(path: Path, timeout: float) -> Iterator[None]:
    """Hold the exclusive lock on `path`, waiting up to `timeout` seconds for another writer to release it."""
    try:
        handle = path.open("a+b")
    except OSError as error:
        raise AuditUnavailable(f"{path}: cannot open the lock file: {error}") from error
    try:
        deadline = time.monotonic() + timeout
        while True:
            try:
                _try_lock(handle)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise AuditUnavailable(f"{path}: another writer has held the lock for {timeout} s") from None
                time.sleep(0.02)
        try:
            yield
        finally:
            _unlock(handle)
    finally:
        handle.close()


@dataclass(frozen=True)
class PendingEvent:
    """An event that is written only together with the anchor after it (AuditWriter.anchor_after)."""

    event_type: str
    ts: str
    actor: dict[str, str]
    node: str
    zone: str
    idempotency_key: str
    payload: dict[str, Any]
    signer_key: Ed25519PrivateKey | None = None
    payload_refs: tuple[str, ...] = ()


class AuditWriter:
    def __init__(self, path: Path, *, run_id: str, engagement_id: str, data_class: str, lock_timeout: float = 10.0) -> None:
        self._path, self._run_id, self._engagement_id, self._data_class = path, run_id, engagement_id, data_class
        self._lock_path, self._lock_timeout = path.with_suffix(".lock"), lock_timeout
        self._last_ts: str | None = None      # the time of the log's last line, as _tail last read it (#287)

    @property
    def path(self) -> Path:
        """The log this writer appends to."""
        return self._path

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def engagement_id(self) -> str:
        return self._engagement_id

    def append(self, event_type: str, *, ts: str, actor: dict[str, str], node: str, zone: str, idempotency_key: str,
               payload: dict[str, Any], payload_refs: Sequence[str] = (),
               signer_key: Ed25519PrivateKey | None = None) -> dict[str, Any]:
        """Append one event; with `signer_key` the actor signs it (a human's initiator_claim, E-AUDIT-SIG)."""
        def build(seq: int, prev: str) -> dict[str, Any]:
            event = self._event(seq, prev, event_type, ts, actor, node, zone, idempotency_key, payload, payload_refs)
            if signer_key is not None:
                event["signature"] = crypto.sign_event(event, actor["id"], signer_key)
            return event

        return self._commit(build)[0]

    def anchor(self, *, ts: str, node: str, zone: str, reason: str, countersigner: AnchorCountersigner,
               anchor_id: str | None = None, timeout_s: float = 10.0) -> dict[str, Any]:
        """Write an audit_anchor numbered and countersigned by `countersigner`; returns the run record's audit_anchors
        entry {seq, line_sha256}.

        `anchor_id` names the anchor within its node (default: the reason) and makes it idempotent: an anchor that is
        already in the log under that name comes back as it is and the countersigner is not asked, so a node that runs
        again uses up no number. A node that anchors more than once for one reason gives each anchor its own name (a
        gate passes its gate_record_id). AnchorRejected and Z3Unavailable from the countersigner pass through, and
        nothing is written."""
        return self.anchor_after((), ts=ts, node=node, zone=zone, reason=reason, countersigner=countersigner,
                                 anchor_id=anchor_id, timeout_s=timeout_s)

    def anchor_after(self, events: Sequence[PendingEvent], *, ts: str, node: str, zone: str, reason: str,
                     countersigner: AnchorCountersigner, anchor_id: str | None = None,
                     timeout_s: float = 10.0, verified_tail: str | None = None) -> dict[str, Any]:
        """Write `events` and, right after them, an audit_anchor that covers them: all of the lines or none.

        The events are built in memory against the chain as it stands and sent to the countersigner as the last of the
        lines since the run's previous anchor; only when it has signed are they written, with the anchor, in one
        write. AnchorRejected and Z3Unavailable pass through and the log is as it was: an event that must not stand
        unanchored (the status change that ends a run; docs/08 section 11.19) is then not in the log at all. An event
        whose idempotency_key is in the log already (a write that was cut between two lines) is not written again; an
        anchor that is in the log comes back as it is and nothing is written.

        `verified_tail`: the hash the log ended with when it was verified (#277). The log read here, under the lock, must
        still end there: lines put in it after it was verified are not sent to Z3 (IntegrityError, nothing is written)."""
        key = f"{self._run_id}:{node}:audit_anchor:{anchor_id or reason}"
        with _locked(self._lock_path, self._lock_timeout):
            seq, prev, written, since = self._tail()
            tail = prev
            if verified_tail is not None and tail != verified_tail:
                raise IntegrityError(f"{self._path}: the log changed after it was verified (it ends at line {seq} now): "
                                     "nothing is sent to Z3 and nothing is written")
            new: list[dict[str, Any]] = []
            last_ts = self._last_ts
            for pending in () if key in written else events:
                built = self._event(seq + 1, prev, pending.event_type, pending.ts, pending.actor, pending.node,
                                    pending.zone, pending.idempotency_key, pending.payload, pending.payload_refs)
                if pending.idempotency_key in written:
                    self._earlier(written, built)
                    continue
                self._refuse_out_of_order(pending.ts, last_ts)
                last_ts = pending.ts
                if pending.signer_key is not None:
                    built["signature"] = crypto.sign_event(built, pending.actor["id"], pending.signer_key)
                validate_record("audit-event", built)
                new.append(built)
                seq, prev = seq + 1, _sha256(_line(built))
            draft = self._event(seq + 1, prev, "audit_anchor", ts, Z3_ACTOR, node, zone, key,
                                {"reason": reason, "anchor_counter": None, "z3_countersignature": None}, ())
            if key in written:
                event, line = self._earlier(written, draft)
            else:
                self._refuse_out_of_order(ts, last_ts)
                noted = self._in_flight(tail)
                if noted is not None and not (noted["key"] == key and noted["request"] == request_key(draft)) and \
                        countersigner.signed_time(self._engagement_id, self._run_id, noted["request"], timeout_s) is None:
                    self._forget_in_flight()    # a note of a request Z3 did not sign holds nothing back (#290)
                # #266: the request is noted before it is sent. Z3 may sign it and the lines not be written (the write
                # fails, the process ends): the note stays, and the step held again at its time is the same request
                self._refuse_in_flight(tail, key, draft)
                sent_before = self._in_flight(tail) is not None     # an earlier send of this request, which Z3 may have signed
                self._note_in_flight(tail, key, draft)
                try:
                    response = countersigner.countersign(
                        CountersignRequest(self._engagement_id, self._run_id, seq + 1, draft, [*since, *map(_line, new)]),
                        timeout_s)
                except (AnchorRejected, Z3Unavailable):
                    if not sent_before:     # Z3 refused this send, or did not answer it: the run is suspended in the log (#264)
                        self._forget_in_flight()
                    raise
                event = complete(draft, response)
                line = self._write_all([*new, event]) if new else self._write(event)
                self._forget_in_flight()
        return {"seq": event["seq"], "line_sha256": _sha256(line)}

    def in_flight(self, countersigner: AnchorCountersigner | None = None) -> dict[str, Any] | None:
        """The anchor request Z3 was sent and the log does not hold, while it is the next thing to write: {key, seq,
        prev, ts, request}. `ts` is the time to hold its step at again (#266). None: there is none.

        The note is not signed, and whoever can write the state directory can write one (#290). With `countersigner`,
        it is believed only when Z3 signed that request last for the run, and `ts` is the time Z3 signed it at; a note
        Z3 did not sign (made up, or the process ended before it was sent) is removed and None comes back. Z3Unavailable
        when Z3 cannot tell, and the note stays."""
        with _locked(self._lock_path, self._lock_timeout):
            noted = self._in_flight(self._tail()[1])
            if noted is None or countersigner is None:
                return noted
            signed_at = countersigner.signed_time(self._engagement_id, self._run_id, noted["request"],
                                                  self._lock_timeout)
            if signed_at is None:
                self._forget_in_flight()
                return None
            return {**noted, "ts": signed_at}

    def in_flight_time(self, countersigner: AnchorCountersigner | None = None) -> str | None:
        """The time a step whose anchor is in flight is held again at when no time is given (#266), or None. Only the
        time Z3 signed the request at is taken (#290): with no `countersigner` to ask, none is (the step takes the
        machine's clock, or its --at). A time later than the machine's clock is not taken (#270): the step takes an
        explicit time then, and the request with that time is still the one in flight."""
        if countersigner is None:
            return None
        noted = self.in_flight(countersigner)
        if noted is None:
            return None
        at = parse_dt(noted["ts"])
        if at is None or at > dt.datetime.now(dt.timezone.utc):
            raise AnchorInFlight(f"{self._in_flight_path()}: the anchor request in flight has the time {noted['ts']!r}, "
                                 "which is not an RFC 3339 time with an offset no later than the machine's clock: hold "
                                 "its step again with that --at")
        return str(noted["ts"])

    def _in_flight_path(self) -> Path:
        return self._path.with_suffix(".anchoring")

    def _in_flight(self, tail: str) -> dict[str, Any] | None:
        """The note of the request sent at `tail`, the hash the log ends with; one the log has gone past is no more."""
        path = self._in_flight_path()
        try:
            noted = jsonstrict.loads(path.read_text(encoding="utf-8")) if path.exists() else None
        except (OSError, UnicodeDecodeError, ValueError) as error:
            raise AuditUnavailable(f"{path}: cannot read the anchor request in flight: {error}") from error
        if not (isinstance(noted, dict) and noted.get("prev") == tail):
            return None
        if not all(isinstance(noted.get(field), str) for field in ("key", "ts", "request")):
            raise AuditUnavailable(f"{path}: not a note of an anchor request")
        return noted

    def _refuse_in_flight(self, tail: str, key: str | None, draft: dict[str, Any] | None) -> None:
        """Nothing but the request in flight is written while there is one (AnchorInFlight): another line or another
        anchor at its place would break the chain Z3 holds (counter_regression, chain_mismatch)."""
        noted = self._in_flight(tail)
        if noted is None or (draft is not None and noted["key"] == key and noted["request"] == request_key(draft)):
            return
        raise AnchorInFlight(
            f"{self._path}: the anchor {noted['key']!r} (seq {noted.get('seq')}) was sent to Z3 at {noted['ts']} and is "
            f"not in the log: nothing else is written before it. Hold that step again at {noted['ts']} (run resume, or "
            "the same command with that --at)")

    def _note_in_flight(self, tail: str, key: str, draft: dict[str, Any]) -> None:
        note = {"key": key, "seq": draft["seq"], "prev": tail, "ts": draft["ts"], "request": request_key(draft)}
        try:
            write_text_atomic(self._in_flight_path(), json.dumps(note, ensure_ascii=False, sort_keys=True) + "\n")
        except OSError as error:
            raise AuditUnavailable(f"{self._in_flight_path()}: cannot note the anchor request: {error}") from error

    def _forget_in_flight(self) -> None:
        try:
            self._in_flight_path().unlink(missing_ok=True)
        except OSError:
            pass                # a note the log has gone past is no more (_in_flight)

    def events(self) -> list[dict[str, Any]]:
        """The events in the log, in order, after checking its numbering and chain as every write does (read-only)."""
        with _locked(self._lock_path, self._lock_timeout):
            return [event for event, _ in self._tail()[2].values()]

    def tail_hash(self) -> str:
        """The prev_hash the next appended event will chain to (sha256(run_id) on an empty log)."""
        with _locked(self._lock_path, self._lock_timeout):
            return self._tail()[1]

    def _event(self, seq: int, prev: str, event_type: str, ts: str, actor: dict[str, str], node: str, zone: str,
               idempotency_key: str, payload: dict[str, Any], payload_refs: Sequence[str]) -> dict[str, Any]:
        return {"seq": seq, "ts": ts, "run_id": self._run_id, "engagement_id": self._engagement_id,
                "event_type": event_type, "actor": actor, "node": node, "zone": zone, "data_class": self._data_class,
                "idempotency_key": idempotency_key, "payload": payload, "payload_refs": list(payload_refs),
                "prev_hash": prev, "signature": None}

    def _commit(self, build: Callable[[int, str], dict[str, Any]]) -> tuple[dict[str, Any], str]:
        """Under the lock: read where the chain stands, build (and sign) the next event against it, write it durably.
        An event whose idempotency_key is already in the log is not written: the earlier event and its line come back."""
        with _locked(self._lock_path, self._lock_timeout):
            seq, prev, written, _ = self._tail()
            event = build(seq + 1, prev)
            if event["idempotency_key"] in written:
                return self._earlier(written, event)
            self._refuse_out_of_order(event["ts"], self._last_ts)
            self._refuse_in_flight(prev, None, None)
            return event, self._write(event)

    def _earlier(self, written: dict[str, tuple[dict[str, Any], str]], event: dict[str, Any]) -> tuple[dict[str, Any], str]:
        key = event["idempotency_key"]
        earlier, earlier_line = written[key]
        if _content(earlier) != _content(event):
            raise AuditConflict(f"{self._path}: idempotency_key {key!r} is already in the log (seq {earlier['seq']}) "
                                "with other content")
        return earlier, earlier_line

    def _write(self, event: dict[str, Any]) -> str:
        return self._write_all([event])

    def _write_all(self, events: Sequence[dict[str, Any]]) -> str:
        """Write the events in one write; returns the last line."""
        for event in events:
            validate_record("audit-event", event)
        lines = [_line(event) for event in events]
        line = lines[-1]
        try:
            with self._path.open("ab") as log:
                log.write("".join(text + "\n" for text in lines).encode("utf-8"))
                log.flush()
                os.fsync(log.fileno())
        except OSError as error:
            raise AuditUnavailable(f"{self._path}: write failed: {error}") from error
        return line

    def _tail(self) -> tuple[int, str, dict[str, tuple[dict[str, Any], str]], list[str]]:
        """The last seq, the hash the next event chains to, every idempotency_key's event and line and the lines since
        the last audit_anchor, after checking the log as it is on disk."""
        prev = _sha256(self._run_id)
        try:
            text = self._path.read_bytes().decode("utf-8") if self._path.exists() else ""
        except (OSError, UnicodeDecodeError) as error:
            raise AuditUnavailable(f"{self._path}: cannot read the log: {error}") from error
        written: dict[str, tuple[dict[str, Any], str]] = {}
        since: list[str] = []
        self._last_ts = None
        if not text:
            return 0, prev, written, since
        if not text.endswith("\n"):
            raise AuditUnavailable(f"{self._path}: the last line is unfinished (a write was cut short); not appending to it")
        number = 0
        for number, raw in enumerate(text[:-1].split("\n"), 1):     # lines end at \n only (docs/08 section 7.4)
            line = raw.rstrip("\r")
            try:
                event = jsonstrict.loads(line)
            except ValueError:
                event = None
            if not isinstance(event, dict):
                raise AuditUnavailable(f"{self._path}: line {number} is not a JSON object")
            if event.get("run_id") != self._run_id:
                raise AuditUnavailable(f"{self._path}: line {number} belongs to run {event.get('run_id')!r}, not {self._run_id!r}")
            if event.get("seq") != number:
                raise AuditUnavailable(f"{self._path}: line {number} has seq {event.get('seq')!r}")
            if event.get("prev_hash") != prev:
                raise AuditUnavailable(f"{self._path}: line {number} does not chain to the line before it")
            prev = _sha256(line)
            if isinstance(event.get("idempotency_key"), str):
                written.setdefault(event["idempotency_key"], (event, line))
            since = [] if event.get("event_type") == "audit_anchor" else [*since, line]
            self._last_ts = event.get("ts") if isinstance(event.get("ts"), str) else self._last_ts
        return number, prev, written, since

    def _refuse_out_of_order(self, ts: str, after: str | None) -> None:
        """AuditOutOfOrder when `ts` is before `after`, the time of the line it would follow (E-AUDIT-TS, #287); the same
        second is in order. A time that cannot be read is the schema's to refuse."""
        new_at, last_at = parse_dt(ts), parse_dt(after) if after else None
        if new_at is not None and last_at is not None and new_at < last_at:
            raise AuditOutOfOrder(f"{self._path}: a line at {ts} would follow the log's last line at {after} "
                                  "(E-AUDIT-TS): nothing is written and nothing is sent to Z3")
