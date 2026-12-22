# SPDX-License-Identifier: Apache-2.0
"""The anchor countersigner (docs/08 sections 2.3 and 11.19): the Z3 side of an audit_anchor.

The countersigner, not the caller, numbers an engagement's anchors and keeps that number on disk (2026-12-07 review
R12: AuditWriter.anchor took anchor_counter from its caller, so two callers could reuse a number or leave a gap, and
nothing survived a restart). Its state file holds, for each engagement, the last number given out and, for each run, the
seq and line hash of the last anchor it signed and the request that anchor answered.

A request carries the draft anchor event (no number, no countersignature) and every line since the run's last anchor.
The countersigner recomputes the chain from the anchor it last signed for that run (or from sha256(run_id) for a run's
first anchor) and refuses a request that does not continue it:

  malformed_request   the request does not describe an audit_anchor of the run and engagement it names;
  unknown_run         a run it has no anchor for, and the lines do not start at seq 1;
  counter_regression  the anchor's seq is not after the run's last anchor (history is being rewritten);
  chain_mismatch      a line does not chain to the one before it, or the draft does not follow the last line.

The same request sent again gets the same number and signature (the idempotency key is run_id, seq and the hash of the
draft without its ts), so a writer that crashed after the countersigner answered does not use up a number
(E-AUDIT-ANCHOR-GAP). The response carries the ts the countersigner signed, and the writer writes that ts: a node that
runs again stamps its draft with a new time, and before 2026-12-09 (security review S1) that made the retry a new
request, refused as counter_regression, after which every later anchor of the run was refused as chain_mismatch.

LocalCountersigner is the in-process form: the single_host profile's local anchor (docs/08 section 11.20) and the tests.
It holds the Z3 key in the caller's process, so it separates nothing: the transport that keeps the key in another
process (stdin / stdout for single_host, mTLS for three_zone) is not written yet.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..errors import VibeCheckError, Z3Unavailable
from ..keys import crypto, jsonstrict

REJECTIONS = ("chain_mismatch", "counter_regression", "unknown_run", "malformed_request")
STATE_VERSION = 1


def sha256_text(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def event_line(event: dict[str, Any]) -> str:
    """The one serialization of an event in the log; the writer and the countersigner must agree on it byte for byte."""
    return json.dumps(event, ensure_ascii=False, separators=(",", ":"))


class AnchorRejected(VibeCheckError):
    """The countersigner refused the anchor; asking again gives the same answer (docs/08 section 6.1)."""

    error_class = "AnchorRejected"

    def __init__(self, reason: str, detail: str) -> None:
        assert reason in REJECTIONS, reason
        super().__init__(f"{reason}: {detail}")
        self.reason, self.detail = reason, detail


@dataclass(frozen=True)
class CountersignRequest:
    engagement_id: str
    run_id: str
    seq: int
    draft_anchor_event: dict[str, Any]
    lines_since_last_anchor: list[str]


@dataclass(frozen=True)
class CountersignResponse:
    anchor_counter: int
    countersignature: dict[str, Any]
    ts: str                             # the anchor's ts as signed; the writer writes this one, not its own


def request_key(draft: dict[str, Any]) -> str:
    """The idempotency key of a request within its run: the seq and the hash of the draft without its ts (S1)."""
    return f"{draft.get('seq')}:{sha256_text(event_line({key: value for key, value in draft.items() if key != 'ts'}))}"


class AnchorCountersigner(Protocol):
    def countersign(self, request: CountersignRequest, timeout_s: float) -> CountersignResponse: ...

    def signed_time(self, engagement_id: str, run_id: str, request: str, timeout_s: float) -> str | None:
        """The ts of the run's anchor request `request` (a request_key) when it is the last one the countersigner
        signed for the run, else None; read-only (#290). Z3Unavailable when it cannot tell."""
        ...


def complete(draft: dict[str, Any], response: CountersignResponse) -> dict[str, Any]:
    """The anchor event as it is written: the draft with the countersigner's number and signature."""
    event = copy.deepcopy(draft)
    event["ts"] = response.ts
    event["payload"]["anchor_counter"] = response.anchor_counter
    event["payload"]["z3_countersignature"] = response.countersignature
    return event


class LocalCountersigner:
    def __init__(self, state_path: Path, key: Ed25519PrivateKey) -> None:
        self._path, self.key = state_path, key

    def countersign(self, request: CountersignRequest, timeout_s: float = 10.0) -> CountersignResponse:
        from .writer import AuditUnavailable, _locked

        try:
            with _locked(self._path.with_suffix(self._path.suffix + ".lock"), timeout_s):
                state = self._load()
                response, state = self._answer(request, state)
                self._save(state)
                return response
        except AuditUnavailable as error:
            raise Z3Unavailable(str(error)) from error

    def signed_time(self, engagement_id: str, run_id: str, request: str, timeout_s: float = 10.0) -> str | None:
        """The ts this countersigner signed the run's request `request` at, when that is the last request it signed for
        the run; None when it did not sign it (#290). Read from its state file, whose signature _load checks: a note of
        a request in flight that the state directory holds is not believed without it."""
        from .writer import AuditUnavailable, _locked

        try:
            with _locked(self._path.with_suffix(self._path.suffix + ".lock"), timeout_s):
                last = self._load()["runs"].get(run_id)
        except AuditUnavailable as error:
            raise Z3Unavailable(str(error)) from error
        if (isinstance(last, dict) and last.get("engagement_id") == engagement_id and last.get("request") == request
                and isinstance(last.get("ts"), str)):
            return str(last["ts"])
        return None

    def seed(self, engagement_counters: dict[str, int], timeout_s: float = 10.0) -> None:
        """Create the state file with the last anchor number each engagement has already used, signed like any other
        state. This is the only way to start numbering above zero: `_load` refuses a state file this key did not sign.
        It never replaces a state file: one that exists holds numbers that were given out."""
        from .writer import AuditUnavailable, _locked

        if not all(isinstance(eid, str) and eid and isinstance(n, int) and not isinstance(n, bool) and n >= 0
                   for eid, n in engagement_counters.items()):
            raise ValueError("seed takes {engagement_id: last anchor_counter used}, each a non-negative integer")
        try:
            with _locked(self._path.with_suffix(self._path.suffix + ".lock"), timeout_s):
                if self._path.exists():
                    raise FileExistsError(f"{self._path}: a countersigner state file exists; not replacing it")
                self._save({"version": STATE_VERSION, "engagements": dict(engagement_counters), "runs": {}})
        except AuditUnavailable as error:
            raise Z3Unavailable(str(error)) from error

    def _answer(self, request: CountersignRequest, state: dict[str, Any]) -> tuple[CountersignResponse, dict[str, Any]]:
        draft, rid, eid = request.draft_anchor_event, request.run_id, request.engagement_id
        payload = draft.get("payload") if isinstance(draft, dict) else None
        if not (isinstance(payload, dict) and draft.get("event_type") == "audit_anchor" and draft.get("run_id") == rid
                and draft.get("engagement_id") == eid and draft.get("seq") == request.seq
                and isinstance(request.seq, int) and not isinstance(request.seq, bool)
                and payload.get("anchor_counter") is None and payload.get("z3_countersignature") is None
                and isinstance(draft.get("ts"), str)
                and all(isinstance(x, str) for x in (rid, eid, *request.lines_since_last_anchor))):
            raise AnchorRejected("malformed_request", "not a draft audit_anchor of the run and engagement the request names")
        key = request_key(draft)
        last = state["runs"].get(rid)
        if last is not None and last["engagement_id"] != eid:
            raise AnchorRejected("malformed_request", f"run {rid} belongs to engagement {last['engagement_id']}, not {eid}")
        if last is not None and last["request"] == key and isinstance(last.get("ts"), str):
            return CountersignResponse(last["anchor_counter"], last["countersignature"], last["ts"]), state
        if last is not None and request.seq <= last["seq"]:
            raise AnchorRejected("counter_regression", f"run {rid} is already anchored at seq {last['seq']}; "
                                                       f"an anchor at seq {request.seq} would rewrite it")
        seq, prev = (last["seq"], last["line_sha256"]) if last is not None else (0, sha256_text(rid))
        for raw in request.lines_since_last_anchor:
            try:
                event = jsonstrict.loads(raw)
            except ValueError:
                event = None
            if not isinstance(event, dict) or event.get("run_id") != rid or event.get("engagement_id") != eid:
                raise AnchorRejected("chain_mismatch", f"a line after seq {seq} is not an event of run {rid}")
            if event.get("event_type") == "audit_anchor":
                raise AnchorRejected("chain_mismatch", f"an anchor at seq {event.get('seq')!r} appears inside lines_since_last_anchor")
            if last is None and seq == 0 and event.get("seq") != 1:
                raise AnchorRejected("unknown_run", f"no anchor of run {rid} is on record and the lines start at seq "
                                                    f"{event.get('seq')!r}, not 1")
            if event.get("seq") != seq + 1 or event.get("prev_hash") != prev:
                raise AnchorRejected("chain_mismatch", f"the line at seq {event.get('seq')!r} does not follow seq {seq}")
            seq, prev = seq + 1, sha256_text(raw)
        if last is None and seq == 0 and request.seq != 1:
            raise AnchorRejected("unknown_run", f"no anchor of run {rid} is on record and no line before seq {request.seq} was sent")
        if request.seq != seq + 1 or draft.get("prev_hash") != prev:
            raise AnchorRejected("chain_mismatch", f"the anchor at seq {request.seq} does not follow seq {seq}")
        counter = state["engagements"].get(eid, 0) + 1
        event = copy.deepcopy(draft)
        event["payload"]["anchor_counter"] = counter
        response = CountersignResponse(counter, crypto.countersign_anchor(event, self.key), draft["ts"])
        state["engagements"][eid] = counter
        state["runs"][rid] = {"engagement_id": eid, "seq": request.seq, "line_sha256": sha256_text(event_line(complete(draft, response))),
                              "request": key, "anchor_counter": counter, "countersignature": response.countersignature,
                              "ts": response.ts}
        return response, state

    def _state_payload(self, state: dict[str, Any]) -> bytes:
        body = {k: v for k, v in state.items() if k != "state_signature"}
        return b"vibecheck-z3-state-v1\n" + json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def _load(self) -> dict[str, Any]:
        if not self._path.exists():
            return {"version": STATE_VERSION, "engagements": {}, "runs": {}}
        try:
            state = jsonstrict.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise Z3Unavailable(f"{self._path}: cannot read the countersigner's state: {error}") from error
        if not (isinstance(state, dict) and state.get("version") == STATE_VERSION and isinstance(state.get("engagements"), dict)
                and isinstance(state.get("runs"), dict)):
            raise Z3Unavailable(f"{self._path}: not a countersigner state file of version {STATE_VERSION}; not numbering from it")
        sig = state.get("state_signature")
        expected_pub_raw = crypto.raw_public(self.key)
        expected_pub_b64 = crypto.b64(expected_pub_raw)
        expected_fp = crypto.fingerprint(expected_pub_raw)
        if not (isinstance(sig, dict) and sig.get("alg") == "ed25519"
                and sig.get("key_fingerprint") == expected_fp
                and isinstance(sig.get("value"), str)
                and crypto.verify_bytes(expected_pub_b64, self._state_payload(state), sig["value"])):
            raise Z3Unavailable(f"{self._path}: countersigner state file integrity check failed (S3)")
        return state

    def _save(self, state: dict[str, Any]) -> None:
        """Durably, and all or nothing: a number that was signed must not be given out again after a crash."""
        state = {k: v for k, v in state.items() if k != "state_signature"}
        pub_raw = crypto.raw_public(self.key)
        state["state_signature"] = {
            "alg": "ed25519",
            "key_fingerprint": crypto.fingerprint(pub_raw),
            "value": crypto.sign_bytes(self.key, self._state_payload(state)),
        }
        temporary = self._path.with_suffix(self._path.suffix + ".tmp")
        try:
            with temporary.open("w", encoding="utf-8") as handle:
                json.dump(state, handle, ensure_ascii=False)     # key order is kept: a stored signature is written into a line
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self._path)
            if hasattr(os, "O_DIRECTORY"):
                directory = os.open(self._path.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
        except OSError as error:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
            raise Z3Unavailable(f"{self._path}: cannot write the countersigner's state: {error}") from error
