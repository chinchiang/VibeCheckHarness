# SPDX-License-Identifier: Apache-2.0
"""The checks a B4 job needs on its target before it runs, recorded in the run (#302; docs/02 B0, docs/03 sections
5.5, 7.4 and 7.6): the ownership of the ROE's targets (`ownership_check`, run.ownership_results), the restore drill of the
ROE's database (`restore_drill`, run.restore_drill_ref), and that the sessions of the test roles are theirs (`session_login`,
#313).

What touches the target is behind three interfaces, OwnershipVerifier (runs.ownership, #312), DrillDriver
(snapshot.logical_dump, #317) and SessionChecker (runs.sessions, #313). The commands refuse without one
(configured_verifier, configured_drill_driver, configured_sessions).

A step: everything that can refuse it is checked before the target is touched; `out` is created with a note that the
step started; the results are signed with the Z3 key and take the note's place; the event and its anchor are written
together (AuditWriter.anchor_after), at the time of the check or, when the log went on meanwhile, of its last line; then
the run record is filled in. A step that stopped after its results were written is run again with the same `out`: they
are used and the target is not touched a second time. One that stopped before leaves the note, and is refused: what it
did to the target is for a person to find out.

A drill that is refused, or stopped with Ctrl-C, before it changed anything leaves neither the note nor the lease.

A step on a log that is not the one Z3 signed last is refused: what the missing lines tell of the target is not known.

A drill restores the whole database, so it holds it from before its snapshot until it is as it was, across runs, and
restores nothing while anyone else writes to it (executor.restore_scope, #316). A drill that died, or could not put its
change back, leaves the database held until its owner releases it (runs.release_scope).

Not here (B4_preflight, #303): skipping the jobs of a target that failed, STOPPED when every target failed, the kill
switch, the drill's 7 days.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .. import timeutil
from ..audit import AnchorCountersigner, AuditUnavailable, AuditWriter, PendingEvent
from ..audit.countersign import request_key
from ..errors import StaleLease
from ..executor.restore_scope import RestoreScopeHeld, ScopedDriver, ScopeLease, SignedRestoreScopes, not_alone, renewed, resource_of
from ..keys import crypto, jsonstrict
from ..keys.canonical import jcs, sha256_ref
from ..keys.registry import parse_dt, test_only_private_name
from ..roe_rules import cname_platform_problem
from ..snapshot.service import CannotSnapshot, DrillNotStarted, SnapshotService, steady_snapshot
from .atomic import write_text_atomic
from .jobs import PLANNABLE_STATES
from .manifest import note_anchor

OWNERSHIP_DOMAIN = "vibecheck/ownership_result/v1"
DRILL_DOMAIN = "vibecheck/restore_drill/v1"
SESSION_DOMAIN = "vibecheck/session_result/v1"
SESSION_REASONS = ("mismatch", "unauthorized", "login_unavailable")
Z3_EXECUTOR = {"kind": "system", "id": "z3-executor"}
SNAPSHOT_SERVICE = {"kind": "system", "id": "snapshot-service"}
LEASE_SECONDS = 120                     # of a job and of a database; renewed every quarter of it while in use
STOPS = (Exception, KeyboardInterrupt)    # what a step cleans up after; a process that is killed does not get to it
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_LEFT = "left changed: "                 # how the note of telling_what_is_left begins


@dataclass(frozen=True)
class OwnershipObservation:
    """What a verifier saw of one target. `cname_chain`: the CNAME names its host resolved through, in order."""

    ok: bool
    cname_chain: tuple[str, ...] = ()
    detail: str = ""


@dataclass(frozen=True)
class OwnershipStep:
    """The step a target is checked in. `stop_file`: what `run abort` writes; nothing is sent once it is there."""

    run_id: str
    roe: dict[str, Any]
    stop_file: Path


class CannotCheck(ValueError):
    """The check could not be made, for a reason that is not the target's. No result is kept of it: a failed check skips the
    jobs of its target for good."""


class OwnershipVerifier(Protocol):
    """Checks a ROE target with the method the ROE declares for it (target["ownership_proof"]), through the Scope
    Proxy. An exception other than CannotCheck is a failed check; its message is kept, so it must not carry a credential."""

    def problem(self, target: dict[str, Any], step: OwnershipStep) -> str | None:
        """Why the target cannot be checked, as far as that is known without touching it."""

    def verify(self, target: dict[str, Any], step: OwnershipStep) -> OwnershipObservation: ...


@dataclass(frozen=True)
class SessionObservation:
    """What the whoami of a test role showed. `reason`: one of SESSION_REASONS when it is not ok, else None."""

    ok: bool
    reason: str | None = None


class SessionChecker(Protocol):
    """Asks the whoami of a ROE test role (a `test_roles[]` entry) with its session, through the Scope Proxy. CannotCheck
    when it could not be asked, or was not answered: nothing is recorded then. No message carries a credential."""

    def problem(self, role: dict[str, Any], step: OwnershipStep) -> str | None:
        """Why the role cannot be checked, as far as that is known without touching the target."""

    def whoami(self, role: dict[str, Any], step: OwnershipStep) -> SessionObservation: ...


class DrillDriver(ScopedDriver, Protocol):
    """The restore drill's four steps on the ROE's database; what it is, and who else writes to it (ScopedDriver). An
    exception is a failed step; its message is kept, so it must not carry a credential. `use`, `refusal` and `not_ours` are
    those of execute_job.TargetState: a drill proves that an S2 job can be put back."""

    def use(self, database: Mapping[str, Any]) -> None: ...
    def refusal(self, job: Mapping[str, Any]) -> str | None: ...
    def not_ours(self) -> str | None: ...
    def discard(self, snapshot_ref: str) -> None: ...
    def snapshot(self) -> str: ...
    def mutate(self) -> None: ...
    def restore(self, snapshot_ref: str) -> None: ...
    def checksum(self) -> str: ...


def configured_verifier() -> OwnershipVerifier | None:
    """The verifier `run ownership-check` uses, or None without the secret store or the Python of the Scope Proxy (docs/08
    section 5.3). ValueError when the store cannot be used."""
    from ..keys.secret_store import STORE_ENV, SecretStore
    from ..scope_proxy.job_proxy import PYTHON_ENV
    from .ownership import TargetVerifier                       # it imports this module

    store, python = os.environ.get(STORE_ENV), os.environ.get(PYTHON_ENV)
    return TargetVerifier(SecretStore(Path(store)), python) if store and python else None


def configured_sessions() -> SessionChecker | None:
    """The checker `run session-check` uses, or None without the secret store or the Python of the Scope Proxy (docs/08
    section 5.3). ValueError when the store cannot be used."""
    from ..keys.secret_store import STORE_ENV, SecretStore
    from ..scope_proxy.job_proxy import PYTHON_ENV
    from .sessions import ApiTokenSessions                      # it imports this module

    store, python = os.environ.get(STORE_ENV), os.environ.get(PYTHON_ENV)
    return ApiTokenSessions(SecretStore(Path(store)), python) if store and python else None


def stop_file(writer: AuditWriter) -> Path:
    """What `run abort` writes beside the log. The Scope Proxy looks for it before every request."""
    return writer.path.parent / "kill_switch.json"


def configured_drill_driver() -> DrillDriver | None:
    """The driver `run restore-drill` uses, or None without the secret store or the folder of the SQL files (docs/08 section
    5.3). ValueError when the store cannot be used."""
    from .execute_job import configured_target_state            # it imports this module

    return configured_target_state()


def _payload(result: dict[str, Any]) -> bytes:
    return jcs({k: v for k, v in result.items() if k != "signature"})


def _signed(result: dict[str, Any], key: Ed25519PrivateKey) -> dict[str, Any]:
    signature = {"signer": crypto.ANCHOR_SIGNER, "key_fingerprint": crypto.fingerprint(crypto.raw_public(key)),
                 "alg": crypto.ALG, "value": crypto.sign_bytes(key, _payload(result))}
    return {**result, "signature": signature}


def _is_signed(result: Any, key: Ed25519PrivateKey) -> bool:
    signature = result.get("signature") if isinstance(result, dict) else None
    return isinstance(signature, dict) and signature.get("alg") == crypto.ALG and crypto.verify_bytes(
        crypto.b64(crypto.raw_public(key)), _payload(result), str(signature.get("value")))


def result_ref(result: dict[str, Any]) -> str:
    """The hash that names a signed result (signed_result_ref, restore_drill_ref), its signature included."""
    return sha256_ref(jcs(result))


def _stored(out: Path, key: Ed25519PrivateKey, expected: dict[str, Any]) -> list[dict[str, Any]] | None:
    """The signed results an earlier try of this step left in `out`, or None. Anything else in it is refused."""
    if not out.exists():
        return None
    try:
        doc = jsonstrict.loads(out.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as error:
        raise ValueError(f"{out}: cannot read it: {error}") from error
    if isinstance(doc, dict) and "started" in doc:
        raise ValueError(f"{out}: this step started ({doc['started']}) and did not finish: it may have left its target changed. "
                         "Check the target (a restore drill: that its data is as it was), then name another id and --out")
    results = doc.get("results") if isinstance(doc, dict) else None
    if not isinstance(results, list) or not results or not all(_is_signed(r, key) for r in results):
        raise ValueError(f"{out} exists and does not hold results signed with this Z3 key: it is not used, and not "
                         "written over")
    for result in results:
        other = {k: result.get(k) for k, v in expected.items() if result.get(k) != v}
        if other:
            raise ValueError(f"{out} holds the results of another step ({other}, not {expected}): name another --out")
    return results


def _since_resume(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    last = max((i for i, e in enumerate(events) if e.get("event_type") == "run_resume"), default=-1)
    return events[last + 1:]


def _is_verified_g0b(event: dict[str, Any]) -> bool:
    payload = event.get("payload") or {}
    return event.get("event_type") == "gate_decision" and payload.get("gate") == "G0b" and payload.get("outcome") == "VERIFIED"


def _since_g0b(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The events since the ROE in force was verified: a check made before may have been of another endpoint under the
    same target id."""
    since = _since_resume(events)
    last = max((i for i, e in enumerate(since) if _is_verified_g0b(e)), default=-1)
    return since[last + 1:]


def _roe_in_force(root: Path, record: dict[str, Any], events: list[dict[str, Any]]) -> dict[str, Any]:
    """The ROE the run's target may be touched under now, or ValueError."""
    from ..gates.writer import verified_roe          # gates import runs: imported where it is used

    rid = record["run_id"]
    if record.get("status") not in PLANNABLE_STATES:
        raise ValueError(f"run {rid} is {record.get('status')}: its target is touched while it is RUNNING or WAITING_GATE")
    roe = verified_roe(root, record)
    if roe is None:
        raise ValueError(f"run {rid} has no ROE its last G0b verified (roe_ref): verify it before the target is touched")
    since = _since_resume(events)
    if len(since) != len(events) and not any(_is_verified_g0b(e) for e in since):
        raise ValueError(f"run {rid} was resumed and its G0b was not verified again since (E-RUN-RESUME)")
    return roe


def _refuse_time(roe: dict[str, Any], at: str) -> None:
    validity, when = roe.get("validity") or {}, parse_dt(at)
    if when is None:
        raise ValueError(f"not an RFC 3339 time with an offset: {at!r}")
    not_before, not_after = parse_dt(validity.get("not_before")), parse_dt(validity.get("not_after"))
    if not_before is None or not_after is None or not not_before <= when <= not_after \
            or not timeutil.in_any_window(when, validity.get("windows") or []):
        raise ValueError(f"{at} is outside the ROE validity ({validity.get('not_before')} .. {validity.get('not_after')}) "
                         "or its time windows: the target is not touched (E-RUN-WINDOW)")


def _refuse_unwritable(writer: AuditWriter, events: list[dict[str, Any]], at: str, countersigner: AnchorCountersigner) -> None:
    """What the audit log would refuse afterwards, found before the target is touched."""
    last, when = parse_dt(events[-1].get("ts")) if events else None, parse_dt(at)
    if last is not None and when is not None and when < last:
        raise ValueError(f"{at} is before the log's last line ({events[-1].get('ts')}): the check could not be recorded (E-AUDIT-TS)")
    flight = writer.in_flight(countersigner)
    if flight is not None:
        raise ValueError(f"another step's anchor request is in flight ({flight.get('key')}): finish that step first")
    refuse_cut_back(events, countersigner)


def refuse_cut_back(events: list[dict[str, Any]], countersigner: AnchorCountersigner) -> None:
    """ValueError unless the log's last anchor is the last one Z3 signed for the run. A log that was cut back verifies: it
    is an earlier log of the run. What it no longer tells may have changed the target (PR #320)."""
    last = next((e for e in reversed(events) if e.get("event_type") == "audit_anchor"), None)
    if last is not None:
        draft = {**last, "payload": {**last["payload"], "anchor_counter": None, "z3_countersignature": None}}
        if countersigner.signed_time(last["engagement_id"], last["run_id"], request_key(draft), 10.0) is not None:
            return
    raise ValueError(f"the log's last anchor (seq {last['seq'] if last else None}) is not the last one Z3 signed for the run: lines "
                     "are missing from the log, and what they tell of the target is not known")


@contextmanager
def telling_what_is_left(what: Callable[[], str | None]) -> Iterator[None]:
    """An error that leaves while `what` says that the target is not as it was carries that as a note (left_changed)."""
    try:
        yield
    except RestoreScopeHeld:                                    # another process of the step may be putting it back
        raise
    except STOPS as error:
        left = what()
        if left is not None:
            error.add_note(f"{_LEFT}{left}")
        raise


def left_changed(error: BaseException) -> str | None:
    """What an error says of a target that was left changed, for whoever must be told."""
    return next((note.removeprefix(_LEFT) for note in getattr(error, "__notes__", ()) if note.startswith(_LEFT)), None)


def _refuse_test_key(key: Ed25519PrivateKey, allow_test_keys: bool, what: str = "z3_key") -> None:
    name = None if allow_test_keys else test_only_private_name(key)
    if name is not None:
        raise ValueError(f"{what} is the published TEST ONLY key {name!r}: it proves nothing (allow_test_keys is for tests)")


def _event_of(events: list[dict[str, Any]], event_type: str, step_id: str) -> dict[str, Any] | None:
    """The event an earlier try of this step wrote, whichever node it was at: its key ends with the step's own id."""
    return next((e for e in events if e.get("event_type") == event_type
                 and str(e.get("idempotency_key", "")).split(":", 2)[-1] == f"{event_type}:{step_id}"), None)


def _refuse_step(writer: AuditWriter, events: list[dict[str, Any]], roe: dict[str, Any], event_type: str, step_id: str, out: Path,
                 at: str, countersigner: AnchorCountersigner) -> None:
    """Why a step that has no results yet may not touch the target now."""
    if _event_of(events, event_type, step_id) is not None:
        raise ValueError(f"{event_type} {step_id} is in the log already and {out} does not hold its results: name another id")
    _refuse_time(roe, at)
    _refuse_unwritable(writer, events, at, countersigner)


def _step(writer: AuditWriter, events: list[dict[str, Any]], roe: dict[str, Any], *, event_type: str, step_id: str, out: Path,
          key: Ed25519PrivateKey, expected: dict[str, Any], at: str, countersigner: AnchorCountersigner,
          touch: Callable[[], list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """The step's signed results: those in `out`, or those of `touch`, written there."""
    results = _stored(out, key, expected)
    if results is None:
        _refuse_step(writer, events, roe, event_type, step_id, out, at, countersigner)
        _start(out, {**expected, "at": at})
        # log_seq: the log's last line when the check began; what was logged after it, the check does not follow
        try:
            seen_all = touch()
        except CannotCheck:                                     # an ownership check changes nothing: the note may go
            out.unlink()
            raise
        results = [_signed({**expected, "checked_at": at, "log_seq": len(events), **seen}, key) for seen in seen_all]
        try:
            write_text_atomic(out, json.dumps({"results": results}, ensure_ascii=False, indent=2) + "\n")
        except OSError as error:
            raise AuditUnavailable(f"{out}: the target was touched and its results could not be written: {error}") from error
    _refuse_time(roe, str(results[0]["checked_at"]))
    return results


def _start(out: Path, step: dict[str, Any]) -> None:
    """Create `out` with a note that the step started, before the target is touched: it can be written, no other process
    runs the step, and one that dies leaves a trace."""
    try:
        with out.open("x", encoding="utf-8") as note:
            note.write(json.dumps({"started": step}, ensure_ascii=False, indent=2) + "\n")
            note.flush()
            os.fsync(note.fileno())
    except OSError as error:
        raise ValueError(f"{out}: cannot create it ({error}): the target is not touched") from error


def _event_time(events: list[dict[str, Any]], earlier: dict[str, Any] | None, made_at: str) -> str:
    """The time the step's event is logged at: the one it has in the log already, else the time of the check, or of the
    log's last line when that is later (E-AUDIT-TS). While Z3 has signed the step's anchor and the log does not hold it,
    nothing else is logged: the time, and so the request, is the same again (#266)."""
    if earlier is not None:
        return str(earlier["ts"])
    last, made = parse_dt(events[-1].get("ts")) if events else None, parse_dt(made_at)
    return str(events[-1]["ts"]) if last is not None and made is not None and last > made else made_at


def _text(value: Any) -> str:
    """`value` as text that can be signed and written: a character UTF-8 does not have is escaped."""
    return str(value).encode("utf-8", "backslashreplace").decode("utf-8")


def _refuse_id(what: str, value: str) -> None:
    if not _ID.fullmatch(value):
        raise ValueError(f"{what} {value!r}: letters, digits, '.', '_' and '-' only")


def check_ownership(root: Path, writer: AuditWriter, record: dict[str, Any], *, verifier: OwnershipVerifier, batch_id: str,
                    out: Path, at: str, z3_key: Ed25519PrivateKey, countersigner: AnchorCountersigner,
                    target_ids: Sequence[str] = (), allow_test_keys: bool = False) -> list[dict[str, Any]]:
    """Check the ownership of `target_ids` (default: every ROE target) as batch `batch_id`; returns the batch's
    run.ownership_results. A target that fails is recorded with ok false. ValueError when the step is refused."""
    _refuse_test_key(z3_key, allow_test_keys)
    _refuse_id("batch id", batch_id)
    events, rid = writer.events(), record["run_id"]
    roe = _roe_in_force(root, record, events)
    targets = {t["id"]: t for t in roe["targets"]}
    chosen = list(dict.fromkeys(target_ids)) or list(targets)
    unknown = [t for t in chosen if t not in targets]
    if unknown:
        raise ValueError(f"not a target of the ROE: {unknown} (E-RUN-OWNERSHIP)")

    step = OwnershipStep(rid, roe, stop_file(writer).absolute())

    def touch() -> list[dict[str, Any]]:
        problems = [f"{tid}: {problem}" for tid in chosen if (problem := verifier.problem(targets[tid], step)) is not None]
        if problems:
            raise CannotCheck(f"no target was checked, and nothing is recorded: {'; '.join(problems)}. Name the targets that can be "
                              "checked with --target")
        return [_observed(step, targets[tid], verifier) for tid in chosen]

    results = _step(
        writer, events, roe, event_type="ownership_check", step_id=batch_id, out=out, key=z3_key, at=at,
        expected={"domain": OWNERSHIP_DOMAIN, "run_id": rid, "roe_sha256": record["roe_ref"], "batch_id": batch_id},
        countersigner=countersigner, touch=touch)
    if [r["target_id"] for r in results] != chosen:
        raise ValueError(f"{out} holds batch {batch_id} of {[r['target_id'] for r in results]}, not of {chosen}: name another "
                         "batch and another --out")
    events = writer.events()                                    # the log may have gone on while the targets were checked
    earlier = _event_of(events, "ownership_check", batch_id)
    if earlier is None and any(e.get("event_type") == "run_resume" for e in events[results[0]["log_seq"]:]):
        raise ValueError(f"run {rid} was resumed after batch {batch_id} was checked: it does not show the ownership since "
                         "(E-RUN-OWNERSHIP). Check again with another batch and another --out")
    # B0 checks the targets once the ROE is verified, at the start of the B phase and after a resume; a later batch is B4's
    node = earlier["node"] if earlier is not None else \
        "B4" if any(e.get("event_type") == "ownership_check" for e in _since_g0b(events)) else "B0"
    logged_at = _event_time(events, earlier, results[0]["checked_at"])
    refs = [result_ref(r) for r in results]
    event = PendingEvent(
        "ownership_check", logged_at, Z3_EXECUTOR, node, "Z3", f"{rid}:{node}:ownership_check:{batch_id}",
        {"batch_id": batch_id, "results": [{k: r[k] for k in ("target_id", "method", "ok")} for r in results],
         "ok": all(r["ok"] for r in results)}, payload_refs=tuple(refs))
    note_anchor(record, writer.anchor_after([event], ts=logged_at, node=node, zone="Z1", reason="ownership_check",
                                            anchor_id=f"ownership_check-{batch_id}", countersigner=countersigner))
    rows = [{**{k: r[k] for k in ("target_id", "method", "ok", "checked_at", "batch_id")}, "signed_result_ref": ref,
             "cname_chain": r["cname_chain"]} for r, ref in zip(results, refs, strict=True)]
    record["ownership_results"].extend(row for row in rows if row not in record["ownership_results"])
    return rows


def _observed(step: OwnershipStep, target: dict[str, Any], verifier: OwnershipVerifier) -> dict[str, Any]:
    """One target's result: the method is the ROE's, and a host that resolves into a shared platform the ROE does not
    declare is not ok, whatever the verifier found (E-ROE-PLATFORM, docs/08 section 11.9)."""
    ok, chain = False, []
    try:
        seen = verifier.verify(target, step)
        if not (isinstance(seen, OwnershipObservation) and isinstance(seen.ok, bool)
                and all(isinstance(name, str) and name and _text(name) == name for name in seen.cname_chain)):
            raise TypeError(f"the verifier's answer is not an observation: {seen!r}")
        problem = cname_platform_problem(step.roe, target, seen.cname_chain) if seen.ok else None
        ok, chain, detail = seen.ok and problem is None, list(seen.cname_chain), _text(problem or seen.detail)
    except CannotCheck as error:
        raise CannotCheck(f"{target['id']}: {error}; nothing is recorded") from error
    except Exception as error:  # noqa: BLE001 -- a target that does not answer as it should is a failed check
        detail = _text(f"{type(error).__name__}: {error}")
    return {"target_id": target["id"], "method": target["ownership_proof"]["method"], "ok": ok, "cname_chain": chain,
            "detail": detail}


def check_sessions(root: Path, writer: AuditWriter, record: dict[str, Any], *, checker: SessionChecker, batch_id: str,
                   out: Path, at: str, z3_key: Ed25519PrivateKey, countersigner: AnchorCountersigner,
                   roles: Sequence[str] = (), allow_test_keys: bool = False) -> list[dict[str, Any]]:
    """Ask the whoami of `roles` (default: every ROE test role that has one) as batch `batch_id`; returns a row for each.
    A role whose session is not its own is recorded with ok false. ValueError when the step is refused."""
    _refuse_test_key(z3_key, allow_test_keys)
    _refuse_id("batch id", batch_id)
    events, rid = writer.events(), record["run_id"]
    roe = _roe_in_force(root, record, events)
    known = {r["role"]: r for r in roe.get("test_roles") or []}
    chosen = list(dict.fromkeys(roles)) or [name for name, role in known.items() if isinstance(role.get("whoami"), dict)]
    unknown = [name for name in chosen if name not in known]
    if unknown or not chosen:
        raise ValueError(f"not a test role of the ROE: {unknown}" if unknown else "the ROE has no test role with a whoami")
    step = OwnershipStep(rid, roe, stop_file(writer).absolute())
    if not out.exists():                    # a token is sent only to a target that is shown to be the engagement's
        unowned = sorted({t for name in chosen if not _owned_now(events, t := known[name]["login"]["target_id"])})
        if unowned:
            raise ValueError(f"{unowned}: the last ownership check since G0b does not show them to be ours, and the roles sign in "
                             "there: run ownership-check first (E-RUN-OWNERSHIP)")

    def touch() -> list[dict[str, Any]]:
        problems = [f"{name}: {problem}" for name in chosen if (problem := checker.problem(known[name], step)) is not None]
        if problems:
            raise CannotCheck(f"no role was checked, and nothing is recorded: {'; '.join(problems)}. Name the roles that can be "
                              "checked with --role")
        return [_session(step, known[name], checker) for name in chosen]

    results = _step(
        writer, events, roe, event_type="session_login", step_id=batch_id, out=out, key=z3_key, at=at,
        expected={"domain": SESSION_DOMAIN, "run_id": rid, "roe_sha256": record["roe_ref"], "batch_id": batch_id},
        countersigner=countersigner, touch=touch)
    if [r["role"] for r in results] != chosen:
        raise ValueError(f"{out} holds batch {batch_id} of {[r['role'] for r in results]}, not of {chosen}: name another "
                         "batch and another --out")
    events = writer.events()                                    # the log may have gone on while the roles were checked
    earlier = _event_of(events, "session_login", batch_id)
    if earlier is None and any(e.get("event_type") == "run_resume" for e in events[results[0]["log_seq"]:]):
        raise ValueError(f"run {rid} was resumed after batch {batch_id} was checked: it does not show the sessions since. Check "
                         "again with another batch and another --out")
    logged_at = _event_time(events, earlier, results[0]["checked_at"])
    rows = [{k: r[k] for k in ("role", "ok", "reason")} for r in results]
    event = PendingEvent("session_login", logged_at, Z3_EXECUTOR, "B4", "Z3", f"{rid}:B4:session_login:{batch_id}",
                         {"batch_id": batch_id, "results": rows, "ok": all(r["ok"] for r in results)},
                         payload_refs=tuple(result_ref(r) for r in results))
    note_anchor(record, writer.anchor_after([event], ts=logged_at, node="B4", zone="Z1", reason="session_login",
                                            anchor_id=f"session_login-{batch_id}", countersigner=countersigner))
    return [{**row, "batch_id": batch_id, "checked_at": results[0]["checked_at"]} for row in rows]


def _session(step: OwnershipStep, role: dict[str, Any], checker: SessionChecker) -> dict[str, Any]:
    """One role's result. An answer that is no observation, or an error, is not the role's doing: nothing is recorded."""
    try:
        seen = checker.whoami(role, step)
    except CannotCheck as error:
        raise CannotCheck(f"{role['role']}: {error}; nothing is recorded") from error
    except Exception as error:
        raise CannotCheck(f"{role['role']}: {type(error).__name__}; nothing is recorded") from error
    if not (isinstance(seen, SessionObservation) and isinstance(seen.ok, bool)
            and seen.reason in ((None,) if seen.ok else SESSION_REASONS)):
        raise CannotCheck(f"{role['role']}: the checker's answer is not an observation; nothing is recorded")
    return {"role": role["role"], "target_id": role["login"]["target_id"], "ok": seen.ok, "reason": seen.reason}


def _owned_now(events: list[dict[str, Any]], target_id: str) -> bool:
    """The last ownership_check of the target since G0b last verified the ROE found it ok."""
    found = [r.get("ok") for e in _since_g0b(events) if e.get("event_type") == "ownership_check"
             for r in (e.get("payload") or {}).get("results") or [] if r.get("target_id") == target_id]
    return bool(found) and found[-1] is True


def _let_go(scopes: SignedRestoreScopes, lease: ScopeLease) -> None:
    with suppress(StaleLease):                                  # released already
        scopes.release(lease)


def _use(driver: DrillDriver, root: Path, record: dict[str, Any], roe: dict[str, Any]) -> None:
    """Tell the driver which database it is, or ValueError: it could not be put back, or is not shown to be ours any more."""
    from .artifacts import ArtifactBlocked, load_pinned_seed_manifest, refuse_unsigned, seed_manifest_doc
    from .execute_job import database_of                        # it imports this module

    try:
        manifest = load_pinned_seed_manifest(root, record, consumer="B4")
    except ArtifactBlocked as error:
        raise ValueError(str(error)) from error
    refuse_unsigned(manifest, roe)
    driver.use(database_of(roe, seed_manifest_doc(manifest)))
    refusal = driver.refusal({"safety_class": "S2"})
    if refusal is not None:
        raise ValueError(f"the drill does not start, as the target could not be put back after it: {refusal}")
    try:
        foreign = driver.not_ours()
    except Exception as error:
        raise ValueError(f"the drill does not start: whose the database is cannot be told ({type(error).__name__}: {error})") from error
    if foreign is not None:
        raise ValueError(f"the drill does not start: {foreign}. Check its ownership again (E-RUN-OWNERSHIP)")


def run_restore_drill(root: Path, writer: AuditWriter, record: dict[str, Any], *, driver: DrillDriver, drill_id: str,
                      out: Path, at: str, z3_key: Ed25519PrivateKey, countersigner: AnchorCountersigner,
                      scopes: SignedRestoreScopes, lease_seconds: int = LEASE_SECONDS, allow_test_keys: bool = False) -> dict[str, Any]:
    """Run the restore drill `drill_id` on the ROE's database (db_access.target_id); returns the signed result. A drill
    that fails is recorded with ok false; `restored` says whether the database is as it was. ValueError when the step is
    refused, RestoreScopeHeld when another step holds the database."""
    _refuse_test_key(z3_key, allow_test_keys)
    _refuse_id("drill id", drill_id)
    events, rid = writer.events(), record["run_id"]
    roe = _roe_in_force(root, record, events)
    target_id = (roe.get("db_access") or {}).get("target_id")
    if not target_id:
        raise ValueError("the ROE has no db_access: there is no database to restore, and no S2 job runs under it")

    if not out.exists() and not _owned_now(events, target_id):      # a drill that was run is recorded all the same
        raise ValueError(f"{target_id} has no ok ownership check in run {rid} since its last G0b: check it before anything "
                         "is changed in it")

    step, lease, clean = f"drill:{drill_id}", None, True        # clean: the database is as it was before this step
    taken = ""                                                  # its snapshot
    if not out.exists():
        _refuse_step(writer, events, roe, "restore_drill", drill_id, out, at, countersigner)   # before the driver is asked
        _use(driver, root, record, roe)
        lease = scopes.claim(resource_of(driver), rid, step, SNAPSHOT_SERVICE["id"])

    def touch() -> list[dict[str, Any]]:
        nonlocal clean
        if lease is None:                                       # its results were there a moment ago
            raise ValueError(f"{out} is gone: run the command again")
        held = lease

        def alone() -> None:
            scopes.check(held)
            shared = not_alone(driver, held.resource)
            if shared is not None:
                raise ValueError(shared)

        def snapshot() -> str:
            try:
                alone()
            except Exception as error:              # found late, but nothing was changed: a refusal, not a failed drill
                raise DrillNotStarted from error
            return driver.snapshot()

        def checksum() -> str:
            """The first one comes with the snapshot."""
            nonlocal taken
            if taken:
                return driver.checksum()
            try:
                taken, before = steady_snapshot(driver.checksum, snapshot, driver.discard)
            except CannotSnapshot as error:
                raise DrillNotStarted from error
            return before

        def mutate() -> None:
            nonlocal clean
            scopes.check(held)
            clean = False
            driver.mutate()

        def restore(ref: str) -> None:
            alone()
            driver.restore(ref)

        try:
            with renewed(lambda: scopes.renew(held), lease_seconds):
                drill = SnapshotService().restore_drill(target_id, snapshot_fn=lambda: taken, mutate_fn=mutate, restore_fn=restore,
                                                        checksum_fn=checksum, at=at)
        except STOPS as error:
            if clean:                               # the note says that the target may have been touched: it was not
                with suppress(OSError):
                    out.unlink()
                if taken:
                    with suppress(Exception):
                        driver.discard(taken)
            if isinstance(error, DrillNotStarted) and error.__cause__ is not None:
                raise error.__cause__ from None
            raise
        clean, detail = drill.restored, drill.detail
        if taken and clean:                                     # it holds the whole database
            try:
                driver.discard(taken)
            except Exception as error:  # noqa: BLE001 -- the drill did what it is for; whoever reads this deletes the file
                detail += f"; its snapshot {taken} was not deleted ({type(error).__name__}: {error})"
        elif taken:
            detail += f"; its snapshot is kept: {taken}"
        return [{"ok": drill.ok, "detail": _text(detail), "restored": drill.restored, "resource": held.resource,
                 "fencing_token": held.fencing_token}]

    with telling_what_is_left(lambda: None if clean else f"the database of drill {drill_id} is NOT as it was before it, or that is "
                              "not known: it stays held" + (f"; its snapshot is {taken}" if taken else "")):
        try:
            if lease is not None:
                shared = not_alone(driver, lease.resource)
                if shared is not None:
                    raise ValueError(f"{shared}: a restore would undo their writes, so the drill does not start")
            results = _step(
                writer, events, roe, event_type="restore_drill", step_id=drill_id, out=out, key=z3_key, at=at,
                expected={"domain": DRILL_DOMAIN, "run_id": rid, "roe_sha256": record["roe_ref"], "drill_id": drill_id,
                          "target_id": target_id}, countersigner=countersigner, touch=touch)
        except STOPS:
            if lease is not None and clean:
                _let_go(scopes, lease)
            raise
        clean = results[0].get("restored") is not False
        if results[0].get("restored") is True:                      # also of an earlier try that ended before it released it
            _let_go(scopes, ScopeLease(results[0]["resource"], rid, step, SNAPSHOT_SERVICE["id"], results[0]["fencing_token"]))
        result, ref = results[0], result_ref(results[0])
        events = writer.events()                                    # the log may have gone on while the drill ran
        logged_at = _event_time(events, _event_of(events, "restore_drill", drill_id), result["checked_at"])
        event = PendingEvent("restore_drill", logged_at, SNAPSHOT_SERVICE, "B4", "Z3", f"{rid}:B4:restore_drill:{drill_id}",
                             {"target_id": target_id, "ok": result["ok"]}, payload_refs=(ref,))
        note_anchor(record, writer.anchor_after([event], ts=logged_at, node="B4", zone="Z1", reason="restore_drill",
                                                anchor_id=f"restore_drill-{drill_id}", countersigner=countersigner))
        drills = [e for e in writer.events() if e.get("event_type") == "restore_drill"]
        if drills[-1]["idempotency_key"] == event.idempotency_key:      # an older drill held again is not the run's latest
            record["restore_drill_ref"] = ref
        return result
