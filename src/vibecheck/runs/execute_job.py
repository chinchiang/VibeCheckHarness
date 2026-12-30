# SPDX-License-Identifier: Apache-2.0
"""One B4 job from its approval to its result, recorded in the run (#303; docs/02 B4, docs/03 sections 5.5 to 5.8).

    S2       snapshot_created, sandbox_job_start, the job, sandbox_job_end, snapshot_restored / restore_failed
    S0 / S1  sandbox_job_start, the job, sandbox_job_end

The seeds are made before a job that writes (before its snapshot), and reset after it (after its restore).

What touches the target is behind two interfaces. Executor runs `http:request` jobs, and `playwright:api` ones in a tool
container (executor.http_executor, #314, #318).
TargetState puts back the seeds of a local PostgreSQL (snapshot.local_postgres, #314), and the whole of it for an S2 job
(snapshot.logical_dump, #317).

Everything that can refuse a job is checked before the target is touched. How far the job is stands in the signed
progress file beside its result (`<out>.progress`), written before and after each step on the target, and the job is held
in the Z3 job ledger while it runs. A job that stopped half way is finished with the same command: a job that started is
never run again, its snapshot is restored, and what happened is logged. The target is put back before anything is logged
about it, so a log that cannot be written does not leave it changed.

Who can write the state directory, and holds no key, gets no job to run (the security review of PR #308). The log is
verified before anything is taken from it, a line that lets a job run counts only with an anchor of its own (_believed),
and Z3 countersigns the start of every job before the executor is called: a log that was cut back is refused there. The
run record is not signed: the approval, the safety class, the ROE and the commit are compared with what the log pins.

A restore puts back the whole database, other people's writes included. An S2 job, and a job that writes to the ROE's
database, therefore holds that database across runs until it is as it was (executor.restore_scope, #316), and nothing
is snapshotted or restored while anyone else writes to it.

A stop condition that stops the run is in the log (stop_condition), and no later job of the run is run.

A job whose requests are sent as test roles runs when the whoami of each was its own for this batch (`run session-check`,
#313): else it is skipped (session_unavailable, login_unavailable) and its target is not touched.

Not here: STOPPED and its resume (#307: the kill switch, a stop condition, or every target failing its ownership check,
refuses the job), and the black-box cluster of a threat with no white-box source: B5
makes it under the id the result names already (reserved_cluster_id).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable, Iterable, Mapping
from contextlib import nullcontext, suppress
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .. import policy, timeutil
from ..audit import AnchorCountersigner, AuditConflict, AuditWriter, PendingEvent
from ..audit.trust import VerifiedLog, verified_log
from ..errors import BuildMismatch, PolicyDenied
from ..executor import ScopeLease, SendPermit, SignedJobLedger, SignedRestoreScopes, StaleLease, http_program
from ..executor.restore_scope import ScopedDriver, not_alone, renewed, resource_of
from ..keys import jsonstrict, yamlstrict
from ..keys.canonical import approval_hash, content_hash, result_pin_hash, signing_payload
from ..keys.registry import by_fingerprint, parse_dt, signature_ok
from ..models import validate_record
from ..safety import is_mutation, path_shape
from ..snapshot import RESTORE_RETRIES
from ..snapshot.service import snapshot_text, steady_snapshot
from .artifacts import PinnedSeedManifest, load_pinned_seed_manifest, refuse_unsigned, require, seed_manifest_doc
from .atomic import write_text_atomic
from .jobs import approved_testcase
from .manifest import config_dir_of, config_path, note_anchor
from .release_scope import who_released
from .target_checks import (LEASE_SECONDS, SNAPSHOT_SERVICE, STOPS, CannotCheck, Z3_EXECUTOR, _event_time, _is_signed, _refuse_id, _refuse_test_key,
                            _refuse_time, _refuse_unwritable, _roe_in_force, _signed, _since_g0b, _text, refuse_cut_back, stop_file,
                            telling_what_is_left)

if TYPE_CHECKING:
    from ..snapshot.logical_dump import LocalDatabase

PROGRESS_DOMAIN = "vibecheck/job_progress/v1"
RUN_CONTROLLER = {"kind": "system", "id": "run-controller"}
ENDED_RUN_STATES = ("ABORTED", "FAILED", "COMPLETED", "COMPLETED_WITH_GAPS")
RAN_OUTCOMES = ("PASS", "FAIL", "ERROR", "STOPPED", "INVALID")
GAP_KIND = {"g5_rejected": "g5_skipped"}         # the other skip reasons are gap kinds of the same name
_BUILD_ID = re.compile(r"[0-9a-f]{7,64}")
_SHA256 = re.compile(r"sha256:[0-9a-f]{64}")


@dataclass(frozen=True)
class JobObservation:
    """What the executor saw of a job. The testresult is made from it here: what follows from the controls (INVALID,
    precondition_reached, positive_control) is worked out, never taken from the executor. `controls`: control id ->
    PASS / FAIL / ERROR / NOT_RUN. `stop`: the stop condition that was met (condition, scope: run or job, target_id, detail).
    `stop_state`: what the stop conditions of the next job go on from; it is in the log, and holds nothing a target answered.
    `replays`, `replay_k`: how often the job was run again after it failed, and how often it failed again (docs/04 section
    4.4); `replay_logs`: the hash of the request log of each. `request_count` and `request_log_sha256` are of the first time."""

    outcome: str
    controls: Mapping[str, str]
    k: int
    n_effective: int
    observations: tuple[str, ...]
    request_count: int
    request_log_sha256: str
    fail_oracles: tuple[str, ...] = ()
    replays: int = 0
    replay_k: int = 0
    replay_logs: tuple[str, ...] = ()
    stop_reason: str | None = None
    stop: Mapping[str, Any] | None = None
    stop_state: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class JobStep:
    """What a job runs under. `deadline`: the end of the testing window or of the ROE. `proven_reads`: what is known to be a
    read besides the endpoints of the seed manifest. `stop_defaults`: toolkit.yaml stop_condition_defaults, which the ROE
    overrides. `log_dir`: where the request logs stay. `verified`: the targets whose ownership the current batch has shown;
    nothing is sent to another one. `stop_state`: JobObservation.stop_state of the job before this one. `reseed`: puts the
    seeds back before each trial, or raises; None when the seed manifest does not want that, or the job does not write.
    `state_of`: what the oracle query of the testcase answers now, as a hash and never its rows, or raises; None when no
    condition of the testcase is on the state of the database (#349). `replay_reset`: puts the target back before a replay,
    or raises: the seeds, or the snapshot of an S2 job; None when the job does not write. It does not ask what the seed
    manifest wants between trials: a replay starts where the job did."""

    run_id: str
    roe: dict[str, Any]
    manifest: PinnedSeedManifest | None
    stop_defaults: dict[str, Any]
    proven_reads: set[tuple[str, str]] | None
    deadline: str
    log_dir: Path
    verified: frozenset[str]
    stop_state: Mapping[str, Any] | None = None
    reseed: Callable[[], None] | None = None
    state_of: Callable[[], str] | None = None
    replay_reset: Callable[[], None] | None = None

    @property
    def health_interval_seconds(self) -> float:
        return float({**self.stop_defaults, **(self.roe.get("stop_conditions") or {})}["health_interval_seconds"])


class Executor(Protocol):
    """Runs a job against its targets through the Scope Proxy. An exception is a job that did not finish; its message is
    kept, so it must not carry a credential."""

    def problem(self, job: dict[str, Any], testcase: dict[str, Any], targets: list[dict[str, Any]], step: JobStep) -> str | None:
        """Why this executor cannot run the job, or None. Nothing is sent."""

    def observe_build_id(self, target: dict[str, Any], step: JobStep, permit: SendPermit) -> str | None:
        """The build a target serves, read as the ROE says (target["build_identity"]); called unless its method is none.
        CannotCheck when it could not be read for a reason that is not the target's: the job is not skipped then."""

    def run(self, job: dict[str, Any], testcase: dict[str, Any], targets: list[dict[str, Any]], step: JobStep,
            permit: SendPermit) -> JobObservation:
        """Run the job; it sends nothing after `step.deadline`, and nothing `permit` does not let out: the Scope Proxy is
        opened with it (JobProxies.open_job)."""


class TargetState(ScopedDriver, Protocol):
    """The ROE's database and the run's seeds; what it is, and who else writes to it (ScopedDriver). An exception is a
    failed step; its message is kept (no credential)."""

    def use(self, database: Mapping[str, Any]) -> None:
        """Which database and seeds (database_of), from the verified ROE and seed manifest or a signed progress file. Called
        before anything else."""

    def refusal(self, job: Mapping[str, Any]) -> str | None:
        """Why the job cannot start here, or None: cannot_restore, and what holds only for a start. The target is not touched."""

    def cannot_restore(self, job: Mapping[str, Any]) -> str | None:
        """Why this one cannot put the target back after the job, or None. The target is not touched. Asked alone of a job
        that stopped half way: its target is put back whatever would keep a new job from starting."""

    def not_ours(self) -> str | None:
        """Why the database that would be changed is not shown to be the engagement's, or None: the credentials may lead to
        another one than when its ownership was checked. Only read from; an exception when it cannot be asked."""

    def snapshot(self) -> str: ...
    def restore(self, snapshot_ref: str) -> None: ...

    def discard(self, snapshot_ref: str) -> None:
        """Delete a snapshot that is not needed any more. Deleting it again is no error; `use` need not be called before."""

    def checksum(self) -> str: ...

    def setup_seeds(self) -> str:
        """Make the seeds, and say what they are: a text reset_seeds compares with. An exception when they are not all there,
        or a reset would not leave them the same."""

    def reset_seeds(self, fingerprint: str | None) -> None:
        """Put the seeds back; an exception when they are not what setup_seeds said (None: it was not asked)."""

    def oracle(self) -> str:
        """What the oracle query of the job's testcase answers now (database_of: oracle_query), as a hash: a count or the rows
        themselves never leave Z3 (docs/03 section 7.6). Only read from; an exception when it cannot be asked."""


class TargetNotRestored(Exception):
    """The target is still changed: its restore failed and that could not be logged, or it may not be restored now."""


def configured_executor() -> Executor | None:
    """The executor `run execute-job` uses, or None when PYTHON_ENV does not name the Python of the Scope Proxy. With the
    secret store it signs requests in as test roles (#313); ValueError when the store cannot be used."""
    from ..executor.http_executor import HttpExecutor          # it imports this module
    from ..keys.secret_store import STORE_ENV, SecretStore
    from ..scope_proxy.job_proxy import PYTHON_ENV
    from .sessions import ApiTokenSessions

    python, store = os.environ.get(PYTHON_ENV), os.environ.get(STORE_ENV)
    if not python:
        return None
    return HttpExecutor(python, sessions=ApiTokenSessions(SecretStore(Path(store)), python) if store else None)


def configured_target_state() -> LocalDatabase | None:
    """The target state `run execute-job` uses, or None without the secret store or the folder of the SQL files (docs/08
    section 5.3). ValueError when the store cannot be used."""
    from ..keys.secret_store import STORE_ENV, SecretStore
    from ..snapshot.local_postgres import SQL_DIR_ENV
    from ..snapshot.logical_dump import SNAPSHOT_DIR_ENV, LocalDatabase

    store, sql_dir, snapshots = (os.environ.get(name) for name in (STORE_ENV, SQL_DIR_ENV, SNAPSHOT_DIR_ENV))
    return LocalDatabase(SecretStore(Path(store)), Path(sql_dir), Path(snapshots) if snapshots else None) if store and sql_dir else None


def database_of(roe: dict[str, Any], seeds: dict[str, Any] | None, oracle_query: str | None = None) -> dict[str, Any]:
    """What a TargetState needs of the ROE and the seed manifest. It holds references, no credential, and is kept in the
    progress file: a job that stopped half way is put back as it was begun, whatever these files say by then."""
    access, manifest = roe.get("db_access") or {}, seeds or {}
    reset, queries = manifest.get("reset") or {}, manifest.get("oracle_queries") or {}
    rows = {key: {"table": seed["table"], "id": seed["id"]} for key, seed in (manifest.get("seeds") or {}).items()}
    query, asked = queries.get(reset.get("verify_query_id")), queries.get(oracle_query)
    if oracle_query is not None and asked is None:
        raise ValueError(f"the oracle query {oracle_query} is none of the seed manifest")
    target: dict[str, Any] = next((t for t in roe.get("targets") or [] if t["id"] == access.get("target_id")), {})

    def given(param: str) -> str:
        kind, _, name = param.partition(":")
        if kind == "seed" and name not in rows:
            raise ValueError(f"a query of the seed manifest names the seed {name}, which is not in it")
        return rows[name]["id"] if kind == "seed" else name

    return {"db_access": {k: access.get(k) for k in ("target_id", "endpoint", "snapshot_credential_ref", "oracle_readonly_credential_ref",
                                                     "oracle_tables", "snapshot_method", "application_roles")},
            "ownership_proof": target.get("ownership_proof"),
            "excluded_hosts": list((roe.get("exclusions") or {}).get("hosts") or ()), "reset": dict(reset), "seeds": rows,
            "verify_query": None if query is None else {"sql_sha256": query["sql_sha256"], "params": [given(p) for p in query["params"]]},
            **({} if asked is None else {"oracle_query": {"id": oracle_query, "sql_sha256": asked["sql_sha256"], "returns": asked["returns"],
                                                         "params": [given(p) for p in asked["params"]]}})}


def progress_path(out: Path) -> Path:
    return out.with_name(out.name + ".progress")


def reserved_cluster_id(run_id: str, threat_id: str) -> str:
    """The id of the black_box cluster B5 makes for a threat with no white-box source (docs/05 section 4.1). The result
    names it when the job ends, as sandbox_job_end pins the result; every result of the threat in the run names the same."""
    digest = hashlib.sha256(f"{run_id}\n{threat_id}".encode()).hexdigest()
    return f"K-{10**11 + int(digest, 16) % (9 * 10**11)}"


def stop_contacts(root: Path, record: dict[str, Any]) -> list[str]:
    """Who the ROE says to tell when the target could not be restored (stop_conditions.contacts)."""
    roe = yamlstrict.load((config_path(root, config_dir_of(record)) / "roe.yaml").read_text(encoding="utf-8"))
    return list((roe.get("stop_conditions") or {}).get("contacts") or [])


def contacts_text(root: Path, record: dict[str, Any]) -> str:
    """The same, for a message: a target that was left changed is told of, whoever it is told to."""
    try:
        return str(stop_contacts(root, record))
    except Exception as error:  # noqa: BLE001 -- whatever keeps the ROE from being read
        return f"the ROE cannot be read ({error})"


def _aborted(writer: AuditWriter, events: list[dict[str, Any]]) -> str | None:
    """How the run was stopped, or None. `run abort` writes kill_switch.json beside the log and its line in the log; the
    run record a job works on does not have it. `events`: the verified log (_believed)."""
    if any(e.get("event_type") == "kill_switch" for e in events):
        return "the log has a kill_switch line"
    if stop_file(writer).exists():
        return "kill_switch.json is set"
    status = _logged_status(events)
    return None if status == "RUNNING" else f"the log says {status}"


def _logged_status(events: list[dict[str, Any]]) -> str:
    return next((e["payload"]["to"] for e in reversed(events) if e.get("event_type") == "run_status_changed"), "RUNNING")


# ------------------------------------------------------------------ before the target is touched

def _read_log(root: Path, writer: AuditWriter, record: dict[str, Any], allow_test_keys: bool) -> VerifiedLog:
    """The run's log, verified against its key registry and toolkit now; IntegrityError when it does not verify."""
    base = config_path(root, config_dir_of(record))
    registry, toolkit = (yamlstrict.load((base / name).read_text(encoding="utf-8")) for name in ("key-registry.yaml", "toolkit.yaml"))
    return verified_log(writer.path, run_id=writer.run_id, engagement_id=writer.engagement_id, registry=registry, toolkit=toolkit,
                        allow_test_keys=allow_test_keys)


def _believed(log: VerifiedLog) -> list[dict[str, Any]]:
    """The log without the lines that would let a job run and have no anchor of their own: an ownership check that passed, a
    restore drill that worked, a snapshot put back, a run that goes on. What stops a job counts whoever wrote it; a gate
    decision stays, and refuses the job when it is the one that counts and has no anchor of its own (_decided)."""
    kept = []
    for e in log.events:
        kind, payload = e["event_type"], e["payload"]
        if e["seq"] not in log.own:
            if kind == "ownership_check":
                e = {**e, "payload": {**payload, "results": [r for r in payload["results"] if not r["ok"]]}}
            elif (kind == "restore_drill" and payload.get("ok") is True) or kind == "snapshot_restored" \
                    or (kind == "run_status_changed" and payload.get("to") == "RUNNING"):
                continue
        kept.append(e)
    return kept


def _decided(writer: AuditWriter, log: VerifiedLog, decision: dict[str, Any]) -> dict[str, Any]:
    """The gate record of a gate_decision of the log, or ValueError: the decision needs the anchor written with it."""
    from ..gates.writer import decided_gate_record          # gates import runs: imported where they are used

    if decision["seq"] not in log.own:
        raise ValueError(f"the decision {decision['payload'].get('gate_record_id')} (seq {decision['seq']}) has no anchor of its "
                         "own: Z3 countersigned no such decision")
    kept, why = decided_gate_record(writer, decision)
    if kept is None:
        raise ValueError(f"the gate record of a decision cannot be read: {why}")
    return kept


def _refuse_other_run(writer: AuditWriter, log: VerifiedLog, record: dict[str, Any]) -> None:
    """The run record names the ROE the last G0b verified and the commit the run was created for, as the log pins them."""
    rid = record["run_id"]
    if log.events[0]["payload"].get("repo_commit") != record["repo_commit"]:
        raise ValueError(f"run {rid} was created for commit {log.events[0]['payload'].get('repo_commit')}, its record says "
                         f"{record['repo_commit']}: it was changed")
    g0b = [e for e in log.events if e["event_type"] == "gate_decision" and e["payload"].get("gate") == "G0b"]
    kept = _decided(writer, log, g0b[-1]) if g0b else {}
    if kept.get("outcome") != "VERIFIED" or kept["artifact"]["sha256"] != record["roe_ref"]:
        raise ValueError(f"the ROE of run {rid} (roe_ref {record['roe_ref']}) is not the one its last G0b verified in the log")


def _refuse_g4(root: Path, writer: AuditWriter, log: VerifiedLog, record: dict[str, Any], tc: dict[str, Any]) -> None:
    """The last G4 decision on the testcase accepts it as it is now, and a security reviewer signed it: read from the gate
    records the log pins, not from the run record (approved_testcase)."""
    tcid, last = tc["testcase_id"], None
    for e in log.events:
        if e["event_type"] == "gate_decision" and e["payload"].get("gate") == "G4" and e["payload"].get("outcome") != "EXPIRED":
            kept = _decided(writer, log, e)
            last = next(((e, kept, d) for d in kept["decisions"] if d["item_id"] == tcid), last)
    if last is None or last[2]["decision"] != "accept":
        raise ValueError(f"the log has no G4 that approves testcase {tcid} now (E-RUN-JOB)")
    decision, kept, item = last
    if item["item_sha256"] != approval_hash(tc):
        raise ValueError(f"testcase {tcid} is not as {kept['gate_record_id']} approved it: it is approved again before a job runs it")
    registry = yamlstrict.load((config_path(root, config_dir_of(record)) / "key-registry.yaml").read_text(encoding="utf-8"))
    keys, payload, when = by_fingerprint(registry), signing_payload(kept), parse_dt(decision["ts"])
    if not any("security_reviewer" in (keys.get(str(s.get("key_fingerprint"))) or {}).get("roles", [])
               and signature_ok(registry, payload, s, when) for s in kept["signatures"]):
        raise ValueError(f"{kept['gate_record_id']} has no valid signature of a security reviewer: testcase {tcid} is not approved")


def _refuse_stopped(events: list[dict[str, Any]], rid: str) -> None:
    """No stop condition has stopped the run. Only a resume from STOPPED (#307) lets it go on: the lines that say RUNNING
    after a gate or a new testing window do not."""
    stopped = None
    for e in events:
        if e["event_type"] == "stop_condition" and e["payload"].get("scope") != "job":
            stopped = e
        elif e["event_type"] == "run_status_changed" and (e["payload"].get("from"), e["payload"].get("to")) == ("STOPPED", "RUNNING"):
            stopped = None
    if stopped is not None:
        raise ValueError(f"a stop condition stopped run {rid} ({stopped['payload'].get('condition')}, {stopped['ts']}): no job runs. "
                         "A stopped run cannot go on yet (#307): abort it and start a new one")


def _stop_state(log: VerifiedLog) -> dict[str, Any] | None:
    """What the stop conditions of the last finished job of the run had counted, or None after a resume from STOPPED. Only a
    line with an anchor of its own counts: another one could start the counting anew."""
    state = None
    for e in log.events:
        if e["seq"] not in log.own:
            continue
        payload = e["payload"]
        if e["event_type"] == "sandbox_job_end" and e.get("zone") == "Z3" and "stop_state" in payload:
            state = payload["stop_state"]
        elif e["event_type"] == "run_status_changed" and (payload.get("from"), payload.get("to")) == ("STOPPED", "RUNNING"):
            state = None
    return state


def _refuse_unrestored(events: list[dict[str, Any]], jid: str) -> None:
    """No job of the run has touched the target and left it, as the log tells: this one never, another one restored."""
    of = {kind: {e["payload"].get("job_id") for e in events if e["event_type"] == kind}
          for kind in ("snapshot_created", "snapshot_restored", "sandbox_job_start", "job_skipped")}
    if jid in of["snapshot_created"] | of["sandbox_job_start"] | of["job_skipped"]:
        raise ValueError(f"the log has job {jid} already: a job runs once")
    unfinished = sorted(of["snapshot_created"] - of["snapshot_restored"])
    if unfinished:
        raise ValueError(f"{unfinished}: not finished, the log does not say that the snapshot was restored: finish it first")


@dataclass(frozen=True)
class _Ready:
    testcase: dict[str, Any]
    targets: list[dict[str, Any]]
    step: JobStep
    writes: bool
    skip: tuple[str, str] | None         # (skip_reason, why)
    database: dict[str, Any] | None      # what it changes (database_of), and holds across runs (#316)
    reset_restores: bool                 # its seeds are reset by a restore of the whole database
    reseeds: bool                        # its seeds are put back before each trial too


def _seconds(a: str, b: str) -> float:
    first, second = parse_dt(a), parse_dt(b)
    if first is None or second is None:
        raise ValueError(f"not RFC 3339 times: {a!r}, {b!r}")
    return (second - first).total_seconds()


def _verify_roe_again(root: Path, record: dict[str, Any], at: str, manifest: PinnedSeedManifest, allow_test_keys: bool) -> None:
    """The ROE still verifies under the key registry as it is now: a key revoked since G0b stops the job (docs/03 5.5)."""
    base = config_path(root, config_dir_of(record))
    pinned = {key: root / (require(root, record, key, consumer="B4") or {})["path"] for key in ("tools", "models")}
    check = policy.check_roe(
        base / "roe.yaml", engagement_path=base / "engagement.yaml", registry_path=base / "key-registry.yaml",
        toolkit_path=base / "toolkit.yaml", tools_path=pinned["tools"], licenses_path=base / "licenses.yaml",
        seed_manifest_path=root / manifest.path, models_path=pinned["models"], at=at, allow_test_keys=allow_test_keys, strict=True)
    if check.outcome != "VERIFIED" or check.disposition != "proceed":
        raise ValueError(f"the ROE does not verify now ({check.outcome}): " + "; ".join(check.result.problems))


def _refuse_class(root: Path, record: dict[str, Any], job: dict[str, Any], tc: dict[str, Any], roe: dict[str, Any],
                  seeds: dict[str, Any] | None) -> None:
    """The class computed now, under the ROE and seed manifest in force, is the job's, and that ROE allows it: the ROE may be
    another one than when the job was planned, and a job written into the run record was never planned. That a GET reads is
    what the W0 inventory showed B3, which is not at hand: for S0 and S2 G4's signature on the class says it, S1 needs the
    seed manifest to declare it."""
    pinned = root / (require(root, record, "tools", consumer="B4") or {})["path"]
    signed = {(r["method"], str(path_shape(r["path"]))) for r in tc["request_allowlist"]} if job["safety_class"] != "S1" else None
    now = policy.SafetyClassifier().classify(tc, roe, yamlstrict.load(pinned.read_text(encoding="utf-8")), seeds, signed)
    if now.level != job["safety_class"] or not now.admissible:
        raise ValueError(f"job {job['job_id']} is {job['safety_class']}, and under the ROE in force its testcase is {now.level}"
                         f"{'' if now.admissible else ', which is not allowed'} (E-RUN-JOB): " + "; ".join(now.trace))


def _refuse_g5(root: Path, writer: AuditWriter, log: VerifiedLog, record: dict[str, Any], job: dict[str, Any], tc: dict[str, Any],
               roe: dict[str, Any], at: str) -> None:
    """The job's G5 approved it, as the log pins it, its signatures verify now, and `at` is in the window it was decided in."""
    from ..gates.g5_policy import verify_g5_gate_record          # gates import runs: imported where they are used

    jid, gid, rid = job["job_id"], job.get("g5_record_id"), record["run_id"]
    decision = next((e for e in reversed(log.events) if e.get("event_type") == "gate_decision"
                     and (e["payload"].get("gate"), e["payload"].get("gate_record_id")) == ("G5", gid)), None)
    if gid is None or decision is None:
        raise ValueError(f"S2 job {jid} has no G5 decision: it does not run before one approves it (E-RUN-S2)")
    kept = _decided(writer, log, decision)
    if kept.get("outcome") != "APPROVED" or kept.get("job_id") != jid:
        raise ValueError(f"{gid} is not an approval of job {jid} ({kept.get('outcome')}, job {kept.get('job_id')}) (E-RUN-S2)")
    shown = {d.get("item_id"): d.get("item_sha256") for d in kept.get("decisions") or []}
    if shown.get(tc["testcase_id"]) != approval_hash(tc):
        raise ValueError(f"testcase {job['testcase_id']} changed after {gid} approved job {jid}: the job needs a new G5")
    base = config_path(root, config_dir_of(record))
    registry, engagement = (yamlstrict.load((base / name).read_text(encoding="utf-8")) for name in ("key-registry.yaml", "engagement.yaml"))
    try:
        verify_g5_gate_record(kept, registry=registry, expected_gate_record_id=gid, expected_run_id=rid, at=at,
                              require_dual_approval=engagement.get("assurance_profile") == "full")
    except PolicyDenied as denied:
        raise ValueError(str(denied)) from denied
    decided, now = timeutil.parse_dt(decision["ts"]), timeutil.parse_dt(at)
    end = timeutil.window_end(decided, roe["validity"].get("windows") or [])
    if end is None or not decided <= now < end:
        raise ValueError(f"the testing window {gid} was decided in has ended ({end}): the job needs a new G5 (E-RESULT-G5)")


def _ownership(events: list[dict[str, Any]], needed: list[str], *, s2: bool, batch: dict[str, Any],
               at: str) -> str | None:
    """Why the job is skipped (a target of it failed its last ownership check), or None. ValueError when the targets were
    not checked for this batch: an S2 job is a batch of its own, the others share one of b4_batch's size (docs/03 5.5)."""
    last: dict[str, tuple[int, dict[str, Any], bool]] = {}
    since = _since_g0b(events)
    for i, e in enumerate(since):
        if e.get("event_type") == "ownership_check":
            for r in e["payload"]["results"]:
                last[r["target_id"]] = (i, e, r["ok"])
    if last and not any(ok for _, _, ok in last.values()):
        raise ValueError(f"every target checked failed its ownership check ({sorted(last)}): no job runs (docs/03 section 5.5)")
    missing = [t for t in needed if t not in last]
    if missing:
        raise ValueError(f"{missing}: no ownership check since the last G0b: run ownership-check first (E-RUN-OWNERSHIP)")
    first, event, _ = min((last[t] for t in needed), key=lambda seen: seen[0])
    snapshots = {e["payload"].get("job_id") for e in events if e.get("event_type") == "snapshot_created"}      # the S2 jobs
    ran = [e["payload"].get("job_id") for e in since[first:] if e.get("event_type") == "sandbox_job_start" and e.get("zone") == "Z3"]
    started = len(ran)
    if started and (s2 or snapshots & set(ran)):
        raise ValueError("a job ran since the ownership check, and an S2 job is a batch of its own: check the targets again")
    if started >= batch["max_jobs"] or _seconds(event["ts"], at) > 60 * batch["max_minutes"]:
        raise ValueError(f"the batch checked at {event['ts']} is over ({started} jobs; at most {batch['max_jobs']} jobs and "
                         f"{batch['max_minutes']} minutes): check the targets again")
    failed = [t for t in needed if not last[t][2]]
    return f"{failed} failed the ownership check" if failed else None


def _sessions(events: list[dict[str, Any]], roles: list[str], *, s2: bool, batch: dict[str, Any], at: str) -> tuple[str, str] | None:
    """Why the job is skipped (skip_reason, why: the last whoami of a role of it was not the role's), or None. ValueError
    when the roles were not checked for this batch, which is the one of _ownership."""
    last: dict[str, tuple[int, dict[str, Any], dict[str, Any]]] = {}
    since = _since_g0b(events)
    for i, e in enumerate(since):
        if e.get("event_type") == "session_login" and e.get("zone") == "Z3":
            for r in e["payload"]["results"]:
                last[r["role"]] = (i, e, r)
    missing = [r for r in roles if r not in last]
    if missing:
        raise ValueError(f"{missing}: no session check since the last G0b: run session-check first (docs/03 section 7.4)")
    first, event, _ = min((last[r] for r in roles), key=lambda seen: seen[0])
    snapshots = {e["payload"].get("job_id") for e in events if e.get("event_type") == "snapshot_created"}      # the S2 jobs
    ran = [e["payload"].get("job_id") for e in since[first:] if e.get("event_type") == "sandbox_job_start" and e.get("zone") == "Z3"]
    if ran and (s2 or snapshots & set(ran)):
        raise ValueError("a job ran since the session check, and an S2 job is a batch of its own: check the roles again")
    if len(ran) >= batch["max_jobs"] or _seconds(event["ts"], at) > 60 * batch["max_minutes"]:
        raise ValueError(f"the batch whose sessions were checked at {event['ts']} is over ({len(ran)} jobs; at most "
                         f"{batch['max_jobs']} jobs and {batch['max_minutes']} minutes): check the roles again")
    lost = {r: last[r][2].get("reason") for r in roles if last[r][2].get("ok") is not True}
    if not lost:
        return None
    cannot = sorted(r for r, reason in lost.items() if reason == "login_unavailable")
    return ("login_unavailable", f"nothing can sign in as {cannot}") if cannot else \
        ("session_unavailable", f"the whoami of {sorted(lost)} was not theirs ({', '.join(sorted(map(str, lost.values())))})")


def _verified(events: list[dict[str, Any]], targets: Iterable[str], **batch: Any) -> frozenset[str]:
    """Those of the targets whose ownership was shown for this batch."""
    def shown(target_id: str) -> bool:
        try:
            return _ownership(events, [target_id], **batch) is None
        except ValueError:
            return False
    return frozenset(t for t in targets if shown(t))


def _drill(events: list[dict[str, Any]], db: str, days: float, at: str) -> str | None:
    """Why the job is skipped (the last restore drill failed), or None; ValueError when there is none that is new enough."""
    drills = [e for e in events if e.get("event_type") == "restore_drill" and e["payload"].get("target_id") == db]
    if not drills:
        raise ValueError(f"no restore drill of {db} in the run: run restore-drill first (E-RUN-RESTORE-DRILL)")
    if drills[-1]["payload"].get("ok") is not True:
        return f"the last restore drill of {db} failed ({drills[-1]['ts']})"
    if _seconds(drills[-1]["ts"], at) > days * 86400:
        raise ValueError(f"the last restore drill of {db} ({drills[-1]['ts']}) is older than {days} days: run restore-drill "
                         "again (E-RUN-RESTORE-DRILL)")
    return None


def _ready(root: Path, writer: AuditWriter, record: dict[str, Any], job: dict[str, Any], testcase: str, at: str,
           countersigner: AnchorCountersigner, allow_test_keys: bool, executor: Executor, state: TargetState | None) -> _Ready:
    """What the job needs to run now, or ValueError (IntegrityError: the log does not verify): nothing is written and the
    target is not touched. `state`: puts the target back after a job that changes it."""
    jid, rid, s2 = job["job_id"], record["run_id"], job["safety_class"] == "S2"
    if record["status"] != "RUNNING":
        raise ValueError(f"run {rid} is {record['status']}: a job runs while the run is RUNNING (E-RUN-STATUS)")
    if record.get("kill_switch"):
        raise ValueError(f"the kill switch of run {rid} is set: no job runs")
    log = _read_log(root, writer, record, allow_test_keys)
    events = _believed(log)
    aborted = _aborted(writer, events)
    if aborted is not None:
        raise ValueError(f"run {rid} was stopped ({aborted}): no job runs")
    _refuse_stopped(events, rid)
    waiting = "AWAITING_G5" if s2 else "PENDING"
    if job["status"] != waiting:
        raise ValueError(f"job {jid} is {job['status']}, not {waiting}: a job runs once")
    for other in record["jobs"].values():
        if other["status"] in ("SNAPSHOTTED", "EXECUTING") or (other["snapshot_ref"] and not other["restore_verified"]):
            raise ValueError(f"job {other['job_id']} is not finished ({other['status']}, its snapshot not restored): finish it "
                             "first, with its own command")
    _refuse_unrestored(events, jid)
    _refuse_other_run(writer, log, record)
    roe = _roe_in_force(root, record, events)
    _refuse_time(roe, at)
    _refuse_unwritable(writer, events, at, countersigner)
    if any(e.get("event_type") == "sandbox_job_start" and e.get("zone") == "Z3" and _seconds(e["ts"], at) == 0 for e in events):
        raise ValueError(f"another job started at {at}: the results of a run are ordered by their time; run the command again")
    manifest = load_pinned_seed_manifest(root, record, consumer="B4")
    _verify_roe_again(root, record, at, manifest, allow_test_keys)
    refuse_unsigned(manifest, roe)                  # the check above read the file once more
    tc = approved_testcase(root, record, testcase)
    if tc["testcase_id"] != job["testcase_id"]:
        raise ValueError(f"{testcase} is testcase {tc['testcase_id']}, job {jid} is planned on {job['testcase_id']}")
    if tc["tool_binding"]["kind"] == "MANUAL":
        raise ValueError(f"testcase {tc['testcase_id']} is MANUAL: a person does it, it is never sent to B4")
    if tc["artifact_sha256"] is None:
        raise ValueError(f"testcase {tc['testcase_id']} has no artifact (artifact_sha256 is null): there is nothing to run")
    _refuse_g4(root, writer, log, record, tc)
    if job["safety_class"] != tc["safety_class_computed"]:
        raise ValueError(f"job {jid} says {job['safety_class']}, the testcase G4 approved is {tc['safety_class_computed']}: the run "
                         "record was changed (E-RUN-JOB)")
    needed = list(tc["target_ids"])
    toolkit = yamlstrict.load((config_path(root, config_dir_of(record)) / "toolkit.yaml").read_text(encoding="utf-8"))
    windows, not_after = roe["validity"].get("windows") or [], timeutil.parse_dt(roe["validity"]["not_after"])
    end = timeutil.window_end(timeutil.parse_dt(at), windows)
    skip = None
    if s2:
        _refuse_g5(root, writer, log, record, job, tc, roe, at)
        access = roe.get("db_access") or {}
        if not access.get("target_id") or access.get("snapshot_method") == "none":
            raise ValueError("the ROE allows no snapshot of a database (db_access): no S2 job runs under it")
        drill = _drill(events, access["target_id"], toolkit["restore_drill_interval_days"], at)
        skip = ("no_snapshot", drill) if drill else None
    # an unproven read counts as a write: resetting the seeds once too often changes nothing
    seeds = seed_manifest_doc(manifest)
    writes = job["safety_class"] != "S0" and any(is_mutation(r, None, seeds) for r in tc["request_allowlist"])
    db = (roe.get("db_access") or {}).get("target_id")
    if writes and not db:
        raise ValueError(f"job {jid} is not run: a request of it writes, and the ROE has no database (db_access) to reset the seeds in")
    if (s2 or writes) and db not in needed:         # it is written to, so whose it is has to be shown as well
        needed.append(db)
    unowned = _ownership(events, needed, s2=s2, batch=toolkit["b4_batch"], at=at)
    if unowned:
        skip = ("ownership_failed", unowned)
    elif tc.get("seed_manifest_ref") and any(e.get("event_type") == "seed_reset_failed" for e in events):
        skip = ("seed_reset_failed", "the seeds could not be reset after an earlier job")
    if skip is None and tc["data_needed"]["roles"]:
        skip = _sessions(events, list(tc["data_needed"]["roles"]), s2=s2, batch=toolkit["b4_batch"], at=at)
    targets = {t["id"]: t for t in roe["targets"]}
    reset_restores = writes and ((seeds or {}).get("reset") or {}).get("method") == "snapshot_restore"
    # any job that writes to the database, or a restore of another run would undo its writes, and keep half of them
    needs_scope = skip is None and (s2 or writes)
    watched = http_program.state_query(tc)
    if watched is not None and not writes:
        raise ValueError(f"job {jid} is not run: its conditions are on the state of the database ({watched}), which is asked for "
                         "jobs that write only: theirs is the database whose ownership and seeds are checked before it is read")
    database = database_of(roe, seeds, watched) if needs_scope else None
    if database is not None:
        if state is None:
            raise ValueError(f"job {jid} is not run: " + (
                "an S2 job needs snapshots of the database: set VIBECHECK_Z3_SECRET_STORE, VIBECHECK_Z3_SQL_DIR and "
                "VIBECHECK_Z3_SNAPSHOT_DIR (docs/08 section 5.3)" if s2 else
                "a request of it writes, or is a read that nothing proves to be one, and nothing here can reset the seeds: set "
                "VIBECHECK_Z3_SECRET_STORE and VIBECHECK_Z3_SQL_DIR (docs/08 section 5.3). A read is declared in read_only_endpoints "
                "of the seed manifest"))
        state.use(database)
        refusal = state.refusal(job)
        if refusal is not None:
            raise ValueError(f"job {jid} is not run, as the target could not be put back after it: {refusal}")
    _refuse_class(root, record, job, tc, roe, seeds)
    # G4 signed the class, and S0 says that B3 proved every request of the allow-list to be a read
    reads = {(r["method"], str(path_shape(r["path"]))) for r in tc["request_allowlist"]} if job["safety_class"] == "S0" else None
    step = JobStep(rid, roe, manifest, toolkit["stop_condition_defaults"], reads,
                   min(t for t in (end, not_after) if t is not None).isoformat(), writer.path.parent.absolute() / "request-logs",
                   _verified(events, targets, s2=s2, batch=toolkit["b4_batch"], at=at), _stop_state(log))
    own = [targets[t] for t in tc["target_ids"]]
    problem = executor.problem(dict(job), tc, own, step) if skip is None else None
    if problem is not None:
        raise ValueError(f"job {jid} cannot be run: {problem}")
    return _Ready(tc, own, step, writes, skip, database, reset_restores, writes and bool((seeds or {}).get("reseed_per_trial")))


# ------------------------------------------------------------------ the result

def testresult_of(seen: JobObservation, testcase: dict[str, Any], *, run_id: str, job_id: str, executed_at: str,
                  build_id: str | None) -> dict[str, Any]:
    """The testresult of a job, or ValueError when what the executor returned cannot be one."""
    if not isinstance(seen, JobObservation) or seen.outcome not in RAN_OUTCOMES:
        raise ValueError(f"the executor's answer is not an observation of a job: {seen!r}")
    tcid, kinds = testcase["testcase_id"], {c["control_id"]: c["kind"] for c in testcase["controls"]}
    if set(seen.controls) != set(kinds):
        raise ValueError(f"controls {sorted(seen.controls)} are not those of {tcid} {sorted(kinds)}")
    passed = {cid for cid, outcome in seen.controls.items() if outcome == "PASS"}
    if len(passed) == len(kinds) and seen.outcome == "INVALID":
        raise ValueError("INVALID, but every control passed")
    invalid = len(passed) < len(kinds)
    outcome, oracles = ("INVALID", ()) if invalid else (seen.outcome, seen.fail_oracles)
    trials, limit = testcase["trials"], testcase["rate_limit"]["max_requests"]
    fails = seen.k >= max(trials["fail_k_min"], 1)
    if not 0 <= seen.k <= seen.n_effective <= trials["n"]:
        raise ValueError(f"k {seen.k} <= n_effective {seen.n_effective} <= n {trials['n']} does not hold")
    if outcome in ("PASS", "FAIL") and (outcome == "FAIL") != fails:
        raise ValueError(f"{outcome} with {seen.k} failed trials; a FAIL needs {trials['fail_k_min']}")
    if (outcome == "FAIL") != bool(oracles) or not set(oracles) <= set(testcase["oracle"]["types"]):
        raise ValueError(f"{outcome} with the oracles {list(oracles)}; {tcid} has {testcase['oracle']['types']}")
    if seen.replays not in (0, trials["replay_n"]) or not 0 <= seen.replay_k <= seen.replays:
        raise ValueError(f"{seen.replay_k} of {seen.replays} replays; {tcid} replays {trials['replay_n']} times")
    if seen.replays and outcome != "FAIL":
        raise ValueError(f"{outcome} with {seen.replays} replays; only a FAIL is replayed")
    if len(seen.replay_logs) != seen.replays or not all(isinstance(h, str) and _SHA256.fullmatch(h) for h in seen.replay_logs):
        raise ValueError(f"{seen.replays} replays, and the hashes of {len(seen.replay_logs)} request logs of them")
    if seen.request_count > limit:
        raise ValueError(f"{seen.request_count} requests, {tcid} allows {limit}")

    def held(kind: str) -> bool | None:
        ids = {cid for cid, k in kinds.items() if k == kind}
        return ids <= passed if ids else None

    def derived(value: bool | None) -> dict[str, Any]:       # the controls' requests are in the request log
        return {"value": value, "evidence_ref": None if value is None else seen.request_log_sha256}

    result = {
        "result_id": f"R-{job_id}", "testcase_id": tcid, "run_id": run_id, "phase": "B4", "job_id": job_id,
        "executed_at": executed_at, "target_ids": list(testcase["target_ids"]),
        "cluster_ids": [testcase.get("source_cluster_id") or reserved_cluster_id(run_id, testcase["threat_id"])],
        "outcome": outcome, "fail_oracles": list(oracles),
        "controls": [{"control_id": cid, "outcome": seen.controls[cid]} for cid in kinds],
        "trials": {"n": trials["n"], "k": seen.k, "n_effective": seen.n_effective},
        "replays": seen.replays, "replay_k": seen.replay_k, "oracle_observations": [_text(o) for o in seen.observations],
        "request_count": seen.request_count, "stop_reason": seen.stop_reason,
        "precondition_reached": derived(held("reachability") is True), "positive_control": derived(held("oracle_can_fail")),
        "artifact_sha256": testcase["artifact_sha256"], "observed_build_id": build_id,
        "request_log_sha256": seen.request_log_sha256, "interpreted_by": None, "interpretation": None,
        "observations_source": "harness"}
    if seen.request_log_sha256 is None:
        raise ValueError("no request log (E-RESULT-REQUEST-LOG)")
    validate_record("testresult", result)
    return result


def _build_id(executor: Executor, targets: list[dict[str, Any]], commit: str, step: JobStep, permit: SendPermit) -> str | None:
    """The build the job's targets serve, or BuildMismatch when one that can say does not serve the run's commit."""
    from ..nodes import check_build_identity          # nodes import runs: imported where it is used

    seen = None
    for target in targets:
        if target["build_identity"]["method"] == "none":
            continue
        try:
            got = _text(executor.observe_build_id(target, step, permit) or "").strip().lower()
        except (CannotCheck, StaleLease):       # it says nothing of the target: a skipped job is never run again
            raise
        except Exception as error:  # noqa: BLE001 -- a build that cannot be read is not the run's commit
            raise BuildMismatch(f"{target['id']}: {type(error).__name__}: {_text(error)}") from error
        check_build_identity(got, commit)
        if not _BUILD_ID.fullmatch(got):
            raise BuildMismatch(f"{target['id']}: {got!r} is not a build id")
        seen = seen or got
    return seen


# ------------------------------------------------------------------ the steps

def _owed(done: dict[str, Any]) -> bool:
    """The job's progress says that something of the target is still to be put back."""
    if "snapshot" in done and "restored" not in done:
        return True
    return bool(done.get("writes")) and "started_at" in done and "seeds" not in done and done.get("restored", {"ok": True})["ok"]


def _as_it_was(done: dict[str, Any]) -> bool:
    """The database is as it was before the job, so others may have it. Seeds a script could not reset are the run's own."""
    whole = (done.get("scope") or {}).get("reset_restores") and not done.get("seeds", {"ok": True})["ok"]
    return not _owed(done) and done.get("restored", {"ok": True})["ok"] and not whole


class _Job:
    """One job on its way: `done` is the signed progress, saved at each step; the run record and the log follow it."""

    def __init__(self, writer: AuditWriter, record: dict[str, Any], job: dict[str, Any], out: Path, key: Ed25519PrivateKey,
                 countersigner: AnchorCountersigner, clock: Callable[[], str], persist: Callable[[], None]) -> None:
        self.writer, self.record, self.job, self.out, self.key = writer, record, job, out, key
        self.countersigner, self.clock, self.persist = countersigner, clock, persist
        self.done: dict[str, Any] = {}
        self.saved: dict[str, Any] = {}                         # what of it the progress file holds
        self.scope: ScopeLease | None = None                    # the lease on the database, while this process has it
        self.still_ours: Callable[[], None] = lambda: None      # raises StaleLease once another process may have the job

    @property
    def names(self) -> dict[str, str]:
        return {"domain": PROGRESS_DOMAIN, "run_id": self.record["run_id"], "job_id": self.job["job_id"]}

    def load(self) -> bool:
        """The progress an earlier try left; False when there is none."""
        path = progress_path(self.out)
        if not path.exists():
            return False
        try:
            text = path.read_text(encoding="utf-8")
            if not text:                            # it was created and the process ended: no step was taken
                return True
            doc = jsonstrict.loads(text)
        except (OSError, UnicodeDecodeError) as error:
            raise ValueError(f"{path}: cannot read it: {error}") from error
        if not _is_signed(doc, self.key) or {k: doc.get(k) for k in self.names} != self.names:
            raise ValueError(f"{path} is not the progress of job {self.job['job_id']} signed with this Z3 key: it is not used, "
                             "and not written over")
        self.done = self.saved = {k: v for k, v in doc.items() if k != "signature"}
        return True

    def save(self, **step: Any) -> None:
        self.still_ours()
        self.done = {**self.done, **self.names, **step}
        write_text_atomic(progress_path(self.out), json.dumps(_signed(self.done, self.key), ensure_ascii=False, indent=2) + "\n")
        self.saved = self.done

    def create(self) -> None:
        """The first progress: neither file exists and they can be written, or the job is refused."""
        try:
            if self.out.exists():
                raise FileExistsError(f"{self.out} exists")
            progress_path(self.out).open("x", encoding="utf-8").close()
        except OSError as error:
            raise ValueError(f"{self.out}: the result cannot be written there ({error}): the target is not touched") from error

    # -- the lease on the database

    @property
    def step(self) -> tuple[str, str]:
        return self.record["run_id"], f"job:{self.job['job_id']}"

    def hold(self, scopes: SignedRestoreScopes, resource: str) -> None:
        self.scope = scopes.claim(resource, *self.step, Z3_EXECUTOR["id"], again=True)

    def free_untouched(self, scopes: SignedRestoreScopes, read_log: Callable[[], VerifiedLog]) -> None:
        """Release what an earlier try of this job held when it died before it changed anything: this one may be refused, or
        skipped, and nobody would. Z3 signs a job's start before the executor is called, so a log that is Z3's latest and
        tells of no snapshot and no start of the job shows that. Without that proof it stays held. RestoreScopeHeld while the
        lease is live: a job that was skipped and sealed now would never free it."""
        for row in scopes.held_by(*self.step):
            log = read_log()
            refuse_cut_back(log.events, self.countersigner)
            if any(e["event_type"] in ("snapshot_created", "sandbox_job_start") and e["payload"].get("job_id") == self.job["job_id"]
                   for e in log.events):
                return
            scopes.release(scopes.claim(row.resource, *self.step, Z3_EXECUTOR["id"], again=True))

    def left(self) -> str | None:
        """What to tell of the target while it is not as it was before the job."""
        if _as_it_was(self.done):
            return None
        return f"the target of job {self.job['job_id']} is NOT as it was before the job: " + (
            "run the same command again once its leases have run out" if _owed(self.done) else
            "it could not be put back, and its database stays held until its infrastructure_owner releases it (run release-scope)")

    def hold_again(self, scopes: SignedRestoreScopes, state: TargetState | None) -> None:
        """The lease of a job that stopped half way: taken up when its target is still to be put back, or only its release
        was missing. Not when a person released it (given_up), nor when the restore failed: then it stays held."""
        if _owed(self.done) and self.given_up(scopes) is None:
            why = "" if state is None else None
            if state is not None and "database" in self.done:
                state.use(self.done["database"])
                why = state.cannot_restore(self.job)
            if why is not None:
                raise TargetNotRestored(f"job {self.job['job_id']} is not finished, and nothing here can put its target back"
                                        f"{f' ({why})' if why else ''}: use the installation it was started with")
        mine = self.done.get("scope")
        if mine is None or self.given_up(scopes) or not (_owed(self.done) or _as_it_was(self.done)):
            return
        last, jid = scopes.unreleased(mine["resource"]), self.job["job_id"]
        if last is None or (last.run_id, last.step_id) != self.step:
            if not _owed(self.done):
                return
            raise TargetNotRestored(f"job {jid} is not finished, and this job ledger does not say that it holds {mine['resource']}: "
                                    "nothing is restored. Use the --job-ledger it was started with")
        if _owed(self.done):
            assert state is not None
            try:
                now = resource_of(state)
            except ValueError as error:
                raise TargetNotRestored(f"job {jid} is not finished and its target is NOT restored: {error}") from error
            if now != mine["resource"]:
                raise TargetNotRestored(f"job {jid} is not finished: it changed {mine['resource']}, and the driver is on {now}")
        self.hold(scopes, mine["resource"])

    def given_up(self, scopes: SignedRestoreScopes) -> str | None:
        """Who released the database in a signed statement while this job still had to put it back, or None."""
        mine = self.done.get("scope")
        if mine is None or not _owed(self.done):
            return None
        detail = scopes.overridden(mine["resource"], *self.step, mine["token"])
        return None if detail is None else \
            f"not restored by this job: the lease on {mine['resource']} was released by {who_released(detail)}"

    def let_go(self, scopes: SignedRestoreScopes) -> None:
        """Release the database when it is as it was, and the progress file says so too: the job, finished later from that
        file, would else restore what is no longer its own."""
        if self.scope is not None and _as_it_was(self.done) and _as_it_was(self.saved):
            lease, self.scope = self.scope, None
            with suppress(StaleLease):
                scopes.release(lease)

    def refuse_shared(self, state: TargetState) -> None:
        resource = self.done["scope"]["resource"]
        problem = not_alone(state, resource)
        if problem is not None:
            raise TargetNotRestored(f"{problem}. A restore of the whole database would undo their writes: the target of job "
                                    f"{self.job['job_id']} is NOT restored. Stop them, and run the same command again once this lease "
                                    "has run out")

    # -- the target

    def put_back(self, state: TargetState | None) -> None:
        """Restore the snapshot, and reset the seeds of a job that writes: whatever became of the job (docs/03 5.6)."""
        if not _owed(self.done):
            return
        assert state is not None                    # no such job starts without one, or is taken up again (hold_again)
        snapshot = self.done.get("snapshot")
        if snapshot and "restored" not in self.done:
            ok, detail = False, ""
            for _ in range(1 + RESTORE_RETRIES):
                self.still_ours()                   # a late restore would undo the work of the job after this one
                self.refuse_shared(state)
                try:
                    state.restore(snapshot["ref"])
                    ok = state.checksum() == snapshot["checksum"]
                    detail = "" if ok else "the checksum after the restore is not the snapshot's"
                except Exception as error:  # noqa: BLE001 -- a restore that failed, whatever it raised
                    detail = _text(f"{type(error).__name__}: {error}")
                if ok:
                    break
            self.save(restored={"ok": ok, "detail": detail, "at": self.clock()})
        if self.done["writes"] and "started_at" in self.done and "seeds" not in self.done \
                and self.done.get("restored", {"ok": True})["ok"]:
            self.still_ours()                       # a late reset writes to what may be another job's
            if (self.done.get("scope") or {}).get("reset_restores"):
                self.refuse_shared(state)
            try:
                state.reset_seeds(self.done.get("seeded"))
                detail = ""
            except Exception as error:  # noqa: BLE001 -- a reset that failed, whatever it raised
                detail = _text(f"{type(error).__name__}: {error}") or "it failed"
            self.save(seeds={"ok": not detail, "detail": detail, "at": self.clock()})

    def discard(self, state: TargetState | None) -> None:
        """Delete the snapshot of a job whose target is as it was. It holds the whole database; one that was not put back stays,
        for whoever has to do that."""
        if state is not None and "snapshot" in self.done and self.saved.get("restored", {"ok": False})["ok"]:
            state.discard(self.done["snapshot"]["ref"])

    # -- the log and the run record

    def _event(self, event_type: str, at: str, payload: dict[str, Any], *, actor: dict[str, str] = Z3_EXECUTOR,
               zone: str = "Z3", refs: tuple[str, ...] = ()) -> PendingEvent:
        key = f"{self.record['run_id']}:B4:{event_type}:{self.job['job_id']}"
        events = self.writer.events()
        earlier = next((e for e in events if e.get("idempotency_key") == key), None)
        return PendingEvent(event_type, _event_time(events, earlier, at), actor, "B4", zone, key,
                            {"job_id": self.job["job_id"], **payload}, payload_refs=refs)

    def _anchored(self, event: PendingEvent, tail: str | None = None) -> None:
        self.still_ours()
        note_anchor(self.record, self.writer.anchor_after(
            [event], ts=event.ts, node="B4", zone="Z1", reason=event.event_type,
            anchor_id=f"{event.event_type}-{self.job['job_id']}", countersigner=self.countersigner,
            verified_tail=tail))

    def log_snapshot(self) -> None:
        snapshot = self.done["snapshot"]
        self._anchored(self._event("snapshot_created", snapshot["at"], {"snapshot_ref": snapshot["ref"]}, actor=SNAPSHOT_SERVICE))
        self.job.update(status="SNAPSHOTTED", snapshot_ref=snapshot["ref"])
        self.persist()

    def log_start(self, tail: str | None = None) -> str:
        """The start, countersigned: Z3 refuses it when the log was cut back to an earlier anchor. `tail`: the hash the log
        ended with when it was verified for this start."""
        event = self._event("sandbox_job_start", self.done["started_at"], {})
        self._anchored(event, tail)
        self.job["status"] = "EXECUTING"
        self.persist()
        return event.ts

    def _gap(self, kind: str, reason: str) -> None:
        gap = {"kind": kind, "ref": self.job["testcase_id"], "reason": f"job {self.job['job_id']}: {reason}"}
        if gap not in self.record["gaps"]:
            self.record["gaps"].append(gap)

    def log_skip(self, reason: str, why: str, at: str) -> None:
        self._anchored(self._event("job_skipped", at, {"testcase_id": self.job["testcase_id"], "reason": reason, "detail": why},
                                   actor=RUN_CONTROLLER, zone="Z1"))
        self.job.update(status="SKIPPED", skip_reason=reason)
        self._gap(GAP_KIND.get(reason, reason), why)
        self.persist()

    def log_result(self) -> None:
        result = self.done.get("result")
        if result is None:
            self.job["status"] = "INTERRUPTED"
            self._gap("stopped", self.done.get("failed") or "it stopped before it finished")
            self.persist()
            return
        write_text_atomic(self.out, json.dumps(result, ensure_ascii=False, indent=2) + "\n")
        self._anchored(self._event("sandbox_job_end", self.done["ended_at"], {
            "outcome": result["outcome"], "testcase_sha256": self.done["testcase_sha256"],
            "artifact_sha256": result["artifact_sha256"], "result_sha256": result_pin_hash(result),
            **({"stop_state": self.done["stop_state"]} if "stop_state" in self.done else {})},
            refs=(result["request_log_sha256"], *self.done.get("replay_logs", ()))))
        ref = content_hash(result)
        self.job.update(status="EXECUTED", result_ref=ref)
        for name, value in (("testresults", ref), ("executed_jobs", self.job["job_id"])):
            if value not in self.record[name]:
                self.record[name].append(value)
        if result["outcome"] not in ("PASS", "FAIL"):
            self._gap("error", f"its result is {result['outcome']}")
        self.persist()

    def log_restore(self) -> None:
        restored = self.done["restored"]
        if restored["ok"]:
            self._anchored(self._event("snapshot_restored", restored["at"], {"verified": True}, actor=SNAPSHOT_SERVICE))
            self.job.update(restore_verified=True, **({"status": "RESTORED"} if "result" in self.done else {}))
            self.persist()
            return
        # the state of the target is unknown: the run is FAILED, and ends with its run_end anchor in the same write
        event, rid, jid = self._event("restore_failed", restored["at"], {"detail": restored["detail"]}, actor=SNAPSHOT_SERVICE), \
            self.record["run_id"], self.job["job_id"]
        self.still_ours()
        if self.record["status"] != "FAILED":
            changed = PendingEvent("run_status_changed", event.ts, RUN_CONTROLLER, "END", "Z1",
                                   f"{rid}:END:run_status_changed:restore_failed-{jid}", {"from": self.record["status"], "to": "FAILED"})
            note_anchor(self.record, self.writer.anchor_after([event, changed], ts=event.ts, node="END", zone="Z1", reason="run_end",
                                                              anchor_id="run_end", countersigner=self.countersigner))
        if "result" in self.done:
            self.job["status"] = "RESTORE_FAILED"
        self.record.update(status="FAILED", current_node=None,
                           status_reason=f"the restore of {self.done['snapshot']['ref']} after job {jid} failed: {restored['detail']}")
        self.persist()

    def record_all(self) -> None:
        """Log what the progress holds, in order; what is in the log already is not written again."""
        own_end = f"{self.record['run_id']}:B4:restore_failed:{self.job['job_id']}"
        events = self.writer.events()
        status = next((s for s in (self.record["status"], _logged_status(events)) if s in ENDED_RUN_STATES), None)
        if status and not any(e.get("idempotency_key") == own_end for e in events):
            raise AuditConflict(f"run {self.record['run_id']} ended {status} while job {self.job['job_id']} was not "
                                f"finished; its target was put back ({self.done.get('restored')}), and the log takes no more lines")
        if "skipped" in self.done:
            self.log_skip(*self.done["skipped"])
            return
        if "snapshot" in self.done:
            self.log_snapshot()
        if "started_at" in self.done:
            self.log_start()
        stop = self.done.get("stop")
        if stop:
            self._anchored(self._event("stop_condition", stop["at"], {k: v for k, v in stop.items() if k != "at"}))
        self.log_result()
        if "restored" in self.done:
            self.log_restore()
        seeds = self.done.get("seeds")
        if seeds and not seeds["ok"]:
            self._anchored(self._event("seed_reset_failed", seeds["at"], {"detail": seeds["detail"]}, actor=SNAPSHOT_SERVICE))
            self.persist()


def _refuse_foreign(state: TargetState, jid: str) -> None:
    try:
        why = state.not_ours()
    except Exception as error:
        raise ValueError(f"job {jid} is not run: whose the database is cannot be told ({type(error).__name__}: {error})") from error
    if why is not None:
        raise ValueError(f"job {jid} is not run: {why}. Check its ownership again (E-RUN-OWNERSHIP)")


def execute_job(root: Path, writer: AuditWriter, record: dict[str, Any], *, executor: Executor, state: TargetState | None,
                job_id: str, testcase: str, out: Path, clock: Callable[[], str], z3_key: Ed25519PrivateKey,
                countersigner: AnchorCountersigner, ledger: SignedJobLedger, scopes: SignedRestoreScopes,
                persist: Callable[[], None] = lambda: None,
                lease_seconds: int = LEASE_SECONDS, allow_test_keys: bool = False) -> dict[str, Any]:
    """Run the planned job `job_id` on its testcase file `testcase` (a path under `root`), or finish one that stopped half
    way; returns the job. Without a `state` no job that changes the target is started. Its result is written to `out`;
    `persist` writes the run record after each step. ValueError when
    the job is refused; StaleLease when another process has it, or another step has its database (RestoreScopeHeld);
    TargetNotRestored when the target is still changed and the same command must finish it."""
    _refuse_test_key(z3_key, allow_test_keys)
    _refuse_id("job id", job_id)
    job = (record.get("jobs") or {}).get(job_id)
    if job is None:
        raise ValueError(f"job {job_id} is not planned in run {record['run_id']} (E-RUN-JOB)")
    it = _Job(writer, record, job, out, z3_key, countersigner, clock, persist)
    held = it.load()
    if it.done.get("sealed"):                       # everything was done, and the run record written before the seal
        return job
    begun = bool(it.done.keys() & {"snapshot", "started_at", "skipped"})
    ready = None
    if not begun:
        if not held and ledger.lookup(record["run_id"], job_id) is not None:
            raise ValueError(f"job {job_id} is in the job ledger already and {progress_path(out)} does not exist: finish it with "
                             "the --out it was started with")
        at = clock()
        try:
            ready = _ready(root, writer, record, job, testcase, at, countersigner, allow_test_keys, executor, state)
        except Exception:
            with suppress(Exception):               # the refusal is what is told; what could not be shown stays held
                it.free_untouched(scopes, lambda: _read_log(root, writer, record, allow_test_keys))
            raise
        if ready.database is not None:
            assert state is not None
            resource = resource_of(state)
            _refuse_foreign(state, job_id)
            it.hold(scopes, resource)
        else:
            it.free_untouched(scopes, lambda: _read_log(root, writer, record, allow_test_keys))
    else:
        with telling_what_is_left(it.left):
            it.hold_again(scopes, state)
    try:
        if ready is not None:
            if it.scope is not None and (ready.reset_restores or job["safety_class"] == "S2"):
                assert state is not None
                shared = not_alone(state, it.scope.resource)
                if shared is not None:
                    raise ValueError(f"{shared}: it could not be restored without undoing their writes, so job {job_id} does not start")
            if not held:
                it.create()
        lease = ledger.claim(record["run_id"], job_id, "z3-executor", job["g5_record_id"])
    except STOPS:
        it.let_go(scopes)
        raise

    def still_ours() -> None:
        ledger.check(lease)
        if it.scope is not None:
            scopes.check(it.scope)

    def renew_scope() -> None:
        ledger.check(lease)                         # not kept for a process that lost its job: the one after it needs both
        if it.scope is None:
            raise StaleLease("released")
        scopes.renew(it.scope)

    it.still_ours = still_ours
    try:
        with telling_what_is_left(it.left), renewed(lambda: ledger.renew(lease), lease_seconds), \
                nullcontext() if it.scope is None else renewed(renew_scope, lease_seconds):
            it.load()                               # another process may have gone on until its lease ran out
            if ready is not None and not it.done.keys() & {"snapshot", "started_at", "skipped"}:
                scope = {} if it.scope is None else {"scope": {
                    "resource": it.scope.resource, "token": it.scope.fencing_token, "reset_restores": ready.reset_restores}}
                it.save(testcase_sha256=content_hash(ready.testcase), writes=ready.writes, **scope,
                        **({} if ready.database is None else {"database": ready.database}),
                        **({"skipped": [*ready.skip, at]} if ready.skip is not None else {}))
                if ready.skip is None:
                    try:
                        permit = SendPermit(str(ledger.path.absolute()), lease, str(stop_file(writer).absolute()))
                        _run(it, ready, executor, state, lambda: _read_log(root, writer, record, allow_test_keys), permit)
                    except StaleLease:
                        raise
                    except Exception:               # a step that could not be saved or logged: the target is put back first
                        it.put_back(state)
                        raise
            released = it.given_up(scopes)
            if released is not None:                # nothing is restored in a database that may be another's by now
                it.save(**{"restored" if "snapshot" in it.done and "restored" not in it.done else "seeds":
                           {"ok": False, "detail": released, "at": it.clock()}})
            if "skipped" not in it.done:
                it.put_back(state)
            it.let_go(scopes)
            try:
                it.record_all()
            finally:
                it.discard(state)
            it.save(sealed=True)
    except StaleLease:
        it.let_go(scopes)
        raise
    except STOPS as error:
        it.let_go(scopes)
        restored = it.done.get("restored")
        if restored is not None and not restored["ok"]:
            raise TargetNotRestored(f"{error}; and the target was NOT restored to {it.done['snapshot']['ref']}: {restored['detail']}; "
                                    "run the command again to record it") from error
        raise
    with telling_what_is_left(it.left):
        ledger.complete(lease, content_hash(it.done))   # after the last renewal: two rows at once would be signed as one
    return job


def left_by(writer: AuditWriter, record: dict[str, Any], job_id: str, out: Path, z3_key: Ed25519PrivateKey,
            countersigner: AnchorCountersigner) -> str | None:
    """What the job's signed progress says of a target that is not as it was, when the job ledger cannot be asked."""
    job = (record.get("jobs") or {}).get(job_id)
    if job is None:
        return None
    it = _Job(writer, record, job, out, z3_key, countersigner, lambda: "", lambda: None)
    try:
        it.load()
    except ValueError as error:
        return f"whether the target of job {job_id} is as it was before the job is not known ({error})"
    return it.left()


def _over(it: _Job, ready: _Ready, log: VerifiedLog, now: str) -> str | None:
    """Why the job may not start any more, or None: the run may have been aborted since the checks."""
    aborted = _aborted(it.writer, _believed(log))
    if aborted is not None:
        return f"the run was stopped before the job started ({aborted})"
    return f"the testing window ended at {ready.step.deadline}, before the job started" if _seconds(now, ready.step.deadline) <= 0 else None


def _run(it: _Job, ready: _Ready, executor: Executor, state: TargetState | None, read_log: Callable[[], VerifiedLog],
         permit: SendPermit) -> None:
    """The job itself: its build, its snapshot or its seeds, the start in the log, the executor's answer."""
    under = ready.step
    try:
        build = _build_id(executor, ready.targets, it.record["repo_commit"], ready.step, permit)
    except BuildMismatch as mismatch:
        it.save(skipped=["build_mismatch", str(mismatch), it.clock()])
        return
    if ready.writes:
        database = state
        assert database is not None                 # _ready refused the job without one
        over = _over(it, ready, read_log(), it.clock())
        if over is not None:                        # making the seeds writes to the database
            it.save(failed=over)
            return
        it.still_ours()
        try:
            seeded = _text(snapshot_text(database.setup_seeds(), "fingerprint of the seeds"))
        except Exception as error:  # noqa: BLE001 -- seeds that are not there, whatever was raised: the job does not run
            it.save(skipped=["seed_setup_failed", _text(f"{type(error).__name__}: {error}"), it.clock()])
            return
        it.save(seeded=seeded)

        def reseed() -> None:
            permit.check()
            it.still_ours()
            if "snapshot" not in it.done:
                database.reset_seeds(seeded)
                return
            it.refuse_shared(database)              # an S2 job changes more than the script puts back
            database.restore(it.done["snapshot"]["ref"])
            if database.checksum() != it.done["snapshot"]["checksum"]:
                raise ValueError("the database is not what it was before the first trial")

        under = replace(under, replay_reset=reseed)
        if ready.reseeds:
            under = replace(under, reseed=reseed)
        if (ready.database or {}).get("oracle_query") is not None:
            under = replace(under, state_of=database.oracle)
    if it.job["safety_class"] == "S2":                  # after its seeds, which are there again when it is restored
        assert it.scope is not None and state is not None
        shared = not_alone(state, it.scope.resource)    # they may have started since the checks
        if shared is not None:
            raise ValueError(f"{shared}: no snapshot is taken and job {it.job['job_id']} does not start; run the command again "
                             "once they stopped and its lease has run out")
        try:
            ref, checksum = map(_text, steady_snapshot(state.checksum, state.snapshot, state.discard))
        except Exception as error:  # noqa: BLE001 -- a snapshot that failed, whatever it raised: the job does not run
            it.save(skipped=["no_snapshot", _text(f"the snapshot failed: {type(error).__name__}: {error}"), it.clock()])
            return
        try:
            it.save(snapshot={"ref": ref, "checksum": checksum, "at": it.clock()})
        except BaseException:
            with suppress(Exception):               # the job did not start: what the file holds is what is to be put back
                it.load()
                if (it.done.get("snapshot") or {}).get("ref") != ref:       # nothing would name the snapshot
                    state.discard(ref)
            raise
        it.log_snapshot()
    log = read_log()
    now = it.clock()
    over = _over(it, ready, log, now)
    if over is not None:
        it.save(failed=over)
        return
    it.save(started_at=now)
    started = it.log_start(log.tail)                # Z3 answers before the executor is called
    try:
        seen = executor.run(dict(it.job), ready.testcase, ready.targets, under, permit)
        permit.check()                              # the proxy refused the rest, and a refusal may look like the answer wanted
        result = testresult_of(seen, ready.testcase, run_id=it.record["run_id"], job_id=it.job["job_id"], executed_at=started,
                               build_id=build)
        now = it.clock()
        step: dict[str, Any] = {"result": result, "ended_at": now, **({"stop": {**seen.stop, "at": now}} if seen.stop else {}),
                                **({"stop_state": seen.stop_state} if seen.stop_state is not None else {}),
                                **({"replay_logs": list(seen.replay_logs)} if seen.replay_logs else {})}
    except Exception as error:  # noqa: BLE001 -- the job did not finish, whatever was raised; the target is put back
        step = {"failed": _text(f"{type(error).__name__}: {error}")}
    it.save(**step)                                 # refused to a worker whose lease ran out (docs/03 section 5.8)
