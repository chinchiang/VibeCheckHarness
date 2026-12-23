# SPDX-License-Identifier: Apache-2.0
"""One B4 job from its approval to its result, recorded in the run (#303; docs/02 B4, docs/03 sections 5.5 to 5.8).

    S2       snapshot_created, sandbox_job_start, the job, sandbox_job_end, snapshot_restored / restore_failed
    S0 / S1  sandbox_job_start, the job, sandbox_job_end; the seeds are reset after a job that writes

What touches the target is behind two interfaces, Executor and TargetState. There is no real implementation yet (#304):
the command refuses without one (configured_executor, configured_target_state).

Everything that can refuse a job is checked before the target is touched. How far the job is stands in the signed
progress file beside its result (`<out>.progress`), written before and after each step on the target, and the job is held
in the Z3 job ledger while it runs. A job that stopped half way is finished with the same command: a job that started is
never run again, its snapshot is restored, and what happened is logged. The target is put back before anything is logged
about it, so a log that cannot be written does not leave it changed.

Not here: STOPPED and its resume (#307: the kill switch, or every target failing its ownership check, refuses the job),
whoami, the budget and the latency baseline (#304), and the black-box cluster of a threat with no white-box source: B5
makes it under the id the result names already (reserved_cluster_id).
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .. import policy, timeutil
from ..audit import AnchorCountersigner, AuditConflict, AuditWriter, PendingEvent
from ..errors import BuildMismatch, PolicyDenied
from ..executor import JobLease, SignedJobLedger, StaleLease
from ..keys import jsonstrict, yamlstrict
from ..keys.canonical import content_hash, result_pin_hash
from ..keys.registry import parse_dt
from ..models import validate_record
from ..safety import is_mutation
from ..snapshot import RESTORE_RETRIES
from .artifacts import PinnedSeedManifest, load_pinned_seed_manifest, require, seed_manifest_doc
from .atomic import write_text_atomic
from .jobs import approved_testcase
from .manifest import config_dir_of, config_path, note_anchor
from .target_checks import (SNAPSHOT_SERVICE, Z3_EXECUTOR, _event_time, _is_signed, _refuse_id, _refuse_test_key, _refuse_time,
                            _refuse_unwritable, _roe_in_force, _signed, _since_g0b, _text)

PROGRESS_DOMAIN = "vibecheck/job_progress/v1"
RUN_CONTROLLER = {"kind": "system", "id": "run-controller"}
LEASE_SECONDS = 120                     # renewed every quarter of it while the job runs
ENDED_RUN_STATES = ("ABORTED", "FAILED", "COMPLETED", "COMPLETED_WITH_GAPS")
RAN_OUTCOMES = ("PASS", "FAIL", "ERROR", "STOPPED", "INVALID")
GAP_KIND = {"g5_rejected": "g5_skipped"}         # the other skip reasons are gap kinds of the same name
_BUILD_ID = re.compile(r"[0-9a-f]{7,64}")


@dataclass(frozen=True)
class JobObservation:
    """What the executor saw of a job. The testresult is made from it here: what follows from the controls (INVALID,
    precondition_reached, positive_control) is worked out, never taken from the executor. `controls`: control id ->
    PASS / FAIL / ERROR / NOT_RUN."""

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
    stop_reason: str | None = None


class Executor(Protocol):
    """Runs a job against its targets through the Scope Proxy. An exception is a job that did not finish; its message is
    kept, so it must not carry a credential."""

    def observe_build_id(self, target: dict[str, Any]) -> str | None:
        """The build a target serves, read as the ROE says (target["build_identity"]); called unless its method is none."""

    def run(self, job: dict[str, Any], testcase: dict[str, Any], targets: list[dict[str, Any]], deadline: str) -> JobObservation:
        """Run the job; it sends nothing after `deadline` (the end of the testing window or of the ROE)."""


class TargetState(Protocol):
    """The ROE's database and the run's seeds. An exception is a failed step; its message is kept (no credential)."""

    def snapshot(self) -> str: ...
    def restore(self, snapshot_ref: str) -> None: ...
    def checksum(self) -> str: ...
    def reset_seeds(self) -> None: ...


class TargetNotRestored(Exception):
    """The snapshot could not be restored, and that could not be logged either: the target is still changed."""


def configured_executor() -> Executor | None:
    """The executor `run execute-job` uses: none until #304."""
    return None


def configured_target_state() -> TargetState | None:
    """The target state `run execute-job` uses: none until #304."""
    return None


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


def _aborted(writer: AuditWriter) -> str | None:
    """How the run was stopped, or None. `run abort` writes kill_switch.json beside the log and its line in the log; the
    run record a job works on does not have it."""
    events = writer.events()
    if any(e.get("event_type") == "kill_switch" for e in events):
        return "the log has a kill_switch line"
    if (writer.path.parent / "kill_switch.json").exists():
        return "kill_switch.json is set"
    status = _logged_status(events)
    return None if status == "RUNNING" else f"the log says {status}"


def _logged_status(events: list[dict[str, Any]]) -> str:
    return next((e["payload"]["to"] for e in reversed(events) if e.get("event_type") == "run_status_changed"), "RUNNING")


# ------------------------------------------------------------------ before the target is touched

@dataclass(frozen=True)
class _Ready:
    testcase: dict[str, Any]
    targets: list[dict[str, Any]]
    deadline: str
    writes: bool
    skip: tuple[str, str] | None         # (skip_reason, why)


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


def _refuse_g5(root: Path, writer: AuditWriter, record: dict[str, Any], job: dict[str, Any], roe: dict[str, Any], at: str) -> None:
    """The job's G5 approved it, as the log pins it, its signatures verify now, and `at` is in the window it was decided in."""
    from ..gates.g5_policy import verify_g5_gate_record          # gates import runs: imported where they are used
    from ..gates.writer import decided_gate_record

    jid, gid, rid = job["job_id"], job.get("g5_record_id"), record["run_id"]
    decision = next((e for e in reversed(writer.events()) if e.get("event_type") == "gate_decision"
                     and (e["payload"].get("gate"), e["payload"].get("gate_record_id")) == ("G5", gid)), None)
    if gid is None or decision is None:
        raise ValueError(f"S2 job {jid} has no G5 decision: it does not run before one approves it (E-RUN-S2)")
    kept, why = decided_gate_record(writer, decision)
    if kept is None:
        raise ValueError(f"the G5 of job {jid} cannot be read: {why}")
    if kept.get("outcome") != "APPROVED" or kept.get("job_id") != jid:
        raise ValueError(f"{gid} is not an approval of job {jid} ({kept.get('outcome')}, job {kept.get('job_id')}) (E-RUN-S2)")
    shown = {d.get("item_id"): d.get("item_sha256") for d in kept.get("decisions") or []}
    if shown.get(job["testcase_id"]) != record["artifact_hashes"].get(job["testcase_id"]):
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


def _ownership(events: list[dict[str, Any]], jobs: dict[str, Any], needed: list[str], *, s2: bool, batch: dict[str, Any],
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
    ran = [jobs[e["payload"]["job_id"]] for e in since[first:] if e.get("event_type") == "sandbox_job_start" and e.get("zone") == "Z3"]
    started = len(ran)
    if started and (s2 or any(j["safety_class"] == "S2" for j in ran)):
        raise ValueError("a job ran since the ownership check, and an S2 job is a batch of its own: check the targets again")
    if started >= batch["max_jobs"] or _seconds(event["ts"], at) > 60 * batch["max_minutes"]:
        raise ValueError(f"the batch checked at {event['ts']} is over ({started} jobs; at most {batch['max_jobs']} jobs and "
                         f"{batch['max_minutes']} minutes): check the targets again")
    failed = [t for t in needed if not last[t][2]]
    return f"{failed} failed the ownership check" if failed else None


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
           countersigner: AnchorCountersigner, allow_test_keys: bool) -> _Ready:
    """What the job needs to run now, or ValueError: nothing is written and the target is not touched."""
    jid, rid, s2 = job["job_id"], record["run_id"], job["safety_class"] == "S2"
    if record["status"] != "RUNNING":
        raise ValueError(f"run {rid} is {record['status']}: a job runs while the run is RUNNING (E-RUN-STATUS)")
    if record.get("kill_switch"):
        raise ValueError(f"the kill switch of run {rid} is set: no job runs")
    aborted = _aborted(writer)
    if aborted is not None:
        raise ValueError(f"run {rid} was stopped ({aborted}): no job runs")
    waiting = "AWAITING_G5" if s2 else "PENDING"
    if job["status"] != waiting:
        raise ValueError(f"job {jid} is {job['status']}, not {waiting}: a job runs once")
    for other in record["jobs"].values():
        if other["status"] in ("SNAPSHOTTED", "EXECUTING") or (other["snapshot_ref"] and not other["restore_verified"]):
            raise ValueError(f"job {other['job_id']} is not finished ({other['status']}, its snapshot not restored): finish it "
                             "first, with its own command")
    events = writer.events()
    roe = _roe_in_force(root, record, events)
    _refuse_time(roe, at)
    _refuse_unwritable(writer, events, at, countersigner)
    if any(e.get("event_type") == "sandbox_job_start" and e.get("zone") == "Z3" and _seconds(e["ts"], at) == 0 for e in events):
        raise ValueError(f"another job started at {at}: the results of a run are ordered by their time; run the command again")
    manifest = load_pinned_seed_manifest(root, record, consumer="B4")
    _verify_roe_again(root, record, at, manifest, allow_test_keys)
    tc = approved_testcase(root, record, testcase)
    if tc["testcase_id"] != job["testcase_id"]:
        raise ValueError(f"{testcase} is testcase {tc['testcase_id']}, job {jid} is planned on {job['testcase_id']}")
    if tc["tool_binding"]["kind"] == "MANUAL":
        raise ValueError(f"testcase {tc['testcase_id']} is MANUAL: a person does it, it is never sent to B4")
    if tc["artifact_sha256"] is None:
        raise ValueError(f"testcase {tc['testcase_id']} has no artifact (artifact_sha256 is null): there is nothing to run")
    needed = list(tc["target_ids"])
    toolkit = yamlstrict.load((config_path(root, config_dir_of(record)) / "toolkit.yaml").read_text(encoding="utf-8"))
    windows, not_after = roe["validity"].get("windows") or [], timeutil.parse_dt(roe["validity"]["not_after"])
    end = timeutil.window_end(timeutil.parse_dt(at), windows)
    skip = None
    if s2:
        _refuse_g5(root, writer, record, job, roe, at)
        access = roe.get("db_access") or {}
        if not access.get("target_id") or access.get("snapshot_method") == "none":
            raise ValueError("the ROE allows no snapshot of a database (db_access): no S2 job runs under it")
        needed += [access["target_id"]] if access["target_id"] not in needed else []
        drill = _drill(events, access["target_id"], toolkit["restore_drill_interval_days"], at)
        skip = ("no_snapshot", drill) if drill else None
    unowned = _ownership(events, record["jobs"], needed, s2=s2, batch=toolkit["b4_batch"], at=at)
    if unowned:
        skip = ("ownership_failed", unowned)
    elif tc.get("seed_manifest_ref") and any(e.get("event_type") == "seed_reset_failed" for e in events):
        skip = ("seed_reset_failed", "the seeds could not be reset after an earlier job")
    targets = {t["id"]: t for t in roe["targets"]}
    # an unproven read counts as a write: resetting the seeds once too often changes nothing
    writes = job["safety_class"] != "S0" and any(is_mutation(r, None, seed_manifest_doc(manifest)) for r in tc["request_allowlist"])
    return _Ready(tc, [targets[t] for t in tc["target_ids"]], min(t for t in (end, not_after) if t is not None).isoformat(),
                  writes, skip)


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


def _build_id(executor: Executor, targets: list[dict[str, Any]], commit: str) -> str | None:
    """The build the job's targets serve, or BuildMismatch when one that can say does not serve the run's commit."""
    from ..nodes import check_build_identity          # nodes import runs: imported where it is used

    seen = None
    for target in targets:
        if target["build_identity"]["method"] == "none":
            continue
        try:
            got = _text(executor.observe_build_id(target) or "").strip().lower()
        except Exception as error:  # noqa: BLE001 -- a build that cannot be read is not the run's commit
            raise BuildMismatch(f"{target['id']}: {type(error).__name__}: {_text(error)}") from error
        check_build_identity(got, commit)
        if not _BUILD_ID.fullmatch(got):
            raise BuildMismatch(f"{target['id']}: {got!r} is not a build id")
        seen = seen or got
    return seen


# ------------------------------------------------------------------ the steps

class _Job:
    """One job on its way: `done` is the signed progress, saved at each step; the run record and the log follow it."""

    def __init__(self, writer: AuditWriter, record: dict[str, Any], job: dict[str, Any], out: Path, key: Ed25519PrivateKey,
                 countersigner: AnchorCountersigner, clock: Callable[[], str], persist: Callable[[], None]) -> None:
        self.writer, self.record, self.job, self.out, self.key = writer, record, job, out, key
        self.countersigner, self.clock, self.persist = countersigner, clock, persist
        self.done: dict[str, Any] = {}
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
        self.done = {k: v for k, v in doc.items() if k != "signature"}
        return True

    def save(self, **step: Any) -> None:
        self.still_ours()
        self.done = {**self.done, **self.names, **step}
        write_text_atomic(progress_path(self.out), json.dumps(_signed(self.done, self.key), ensure_ascii=False, indent=2) + "\n")

    def create(self) -> None:
        """The first progress: neither file exists and they can be written, or the job is refused."""
        try:
            if self.out.exists():
                raise FileExistsError(f"{self.out} exists")
            progress_path(self.out).open("x", encoding="utf-8").close()
        except OSError as error:
            raise ValueError(f"{self.out}: the result cannot be written there ({error}): the target is not touched") from error

    # -- the target

    def put_back(self, state: TargetState) -> None:
        """Restore the snapshot, and reset the seeds of a job that writes: whatever became of the job (docs/03 5.6)."""
        snapshot = self.done.get("snapshot")
        if snapshot and "restored" not in self.done:
            ok, detail = False, ""
            for _ in range(1 + RESTORE_RETRIES):
                self.still_ours()                   # a late restore would undo the work of the job after this one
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
            try:
                state.reset_seeds()
                detail = ""
            except Exception as error:  # noqa: BLE001 -- a reset that failed, whatever it raised
                detail = _text(f"{type(error).__name__}: {error}") or "it failed"
            self.save(seeds={"ok": not detail, "detail": detail, "at": self.clock()})

    # -- the log and the run record

    def _event(self, event_type: str, at: str, payload: dict[str, Any], *, actor: dict[str, str] = Z3_EXECUTOR,
               zone: str = "Z3", refs: tuple[str, ...] = ()) -> PendingEvent:
        key = f"{self.record['run_id']}:B4:{event_type}:{self.job['job_id']}"
        events = self.writer.events()
        earlier = next((e for e in events if e.get("idempotency_key") == key), None)
        return PendingEvent(event_type, _event_time(events, earlier, at), actor, "B4", zone, key,
                            {"job_id": self.job["job_id"], **payload}, payload_refs=refs)

    def _anchored(self, event: PendingEvent) -> None:
        self.still_ours()
        note_anchor(self.record, self.writer.anchor_after(
            [event], ts=event.ts, node="B4", zone="Z1", reason=event.event_type,
            anchor_id=f"{event.event_type}-{self.job['job_id']}", countersigner=self.countersigner))

    def log_snapshot(self) -> None:
        snapshot = self.done["snapshot"]
        self._anchored(self._event("snapshot_created", snapshot["at"], {"snapshot_ref": snapshot["ref"]}, actor=SNAPSHOT_SERVICE))
        self.job.update(status="SNAPSHOTTED", snapshot_ref=snapshot["ref"])
        self.persist()

    def log_start(self) -> str:
        event = self._event("sandbox_job_start", self.done["started_at"], {})
        self.writer.append(event.event_type, ts=event.ts, actor=event.actor, node=event.node, zone=event.zone,
                           idempotency_key=event.idempotency_key, payload=event.payload)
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
            "artifact_sha256": result["artifact_sha256"], "result_sha256": result_pin_hash(result)},
            refs=(result["request_log_sha256"],)))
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
        self.log_result()
        if "restored" in self.done:
            self.log_restore()
        seeds = self.done.get("seeds")
        if seeds and not seeds["ok"]:
            self._anchored(self._event("seed_reset_failed", seeds["at"], {"detail": seeds["detail"]}, actor=SNAPSHOT_SERVICE))
            self.persist()


@contextmanager
def _renewed(ledger: SignedJobLedger, lease: JobLease, seconds: int) -> Iterator[None]:
    """Keep the job's lease alive while the target is worked on. A renewal the ledger could not answer (locked, an I/O
    error) is tried again at the next turn; only a lease that is lost ends it."""
    stop = threading.Event()

    def renew() -> None:
        while not stop.wait(seconds / 4):
            try:
                ledger.renew(lease)
            except StaleLease:                      # ledger.check() says so before anything is written
                return
            except Exception:  # noqa: BLE001 -- three more turns before the lease runs out
                continue

    thread = threading.Thread(target=renew, daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()
        thread.join()


def execute_job(root: Path, writer: AuditWriter, record: dict[str, Any], *, executor: Executor, state: TargetState, job_id: str,
                testcase: str, out: Path, clock: Callable[[], str], z3_key: Ed25519PrivateKey,
                countersigner: AnchorCountersigner, ledger: SignedJobLedger, persist: Callable[[], None] = lambda: None,
                lease_seconds: int = LEASE_SECONDS, allow_test_keys: bool = False) -> dict[str, Any]:
    """Run the planned job `job_id` on its testcase file `testcase` (a path under `root`), or finish one that stopped half
    way; returns the job. Its result is written to `out`; `persist` writes the run record after each step. ValueError when
    the job is refused; StaleLease when another process has it."""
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
        ready = _ready(root, writer, record, job, testcase, at, countersigner, allow_test_keys)
        if not held:
            it.create()
    lease = ledger.claim(record["run_id"], job_id, "z3-executor", job["g5_record_id"])
    it.still_ours = lambda: ledger.check(lease)
    try:
        with _renewed(ledger, lease, lease_seconds):
            it.load()                               # another process may have gone on until its lease ran out
            if ready is not None and not it.done.keys() & {"snapshot", "started_at", "skipped"}:
                it.save(testcase_sha256=content_hash(ready.testcase), writes=ready.writes,
                        **({"skipped": [*ready.skip, at]} if ready.skip is not None else {}))
                if ready.skip is None:
                    try:
                        _run(it, ready, executor, state)
                    except StaleLease:
                        raise
                    except Exception:               # a step that could not be saved or logged: the target is put back first
                        it.put_back(state)
                        raise
            if "skipped" not in it.done:
                it.put_back(state)
            it.record_all()
            it.save(sealed=True)
    except StaleLease:
        raise
    except Exception as error:
        restored = it.done.get("restored")
        if restored is not None and not restored["ok"]:
            raise TargetNotRestored(f"{error}; and the target was NOT restored to {it.done['snapshot']['ref']}: {restored['detail']}; "
                                    "run the command again to record it") from error
        raise
    ledger.complete(lease, content_hash(it.done))   # after the last renewal: two rows at once would be signed as one
    return job


def _run(it: _Job, ready: _Ready, executor: Executor, state: TargetState) -> None:
    """The job itself: its build, its snapshot, the start in the log, the executor's answer."""
    try:
        build = _build_id(executor, ready.targets, it.record["repo_commit"])
    except BuildMismatch as mismatch:
        it.save(skipped=["build_mismatch", str(mismatch), it.clock()])
        return
    if it.job["safety_class"] == "S2":
        try:
            checksum, ref = _text(state.checksum()), _text(state.snapshot())
            if not ref or not checksum:
                raise ValueError("the snapshot has no reference or no checksum")
        except Exception as error:  # noqa: BLE001 -- a snapshot that failed, whatever it raised: the job does not run
            it.save(skipped=["no_snapshot", _text(f"the snapshot failed: {type(error).__name__}: {error}"), it.clock()])
            return
        it.save(snapshot={"ref": ref, "checksum": checksum, "at": it.clock()})
        it.log_snapshot()
    aborted = _aborted(it.writer)                   # it may have been aborted since the checks
    if aborted is not None:
        it.save(failed=f"the run was stopped before the job started ({aborted})")
        return
    now = it.clock()
    if _seconds(now, ready.deadline) <= 0:
        it.save(failed=f"the testing window ended at {ready.deadline}, before the job started")
        return
    it.save(started_at=now)
    started = it.log_start()
    try:
        seen = executor.run(dict(it.job), ready.testcase, ready.targets, ready.deadline)
        result = testresult_of(seen, ready.testcase, run_id=it.record["run_id"], job_id=it.job["job_id"], executed_at=started,
                               build_id=build)
        step: dict[str, Any] = {"result": result, "ended_at": it.clock()}
    except Exception as error:  # noqa: BLE001 -- the job did not finish, whatever was raised; the target is put back
        step = {"failed": _text(f"{type(error).__name__}: {error}")}
    it.save(**step)                                 # refused to a worker whose lease ran out (docs/03 section 5.8)
