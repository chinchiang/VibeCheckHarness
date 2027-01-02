# SPDX-License-Identifier: Apache-2.0
"""G0a, G0b and G1 gate writers (see the package docstring)."""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..audit import AnchorCountersigner, AuditConflict, AuditWriter, PendingEvent
from ..keys import crypto, yamlstrict
from ..keys.canonical import approval_hash, content_hash, invariants_approval_hash, set_digest, signing_payload
from ..keys.registry import (MAX_CLOCK_SKEW, by_fingerprint, parse_dt, registry_problems, signatory_problems, signature_ok, test_only_keys,
                             test_only_private_name)
from .. import policy, timeutil
from ..models import validate_record
from ..runs.artifacts import ArtifactBlocked, require
from ..runs.atomic import write_bytes_atomic, write_text_atomic
from ..runs.manifest import config_dir_of, config_path, note_anchor
from .decisions import validate_decisions

RUN_CONTROLLER = {"kind": "system", "id": "run-controller"}
GATE_MAX_ROUNDS = {"G1": 3, "G3": 3, "G4": 2}      # docs/02 section 1.4 (E-GATE-ROUND); every other gate decides once
GATES_DIR = "gates"                                # beside the run's audit log, one folder for each run
GATE_SERVICE = {"kind": "system", "id": "gate-service"}


def _config(root: Path, record: dict[str, Any]) -> Path:
    # the directory the run was started with (config_refs), not a second, separately given one
    return config_path(root, config_dir_of(record))


def _load(root: Path, record: dict[str, Any], name: str) -> Any:
    return yamlstrict.load((_config(root, record) / name).read_text(encoding="utf-8"))


def _initiator(record: dict[str, Any]) -> str:
    if not record["initiators"]:
        raise ValueError(f"run {record['run_id']} has no initiator: claim it first (claim_run)")
    return str(record["initiators"][0])


def _local_key(countersigner: AnchorCountersigner) -> dict[str, Ed25519PrivateKey]:
    """The Z3 key when the countersigner holds it in this process (LocalCountersigner), so that a published TEST ONLY key
    is refused before anything is written; a countersigner in another process answers for its own key."""
    key = getattr(countersigner, "key", None)
    return {"z3_key": key} if isinstance(key, Ed25519PrivateKey) else {}


def _decide(writer: AuditWriter, record: dict[str, Any], gate_record: dict[str, Any], *, node: str, at: str,
            countersigner: AnchorCountersigner, before: Sequence[PendingEvent] = ()) -> None:
    """Write the events `before` the decision, the gate_decision and its anchor together, or nothing (#264): a
    countersigner that fails leaves the log and the run record as they were, so the gate is decided again.

    A decision the log holds already for this gate record (a write after it failed: G0b's end, the run record) is held
    again only as the same decision (#269): another one, at another time or on other documents, is refused
    (AuditConflict) and nothing is written."""
    rid, gid = record["run_id"], gate_record["gate_record_id"]
    problems = round_problems(gate_record["gate"], gate_record["round"])
    if problems:
        raise ValueError("; ".join(problems))
    for logged in writer.events():
        if (logged["event_type"] == "gate_decision" and logged["payload"].get("gate_record_id") == gid
                and logged["payload"].get("gate_record_sha256") != content_hash(gate_record)):
            raise AuditConflict(f"gate record {gid} was decided at {logged['ts']} in the log (seq {logged['seq']}) and "
                                f"this decision is not that one: hold the step again at {logged['ts']} (no --at takes it)")
    decision = PendingEvent("gate_decision", at, GATE_SERVICE, node, "Z1", f"{rid}:{node}:{gid}",
                            {"gate": gate_record["gate"], "gate_record_id": gid, "outcome": gate_record["outcome"],
                             "gate_record_sha256": content_hash(gate_record)})
    # kept before the decision is anchored: a record kept for a decision the log never took is not read (its hash is
    # not pinned), while a decision the log took with no record kept would stop every later G5 of the run (#250)
    keep_gate_record(writer, gate_record)
    note_anchor(record, writer.anchor_after([*before, decision], ts=at, node=node, zone="Z1", reason="gate_decision",
                                            countersigner=countersigner, anchor_id=gid))
    entry = {
        "gate": gate_record["gate"], "gate_record_id": gid, "outcome": gate_record["outcome"], "round": gate_record["round"],
        "subject_hash": gate_record["artifact"]["sha256"], "job_id": gate_record.get("job_id"), "opened_at": gate_record["opened_at"],
        "decided_at": gate_record["timestamp"],
    }
    # the run record lists its gates in the order they were opened (E-RUN-GATES): a gate that was open when the run was
    # SUSPENDED is decided after the G0a the resume verified again, and stands before it (#264)
    opened = timeutil.parse_dt(entry["opened_at"])
    if any(g.get("gate_record_id") == gid for g in record["gate_records"]):
        return                       # held again (#269): the log took this very decision, and the run record lists it
    later = [at for at, g in enumerate(record["gate_records"]) if timeutil.parse_dt(g["opened_at"]) > opened]
    record["gate_records"].insert(later[0] if later else len(record["gate_records"]), entry)


def round_problems(gate: str, round_: Any) -> list[str]:
    """Why a gate record of `gate` may not have this round: the redraft limits of docs/02 section 1.4 (E-GATE-ROUND).
    The runtime writes round 1 only (it has no redraft), so this guards the records it writes, not a path it takes."""
    limit = GATE_MAX_ROUNDS.get(gate, 1)
    if type(round_) is not int or not 1 <= round_ <= limit:
        return [f"{gate} round {round_!r} is outside 1..{limit}, the redraft limit of docs/02 section 1.4 (E-GATE-ROUND)"]
    return []


def kept_gate_record_path(writer: AuditWriter, gate_record_id: str) -> Path:
    """Where the run's gate record is kept: by run, as the logs of several runs may share a folder and a gate record id
    is unique within its run only (run and gate record ids are [0-9A-Za-z-], by their schemas)."""
    return writer.path.parent / GATES_DIR / writer.run_id / f"{gate_record_id}.json"


def keep_gate_record(writer: AuditWriter, gate_record: dict[str, Any]) -> Path:
    """Keep the whole gate record beside the run's audit log, where a later gate reads it (a G5 its G4, #250); the
    gate_decision in the log pins its content hash, so a copy changed afterwards is not taken for it."""
    path = kept_gate_record_path(writer, gate_record["gate_record_id"])
    path.parent.mkdir(parents=True, exist_ok=True)
    write_text_atomic(path, json.dumps(gate_record, ensure_ascii=False, sort_keys=True, indent=2) + "\n")
    return path


def decided_gate_record(writer: AuditWriter, decision: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    """The kept gate record a gate_decision of the log pins, or None and why it cannot be taken for it."""
    gid = decision["payload"].get("gate_record_id")
    path = kept_gate_record_path(writer, gid)
    try:
        kept = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return None, f"{gid} is not kept at {path}: {exc}"
    if not isinstance(kept, dict) or content_hash(kept) != decision["payload"].get("gate_record_sha256"):
        return None, f"{path} is not the gate record {gid} the log pins (seq {decision.get('seq')}): it was changed"
    return kept, None


def g5_g4_problems(writer: AuditWriter, record: dict[str, Any], *, g4_gate_record_id: str, job_id: str | None,
                   opened_at: str, approvers: Sequence[Approver]) -> list[str]:
    """Why a G5 opened at `opened_at` may not name `g4_gate_record_id` (E-G5-G4, checks_gates.g5_g4_link), found before
    it is written: the G4 is a G4 this run decided before the G5 opened, it is the latest G4 decision on the job's
    testcase when the G5 opened and accepts it, and nobody approves both. The testcase is the one the run record gives
    the job (record["jobs"], written by runs.jobs.plan_job); a G5 whose job is not there names no testcase and is refused
    (#295: until then the run's latest APPROVED G4 stood in for it, which the validator never accepted)."""
    rid, ref = record["run_id"], g4_gate_record_id
    decisions = [e for e in writer.events() if e["event_type"] == "gate_decision"]
    named = [e for e in decisions if e["payload"].get("gate_record_id") == ref]
    if not named or named[-1]["payload"].get("gate") != "G4":
        return [f"g4_gate_record_id {ref!r} is not a G4 run {rid} decided (E-G5-G4)"]
    g4, why = decided_gate_record(writer, named[-1])
    if g4 is None:
        return [f"{why} (E-G5-G4)"]
    problems = []
    opened = timeutil.parse_dt(opened_at)
    if g4.get("run_id") != rid or g4.get("gate") != "G4":
        problems.append(f"{ref} is a {g4.get('gate')} of run {g4.get('run_id')}, not a G4 of run {rid} (E-G5-G4)")
    decided = timeutil.parse_dt(named[-1]["ts"])
    if opened is None or decided is None or decided > opened:
        problems.append(f"{ref} was decided at {named[-1]['ts']}, after this G5 opened at {opened_at} (E-G5-G4)")
    testcase = ((record.get("jobs") or {}).get(job_id) or {}).get("testcase_id") if job_id else None
    latest: tuple[Any, Any] | None = None
    for e in decisions:                                          # receive order, as derive.g4_state walks them
        at = timeutil.parse_dt(e["ts"])
        if e["payload"].get("gate") != "G4" or e["payload"].get("outcome") == "EXPIRED" or opened is None \
                or at is None or at > opened:
            continue
        kept, why = decided_gate_record(writer, e)
        if kept is None:
            problems.append(f"{why} (E-G5-G4)")
            continue
        for x in kept.get("decisions") or []:
            if testcase is not None and isinstance(x, dict) and x.get("item_id") == testcase:
                latest = (kept.get("gate_record_id"), x.get("decision"))
    if latest != (ref, "accept"):
        on = f"testcase {testcase}" if testcase is not None else f"job {job_id!r}, which names no testcase of the run"
        problems.append(f"{ref} is not the latest G4 decision on {on} when this G5 opened, or does not accept it "
                        f"(latest: {latest}) (E-G5-G4)")
    both = {a.person_id for a in approvers} & {a.get("person_id") for a in g4.get("approvers") or [] if isinstance(a, dict)}
    if both:
        problems.append(f"{sorted(both)} approved both the G4 {ref} and this G5 (E-G5-G4)")
    return problems


def g5_job_problems(record: dict[str, Any], job_id: str | None, gate_record_id: str) -> list[str]:
    """Why a G5 may not decide `job_id` (E-G5-JOB, checks_gates): the job is an S2 job of the run record, planned at
    AWAITING_G5 (runs.jobs.plan_job) and not decided by another G5. A G5 held again for its own job (#269) is that job's
    decision, whatever it made of the job."""
    job = (record.get("jobs") or {}).get(job_id) if job_id else None
    if not isinstance(job, dict) or job.get("safety_class") != "S2":
        return [f"job {job_id!r} is not an S2 job of run {record['run_id']}: plan it first (vibecheck run plan-job) (E-G5-JOB)"]
    if job.get("g5_record_id") not in (None, gate_record_id):
        return [f"job {job_id} was decided by the G5 {job['g5_record_id']}: a G5 decides one job once (E-G5-JOB)"]
    if job.get("g5_record_id") is None and job.get("status") != "AWAITING_G5":
        return [f"job {job_id} is {job.get('status')}: a G5 decides an S2 job AWAITING_G5 (E-G5-JOB)"]
    return []


def note_g5_decision(record: dict[str, Any], gate_record: dict[str, Any]) -> None:
    """The job a G5 decided, as the validator reads it (checks_runs.s2_not_run, G5_SKIP_OUTCOME): an APPROVED G5 is the
    job's g5_record_id and the job waits for B4; a REJECTED one skips it (g5_rejected). NEEDS_INFO decides nothing yet."""
    job = record["jobs"][gate_record["job_id"]]
    if gate_record["outcome"] == "APPROVED":
        job["g5_record_id"] = gate_record["gate_record_id"]
    elif gate_record["outcome"] == "REJECTED":
        job.update(g5_record_id=gate_record["gate_record_id"], status="SKIPPED", skip_reason="g5_rejected")


def g4_threat_problems(writer: AuditWriter, record: dict[str, Any], threats: dict[str, Any]) -> list[str]:
    """Why a G4 may not decide the testcases `threats` (testcase id -> its threat_id), found before it is written: a
    testcase reaches G4 only after this run's G3 accepted its threat (E-RUN-G3, checks_runs; any accept in a G3 record of
    the run that did not expire, read from the records the log pins). A G4 adds every testcase it decides to the run's
    testcase_ids (#295), so one on a threat G3 did not accept would leave the run E-RUN-G3."""
    accepted: set[Any] = set()
    problems = []
    for e in writer.events():
        if e["event_type"] != "gate_decision" or e["payload"].get("gate") != "G3" or e["payload"].get("outcome") == "EXPIRED":
            continue
        kept, why = decided_gate_record(writer, e)
        if kept is None:
            problems.append(f"{why}: the threats the run's G3 accepted cannot be told (E-RUN-G3)")
            continue
        accepted |= {x.get("item_id") for x in kept.get("decisions") or [] if isinstance(x, dict) and x.get("decision") == "accept"}
    problems += [f"testcase {tcid}'s threat {th} has no accept in a G3 of run {record['run_id']}: decide the threat at G3 "
                 "first (E-RUN-G3)" for tcid, th in threats.items() if th not in accepted]
    return problems


def note_g4_decision(writer: AuditWriter, record: dict[str, Any], gate_record: dict[str, Any]) -> None:
    """The run record after a G4: every testcase a G4 decided is one of the run's testcase_ids, and
    approved_testcase_ids are those whose latest decision, over the G4 records the log pins, is accept (E-RUN-G4, the
    rule of derive.g4_state; EXPIRED records decide nothing). artifact_hashes holds each testcase as G4 last showed it,
    and testplan_ref their set digest (expectations: approval hash of each testcase, set digest of the run's
    testcases)."""
    ids = list(record.get("testcase_ids") or [])
    ids += [x["item_id"] for x in gate_record["decisions"] if x["item_id"] not in ids]
    latest: dict[str, Any] = {}
    for e in writer.events():
        if e["event_type"] != "gate_decision" or e["payload"].get("gate") != "G4" or e["payload"].get("outcome") == "EXPIRED":
            continue
        kept, why = decided_gate_record(writer, e)
        if kept is None:
            raise ValueError(f"{why}: the testcases the run's G4 approved cannot be told")
        latest.update({x["item_id"]: x["decision"] for x in kept.get("decisions") or [] if isinstance(x, dict)})
    record["testcase_ids"] = ids
    record["approved_testcase_ids"] = [t for t in ids if latest.get(t) == "accept"]
    hashes = dict(record.get("artifact_hashes") or {})
    hashes.update({x["item_id"]: x["item_sha256"] for x in gate_record["decisions"]})
    record["artifact_hashes"] = {t: hashes[t] for t in ids}
    record["testplan_ref"] = set_digest([{"id": t, "sha256": hashes[t]} for t in ids])


def g5_escalation(writer: AuditWriter, record: dict[str, Any], logs: Sequence[Path] | None = None) -> str | None:
    """The run and seq of an anchored spot_check_result that overturned a G5 decision (item_kind g5, outcome
    overturned) in another run of the same engagement, received before this run started, or None: from then on every G5
    of the engagement needs two distinct security reviewers (docs/02 section 1.6, E-G5-TWO-PERSON; the same rule as
    checks_gates.g5_escalation). The other runs' logs are looked for where run logs are kept: the graph's
    <state>/runs/<run_id>/ folders beside this run's, and the .jsonl files in this log's own folder (the step-by-step
    commands take any --audit-log path)."""
    own = writer.events()
    start = timeutil.parse_dt(own[0]["ts"]) if own else None
    if start is None:
        return None
    if logs is None:
        logs = sorted({*writer.path.parent.parent.glob(f"*/{writer.path.name}"), *writer.path.parent.glob("*.jsonl")})
    for log in logs:
        if log.resolve() == writer.path.resolve():
            continue
        try:
            events = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]
        except (OSError, ValueError):
            continue
        events = [e for e in events if isinstance(e, dict)]
        if not events or events[0].get("run_id") == record["run_id"] \
                or events[0].get("engagement_id") != record["engagement_id"]:
            continue
        last_anchor = max((i + 1 for i, e in enumerate(events) if e.get("event_type") == "audit_anchor"), default=0)
        for e in events:
            p = e.get("payload") if isinstance(e.get("payload"), dict) else {}
            if e.get("event_type") == "spot_check_result" and p.get("item_kind") == "g5" \
                    and p.get("outcome") == "overturned" and type(e.get("seq")) is int and e["seq"] < last_anchor:
                at = timeutil.parse_dt(e["ts"]) if isinstance(e.get("ts"), str) else None
                if at is not None and at < start:
                    return f"{events[0].get('run_id')}#{e['seq']}"
    return None


def anchored_decision_time(root: Path, writer: AuditWriter, record: dict[str, Any], gate_record_id: str, *,
                           allow_test_keys: bool = False) -> str | None:
    """The time of the gate_decision the log holds for `gate_record_id`, when an anchor follows it and the log verifies
    against the run's key registry and toolkit (audit.trust.verified_bytes); otherwise None (#287). A step held again
    with no --at takes it (#269): a decision line nobody anchored, or a log that does not verify, gives it no time."""
    from ..audit.trust import verified_bytes
    from ..errors import IntegrityError

    events = writer.events()
    decided = [e for e in events if e["event_type"] == "gate_decision"
               and e["payload"].get("gate_record_id") == gate_record_id]
    if not decided:
        return None
    seq = decided[-1]["seq"]
    if not any(e["event_type"] == "audit_anchor" and e["seq"] > seq for e in events):
        return None
    try:
        verified_bytes(writer.path, run_id=record["run_id"], engagement_id=record["engagement_id"],
                       registry=_load(root, record, "key-registry.yaml"), toolkit=_load(root, record, "toolkit.yaml"),
                       allow_test_keys=allow_test_keys)
    except (IntegrityError, OSError, ValueError):
        return None
    return str(decided[-1]["ts"])


def _refuse_test_keys(allow_test_keys: bool, **keys: Ed25519PrivateKey) -> None:
    """A private key handed to a gate must not be one of the published TEST ONLY keys (anyone can sign with those)."""
    for label, key in keys.items():
        name = None if allow_test_keys else test_only_private_name(key)
        if name is not None:
            raise ValueError(f"{label} is the published TEST ONLY key {name!r}: it proves nothing (allow_test_keys is for tests)")


def verify_g0a(root: Path, writer: AuditWriter, record: dict[str, Any], *, gate_record_id: str, opened_at: str, at: str,
               countersigner: AnchorCountersigner, allow_test_keys: bool = False) -> dict[str, Any]:
    """Verify the engagement's signatures, log the G0a decision and return the gate record (VERIFIED or VERIFY_FAILED).

    VERIFIED means what the validator means by it, and no less (2026-12-07 review R1-R3): the key registry is the one the
    toolkit pins and the organisation root signed; every signatory of the engagement signed, with their own key, in their
    role, and nobody else did; the keys were valid when the engagement was issued and, the first time this engagement is
    verified, are still valid now (issued_at is self-declared: vchlib check_backdating); and, unless allow_test_keys,
    the registry trusts none of the published TEST ONLY keys.

    signer_results lists the signatures on the document with the outcome of each at issued_at, as the validator
    recomputes it (E-GATE-G0-VERIFY). Anything else that fails the verification is a `reason`: on the signature it is
    about, or on the first entry when it is about the registry or a signatory who did not sign."""
    status = record["status"]
    if status != "RUNNING":
        # a gate is decided while the run is RUNNING (E-RUN-STATUS): a SUSPENDED run is resumed first, then verified
        raise ValueError(f"run {record['run_id']} is {status}: G0a is verified while the run is RUNNING")
    _refuse_test_keys(allow_test_keys, **_local_key(countersigner))
    rid = record["run_id"]
    engagement, registry, toolkit = (_load(root, record, name) for name in ("engagement.yaml", "key-registry.yaml", "toolkit.yaml"))
    signatures = [s for s in engagement.get("signatures") or [] if isinstance(s, dict)]
    if not signatures:
        raise ValueError("engagement.yaml carries no signature: there is nothing for G0a to verify")
    payload, signed_at, now = signing_payload(engagement), parse_dt(engagement.get("issued_at")), parse_dt(at)
    subject = content_hash(engagement)
    first_time = not any(g["gate"] == "G0a" and g["outcome"] == "VERIFIED" and g["subject_hash"] == subject
                         for g in record["gate_records"])
    reasons, missing = signatory_problems(registry, payload, signatures, engagement.get("signatories") or [], signed_at)
    oks = [signature_ok(registry, payload, sig, signed_at) for sig in signatures]
    for sig, ok, why in zip(signatures, oks, reasons):
        if ok and first_time and not signature_ok(registry, payload, sig, now):
            why.append("key_not_valid_at_verification")
    general = registry_problems(registry, toolkit) + missing
    if engagement.get("key_registry_ref") != registry.get("registry_id"):
        general.append("engagement_registry_location")
    if signed_at is not None and now is not None and signed_at > now + MAX_CLOCK_SKEW:
        general.append("issued_at_in_future")
    validity = engagement.get("validity") if isinstance(engagement.get("validity"), dict) else {}
    v_nb, v_na = parse_dt(validity.get("not_before")), parse_dt(validity.get("not_after"))
    if now is None or v_nb is None or v_na is None or not (v_nb <= now <= v_na):
        general.append("engagement_outside_validity")
    general += [] if allow_test_keys else [f"test_only_key:{name}" for name in test_only_keys(registry)]
    reasons[0] = general + reasons[0]
    verified = all(oks) and not any(reasons)
    trusted = [] if general else [sig.get("signer") for sig, ok, why in zip(signatures, oks, reasons) if ok and not why]
    results = [{"person_id": sig.get("signer"), "key_fingerprint": sig.get("key_fingerprint"), "ok": ok,
                "reason": "; ".join(why) or None} for sig, ok, why in zip(signatures, oks, reasons)]
    # G0a is verified again at every start and resume (docs/02 section 1.6): each verification of the run has its own
    # number, so its events are new ones, while the same verification run again (a restarted node) repeats its keys.
    nth = 1 + sum(1 for g in record["gate_records"] if g["gate"] == "G0a")
    before = [PendingEvent("config_loaded", opened_at, RUN_CONTROLLER, "G0a", "Z1", f"{rid}:G0a:config_loaded:{nth}",
                           {"file": "toolkit.yaml"}),
              PendingEvent("key_registry_loaded", opened_at, RUN_CONTROLLER, "G0a", "Z1",
                           f"{rid}:G0a:key_registry_loaded:{nth}", {"version": registry["version"]}),
              PendingEvent("engagement_verified", at, GATE_SERVICE, "G0a", "Z1", f"{rid}:G0a:engagement_verified:{nth}",
                           {"engagement_id": engagement["engagement_id"], "signers": trusted})]
    gate_record = {
        "gate_record_id": gate_record_id, "gate": "G0a", "engagement_id": engagement["engagement_id"], "run_id": rid,
        "round": 1, "artifact": {"kind": "engagement", "sha256": subject}, "job_id": None, "g4_gate_record_id": None,
        # nobody claims a Lane A run (it has no G1, docs/02 section 1.5): its G0a has no initiator, as the bundle's example
        "initiator": None if record["run_kind"] == "lane_a" else _initiator(record),
        "approvers": [{"person_id": s["person_id"], "role": s["role"], "key_fingerprint": s["key_fingerprint"]}
                      for s in engagement.get("signatories") or []],
        "outcome": "VERIFIED" if verified else "VERIFY_FAILED",
        "decisions": [{"item_id": engagement["engagement_id"], "item_sha256": subject,
                       "decision": "accept" if verified else "reject", "risk_override": None, "note": None,
                       "carried_from": None}],
        "gb": None,
        "verification": {"document_ref": subject, "key_registry_version": registry["version"], "signer_results": results},
        "opened_at": opened_at, "timestamp": at, "signatures": [],
    }
    validate_record("gate-record", gate_record)
    _decide(writer, record, gate_record, node="G0a", at=at, countersigner=countersigner, before=before)
    return gate_record


SEED_MANIFEST = "seed-manifest.yaml"
G0B_DECISION = {"VERIFIED": "accept", "VERIFY_FAILED": "reject", "EXPIRED": "needs_info"}   # EXPIRED: nobody decided
G0B_STATUS = {"suspend": "SUSPENDED", "abort": "ABORTED"}


def _readable(path: Path, kind: str | None) -> tuple[Path | None, str | None]:
    """`path` when G0b can read it (and, with `kind`, it fits its schema), else no path and why: a document G0b cannot
    read is a document G0b was not given (docs/08 section 11.13), which fails the verification, not the command."""
    if not path.is_file():
        return None, None
    try:
        doc = yamlstrict.load(path.read_text(encoding="utf-8"))
        if kind is not None:
            validate_record(kind, doc)
    except (OSError, ValueError) as exc:                      # StrictYAMLError and RecordInvalid are ValueErrors
        return None, f"{path.name} cannot be read: {exc}"
    return path, None


@dataclass(frozen=True)
class G0bEnding:
    """The end G0b gives a run (docs/02 section 1.4): its status, why, and the round of G0b and the time it was decided."""

    status: str                 # ABORTED or SUSPENDED
    reason: str
    nth: int
    at: str


def verify_g0b(root: Path, writer: AuditWriter, record: dict[str, Any], *, gate_record_id: str, opened_at: str, at: str,
               countersigner: AnchorCountersigner, allow_test_keys: bool = False) -> dict[str, Any]:
    """Verify the ROE at the entry of the B stage, log the G0b decision and return the gate record; a G0b that ends the
    run (decide_g0b) ends it in the log and the record too (end_run_after_g0b). The two are two writes: the graph of
    `run start` makes its checkpoint between them (#267), the step-by-step command does not."""
    gate_record, ending = decide_g0b(root, writer, record, gate_record_id=gate_record_id, opened_at=opened_at, at=at,
                                     countersigner=countersigner, allow_test_keys=allow_test_keys)
    if ending is not None:
        end_run_after_g0b(writer, record, ending, countersigner=countersigner)
    return gate_record


def decide_g0b(root: Path, writer: AuditWriter, record: dict[str, Any], *, gate_record_id: str, opened_at: str, at: str,
               countersigner: AnchorCountersigner, allow_test_keys: bool = False) -> tuple[dict[str, Any], G0bEnding | None]:
    """Verify the ROE at the entry of the B stage, log the G0b decision and return the gate record, with the end G0b
    gives the run (None: the run goes on). The run's status is not changed here: end_run_after_g0b does it.

    The verdict is policy.check_roe's, called the strict way (tools.yaml, licenses.yaml, the seed manifest and
    models.yaml are all required; docs/08 sections 3 and 11.13), on the documents of the run's own configuration
    directory; tools.yaml and models.yaml are the ones run_init pinned. What follows the verdict (docs/02 section 1.4):

    - VERIFIED and nothing to wait for: the run goes on; the seed manifest G0b read is pinned in config_refs.
    - VERIFIED outside the validity or the testing windows: the seed manifest is pinned, the run is SUSPENDED
      (runs.resume.resume_suspended_run lets it go on; G0a and then G0b are verified again).
    - EXPIRED (the ROE or its legal review ran out), and VERIFY_FAILED for L-5 alone: SUSPENDED, nothing pinned.
    - any other VERIFY_FAILED: ABORTED (with the run_end anchor end_run_after_g0b writes); nothing pinned.

    A run that verifies again (a resume) pins the seed manifest of that verification: the ROE names the manifest it
    was signed for (E-ROE-SEED-MANIFEST), so another manifest only verifies under a newly signed ROE (decided 2026-12-18).
    signer_results are the ROE's signatures at issued_at, as the validator recomputes them (E-GATE-G0-VERIFY); what
    check_roe found is the `reason` of the first entry. Nothing is written when G0b cannot be held at all (ValueError):
    the run has no B stage, is not RUNNING, has no VERIFIED G0a (or none since it was last resumed), has no APPROVED
    G1 (docs/02 section 1.3: G0a, G1, G2, then G0b), or its signed documents cannot be read."""
    _refuse_test_keys(allow_test_keys, **_local_key(countersigner))
    rid = record["run_id"]
    seed_ref = record["config_refs"]["seed_manifest"]
    if seed_ref.get("state") == "not_applicable":
        raise ValueError(f"run {rid} has no B stage (its seed manifest is not_applicable): there is no G0b to verify")
    if record["status"] != "RUNNING":
        raise ValueError(f"run {rid} is {record['status']}: G0b is verified while the run is RUNNING")
    g0a = [g for g in record["gate_records"] if g["gate"] == "G0a"]
    if not g0a or g0a[-1]["outcome"] != "VERIFIED":
        raise ValueError(f"run {rid} has no VERIFIED G0a: the engagement is verified before the ROE")
    g1 = [g for g in record["gate_records"] if g["gate"] == "G1"]
    if not g1 or g1[-1]["outcome"] != "APPROVED":
        raise ValueError(f"run {rid} has no APPROVED G1: the B stage is entered after the white-box gates (docs/02 section 1.3)")
    logged = writer.events()
    resumed = max((e["seq"] for e in logged if e["event_type"] == "run_resume"), default=0)
    if resumed and not any(e["seq"] > resumed and e["event_type"] == "gate_decision" and e["payload"].get("gate") == "G0a"
                           and e["payload"].get("outcome") == "VERIFIED" for e in logged):
        raise ValueError(f"run {rid} was resumed and has no VERIFIED G0a since: every resume verifies the engagement again first")
    base = _config(root, record)
    if not (base / "roe.yaml").is_file():
        raise ValueError(f"{base / 'roe.yaml'} does not exist: there is nothing for G0b to verify")
    roe_bytes = (base / "roe.yaml").read_bytes()       # read once: what is archived is what is verified
    # parsed as read_text would give it (universal newlines); kept as the bytes on disk, a CRLF checkout included
    roe = yamlstrict.load(roe_bytes.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n"))
    registry, engagement = (_load(root, record, name) for name in ("key-registry.yaml", "engagement.yaml"))
    for kind, doc in (("roe", roe), ("key-registry", registry), ("engagement", engagement)):
        validate_record(kind, doc)
    signatures = roe["signatures"]                           # at least one: the schema asks for it
    try:
        pinned = {key: root / (require(root, record, key, consumer="G0b") or {})["path"] for key in ("tools", "models")}
    except ArtifactBlocked as exc:
        raise ValueError(str(exc)) from exc
    seed_path, seed_why = _readable(base / SEED_MANIFEST, "seed-manifest")
    licenses_path, licenses_why = _readable(base / "licenses.yaml", None)
    check = policy.check_roe(
        base / "roe.yaml", engagement_path=base / "engagement.yaml", registry_path=base / "key-registry.yaml",
        toolkit_path=base / "toolkit.yaml", tools_path=pinned["tools"], licenses_path=licenses_path,
        seed_manifest_path=seed_path, models_path=pinned["models"], at=at, allow_test_keys=allow_test_keys, strict=True)
    if check.outcome is None:
        raise ValueError("G0b could not be verified: " + "; ".join(check.result.problems))
    outcome, disposition = check.outcome, check.disposition
    problems = [why for why in (seed_why, licenses_why) if why] + list(check.result.problems)
    signed, issued_at = signing_payload(roe), parse_dt(roe.get("issued_at"))
    oks = [signature_ok(registry, signed, sig, issued_at) for sig in signatures]
    if outcome == "VERIFIED" and not all(oks):
        outcome, disposition = "VERIFY_FAILED", "abort"
        problems.append("a ROE signature does not verify at issued_at")
    seed_sha = content_hash(yamlstrict.load(seed_path.read_text(encoding="utf-8"))) if seed_path is not None else None
    subject = content_hash(roe)
    roe_id = f"{roe['engagement']['id']}@{roe['engagement']['version']}"
    results = [{"person_id": sig.get("signer"), "key_fingerprint": sig.get("key_fingerprint"), "ok": ok, "reason": None}
               for sig, ok in zip(signatures, oks)]
    results[0]["reason"] = "; ".join(problems) or None
    # G0b is verified again at every resume (docs/02 section 1.6): see verify_g0a for the numbering
    nth = 1 + sum(1 for g in record["gate_records"] if g["gate"] == "G0b")
    before = [PendingEvent("key_registry_loaded", opened_at, RUN_CONTROLLER, "G0b", "Z1",
                           f"{rid}:G0b:key_registry_loaded:{nth}", {"version": registry["version"]})]
    if outcome == "VERIFIED":
        before.append(PendingEvent("roe_verified", at, GATE_SERVICE, "G0b", "Z1", f"{rid}:G0b:roe_verified:{nth}",
                                   {"roe": roe_id, "signers": [sig.get("signer") for sig in signatures]}))
    else:
        before.append(PendingEvent("roe_verify_failed", at, GATE_SERVICE, "G0b", "Z1", f"{rid}:G0b:roe_verify_failed:{nth}",
                                   {"roe": roe_id, "reason": "; ".join(problems)}))
    gate_record = {
        "gate_record_id": gate_record_id, "gate": "G0b", "engagement_id": record["engagement_id"], "run_id": rid,
        "round": 1, "artifact": {"kind": "roe", "sha256": subject}, "job_id": None, "g4_gate_record_id": None,
        "initiator": _initiator(record),
        "approvers": [{"person_id": s["person_id"], "role": s["role"], "key_fingerprint": s["key_fingerprint"]}
                      for s in roe["signatories"]],
        "outcome": outcome,
        "decisions": [{"item_id": f"roe:{roe_id}", "item_sha256": subject, "decision": G0B_DECISION[outcome],
                       "risk_override": None, "note": None, "carried_from": None}],
        "gb": None,
        "verification": {"document_ref": subject, "key_registry_version": registry["version"], "signer_results": results},
        "opened_at": opened_at, "timestamp": at, "signatures": [],
    }
    validate_record("gate-record", gate_record)
    archive_roe(base, roe_bytes, subject)
    _decide(writer, record, gate_record, node="G0b", at=at, countersigner=countersigner, before=before)
    record["roe_ref"] = subject
    if outcome == "VERIFIED" and seed_sha is not None:
        record["config_refs"]["seed_manifest"] = {"path": f"{config_dir_of(record)}/{SEED_MANIFEST}", "sha256": seed_sha}
    if disposition == "proceed":
        return gate_record, None
    return gate_record, G0bEnding(G0B_STATUS[disposition], "; ".join(problems), nth, at)


ROE_ARCHIVE = "roe-archive"


def archive_roe(base: Path, data: bytes, subject: str) -> Path:
    """Keep the ROE a G0b read, by its content hash, next to roe.yaml (#252): a run resumed under a newly signed ROE has
    gate records written under the one before, and the validator checks each against the ROE it names. Its bytes are
    kept as they were read; an archived copy that is there already must be that ROE (ValueError: nothing written)."""
    path = base / ROE_ARCHIVE / f"{subject.removeprefix('sha256:')}.yaml"
    if path.is_file():
        try:
            kept = content_hash(yamlstrict.load(path.read_text(encoding="utf-8")))
        except Exception as exc:  # noqa: BLE001  any unreadable copy is one that is not this ROE
            raise ValueError(f"{path} is not the ROE it is named after: {exc}") from exc
        if kept != subject:
            raise ValueError(f"{path} is not the ROE it is named after ({kept}): the archived ROE was changed")
        return path
    path.parent.mkdir(exist_ok=True)
    write_bytes_atomic(path, data)
    return path


def end_run_after_g0b(writer: AuditWriter, record: dict[str, Any], ending: G0bEnding, *,
                      countersigner: AnchorCountersigner) -> None:
    """End the run as its G0b decided: the status change and the anchor over it (run_end for an ABORTED run, which ends
    with it; run_suspended for a SUSPENDED one), written together or not at all, then the record. The line after a
    failed verification is this status change (E-GATE-ORDER). A write of its own: the decision is anchored already."""
    rid = record["run_id"]
    changed = PendingEvent("run_status_changed", ending.at, RUN_CONTROLLER, "END", "Z1",
                           f"{rid}:END:run_status_changed:G0b:{ending.nth}", {"from": record["status"], "to": ending.status})
    note_anchor(record, writer.anchor_after(
        [changed], ts=ending.at, node="END", zone="Z1", countersigner=countersigner, anchor_id=f"G0b:{ending.nth}",
        reason="run_end" if ending.status == "ABORTED" else "run_suspended"))
    record["status"], record["status_reason"] = ending.status, ending.reason
    if ending.status == "ABORTED":
        record["current_node"] = None


@dataclass(frozen=True)
class Approver:
    """A person who decides a gate, in a role, with their own key (injected until the Lite key store exists)."""

    person_id: str
    role: str
    key: Ed25519PrivateKey


# the roles each gate decided by people needs (vchlib report.GATE_ROLES, E-GATE-ROLES)
GATE_ROLES = {"G1": ("app_owner",), "G2": ("security_reviewer",), "G3": ("security_reviewer", "app_owner"),
              "G4": ("security_reviewer",), "G5": ("security_reviewer",)}
# G1 and G2 are decided before the ROE takes effect: who may decide them is the engagement's gate_approvers; G3-G5 are
# the ROE's gates: their approvers are the ROE's signatories and gate_approvers (B8, H-D2)
ENGAGEMENT_GATES = ("G1", "G2")


def verified_roe(root: Path, record: dict[str, Any]) -> dict[str, Any] | None:
    """The ROE the run's last G0b verified and pinned (roe_ref), or None: a G0b that failed pins roe_ref all the same."""
    g0b = [g for g in record["gate_records"] if g["gate"] == "G0b"]
    if not g0b or g0b[-1]["outcome"] != "VERIFIED" or not record.get("roe_ref"):
        return None
    roe = _load(root, record, "roe.yaml")
    return roe if content_hash(roe) == record["roe_ref"] else None


def approver_problems(root: Path, record: dict[str, Any], gate: str, approvers: list[Approver], at: str,
                      writer: AuditWriter | None = None) -> list[str]:
    """Why these people may not decide `gate` (G1-G5) at `at`: what the reference validator would report on the record
    afterwards (E-GATE-APPROVER, E-GATE-APPROVER-ENG, E-GATE-ROE-APPROVER, E-GATE-ROLES, E-GATE-SOD, E-G4-INITIATOR,
    E-G5-INITIATOR, E-G5-TWO-PERSON), found before it is written. With the run's `writer`, a G5 also needs two security
    reviewers once a spot check of another run overturned a G5 (g5_escalation). When a gate is decided is
    timing_problems; the G4 a G5 names is g5_g4_problems."""
    engagement, registry = _load(root, record, "engagement.yaml"), _load(root, record, "key-registry.yaml")
    consolidation = engagement.get("role_consolidation") or {}
    one_person = consolidation.get("person_id") if (engagement.get("assurance_profile") == "lite"
                                                    and consolidation.get("acknowledged") is True) else None
    entries, now, problems = by_fingerprint(registry), parse_dt(at), []
    if gate in ENGAGEMENT_GATES:
        allowed = (engagement.get("gate_approvers") or {}).get(gate) or []
    else:
        roe = verified_roe(root, record)
        if roe is None:
            return [f"{gate} is the ROE's gate: run {record['run_id']} has no ROE its last G0b verified"]
        roe_people = {(p.get("person_id"), p.get("key_fingerprint"))
                      for p in (roe.get("signatories") or []) + (roe.get("gate_approvers") or [])}
    initiators = record.get("initiators") or []
    roles_of: dict[str, set[str]] = {}
    for a in approvers:
        who, fingerprint = f"{gate} approver {a.person_id}", crypto.fingerprint(crypto.raw_public(a.key))
        roles_of.setdefault(a.person_id, set()).add(a.role)
        if gate in ENGAGEMENT_GATES:
            if a.person_id not in allowed:
                problems.append(f"{who} is not in engagement.yaml gate_approvers.{gate} {sorted(allowed)}")
        elif (a.person_id, fingerprint) not in roe_people:
            problems.append(f"{who} is not a signatory or gate_approver of roe.yaml with that key")
        if gate == "G4" and a.person_id not in initiators:
            problems.append(f"{who} is not an initiator of the run {sorted(initiators)}")
        if gate == "G5" and a.person_id in initiators:
            problems.append(f"{who} is an initiator of the run: G5 is approved by someone who did not start it")
        entry = entries.get(fingerprint)
        if entry is None or entry.get("person_id") != a.person_id:
            problems.append(f"{who} signs with a key the key registry does not hold for that person")
            continue
        if a.role not in (entry.get("roles") or []):
            problems.append(f"{who} does not hold the role {a.role!r} in the key registry")
        # the same rule as every other signature of the bundle: the key is in its validity and not revoked at that time
        probe = {"gate": gate, "run_id": record["run_id"]}
        if not signature_ok(registry, signing_payload(probe), crypto.sign_document(probe, a.person_id, a.key), now):
            problems.append(f"{who} signs with a key that is not valid at {at}")
    for need in GATE_ROLES[gate]:
        if need not in {a.role for a in approvers}:
            problems.append(f"{gate} needs an approver in the role {need!r}")
    for person, roles in sorted(roles_of.items()):
        if len(roles) > 1 and person != one_person:
            problems.append(f"{person} decides {gate} in several roles {sorted(roles)}")
    escalated = g5_escalation(writer, record) if gate == "G5" and writer is not None else None
    if gate == "G5" and (engagement.get("assurance_profile") == "full" or escalated):
        reviewers = {a.person_id for a in approvers if a.role == "security_reviewer"}
        why = (f"spot check {escalated} overturned a G5 decision of an earlier run" if escalated
               else "assurance_profile full")
        if len(reviewers) < 2:
            problems.append(f"{why}: G5 needs two distinct security_reviewer approvers, got {sorted(reviewers)}")
    return problems


def timing_problems(root: Path, record: dict[str, Any], gate: str, opened_at: str, at: str) -> list[str]:
    """Why `gate` (G1-G5) may not be opened at `opened_at` and decided at `at`: what the reference validator would report
    afterwards on the gate_opened and gate_decision times (E-GATE-TIME, E-GATE-ENGAGEMENT, E-GATE-ROE-VALIDITY,
    E-GATE-TIMEOUT, E-G5-WINDOW). The G4 a G5 names (E-G5-G4) is g5_g4_problems."""
    opened, decided = parse_dt(opened_at), parse_dt(at)
    if opened is None or decided is None:
        return [f"{gate} needs RFC 3339 times with an offset, got opened {opened_at!r} and decided {at!r}"]
    engagement, toolkit = _load(root, record, "engagement.yaml"), _load(root, record, "toolkit.yaml")
    problems = []
    if opened > decided:
        problems.append(f"{gate} is opened at {opened_at}, after it is decided at {at}")
    validity = engagement.get("validity") or {}
    e_nb, e_na = parse_dt(validity.get("not_before")), parse_dt(validity.get("not_after"))
    if e_nb is None or e_na is None or not e_nb <= decided <= e_na:
        problems.append(f"{gate} is decided at {at}, outside the engagement validity "
                        f"{validity.get('not_before')} .. {validity.get('not_after')}")
    hours = (engagement.get("gate_timeouts_hours") or {}).get(gate)
    if hours is None:
        hours = (toolkit.get("gate_timeouts_hours") or {}).get(gate)
    roe = None if gate in ENGAGEMENT_GATES else verified_roe(root, record)
    if roe is not None:            # no verified ROE is already a reason of approver_problems
        r_validity = roe.get("validity") or {}
        r_nb, r_na = parse_dt(r_validity.get("not_before")), parse_dt(r_validity.get("not_after"))
        if r_nb is None or r_na is None or not r_nb <= decided <= r_na:
            problems.append(f"{gate} is decided at {at}, outside the ROE validity "
                            f"{r_validity.get('not_before')} .. {r_validity.get('not_after')}")
    if gate != "G5":
        if hours is not None and decided - opened > dt.timedelta(hours=hours):
            problems.append(f"{gate} is decided {decided - opened} after it was opened: its timeout is {hours} h")
    elif roe is not None:
        # the G5 timeout is the end of the ROE time window it was opened in, or its gate timeout if that comes first
        windows = (roe.get("validity") or {}).get("windows") or []
        window_end = timeutil.window_end(opened, windows)
        if window_end is None:
            problems.append(f"G5 is opened at {opened_at}, outside every ROE time window")
        if not timeutil.in_any_window(decided, windows):
            problems.append(f"G5 is decided at {at}, outside every ROE time window")
        if window_end is not None:
            deadline = min(window_end, opened + dt.timedelta(hours=hours if hours is not None else 24))
            if decided >= deadline:
                problems.append(f"G5 is decided at {at}, at or after its deadline {deadline.isoformat()}")
    return problems


def _opening_key(rid: str, gate: str, gate_record_id: str) -> str:
    return f"{rid}:{gate}:gate_opened:{gate_record_id}"


def recorded_opening(writer: AuditWriter, rid: str, gate: str, gate_record_id: str) -> str | None:
    """When `gate_record_id` was opened: the time of its gate_opened event in the run's log (open_gate), or None."""
    key = _opening_key(rid, gate, gate_record_id)
    return next((str(e["ts"]) for e in writer.events() if e.get("idempotency_key") == key), None)


def opening_payload(gate: str, job_id: str | None) -> dict[str, Any]:
    """The gate_opened payload: a G5 names its S2 job, as the validator looks for the G5 opening of the same job_id
    (E-GATE-OPENED, #255)."""
    return {"gate": gate, "job_id": job_id} if gate == "G5" else {"gate": gate}


def _job_problems(writer: AuditWriter, rid: str, gate: str, gate_record_id: str, job_id: str | None) -> list[str]:
    """Why a G5 opened already as `gate_record_id` may not be taken on for `job_id`: it was opened for another job (or
    for none), so the validator finds no opening of this job before its decision (E-GATE-OPENED)."""
    if gate != "G5":
        return []
    key = _opening_key(rid, gate, gate_record_id)
    opened = [(e.get("payload") or {}).get("job_id") for e in writer.events() if e.get("idempotency_key") == key]
    if opened and opened[0] != job_id:
        return [f"{gate_record_id} is opened for job {opened[0]!r}, not {job_id!r}: the validator measures a G5 from the "
                "gate_opened of its own job (E-GATE-OPENED)"]
    return []


def _opening_problems(writer: AuditWriter, record: dict[str, Any], gate: str, gate_record_id: str, at: str,
                      job_id: str | None = None) -> list[str]:
    """Why `gate` may not be opened as `gate_record_id` at `at`: a gate_opened the validator would report afterwards
    (E-AUDIT-TAIL, E-AUDIT-TS, E-GATE-ORDER, E-GATE-OPENED), found before it is written to the log, which cannot be
    corrected afterwards. A time that is not RFC 3339 is the audit writer's to refuse. A G5 is one open at a time for
    each S2 job (`job_id`), as the validator looks for the opening of the same gate and job."""
    problems = []
    if record["status"] not in ("RUNNING", "WAITING_GATE"):
        problems.append(f"run {record['run_id']} is {record['status']}: a gate is opened while the run is RUNNING or "
                        "WAITING_GATE (E-AUDIT-TAIL)")
    events, opened = writer.events(), parse_dt(at)
    last = parse_dt(events[-1].get("ts")) if events else None
    if opened is not None and last is not None and opened < last:
        problems.append(f"{gate} cannot be opened at {at}, before the last event of the log at {events[-1].get('ts')} "
                        "(E-AUDIT-TS)")
    g0a = [e for e in events if e.get("event_type") == "gate_decision" and (e.get("payload") or {}).get("gate") == "G0a"]
    g0a_at = parse_dt(g0a[-1].get("ts")) if g0a else None
    if opened is not None and not (g0a and (g0a[-1].get("payload") or {}).get("outcome") == "VERIFIED"
                                   and g0a_at is not None and g0a_at < opened):
        problems.append(f"{gate} cannot be opened at {at}: it opens after a VERIFIED G0a decision, not within the same "
                        "second (E-GATE-ORDER)")
    decided = {(e.get("payload") or {}).get("gate_record_id") for e in events if e.get("event_type") == "gate_decision"}
    marker = f"{record['run_id']}:{gate}:gate_opened:"
    pending = sorted(str(e["idempotency_key"])[len(marker):] for e in events if e.get("event_type") == "gate_opened"
                     and str(e.get("idempotency_key", "")).startswith(marker)
                     and str(e["idempotency_key"])[len(marker):] not in decided | {gate_record_id}
                     and (gate != "G5" or (e.get("payload") or {}).get("job_id") == job_id))
    if pending:
        problems.append(f"{gate} is open already as {', '.join(pending)}, not decided: one {gate} is open at a time, as "
                        "the validator measures a decision from the last gate_opened of its gate (E-GATE-OPENED)")
    return problems


def open_gate(writer: AuditWriter, record: dict[str, Any], *, gate: str, gate_record_id: str, at: str,
              job_id: str | None = None) -> str:
    """Open `gate` (G1-G5) as `gate_record_id` at `at`: its gate_opened event, from which the validator measures the
    gate's timeout (E-GATE-TIMEOUT, E-G5-WINDOW). A gate opened already keeps its time, which is returned; the writers
    (decide_g1, decide_gate) read it back, so a decision is measured from when the gate was opened, not from itself.
    A G5 is opened for its S2 job (`job_id`, required); the other gates take none."""
    if gate not in GATE_ROLES:
        raise ValueError(f"open_gate opens {sorted(GATE_ROLES)}, got {gate!r}")
    if (gate == "G5") != bool(job_id):
        raise ValueError(f"G5 is opened for its S2 job (job_id), the other gates for none: {gate} got job_id={job_id!r}")
    rid = record["run_id"]
    if any(e.get("event_type") == "gate_decision" and (e.get("payload") or {}).get("gate_record_id") == gate_record_id
           for e in writer.events()):
        raise ValueError(f"{gate_record_id} is decided already: it cannot be opened again")
    mismatch = _job_problems(writer, rid, gate, gate_record_id, job_id)
    mismatch += g5_job_problems(record, job_id, gate_record_id) if gate == "G5" else []
    if mismatch:
        raise ValueError(f"{gate} cannot be opened: " + "; ".join(mismatch))
    opened = recorded_opening(writer, rid, gate, gate_record_id)
    if opened is not None:
        return opened
    problems = _opening_problems(writer, record, gate, gate_record_id, at, job_id)
    if problems:
        raise ValueError(f"{gate} cannot be opened: " + "; ".join(problems))
    writer.append("gate_opened", ts=at, actor=GATE_SERVICE, node=gate, zone="Z1",
                  idempotency_key=_opening_key(rid, gate, gate_record_id), payload=opening_payload(gate, job_id))
    return at


def refuse_unauthorised_approvers(root: Path, record: dict[str, Any], gate: str, approvers: list[Approver], at: str,
                                  opened_at: str | None = None, opening: list[str] | None = None,
                                  writer: AuditWriter | None = None) -> None:
    """Raise before anything is written when `approvers` may not decide `gate`, or not at these times; `opening`: why
    the gate may not be opened by this decision, when it was not opened before (_opening_problems)."""
    if gate not in GATE_ROLES:
        return
    problems = list(opening or []) + approver_problems(root, record, gate, approvers, at, writer)
    problems += timing_problems(root, record, gate, opened_at if opened_at is not None else at, at)
    if problems:
        raise ValueError(f"{gate} cannot be decided by these approvers: " + "; ".join(problems))


def carried_source(root: Path, record: dict[str, Any], source: dict[str, Any], gate: str) -> None:
    """ValueError unless `source` is a `gate` (G1, G3) record of the parent of the regression run `record` that verifies:
    what the reference validator asks of the source of a carried decision (E-GATE-CARRY, carried_decisions), found before
    anything is written (#372, the fourth part)."""
    rid, pid = record["run_id"], record.get("parent_run_id")
    if record.get("run_kind") != "regression":
        raise ValueError(f"run {rid} is a {record.get('run_kind')} run: only a regression run carries the {gate} of its parent")
    if source.get("gate") != gate or source.get("run_id") != pid or source.get("engagement_id") != record["engagement_id"]:
        raise ValueError(f"{source.get('gate_record_id')} is the {source.get('gate')} record of run {source.get('run_id')!r}: "
                         f"run {rid} carries the {gate} record of its parent {pid!r}")
    registry = _load(root, record, "key-registry.yaml")
    # signed, every signature by one of the record's approvers, by that person's key, valid at the time of the record, in
    # the role the approver decided in
    payload, signed_at = signing_payload(source), parse_dt(source["timestamp"])
    roles = {(a.get("person_id"), a.get("key_fingerprint")): a.get("role") for a in source.get("approvers") or []}
    signatures = source.get("signatures") or []
    if not signatures or not all((sig.get("signer"), sig.get("key_fingerprint")) in roles and signature_ok(
            registry, payload, sig, signed_at, roles[(sig.get("signer"), sig.get("key_fingerprint"))]) for sig in signatures):
        raise ValueError(f"the source record {source.get('gate_record_id')} does not verify (a signature that is missing, "
                         "invalid or revoked, or a role lost): nothing is carried from it (E-GATE-CARRY)")


def carried_row(record: dict[str, Any], source: dict[str, Any], iid: str, sha: str, what: str) -> dict[str, Any]:
    """The decision that carries the accept `source` gave the item `iid`, whose approval hash is `sha` now. ValueError
    when it is not what the source accepted: a regression run re-runs what proved a defect on requirements and threats
    that did not change, and a changed one is reviewed in a run of its own, not half carried here."""
    accepted = {row["item_id"]: row["item_sha256"] for row in source.get("decisions") or [] if row.get("decision") == "accept"}
    if accepted.get(iid) != sha:
        raise ValueError(f"{iid} is not what {source['gate_record_id']} accepted (it changed since, or was not accepted): "
                         f"a regression run carries every {what} as its parent approved it; review the change in "
                         "a run of its own")
    return {"item_id": iid, "item_sha256": sha, "decision": "accept", "risk_override": None, "note": None,
            "carried_from": {"run_id": record["parent_run_id"], "gate_record_id": source["gate_record_id"], "item_sha256": sha}}


def _carried_rows(root: Path, record: dict[str, Any], doc: dict[str, Any], invariants: str,
                  source: dict[str, Any]) -> list[dict[str, Any]]:
    """The decisions of the G1 of the regression run `record` that carries the G1 record `source` of its parent, on the
    parent's invariants `doc` (#372, the fourth part). ValueError, before anything is written, when the reference
    validator would refuse the carry afterwards (E-GATE-CARRY) or an item is not what the parent approved."""
    rid, pid = record["run_id"], record.get("parent_run_id")
    carried_source(root, record, source, "G1")
    if doc.get("run_id") != pid:
        raise ValueError(f"{invariants} was drafted for run {doc.get('run_id')!r}: run {rid} carries the approvals of the "
                         f"invariants of its parent {pid!r}")
    if content_hash(doc) not in (record.get("reuse") or []):
        raise ValueError(f"{invariants} is not the invariants run {rid} was made from (reuse[]): they were written to since")
    # the parent's last G1 is the one its invariants name: an earlier record of it approved what a later one may have
    # turned down, with the same item hashes (they leave the signoffs out) (review of PR 376)
    signoff = doc.get("signoff") or {}
    if signoff.get("gate_record_id") != source.get("gate_record_id") or signoff.get("status") != "ACCEPTED":
        raise ValueError(f"{invariants} was signed off by {signoff.get('gate_record_id')} as {signoff.get('status')}: run {rid} "
                         f"carries the record that accepted them last, and {source.get('gate_record_id')} is not that one")
    rows = [carried_row(record, source, item["requirement_id"], approval_hash(item), "requirement")
            for item in doc.get("invariants") or []]
    if not rows:
        raise ValueError(f"{invariants} has no invariants to carry")
    return rows


def decide_g1(root: Path, writer: AuditWriter, record: dict[str, Any], *, invariants: str, approvers: list[Approver],
              gate_record_id: str, opened_at: str, at: str, countersigner: AnchorCountersigner,
              decisions_doc: dict[str, Any] | None = None, carry_from: dict[str, Any] | None = None,
              allow_test_keys: bool = False) -> dict[str, Any]:
    """Open G1 on the invariants at `invariants` (a path under `root`), record every item as accepted (or per
    `decisions_doc`, BL-84), have each approver sign the record, log the decision and return the gate record.

    With `carry_from`, the G1 record of the parent of a regression run (#372): every item carries the approval that
    record gave it (decisions[].carried_from, E-GATE-CARRY), and the invariants, which are the parent's, are not
    written: see _carried_rows."""
    _refuse_test_keys(allow_test_keys, **_local_key(countersigner), **{f"the key of approver {a.person_id}": a.key for a in approvers})
    if not approvers:
        raise ValueError("decide_g1 needs at least one approver")
    rid = record["run_id"]
    recorded = recorded_opening(writer, rid, "G1", gate_record_id)          # open_gate's time, if it opened
    opening = _opening_problems(writer, record, "G1", gate_record_id, opened_at) if recorded is None else []
    opened_at = recorded or opened_at
    refuse_unauthorised_approvers(root, record, "G1", approvers, at, opened_at, opening, writer)
    path = (root / invariants).resolve()
    if Path(invariants).is_absolute() or not path.is_relative_to(root.resolve()):
        # the file is rewritten with the signoffs, and the run record pins `invariants` as a path under the root
        raise ValueError(f"{invariants!r} is not a path inside {root}")
    doc = yamlstrict.load(path.read_text(encoding="utf-8"))
    carried = None
    if carry_from is not None:
        if decisions_doc is not None:
            raise ValueError("a G1 that carries the approvals of the parent run decides nothing anew: it takes no decisions file")
        carried = _carried_rows(root, record, doc, invariants, carry_from)
    elif doc.get("run_id") != rid:
        raise ValueError(f"{invariants} was drafted for run {doc.get('run_id')!r}, not {rid!r}")
    items = doc.get("invariants") or []
    dec_by_id: dict[str, dict[str, Any]] = {}
    outcome = "APPROVED"
    if decisions_doc is not None:
        validate_decisions(decisions_doc, run_id=rid, expected_gate="G1", expected_gate_id=gate_record_id,
                           valid_item_ids=[str(item["requirement_id"]) for item in items])
        for entry in decisions_doc["decisions"]:
            dec_by_id[entry["item_id"]] = entry
            if entry.get("edited_item") is not None:
                for idx, item in enumerate(items):
                    if item["requirement_id"] == entry["item_id"]:
                        items[idx] = dict(entry["edited_item"])
                        break
        statuses = {e["decision"] for e in decisions_doc["decisions"]}
        core_unknown = any(a["question_id"] in (1, 2, 3) and a["answer"] is None for a in decisions_doc.get("answers") or [])
        if "needs_info" in statuses or core_unknown:
            outcome = "NEEDS_INFO"
        elif "reject" in statuses:
            outcome = "REJECTED"
    writer.append("gate_opened", ts=opened_at, actor=GATE_SERVICE, node="G1", zone="Z1",
                  idempotency_key=_opening_key(rid, "G1", gate_record_id), payload={"gate": "G1"})
    decision_rows = []
    for item in items:
        iid = item["requirement_id"]
        spec = dec_by_id.get(iid)
        decision_rows.append({
            "item_id": iid,
            "item_sha256": approval_hash(item),
            "decision": spec["decision"] if spec else "accept",
            "risk_override": spec["risk_override"] if spec else None,
            "note": spec["note"] if spec else None,
            "carried_from": spec["carried_from"] if spec else None,
        })
    if carried is not None:
        decision_rows = carried
    gate_record: dict[str, Any] = {
        "gate_record_id": gate_record_id, "gate": "G1", "engagement_id": record["engagement_id"], "run_id": rid,
        "round": 1, "artifact": {"kind": "invariants", "sha256": invariants_approval_hash(doc)}, "job_id": None,
        "g4_gate_record_id": None, "initiator": _initiator(record),
        "approvers": [{"person_id": a.person_id, "role": a.role, "key_fingerprint": crypto.fingerprint(crypto.raw_public(a.key))}
                      for a in approvers],
        "outcome": outcome,
        "decisions": decision_rows,
        "gb": None, "verification": None, "opened_at": opened_at, "timestamp": at,
    }
    gate_record["signatures"] = [crypto.sign_document(gate_record, a.person_id, a.key) for a in approvers]
    validate_record("gate-record", gate_record)
    if carried is not None:
        # the invariants are the parent's: its file, with the signoffs of its G1, stays as it is. The run pins it as the
        # file it reads (config_refs) and has no invariants_ref of its own (one invariants.yaml a folder, owned by the
        # run it names; reuse[] holds its hash)
        _decide(writer, record, gate_record, node="G1", at=at, countersigner=countersigner)
        record["config_refs"]["invariants"] = {"path": invariants, "sha256": content_hash(doc)}
        return gate_record
    signoff_map = {"accept": "ACCEPTED", "reject": "REJECTED", "needs_info": "NEEDS_INFO"}
    for item, row in zip(items, decision_rows):
        item["signoff"] = {"gate": "G1", "gate_record_id": gate_record_id, "status": signoff_map[row["decision"]]}
    doc["signoff"] = {"gate_record_id": gate_record_id, "status": "ACCEPTED" if outcome == "APPROVED" else outcome}
    # The signed-off file is in place before the decision is anchored: a crash in between leaves a signoff that no
    # anchored decision backs (nothing is approved), never an anchored APPROVED over invariants that carry no signoff.
    write_text_atomic(path, json.dumps(doc, ensure_ascii=False, indent=2) + "\n")
    _decide(writer, record, gate_record, node="G1", at=at, countersigner=countersigner)
    record["config_refs"]["invariants"] = {"path": invariants, "sha256": content_hash(doc)}
    record["invariants_ref"] = content_hash(doc)
    return gate_record
