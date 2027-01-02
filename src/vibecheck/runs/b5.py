# SPDX-License-Identifier: Apache-2.0
"""B5 in a run: the black-box cluster of a threat with no white-box source, and its verdict, from the results of the
jobs B4 ran (issue #360; docs/05 sections 4.1 and 4.2); and the next verdict version of a white-box cluster a test was
run on (issue #363).

`run execute-job` leaves a testresult that names a cluster nobody made (reserved_cluster_id). This step makes it: every
result of the threat (FAIL, PASS, INVALID alike) is recorded on one `origin: black_box` cluster, whose verdict is the
one the reference implementation recomputes from the bundle (tools/vchlib/verdict.py). Nothing is taken from a file
as it is: a result is the one the log's sandbox_job_end pins, its testcase the one the job ran, its threat the one G3
accepted. The verdict's `verdict_changed` is written with an anchor of its own, and only then does the record name it.

A white-box source cluster (a testcase and its threat with `source_cluster_id`) is not made here: it is the run's, a seed
of its seed threats, and the results are recorded on it. Its next version supersedes the latest one (W3's, where no
test ran before) and names the latest G2 that decided the cluster. Only a tool-only cluster: one with votes or member
findings keeps them in its next version, which is not made here yet.

Not here: the end of the run and its report (#362; of a run with a white-box cluster, #363), a Result Analyst.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Any, NamedTuple

from ..aggregator import RULE_VERSION, Inputs, adjudicate
from ..aggregator.adjudicate import CONFIRMED, EVIDENCE_ORDER, Outcome, strongest, trace_statuses
from ..aggregator.rules import cluster_fingerprint, rubric_severity
from ..audit import AnchorCountersigner, AuditWriter, PendingEvent
from ..audit.trust import VerifiedLog
from ..keys import yamlstrict
from ..keys.canonical import approval_hash, content_hash, result_pin_hash
from ..keys.registry import parse_dt
from ..models import validate_record
from ..nodes.b5_readjudicate import B5ResultFacts, b5_verify_result, is_probabilistic
from ..toolresult.normalize import DEFAULT_CWE_BUCKET_MAP
from .atomic import write_text_atomic
from .execute_job import _decided, _read_log, _refuse_other_run, reserved_cluster_id
from .jobs import _doc
from .manifest import config_dir_of, config_path, note_anchor
from .w3 import AGGREGATOR_ACTOR, _eligible_verifiers, _load, _thresholds, _weight

ADJUDICABLE_STATES = ("RUNNING", "WAITING_GATE", "STOPPED")
OPEN_JOB_STATES = ("PENDING", "AWAITING_G5", "SNAPSHOTTED", "EXECUTING")       # a job that may still leave a result
LLM_TAXONOMY_SCHEMES = ("owasp-llm", "owasp-asi")           # tools/vchlib/derive.py: a threat of a sampled component
HIGH_SEVERITIES = ("critical", "high")
UNCERTAIN_BUCKET = "other"
NO_VIOLATION = "no violation was observed"                   # says no statistical bound (E-VERDICT-ANNOTATIONS, D6)


def verdict_id_of(cluster_id: str) -> str:
    """The first verdict version of a black-box cluster: it has no W3 version before it (E-VERDICT-PHASE)."""
    return f"V-{cluster_id[2:]}-1"


def adjudicated(record: dict[str, Any], testcase: dict[str, Any]) -> str | None:
    """The B5 verdict the run has of the cluster a result of `testcase` would be recorded on, or None. A verdict lists
    every result of its cluster, so no job is planned on the cluster after it (jobs.plan_job)."""
    source = testcase.get("source_cluster_id")
    if source:      # a white-box cluster: a version after W3's is the one of its tests, or of its rejection at G2
        later = sorted((v for v in record.get("verdicts") or [] if _is_version_of(v, source) and _number(v) > 1), key=_number)
        return later[-1] if later else None
    vid = verdict_id_of(reserved_cluster_id(record["run_id"], testcase["threat_id"]))
    return vid if vid in (record.get("verdicts") or []) else None


def _number(verdict_id: str) -> int:
    return int(verdict_id.rpartition("-")[2])


def _is_version_of(verdict_id: str, cluster_id: str) -> bool:
    """Whether the id is one of the cluster's versions, as W3, G2 and B5 name them: V-<cluster number>-<n>."""
    head, _, n = verdict_id.rpartition("-")
    return head == f"V-{cluster_id[2:]}" and n.isdigit()


# ------------------------------------------------------------------ what the signed records say

def _when(ts: Any) -> datetime:
    at = parse_dt(ts)
    if at is None:
        raise ValueError(f"{ts!r} is not a time")
    return at


def _last_decision(writer: AuditWriter, log: VerifiedLog, gate: str, item_id: str, until: str | None) -> dict[str, Any] | None:
    """The last decision of `gate` on `item_id` that did not expire, of the gate records the log pins; `until`: decided
    no later than this time (the state when a job started, derive.g4_approved)."""
    last = None
    for e in log.events:
        if e["event_type"] != "gate_decision" or e["payload"].get("gate") != gate or e["payload"].get("outcome") == "EXPIRED":
            continue
        if until is not None and _when(e["ts"]) > _when(until):
            continue
        kept = _decided(writer, log, e)
        last = next((d for d in kept["decisions"] if d["item_id"] == item_id), last)
    return last


def _job_events(log: VerifiedLog, job_id: str) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """(the start, the end) of a job in the log: the one sandbox_job_end the executor wrote with an anchor of its own."""
    starts = [e for e in log.events if e["event_type"] == "sandbox_job_start" and e["payload"].get("job_id") == job_id]
    ends = [e for e in log.events if e["event_type"] == "sandbox_job_end" and e["payload"].get("job_id") == job_id]
    if len(ends) != 1 or ends[0]["seq"] not in log.own or ends[0].get("zone") != "Z3":
        raise ValueError(f"the log has no sandbox_job_end of job {job_id} with an anchor of its own ({len(ends)} of them): "
                         "a result nothing executed is not adjudicated")
    return (starts[0] if starts else None), ends[0]


def _llm_threat(threat: dict[str, Any]) -> bool:
    schemes = {str(x.get("scheme") or "").split("@")[0] for x in threat.get("taxonomy") or [] if isinstance(x, dict)}
    return bool(schemes & set(LLM_TAXONOMY_SCHEMES))


def _by_id(root: Path, paths: Sequence[str], kind: str, key: str) -> dict[str, dict[str, Any]]:
    docs: dict[str, dict[str, Any]] = {}
    for rel in paths:
        doc = _doc(root, rel, kind)
        validate_record(kind, doc)
        if doc[key] in docs:
            raise ValueError(f"{kind} {doc[key]} is given twice")
        docs[doc[key]] = doc
    return docs


# ------------------------------------------------------------------ the cluster and its verdict

def request_under_test(testcase: dict[str, Any]) -> dict[str, Any]:
    """The entry of the testcase's request_allowlist that is its test request: the one `tool_binding.params.test` names
    (a declared testcase, docs/04 section 4.2). The first entries are often the controls' requests: a user who reads
    their own object before somebody else's. A testcase that declares no test request (a scanner) gives its first."""
    allowed = testcase["request_allowlist"]
    params = (testcase.get("tool_binding") or {}).get("params")
    test = params.get("test") if isinstance(params, dict) else None
    named = test.get("request") if isinstance(test, dict) else None
    sent = next((r for r in (params.get("requests") or [] if isinstance(params, dict) else [])
                 if isinstance(r, dict) and named is not None and r.get("id") == named), None)
    if sent is None:
        return dict(allowed[0])
    return dict(next((r for r in allowed if all(r.get(k) == sent.get(k) for k in ("target_id", "method", "path"))), allowed[0]))


def black_box_cluster(record: dict[str, Any], threat: dict[str, Any], testcases: Sequence[dict[str, Any]], *,
                      inventory: dict[str, Any] | None, invariants: dict[str, Any] | None,
                      parent: dict[str, Carried] | None = None) -> dict[str, Any]:
    """The cluster of a threat without a source cluster (docs/05 section 4.1): its location is the test request of the
    threat's first testcase that ran (request_under_test), its bucket the one of the first CWE the threat's crosswalk names (`other` when it
    names none), its severity the rubric's (docs/08 section 11.17).

    `parent` (a regression run, #372): the clusters of its parent by fingerprint. The one with this cluster's
    fingerprint is the same defect, so this cluster is carried from it (carried_from, E-CLUSTER-CARRY), and
    baseline_state says whether the parent, the run's baseline, had it."""
    first = request_under_test(min(testcases, key=lambda tc: str(tc["testcase_id"])))
    cwes = [str(x["target_id"]) for x in threat.get("crosswalk") or [] if isinstance(x, dict) and x.get("target_scheme") == "cwe"]
    cluster: dict[str, Any] = {
        "cluster_id": reserved_cluster_id(record["run_id"], threat["threat_id"]),
        "run_id": record["run_id"],
        "origin": "black_box",
        "threat_id": threat["threat_id"],
        "canonical_location": {"file": None, "symbol": None, "source": None, "sink": None,
                               "endpoint": {"target_id": first["target_id"], "method": first["method"], "path_template": first["path"]}},
        "cwe_bucket": next((DEFAULT_CWE_BUCKET_MAP[c] for c in cwes if c in DEFAULT_CWE_BUCKET_MAP), UNCERTAIN_BUCKET),
        "cwes": cwes,
        "member_finding_ids": [],
        "families": [],
        "lineages": [],
        "independent_families": [],
        "sarif_refs": [],
        "tool_report_refs": [],
        "linked_cluster_ids": [],
        "baseline_state": None,
        "reopened": False,
        "carried_from": None,
        "member_finding_sha256": [],
    }
    cluster["fingerprint"] = cluster_fingerprint(cluster)
    cluster["severity"] = rubric_severity(cluster, inventory=inventory, merged_dfd=None, invariants=invariants)
    if parent is not None:
        had = parent.get(cluster["fingerprint"])
        cluster["baseline_state"] = "new" if had is None else "unchanged"       # neither has member evidence that could differ
        if had is not None:
            source = had.cluster
            if source["origin"] != "black_box" or source["cwe_bucket"] != cluster["cwe_bucket"]:
                raise ValueError(f"the cluster of threat {threat['threat_id']} is where cluster {source['cluster_id']} of run "
                                 f"{source['run_id']} is ({source['origin']}, {source['cwe_bucket']}), which is no black-box cluster "
                                 f"of the bucket {cluster['cwe_bucket']}: only a black-box cluster is carried here yet (E-CLUSTER-CARRY)")
            cluster["carried_from"] = {"run_id": source["run_id"], "cluster_id": source["cluster_id"], "fingerprint": source["fingerprint"]}
    validate_record("cluster", cluster)
    return cluster


NOT_BY_VOTES = (1, 2, 3, 4, 5, 10, 14, 15, 16, 17)       # the rows whose status no vote decides (tools/vchlib/verdict.py)


def _trace(out: Outcome, sources: int, origin: str) -> list[str]:
    """What each rule that fired left; a status or a number it states is the one the validator recomputes (BL-01)."""
    lines = []
    for rule, status in zip(out.rules, trace_statuses(out), strict=True):
        note = f"{origin} cluster,no votes,independent_sources={sources}" if rule == "R2" else f"->{status}"
        lines.append(f"{rule}:{note}")
    return lines


def b5_verdict(cluster: dict[str, Any], judged: Sequence[tuple[dict[str, Any], dict[str, Any], str, str]], *, lane_a: bool,
               llm_threat: bool, no_eligible_verifier: bool, calibration_version: int | None, theta_confirm: float | None,
               theta_reject: float | None, before: dict[str, Any] | None = None, g2_decision_ref: str | None = None,
               weightless: bool = True, carried: Carried | None = None) -> dict[str, Any]:
    """The B5 verdict of a cluster over all of its results: the first one of a black-box cluster, or, with `before`, the
    version after `before` of a white-box tool-only cluster (`g2_decision_ref`: the latest G2 that decided it). `judged`:
    (result, its testcase, evidence class, reason) in the order the results ran. The fields are those
    tools/vchlib/verdict.py derives for the version: such a cluster has no members or votes, and a tool-only report is
    no signal, so its only signal is a FAIL that is not proof (E_fail_u). `weightless`: every eligible verifier of the
    cluster's bucket weighs 0 on both sides (read for a white-box cluster only: votes never decide a black-box one).

    `carried` (a regression run, #372): the cluster of the parent this one is carried from. What its parent confirmed is
    FIXED once every testcase of its draft ran here and each of their results is a qualified PASS, and no result is a
    FAIL (R14, verdict.regression_fixed); it stays what the parent said otherwise (R16)."""
    if not judged:
        raise ValueError(f"cluster {cluster['cluster_id']} has no result to adjudicate")
    classes = [cls for _, _, cls, _ in judged]
    refs = [content_hash(result) for result, _, _, _ in judged]
    fail_u = sorted(ref for ref, cls in zip(refs, classes, strict=True) if cls == "E_fail_u")
    diversity_degraded = not lane_a and not no_eligible_verifier         # no vote of any of the eligible verifiers
    fixed = False
    if carried is not None and carried.head["status"] in CONFIRMED:
        by_case: dict[str, list[tuple[dict[str, Any], str]]] = {}
        for result, _, cls, _ in judged:
            by_case.setdefault(str(result["testcase_id"]), []).append((result, cls))
        fixed = bool(carried.required) and not {"E_proof", "E_fail_u"} & set(classes) and all(
            by_case.get(tc) and all(cls == "E_pass" and result["positive_control"]["value"] is True for result, cls in by_case[tc])
            for tc in carried.required)
    out = adjudicate(Inputs(
        lane_a=lane_a, evidence=set(classes), fail_u_independent=bool(fail_u), theta_confirm=theta_confirm, theta_reject=theta_reject,
        diversity_degraded=diversity_degraded, phase="B5", prev_status=before["status"] if before else None,
        regression_fixed=fixed, carried_status=carried.head["status"] if carried else None,
        high_severity=cluster["severity"] in HIGH_SEVERITIES or cluster["cwe_bucket"] == UNCERTAIN_BUCKET))
    proof = None
    if strongest(classes) == "E_proof":
        result, testcase, _, _ = next(x for x in judged if x[2] == "E_proof")
        got = result["trials"]
        proof = {"testcase_id": result["testcase_id"], "result_ref": content_hash(result),
                 "trials": {"n": got["n"], "k": got["k"]} if is_probabilistic(testcase, llm_threat=llm_threat) else None,
                 "interpretation_confirmed_by": result["interpreted_by"]}
    cases = ", ".join(sorted({str(result["testcase_id"]) for result, _, _, _ in judged}))
    verdict: dict[str, Any] = {
        "verdict_id": verdict_id_of(cluster["cluster_id"]) if before is None else
        f"{before['verdict_id'].rpartition('-')[0]}-{_number(before['verdict_id']) + 1}",
        "cluster_id": cluster["cluster_id"],
        "readjudicated_by": "B5_readjudicate",
        "supersedes_verdict_id": before["verdict_id"] if before else None,
        "votes": [],
        "missing_votes": [],
        "tool_corroboration": [],
        "tool_signal": fail_u,
        "independent_sources": 1 if fail_u else 0,
        "executable_proof": proof,
        "test_evidence": {"class": strongest(classes), "results": [
            {"result_ref": ref, "class": cls, "positive_control": result["positive_control"]["value"], "reason": why}
            for ref, (result, _, cls, why) in zip(refs, judged, strict=True)]},
        "diversity_degraded": diversity_degraded,
        "no_eligible_verifier": no_eligible_verifier,
        "calibration_version": calibration_version,
        "theta_confirm": theta_confirm,
        "theta_reject": theta_reject,
        # derived_provisional: votes never decide a black-box cluster, nor a status of the rows below; any other is
        # provisional while the bucket has no calibration, as W3's version of the cluster is
        "provisional": cluster["origin"] != "black_box" and out.row not in NOT_BY_VOTES
        and (calibration_version is None or theta_confirm is None or weightless),
        "score": 0.0,
        "g2_decision_ref": g2_decision_ref,
        "status": out.status,
        "status_cap": out.status_cap,
        "advisory": out.advisory,
        "annotations": [{"kind": kind, "reason": f"{cases}: {NO_VIOLATION}" if kind == "test_not_reproduced" else
                         f"{cases}: evidence classes {sorted(set(classes), key=EVIDENCE_ORDER.index)}"} for kind in sorted(out.annotations)],
        "decided_by": "aggregator",
        "rule_version": RULE_VERSION,
        "rule_trace": _trace(out, 1 if fail_u else 0, cluster["origin"]),
        "cluster_sha256": content_hash(cluster),
    }
    validate_record("verdict", verdict)
    return verdict


# ------------------------------------------------------------------ the clusters of the parent of a regression run

class Carried(NamedTuple):
    """A cluster of the parent run, as a regression run carries it."""
    cluster: dict[str, Any]
    head: dict[str, Any]                 # its latest verdict
    required: frozenset[str]             # the testcases that pass again before it is FIXED (R14): those of its draft


def parent_clusters(root: Path, record: dict[str, Any], *, parent: dict[str, Any] | None, parent_log: Path | None,
                    plans_dir: Path | None, clusters: Sequence[str], verdicts: Sequence[str],
                    allow_test_keys: bool = False) -> dict[str, Carried]:
    """fingerprint -> the cluster of the parent run with it, for the B5 of the regression run `record`; {} for a run of
    another kind, which is given none of this. `parent`: the parent's run record; `parent_log`: its audit log;
    `plans_dir`: where its plan is; `clusters`, `verdicts`: every cluster of the parent and the latest verdict of each,
    as paths under `root`. Nothing is taken from a file as it is: a verdict is the one an anchored verdict_changed of
    the parent's log pins, a cluster the one its verdict names (cluster_sha256), the plan the one the run was made from.

    Refused (ValueError; IntegrityError when the parent's log does not verify): the parent is another run than the
    record's; the clusters are not all of the parent's, or the verdicts not the latest of each; one changed; a cluster
    the parent confirmed that no draft of the plan names (one the parent carried itself: its proof is further back)."""
    from .regression import plan_to_pin             # regression reads the report's module, which reads this one
    from .seeds import _anchored

    rid = record["run_id"]
    if record.get("run_kind") != "regression":
        if parent is not None or parent_log is not None or plans_dir is not None or clusters or verdicts:
            raise ValueError(f"the parent's run record, log, plan, clusters and verdicts are for the B5 of a regression run; run {rid} "
                             f"is a {record.get('run_kind')} run")
        return {}
    if parent is None or parent_log is None or plans_dir is None:
        raise ValueError(f"run {rid} is a regression run: its B5 needs the run record, the audit log and the plan of its parent "
                         f"{record['parent_run_id']}, for a cluster the parent has already is carried from it")
    pid = parent["run_id"]
    if pid != record["parent_run_id"]:
        raise ValueError(f"run {pid} is not the parent of run {rid} ({record['parent_run_id']})")
    plan = plan_to_pin(record, plans_dir)
    assert plan is not None
    writer = AuditWriter(parent_log, run_id=pid, engagement_id=parent["engagement_id"], data_class=parent["data_class"])
    log = _read_log(root, writer, parent, allow_test_keys)
    by_id: dict[str, dict[str, Any]] = {}
    for rel in clusters:
        doc = _doc(root, rel, "cluster")
        validate_record("cluster", doc)
        by_id[doc["cluster_id"]] = doc
    if sorted(by_id) != sorted(parent.get("cluster_ids") or []) or len(by_id) != len(clusters):
        raise ValueError(f"the parent's clusters given are {sorted(by_id)}, run {pid} has {sorted(parent.get('cluster_ids') or [])}: "
                         "give every one, and no other")
    heads = {cid: max((v for v in parent.get("verdicts") or [] if _is_version_of(v, cid)), key=_number, default=None) for cid in by_id}
    given: dict[str, dict[str, Any]] = {}
    for rel in verdicts:
        doc = _doc(root, rel, "verdict")
        validate_record("verdict", doc)
        given[doc["verdict_id"]] = doc
    if sorted(given) != sorted(v for v in heads.values() if v is not None) or len(given) != len(verdicts):
        raise ValueError(f"the parent's verdicts given are {sorted(given)}, the latest of each cluster of run {pid} are "
                         f"{sorted(v for v in heads.values() if v is not None)}: give those, and no other")
    pinned = {e["payload"].get("verdict_id"): e["payload"].get("verdict_sha256") for e in _anchored(log)
              if e["event_type"] == "verdict_changed"}
    drafts = {cid: d for d in plan["followup_drafts"] if d["run_kind"] == "regression" for cid in d["cluster_ids"]}
    out: dict[str, Carried] = {}
    for cid, vid in heads.items():
        if vid is None:
            continue                                            # a cluster without a verdict stands for nothing yet
        cluster, head = by_id[cid], given[vid]
        if pinned.get(vid) != content_hash(head):
            raise ValueError(f"verdict {vid} is not the one an anchored verdict_changed of run {pid} pins: it changed")
        if head["cluster_id"] != cid or head["cluster_sha256"] != content_hash(cluster):
            raise ValueError(f"cluster {cid} is not the one its verdict {vid} was made of (cluster_sha256): it changed")
        draft = drafts.get(cid)
        if draft is None and head["status"] in CONFIRMED:
            raise ValueError(f"run {pid} confirmed cluster {cid} ({head['status']}) and no draft of its plan {plan['plan_id']} names "
                             "it: the tests that proved it are not of that run, which is not read here yet")
        out[cluster["fingerprint"]] = Carried(cluster, head, frozenset(draft["testcase_ids"]) if draft else frozenset())
    return out


# ------------------------------------------------------------------ a white-box cluster a test was run on

def white_source(root: Path, writer: AuditWriter, log: VerifiedLog, record: dict[str, Any], cluster_ids: Sequence[str],
                 threat_of: dict[str, dict[str, Any]], *, clusters: Sequence[str], verdicts: Sequence[str],
                 seed_threats: str | None) -> dict[str, tuple[dict[str, Any], dict[str, Any], str | None]]:
    """cluster id -> (the cluster, the version its B5 version comes after, the latest G2 record that decided it), for the
    white-box clusters `cluster_ids` that got a result (#363). Nothing is taken from a file as it is. Refused:

    - the seed threats are not those the log pins, or have no seed of the cluster with the threat the tests are of;
    - a cluster that is not a white-box one of the run, or not the one its W3 version names (cluster_sha256);
    - verdict versions that are not all of the cluster's, not those an anchored verdict_changed pins, or not one chain
      from its W3 version;
    - a cluster with member findings or votes: its next version keeps them, which is not done here."""
    from .seeds import _anchored, _g2_decisions, _heads         # seeds imports this module

    rid = record["run_id"]
    if not cluster_ids:
        if clusters or verdicts or seed_threats:
            raise ValueError(f"no result of run {rid} is on a white-box cluster: clusters, verdicts and seed threats are given "
                             "for those that got one")
        return {}
    pinned = [e for e in _anchored(log) if e["event_type"] == "artifact_stored" and e["payload"].get("artifact") == "seed-threats"]
    document = _doc(root, seed_threats, "seed-threats") if seed_threats else None
    if document is None or len(pinned) != 1 or content_hash(document) != pinned[0]["payload"].get("sha256"):
        raise ValueError(f"the results on the clusters {list(cluster_ids)} are of tests of seed threats: give the seed threats the "
                         f"log of run {rid} pins (run seed-threats), and no other")
    by_cluster, by_verdict = _by_id(root, clusters, "cluster", "cluster_id"), _by_id(root, verdicts, "verdict", "verdict_id")
    if sorted(by_cluster) != sorted(cluster_ids):
        raise ValueError(f"the clusters given are {sorted(by_cluster)}, the white-box clusters that got a result are "
                         f"{sorted(cluster_ids)}: give each, and no other")
    named = sorted(v for v in record.get("verdicts") or [] if any(_is_version_of(v, c) for c in cluster_ids))
    if sorted(by_verdict) != named:
        raise ValueError(f"the verdicts given are {sorted(by_verdict)}, the versions run {rid} has of the clusters "
                         f"{sorted(cluster_ids)} are {named}: give every version of each, and no other")
    voted = sorted({c["cluster_id"] for c in by_cluster.values() if c["member_finding_ids"]}
                   | {v["cluster_id"] for v in by_verdict.values() if v["votes"]})
    if voted:
        raise ValueError(f"the cluster(s) {', '.join(voted)} have member findings or votes: the next version keeps them, and only "
                         "a tool-only cluster's is made here yet (#363)")
    changed = {e["payload"].get("verdict_id"): e["payload"] for e in _anchored(log) if e["event_type"] == "verdict_changed"}
    for vid, verdict in by_verdict.items():
        if (changed.get(vid) or {}).get("verdict_sha256") != content_hash(verdict):
            raise ValueError(f"verdict {vid} is not the one an anchored verdict_changed of run {rid} pins: it changed")
    decided = _g2_decisions(writer, log)
    out: dict[str, tuple[dict[str, Any], dict[str, Any], str | None]] = {}
    for cid, (w3, head) in _heads(sorted(cluster_ids), by_verdict).items():
        cluster = by_cluster[cid]
        if cluster["run_id"] != rid or cluster["origin"] == "black_box" or cid not in (record.get("cluster_ids") or []):
            raise ValueError(f"{cid} is not a white-box cluster of run {rid} (run {cluster['run_id']}, origin {cluster['origin']})")
        if w3["cluster_sha256"] != content_hash(cluster):
            raise ValueError(f"cluster {cid} is not the one W3 adjudicated (cluster_sha256 of {w3['verdict_id']}): it changed")
        # a cluster G2 rejected has its version after W3's, and no job is planned on it (adjudicated): it is no seed either
        before = by_verdict[head["supersedes_verdict_id"]] if head["readjudicated_by"] == "B5_readjudicate" else head
        tid = threat_of[cid]["threat_id"]
        if not any(s["source_cluster_id"] == cid and s["threat_id"] == tid for s in document["seeds"]):
            raise ValueError(f"the seed threats of run {rid} have no seed of cluster {cid} with threat {tid}: a test on a "
                             "white-box cluster is one of its seed's threat (E-TRACE-SEED)")
        out[cid] = (cluster, before, (decided.get(cid) or (None, None))[0])
    return out


# ------------------------------------------------------------------ the step

def adjudicate_b5(root: Path, writer: AuditWriter, record: dict[str, Any], *, results: Sequence[str], testcases: Sequence[str],
                  threats: Sequence[str], out_dir: Path, at: str, countersigner: AnchorCountersigner, inventory: str | None = None,
                  clusters: Sequence[str] = (), verdicts: Sequence[str] = (), seed_threats: str | None = None,
                  parent: dict[str, Any] | None = None, parent_log: Path | None = None, plans_dir: Path | None = None,
                  parent_clusters_given: Sequence[str] = (), parent_verdicts: Sequence[str] = (),
                  allow_test_keys: bool = False) -> dict[str, Any]:
    """Make the black-box cluster and the B5 verdict of every threat of the run whose jobs are over, and the next verdict
    version of every white-box cluster a test was run on; write them to `out_dir` (cluster.<id>.example.json,
    verdict.<id>.example.json), log each verdict with an anchor of its own, and name them in `record`. `results`,
    `testcases`, `threats`, `inventory`: files, as paths under `root`. `clusters`, `verdicts`, `seed_threats`: the
    white-box clusters that got a result, every verdict version of each, and the run's seed threats (#363).

    A regression run (#372) is given its parent as well: `parent` (its run record), `parent_log`, `plans_dir` (where its
    plan is), `parent_clusters_given` and `parent_verdicts` (every cluster of the parent, the latest verdict of each;
    regression.parent_clusters). The cluster of a threat the parent has a cluster of is carried from it, and its verdict
    is FIXED (R14), what the test proves again, or what the parent said (R16).

    Returns {"verdicts": those written now, "already": the verdict ids of clusters adjudicated before, "waiting":
    {cluster id: the jobs that may still leave a result on it}}. Refused (ValueError), before anything is written: the
    run is over; a result of an executed job is not given, is not the file the job left, or is not the one the log's
    sandbox_job_end pins; a testcase is not the one the job ran; a threat is not the one G3 accepted; a cluster that has
    its verdict got another result; a white-box source cluster that is not the run's seed as the log, W3 and its
    versions pin it (white_source)."""
    rid = record["run_id"]
    if record.get("status") not in ADJUDICABLE_STATES:
        raise ValueError(f"run {rid} is {record.get('status')}: B5 adjudicates while the run is one of {list(ADJUDICABLE_STATES)}")
    log = _read_log(root, writer, record, allow_test_keys)
    _refuse_other_run(writer, log, record)
    of_parent = parent_clusters(root, record, parent=parent, parent_log=parent_log, plans_dir=plans_dir,
                                clusters=parent_clusters_given, verdicts=parent_verdicts, allow_test_keys=allow_test_keys)
    regression = record.get("run_kind") == "regression"
    cases, modeled = _by_id(root, testcases, "testcase", "testcase_id"), _by_id(root, threats, "threat", "threat_id")
    given: dict[str, dict[str, Any]] = {}
    for rel in results:
        doc = _doc(root, rel, "testresult")
        validate_record("testresult", doc)
        if doc["run_id"] != rid or doc["phase"] != "B4" or doc["job_id"] in given:
            raise ValueError(f"{rel} is not the one B4 result of a job of run {rid} (run {doc['run_id']}, phase {doc['phase']}, "
                             f"job {doc['job_id']})")
        given[doc["job_id"]] = doc
    jobs = record.get("jobs") or {}
    ran = {jid: job for jid, job in jobs.items() if job.get("result_ref")}
    if set(given) != set(ran):
        raise ValueError(f"the results given are of the jobs {sorted(given)}, the run's jobs that left a result are {sorted(ran)}: "
                         "a verdict lists every result of its cluster")

    def case_of(job: dict[str, Any]) -> dict[str, Any]:
        if job["testcase_id"] not in cases:
            raise ValueError(f"the testcase {job['testcase_id']} of job {job['job_id']} is not given")
        return cases[job["testcase_id"]]

    def threat_of(testcase: dict[str, Any]) -> dict[str, Any]:
        tid = testcase["threat_id"]
        if tid not in modeled:
            raise ValueError(f"the threat {tid} of testcase {testcase['testcase_id']} is not given")
        accepted = _last_decision(writer, log, "G3", tid, None)
        if accepted is None or accepted["decision"] != "accept" or accepted["item_sha256"] != approval_hash(modeled[tid]):
            raise ValueError(f"threat {tid} is not as the G3 of run {rid} accepted it: its cluster is not made from it")
        return modeled[tid]

    # ---- every result: the file the job left, the testcase it ran, and what G4 said of it when it started
    by_cluster: dict[str, list[tuple[dict[str, Any], dict[str, Any], str, str]]] = {}
    threat_by_cluster: dict[str, dict[str, Any]] = {}
    sourced: set[str] = set()                                       # the white-box clusters that got a result
    for jid, job in ran.items():
        result, testcase = given[jid], case_of(job)
        start, end = _job_events(log, jid)
        pinned = end["payload"]
        # the pin is the result without its interpretation (outcome and testcase included); the record names all of it
        if content_hash(result) != job["result_ref"] or result_pin_hash(result) != pinned.get("result_sha256"):
            raise ValueError(f"the result given for job {jid} is not the one the job left (result_ref of the run record, "
                             "result_sha256 of its sandbox_job_end): it changed")
        if content_hash(testcase) != pinned.get("testcase_sha256"):
            raise ValueError(f"testcase {testcase['testcase_id']} is not the one job {jid} ran (testcase_sha256 of its sandbox_job_end)")
        threat = threat_of(testcase)
        source = testcase.get("source_cluster_id")
        if threat.get("source_cluster_id") != source:
            raise ValueError(f"testcase {testcase['testcase_id']} names the source cluster {source}, its threat {threat['threat_id']} "
                             f"names {threat.get('source_cluster_id')}: a result is recorded on the one cluster both name")
        cid = source if source is not None else reserved_cluster_id(rid, threat["threat_id"])
        if source is not None:
            sourced.add(source)
            if threat_by_cluster.get(source, threat)["threat_id"] != threat["threat_id"]:
                raise ValueError(f"the results on cluster {source} are of tests of the threats {threat_by_cluster[source]['threat_id']} "
                                 f"and {threat['threat_id']}: a seed has one threat")
        if result["cluster_ids"] != [cid]:
            raise ValueError(f"{result['result_id']} names the clusters {result['cluster_ids']}, the cluster of threat "
                             f"{threat['threat_id']} in run {rid} is {cid}")
        g4 = _last_decision(writer, log, "G4", testcase["testcase_id"], start["ts"] if start else result["executed_at"])
        facts = B5ResultFacts(
            g4_approved=g4 is not None and g4["decision"] == "accept" and g4["item_sha256"] == approval_hash(testcase),
            execution_anchored=True,                       # _job_events: refused otherwise
            authors_independent=True,                      # a B4 test is pre-registered by the people of G4 (derive.authors_independent)
            llm_threat=_llm_threat(threat), high_risk_threat=bool(threat.get("attack_tree_ref")))
        seen = b5_verify_result(result, testcase=testcase, facts=facts)
        by_cluster.setdefault(cid, []).append((result, testcase, seen.evidence_class, seen.reason))
        threat_by_cluster[cid] = threat

    # ---- a cluster waits for the jobs that may still leave a result on it
    waiting: dict[str, list[str]] = {}
    for jid, job in jobs.items():
        if job.get("result_ref") or job.get("status") not in OPEN_JOB_STATES:
            continue
        testcase = case_of(job)
        waiting.setdefault(testcase.get("source_cluster_id") or reserved_cluster_id(rid, testcase["threat_id"]), []).append(jid)

    config = config_path(root, config_dir_of(record))
    invariants = yamlstrict.load((config / "invariants.yaml").read_text(encoding="utf-8"))
    inv = None
    if inventory is not None:
        inv = _doc(root, inventory, "inventory")
    if (inv is None) != (record.get("inventory_ref") is None) or (inv is not None and content_hash(inv) != record["inventory_ref"]):
        raise ValueError(f"the severity of a cluster is read from the W0 inventory run {rid} pinned (inventory_ref "
                         f"{record.get('inventory_ref')}): give that inventory, and no other")
    agents, models, engagement, calibration = (_load(root, record, name) for name in
                                               ("agents.yaml", "models.yaml", "engagement.yaml", "calibration.yaml"))
    eligible = _eligible_verifiers(agents, models, engagement, record.get("data_class"))
    no_eligible = not eligible

    if regression and sourced:
        raise ValueError(f"the results of run {rid} on the cluster(s) {sorted(sourced)} are of tests with a source cluster: a "
                         "regression run carries a black-box cluster only yet (#372)")
    white = white_source(root, writer, log, record, sorted(sourced), threat_by_cluster, clusters=clusters, verdicts=verdicts,
                         seed_threats=seed_threats)
    made: list[tuple[dict[str, Any], dict[str, Any]]] = []
    already: list[str] = []
    for cid in sorted(by_cluster):
        judged = sorted(by_cluster[cid], key=lambda x: (_when(x[0]["executed_at"]), str(x[0]["result_id"])))
        before, g2_ref = None, None
        if cid in white:
            cluster, before, g2_ref = white[cid]
        else:
            cluster = black_box_cluster(record, threat_by_cluster[cid], [tc for _, tc, _, _ in judged], inventory=inv,
                                        invariants=invariants if isinstance(invariants, dict) else None,
                                        parent=of_parent if regression else None)
        theta_confirm, theta_reject = _thresholds(calibration, cluster["cwe_bucket"], record.get("calibration_version"))
        verdict = b5_verdict(cluster, judged, lane_a=record.get("run_kind") == "lane_a", no_eligible_verifier=no_eligible,
                             llm_threat=_llm_threat(threat_by_cluster[cid]), before=before, g2_decision_ref=g2_ref,
                             carried=of_parent.get(cluster["fingerprint"]) if cluster["carried_from"] else None,
                             weightless=all(_weight(calibration, models, record, key, cluster["cwe_bucket"],
                                                    record.get("calibration_version"), stance) == 0.0
                                            for key in eligible for stance in ("SUPPORT", "REFUTE")),
                             calibration_version=record.get("calibration_version"), theta_confirm=theta_confirm, theta_reject=theta_reject)
        logged = next((e for e in log.events if e["event_type"] == "verdict_changed"
                       and e["payload"].get("verdict_id") == verdict["verdict_id"]), None)
        if logged is not None and logged["payload"].get("verdict_sha256") != content_hash(verdict):
            raise ValueError(f"cluster {cid} has its verdict {verdict['verdict_id']} in the log, and its results are not those the "
                             "verdict lists: a verdict lists every result of its cluster, so no job runs on it afterwards")
        if verdict["verdict_id"] in (record.get("verdicts") or []):
            already.append(verdict["verdict_id"])
        elif cid not in waiting:           # one the log has and the record does not is written again: the same files, its anchor
            made.append((cluster, verdict))
    new = [c for c, _ in made if c["cluster_id"] not in white]
    twins = [c["cluster_id"] for c in new if sum(c["fingerprint"] == other["fingerprint"] for other in new) > 1]
    if twins:
        raise ValueError(f"the clusters {twins} would have one fingerprint (the same endpoint and CWE bucket): two threats of "
                         "one run on one location are not told apart yet (E-CLUSTER-BINDING)")

    # ---- written: the files, then each verdict's line with its anchor, and only then the record names them (#264)
    for cluster, verdict in made:
        for kind, doc in (("cluster", cluster), ("verdict", verdict)):
            if kind == "cluster" and cluster["cluster_id"] in white:
                continue                                    # the run's own cluster, as W3 adjudicated it
            write_text_atomic(out_dir / f"{kind}.{doc[f'{kind}_id'].lower()}.example.json", json.dumps(doc, ensure_ascii=False, indent=2) + "\n")
        vid = verdict["verdict_id"]
        event = PendingEvent("verdict_changed", at, AGGREGATOR_ACTOR, "B5", "Z1", f"{rid}:B5:verdict_changed:{vid}",
                             {"verdict_id": vid, "status": verdict["status"], "verdict_sha256": content_hash(verdict)})
        note_anchor(record, writer.anchor_after([event], ts=at, node="B5", zone="Z1", reason="verdict_changed",
                                                anchor_id=f"verdict_changed-{vid}", countersigner=countersigner))
        for name, value in (("cluster_ids", cluster["cluster_id"]), ("verdicts", vid)):
            if value not in record[name]:
                record[name].append(value)
    return {"verdicts": [{"verdict_id": v["verdict_id"], "cluster_id": v["cluster_id"], "status": v["status"],
                          "evidence_class": v["test_evidence"]["class"]} for _, v in made],
            "already": already, "waiting": {cid: jids for cid, jids in waiting.items() if cid in by_cluster}}
