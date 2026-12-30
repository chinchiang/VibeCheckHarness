# SPDX-License-Identifier: Apache-2.0
"""W5 in a run that goes on to the black-box phase: what G2 rejected gets its version, and the seed threats are written
(issue #363; docs/02 W3 step 7 and W5).

`publish_w5_report` ends a white-box run with its report. A run that tests afterwards has one report, B6's, and W5
leaves it the seed threats only: every white-box cluster whose latest verdict is not REJECTED, with the threat that names
it. A cluster a test is then run on (a testcase with `source_cluster_id`) is one of them, and B5 writes its next version.

Nothing is taken from a file as it is: a verdict is the one its `verdict_changed` pins in the log, a cluster the one its
W3 verdict names (`cluster_sha256`) and, when G2 decided it, the one G2 was shown. Refused before anything is written: a
cluster the G2 routing wants a person to see that no G2 decided (E-PIPELINE), and an approved invariant that has neither
a W4 test nor a reason to be left to people (E-W4-COVERAGE).

Not here: the pruning of low-priority clusters to the report (`report_only_clusters`: every cluster that is not REJECTED
is a seed, as before v0.4 of the method), the G2 queue cap (`over_cap_items`), W4, and a threat that is linked to its
seed after this step (the document is pinned once: E-AUDIT-ARTIFACT).
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ..aggregator import Inputs, adjudicate
from ..audit import AnchorCountersigner, AuditWriter, PendingEvent
from ..audit.countersign import event_line, sha256_text
from ..audit.trust import VerifiedLog
from ..keys.canonical import approval_hash, content_hash
from ..models import validate_record
from .atomic import write_text_atomic
from .b5 import _by_id
from .execute_job import _decided, _read_log
from .manifest import note_anchor
from .w3 import AGGREGATOR_ACTOR

SEED_STATES = ("RUNNING",)
STEP_ANCHORS = ("g2_apply", "w5_seed_threats")           # the reasons of the anchors this step writes
RUN_CONTROLLER = {"kind": "system", "id": "run-controller"}
HIGH_SEVERITIES = ("critical", "high")
UNCERTAIN_BUCKET = "other"
G2_ROUTED = "G2 decides it"                    # why a cluster is in the G2 queue, for the refusal that names it


def seeds_path(out_dir: Path, run_id: str) -> Path:
    return out_dir / f"seed-threats.{run_id}.example.json"


def needs_g2(cluster: dict[str, Any], w3: dict[str, Any]) -> bool:
    """docs/02 W3 step 6, as the validator routes it on the W3 version (checks_trace, E-PIPELINE): every DISPUTED cluster;
    an UNCORROBORATED one at the protection floor (rubric severity critical / high, or the bucket `other`); and one no
    verifier outside its reporters could check, unless W3 rejected it."""
    status = w3["status"]
    floor = _floor(cluster)
    return status == "DISPUTED" or (status == "UNCORROBORATED" and floor) or (status != "REJECTED" and bool(w3["no_eligible_verifier"]))


def _floor(cluster: dict[str, Any]) -> bool:
    """The protection floor (derive.protected_high_severity): rubric severity critical / high, or an uncertain bucket. A
    bucket is uncertain too when the members' CWEs fall in two or more buckets (derive.bucket_uncertain): the findings
    are not read here, so a cluster that has member findings counts as uncertain. W1's tool-only clusters have none."""
    return (cluster["severity"] in HIGH_SEVERITIES or cluster["cwe_bucket"] == UNCERTAIN_BUCKET
            or bool(cluster.get("member_finding_ids")))


def g2_version_id(cluster_id: str) -> str:
    """The id of the version that applies a G2 rejection to the cluster: the one after W3's."""
    return f"V-{cluster_id[2:]}-2"


def g2_version(w3: dict[str, Any], cluster: dict[str, Any], gate_record_id: str, *, lane_a: bool) -> dict[str, Any]:
    """The version that applies a G2 rejection to a cluster with no test result yet (docs/05 R10): the W3 version with the
    status R10 decides, naming the G2 record. Votes could not have decided it, so it is not provisional."""
    cid = str(cluster["cluster_id"])
    out = adjudicate(Inputs(lane_a=lane_a, g2_rejected=True, theta_confirm=w3["theta_confirm"], theta_reject=w3["theta_reject"],
                            diversity_degraded=bool(w3["diversity_degraded"]), phase="G2", prev_status=w3["status"],
                            high_severity=_floor(cluster)))
    if out.rules != ["R10"]:
        raise ValueError(f"the rejection of {cid} at G2 is decided by {out.rules}, not by R10: not applied here")
    version = {**w3, "verdict_id": g2_version_id(cid), "readjudicated_by": "G2_apply", "supersedes_verdict_id": w3["verdict_id"],
               "g2_decision_ref": gate_record_id, "status": out.status, "status_cap": out.status_cap, "advisory": out.advisory,
               "provisional": False, "annotations": [],
               "rule_trace": [f"R10:G2 {gate_record_id} rejected {cid} and no G4-approved replayed black-box proof overrides "
                              f"it->{out.status}"],
               "cluster_sha256": content_hash(cluster)}
    validate_record("verdict", version)
    return version


def _anchored(log: VerifiedLog) -> list[dict[str, Any]]:
    """The lines an anchor of the log covers."""
    last = max((i for i, e in enumerate(log.events) if e["event_type"] == "audit_anchor"), default=-1)
    return log.events[:last + 1]


def _g2_decisions(writer: AuditWriter, log: VerifiedLog) -> dict[str, tuple[str, dict[str, Any]]]:
    """cluster id -> (the G2 record, its decision): the latest G2 of the log that decided the cluster and did not expire
    (verdict.g2_latest), read from the signed records the log pins."""
    latest: dict[str, tuple[str, dict[str, Any]]] = {}
    for e in log.events:
        if e["event_type"] != "gate_decision" or e["payload"].get("gate") != "G2" or e["payload"].get("outcome") == "EXPIRED":
            continue
        kept = _decided(writer, log, e)
        for row in kept["decisions"]:
            latest[row["item_id"]] = (kept["gate_record_id"], row)
    return latest


def approved_invariants(writer: AuditWriter, log: VerifiedLog) -> list[str]:
    """The invariants the run's G1 approves: the last decision on each, of the G1 records that did not expire."""
    said: dict[str, str] = {}
    for e in log.events:
        if e["event_type"] == "gate_decision" and e["payload"].get("gate") == "G1" and e["payload"].get("outcome") != "EXPIRED":
            for row in _decided(writer, log, e)["decisions"]:
                said[row["item_id"]] = row["decision"]
    return sorted(i for i, decision in said.items() if decision == "accept")


def _heads(cluster_ids: Sequence[str], verdicts: dict[str, dict[str, Any]]) -> dict[str, tuple[dict[str, Any], dict[str, Any]]]:
    """cluster id -> (its W3 version, its latest version). Refused: versions that are not one line from the latest back
    to a W3 version that supersedes nothing (E-VERDICT-CHAIN, E-VERDICT-PHASE)."""
    out = {}
    for cid in cluster_ids:
        own = {i: v for i, v in verdicts.items() if v["cluster_id"] == cid}
        superseded = {v["supersedes_verdict_id"] for v in own.values()}
        heads = [v for i, v in own.items() if i not in superseded]
        chain: list[dict[str, Any]] = []
        version = heads[0] if heads else None            # of two latest versions neither chain has all of them
        while version is not None and version not in chain:
            chain.append(version)
            version = own.get(version["supersedes_verdict_id"])
        first = chain[-1] if chain else {}
        if len(chain) != len(own) or first.get("supersedes_verdict_id", "") is not None or first.get("readjudicated_by") != "W3_adjudicate":
            raise ValueError(f"cluster {cid} has {len(own)} verdict version(s) that are not one chain from its W3 version: W3 "
                             "adjudicates every cluster of the run, and the seeds are written before the black-box phase "
                             "(E-PIPELINE, E-VERDICT-CHAIN, E-VERDICT-PHASE)")
        out[cid] = (first, chain[0])
    return out


def write_seed_threats(root: Path, writer: AuditWriter, record: dict[str, Any], *, clusters: Sequence[str], verdicts: Sequence[str],
                       threats: Sequence[str] = (), manual: Sequence[dict[str, Any]] | None = None, out_dir: Path, at: str,
                       countersigner: AnchorCountersigner, allow_test_keys: bool = False) -> dict[str, Any]:
    """Apply what G2 rejected and write the run's seed threats to `out_dir` (seed-threats.<run>.example.json), pinned by
    an anchored `artifact_stored` of W5; the record then names them. `clusters`, `verdicts`, `threats`: files, as paths
    under `root`: every cluster and verdict of the run, and the threats that name a cluster of it (`source_cluster_id`).
    `manual`: [{requirement_id, reason}], the approved invariants no W4 test covers; None keeps the record's.

    Returns {"seeds": {seed id: cluster id}, "rejected": the clusters that are no seed, "verdicts": the G2_apply versions
    written now (also as verdict.<id>.example.json in `out_dir`), "already": the seeds were written before}."""
    rid = record["run_id"]
    if record.get("status") not in SEED_STATES:
        raise ValueError(f"run {rid} is {record.get('status')}: its seed threats are written while it is RUNNING")
    log = _read_log(root, writer, record, allow_test_keys)
    if log.events[0]["payload"].get("repo_commit") != record["repo_commit"]:
        raise ValueError(f"run {rid} was created for commit {log.events[0]['payload'].get('repo_commit')}, its record says "
                         f"{record['repo_commit']}: it was changed")
    target = seeds_path(out_dir, rid)
    pinned = [e for e in log.events if e["event_type"] == "artifact_stored" and e["payload"].get("artifact") == "seed-threats"]
    if pinned:
        # the document is pinned once (E-AUDIT-ARTIFACT): what the log has is what the run has, whatever is given now
        kept = json.loads(target.read_text(encoding="utf-8")) if target.is_file() else None
        if kept is None or content_hash(kept) != pinned[0]["payload"].get("sha256"):
            raise ValueError(f"{target} is not the seed threats the log of run {rid} pins: a run has one seed document")
        already = record.get("seed_threats_ref") == content_hash(kept)
        record["seed_threats_ref"] = content_hash(kept)
        # a step cut before its record was saved: the versions and the anchors it put in the log are the record's too
        for e in log.events:
            if e["event_type"] == "verdict_changed" and e["payload"]["verdict_id"] not in record["verdicts"]:
                record["verdicts"].append(e["payload"]["verdict_id"])
            if e["event_type"] == "audit_anchor" and e["payload"].get("reason") in STEP_ANCHORS:
                note_anchor(record, {"seq": e["seq"], "line_sha256": sha256_text(event_line(e))})
        record["audit_anchors"].sort(key=lambda a: a["seq"])
        if manual is not None and not record.get("w4_manual_requirements"):
            record["w4_manual_requirements"] = [dict(m) for m in manual]
        return {"seeds": {s["seed_id"]: s["source_cluster_id"] for s in kept["seeds"]}, "rejected": [], "verdicts": [],
                "already": already}
    if any(e["event_type"] == "gate_decision" and e["payload"].get("gate") == "G3" and e["payload"].get("outcome") != "EXPIRED"
           for e in log.events):
        raise ValueError(f"run {rid} has a G3 decision: the seed threats are what G3 decides on, and are written before it")

    # ---- every cluster and every verdict version of the run, as the log pins them
    by_cluster, by_verdict = _by_id(root, clusters, "cluster", "cluster_id"), _by_id(root, verdicts, "verdict", "verdict_id")
    modeled = _by_id(root, threats, "threat", "threat_id")
    if sorted(by_cluster) != sorted(record.get("cluster_ids") or []) or sorted(by_verdict) != sorted(record.get("verdicts") or []):
        raise ValueError(f"the clusters {sorted(by_cluster)} and verdicts {sorted(by_verdict)} given are not those of run {rid} "
                         f"({sorted(record.get('cluster_ids') or [])}, {sorted(record.get('verdicts') or [])}): every cluster "
                         "that is not rejected is a seed")
    changed = {e["payload"].get("verdict_id"): e["payload"] for e in _anchored(log) if e["event_type"] == "verdict_changed"}
    for vid, verdict in by_verdict.items():
        if (changed.get(vid) or {}).get("verdict_sha256") != content_hash(verdict):
            raise ValueError(f"verdict {vid} is not the one an anchored verdict_changed of run {rid} pins: it changed")
    heads = _heads(sorted(by_cluster), by_verdict)
    for cid, (w3, _) in heads.items():
        if w3["cluster_sha256"] != content_hash(by_cluster[cid]):
            raise ValueError(f"cluster {cid} is not the one W3 adjudicated (cluster_sha256 of {w3['verdict_id']}): it changed")

    # ---- G2: who had to be seen by a person was, and what was rejected gets the version that says so
    decided = _g2_decisions(writer, log)
    to_reject: list[tuple[str, str]] = []
    for cid, (w3, head) in heads.items():
        gate_record_id, row = decided.get(cid) or (None, None)
        if row is None:
            if needs_g2(by_cluster[cid], w3):
                raise ValueError(f"cluster {cid} is {w3['status']} after W3 (rubric severity {by_cluster[cid]['severity']}): "
                                 f"{G2_ROUTED}, and no G2 of run {rid} did (E-PIPELINE)")
            continue
        if row["item_sha256"] != approval_hash(by_cluster[cid]):
            raise ValueError(f"cluster {cid} is not as {gate_record_id} decided it at G2: it changed")
        if row["decision"] == "reject" and head["readjudicated_by"] == "W3_adjudicate":
            to_reject.append((cid, str(gate_record_id)))
        elif head["readjudicated_by"] != "W3_adjudicate" and head.get("g2_decision_ref") != gate_record_id:
            # gates.decide.g2_problems refuses such a G2: every version after W3's names the latest G2 of its cluster
            raise ValueError(f"{head['verdict_id']} names the G2 record {head.get('g2_decision_ref')}, the latest G2 that decided "
                             f"{cid} is {gate_record_id}: a rejection that was applied is not decided again, abort the run "
                             "(E-VERDICT-G2)")

    # ---- W4: every approved invariant is tested there, or is named with the reason it is left to people
    if manual is not None:
        for m in manual:
            if set(m) != {"requirement_id", "reason"} or not (isinstance(m["reason"], str) and m["reason"].strip()):
                raise ValueError(f"a requirement left to people is {{requirement_id, reason}} with a reason, not {m!r}")
    listed = [dict(m) for m in manual] if manual is not None else list(record.get("w4_manual_requirements") or [])
    approved, named = approved_invariants(writer, log), sorted(m["requirement_id"] for m in listed)
    if named != approved:
        raise ValueError(f"the invariants G1 approved for run {rid} are {approved}, those left to people (MANUAL, with a reason) "
                         f"are {named}: no W4 test runs here, so each is named once (E-W4-COVERAGE)")

    # ---- the threats that name a cluster of the run
    threat_of: dict[str, str] = {}
    for tid, threat in sorted(modeled.items()):
        source = threat.get("source_cluster_id")
        if source not in by_cluster or source in threat_of:
            raise ValueError(f"threat {tid} names the cluster {source}: each threat given names one cluster of run {rid}, and a "
                             "seed has one threat")
        threat_of[source] = tid

    new: list[dict[str, Any]] = []
    for cid, gate_record_id in to_reject:
        version = g2_version(heads[cid][0], by_cluster[cid], gate_record_id, lane_a=record.get("run_kind") == "lane_a")
        new.append(version)
        heads[cid] = (heads[cid][0], version)
    rejected = sorted(cid for cid, (_, head) in heads.items() if head["status"] == "REJECTED")
    for cid in rejected:
        if cid in threat_of:
            raise ValueError(f"threat {threat_of[cid]} names the cluster {cid}, which is REJECTED: it is no seed threat")
    unnamed = sorted(c for c in heads if c not in rejected and c not in threat_of)
    if unnamed:
        raise ValueError(f"no threat given names the cluster(s) {', '.join(unnamed)}: each is a seed, G3 decides the threat of "
                         "every seed, and the seed document is pinned once, so the threats are given now (--threat; E-PIPELINE)")
    seeds: list[dict[str, Any]] = []
    for cid in sorted(c for c in heads if c not in rejected):
        head, row = heads[cid][1], (decided.get(cid) or (None, {}))[1]
        why = f"G2 {row['decision']}" if row else "not in the G2 queue"
        seeds.append({"seed_id": f"ST-{len(seeds) + 1:03d}", "source_cluster_id": cid, "verdict_id": head["verdict_id"],
                      "cluster_status": head["status"], "cwe_bucket": by_cluster[cid]["cwe_bucket"], "threat_id": threat_of.get(cid),
                      "disputed_after_g2": False, "reason": f"{head['status']} ({why})"})
    document = {"run_id": rid, "generated_at": at, "seeds": seeds}
    validate_record("seed-threats", document)

    # ---- written: each G2_apply version with its line, then the seeds with theirs; the record names what the log has
    out_dir.mkdir(parents=True, exist_ok=True)
    if new:
        for version in new:
            write_text_atomic(out_dir / f"verdict.{version['verdict_id'].lower()}.example.json",
                              json.dumps(version, ensure_ascii=False, indent=2) + "\n")
        lines = [PendingEvent("verdict_changed", at, AGGREGATOR_ACTOR, "G2", "Z1", f"{rid}:G2:verdict_changed:{v['verdict_id']}",
                              {"verdict_id": v["verdict_id"], "status": v["status"], "verdict_sha256": content_hash(v)}) for v in new]
        note_anchor(record, writer.anchor_after(lines, ts=at, node="G2", zone="Z1", reason="g2_apply", countersigner=countersigner,
                                                anchor_id="g2_apply:" + "+".join(v["verdict_id"] for v in new),
                                                verified_tail=log.tail))
        record["verdicts"].extend(v["verdict_id"] for v in new if v["verdict_id"] not in record["verdicts"])
        log = _read_log(root, writer, record, allow_test_keys)
    write_text_atomic(target, json.dumps(document, ensure_ascii=False, indent=2) + "\n")
    stored = PendingEvent("artifact_stored", at, RUN_CONTROLLER, "W5", "Z1", f"{rid}:W5:artifact_stored:seed-threats",
                          {"artifact": "seed-threats", "sha256": content_hash(document)})
    note_anchor(record, writer.anchor_after([stored], ts=at, node="W5", zone="Z1", reason="w5_seed_threats",
                                            countersigner=countersigner, verified_tail=log.tail))
    record["seed_threats_ref"] = content_hash(document)
    record["w4_manual_requirements"] = listed
    return {"seeds": {s["seed_id"]: s["source_cluster_id"] for s in seeds}, "rejected": rejected,
            "verdicts": [v["verdict_id"] for v in new], "already": False}
