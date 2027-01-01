# SPDX-License-Identifier: Apache-2.0
"""B6 in a run: the report of a run with a black-box phase, and its end (issues #362, #363; docs/02 B6).

After `run execute-job` and `run adjudicate` a run has its results and its verdicts and stays RUNNING. This step ends it:
the untested list is derived from the records of the run (runs/gaps.py), the figures the reference implementation
recomputes are computed (E-REPORT-METRICS: control pass rate, access-matrix and endpoint coverage), the report is
written (JSON with the traceability matrix, SARIF 2.1.0, the report manifest that pins every part by its hash), and
`report_published`, the change to COMPLETED or COMPLETED_WITH_GAPS and the `run_end` anchor go into the log together or
not at all. Only then does the record name the report.

Nothing is taken from a file as it is: a result is the one its job left, a testcase the one the job ran or G4 decided,
a threat the one G3 accepted, a verdict the one its `verdict_changed` pins, a cluster the one B5 makes of the threat, a
gate record the one the log pins.

A white-box cluster of the run (#363) is reported with its latest verdict, whether a test ran on it (B5's version), no
test did (W3's) or G2 rejected it (the version of that): it is not made again, it is the one its W3 version names.

A cluster a test proved gets a regression draft (#372; docs/03 §4, CMD-5): a fixed rule writes the plan that holds the
drafts, no Commander does. The plan is pinned as every plan of a run is, with the anchor of the run's end.

Not here: a white-box cluster reviewers found (one with member findings or votes), the narrative a person reads (Markdown, HTML, Reporter),
follow-up drafts, the comparison with a baseline run. limitations.md says so in every report.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ..audit import AnchorCountersigner, AuditWriter, PendingEvent
from ..errors import PolicyDenied
from ..keys import yamlstrict
from ..keys.canonical import approval_hash, content_hash, result_pin_hash, sha256_ref
from ..models import validate_record
from ..reporter.b6_report import TraceabilityRow, build_b6_report_json, render_b6_sarif
from ..safety import path_shape
from .atomic import write_text_atomic
from .b5 import OPEN_JOB_STATES, _by_id, _job_events, _last_decision, black_box_cluster
from .execute_job import _decided, _read_log, _refuse_other_run, reserved_cluster_id
from .gaps import expected_gaps, terminal_status, with_expected
from .jobs import _doc
from .manifest import config_dir_of, config_path, note_anchor
from .seeds import _heads
from .w5 import _ANCHOR_LABEL, FINAL_STATUSES, RUN_CONTROLLER, _head_verdicts, _ratio

# the verdict versions that are anchored with the others of their step: (the node, the reason of the step's anchor)
SHARED_ANCHOR = {"W3_adjudicate": ("W3", "w3_verdicts"), "G2_apply": ("G2", "g2_apply")}
TERMINAL_STATES = ("COMPLETED", "COMPLETED_WITH_GAPS", "ABORTED", "FAILED")
NOT_TESTED = "NOT_TESTED"
LIMITATIONS = """# Limitations of this report

This report is the deterministic part of B6 (docs/02): the report manifest, the JSON report with the traceability
matrix, and SARIF 2.1.0.

- It has no narrative written for a person (Markdown or HTML) and no Reporter text.
- Its feedback drafts are regression drafts only, made by a fixed rule and no Commander: one for each cluster whose
  latest verdict is CONFIRMED_EXECUTABLE, naming the testcases that proved it. A cluster confirmed without a test that
  proved it has none, and there are no follow-up drafts. A draft starts nothing: a person starts the run.
- It is not compared with a baseline run: `absent_fingerprints` is empty and no cluster has a baseline state.
- A white-box cluster is reported when it is a tool-only one: one that reviewers found is not reported here.
"""


def _cluster_of(run_id: str, testcase: dict[str, Any]) -> str:
    """The cluster a result of the testcase is recorded on: its white-box source cluster, or the one of its threat."""
    return str(testcase.get("source_cluster_id") or reserved_cluster_id(run_id, testcase["threat_id"]))


def step_anchored(events: Sequence[dict[str, Any]], node: str, reason: str) -> set[int]:
    """The seqs of the `verdict_changed` lines of `node` that its step wrote with its anchor: those right before an anchor
    of `node` with `reason`, with nothing but such lines in between. A line some later anchor covers proves nothing
    (audit.trust.has_own_anchor): who can write the state directory puts it in, and the next step has it countersigned."""
    out: set[int] = set()
    for i, anchor in enumerate(events):
        if anchor["event_type"] != "audit_anchor" or anchor["node"] != node or anchor["payload"].get("reason") != reason:
            continue
        j = i - 1
        while j >= 0 and events[j]["event_type"] == "verdict_changed" and events[j]["node"] == node:
            out.add(int(events[j]["seq"]))
            j -= 1
    return out


def manifest_path(out_dir: Path, run_id: str) -> Path:
    """One report per run (E-ID-UNIQUE), so the file is named after the run."""
    return out_dir / f"report-manifest.{run_id}.example.json"


def _json(doc: Any) -> str:
    return json.dumps(doc, ensure_ascii=False, indent=2) + "\n"


def _cells(tests: Sequence[dict[str, Any]]) -> set[tuple[Any, Any, Any]]:
    return {(x.get("role"), x.get("resource"), x.get("action")) for t in tests for x in t.get("access_cells") or []}


def report_metrics(*, results: Sequence[dict[str, Any]], testcases: Sequence[dict[str, Any]], executed: Sequence[str],
                   invariants: dict[str, Any] | None, inventory: dict[str, Any] | None) -> dict[str, Any]:
    """The `metrics` of a report manifest, as tools/vchlib/checks.py::report_metrics recomputes them for a run that has
    no W4 tests and no slices. `testcases`: those of run.testcase_ids; `executed`: the ids of those with a result that is
    evidence (PASS or FAIL, every control PASS, pinned by its sandbox_job_end)."""
    outs = [y.get("outcome") for r in results for y in r.get("controls") or []]
    matrix = {(row.get("role"), row.get("resource"), action) for row in (invariants or {}).get("access_matrix") or []
              if isinstance(row, dict) for action in row.get("actions") or []}
    endpoints = [e for e in (inventory or {}).get("endpoints") or [] if isinstance(e, dict)]
    ran = [t for t in testcases if t["testcase_id"] in executed]

    def endpoint_cover(tests: Sequence[dict[str, Any]]) -> float | None:
        hit = {(r.get("method"), path_shape(r.get("path"))) for t in tests for r in t.get("request_allowlist") or []}
        return _ratio(sum(1 for e in endpoints if (e.get("method"), path_shape(e.get("path"))) in hit), len(endpoints))

    return {"results_total": len(results), "results_invalid": sum(1 for r in results if r.get("outcome") == "INVALID"),
            "control_pass_rate": round(sum(1 for o in outs if o == "PASS") / len(outs), 4) if outs else None,
            "planned_access_matrix_coverage": _ratio(len(_cells(testcases) & matrix), len(matrix)),
            "executed_access_matrix_coverage": _ratio(len(_cells(ran) & matrix), len(matrix)),
            "endpoint_slice_coverage": _ratio(0, len(endpoints)),          # a black-box run slices nothing
            "planned_endpoint_test_coverage": endpoint_cover(testcases),
            "executed_endpoint_test_coverage": endpoint_cover(ran)}


def is_evidence(result: dict[str, Any], pinned: dict[str, Any]) -> bool:
    """Whether a result counts in the executed_* figures (tools/vchlib/checks.py::execution_backed): it ran (PASS or
    FAIL), every one of its controls passed, and its sandbox_job_end (`pinned`, the payload) says the same outcome of
    the same artifact."""
    controls = result.get("controls") or []
    return (result.get("outcome") in ("PASS", "FAIL")
            and bool(controls) and all(y.get("outcome") == "PASS" for y in controls)
            and pinned.get("outcome") == result.get("outcome")
            and pinned.get("artifact_sha256") == result.get("artifact_sha256"))


def unverified_targets(results: Sequence[dict[str, Any]], roe: dict[str, Any]) -> list[str]:
    """`build_unverified_targets` (E-RESULT-BUILD): the targets with a result whose ROE build identity is `none`, so that
    nothing shows the reviewed commit was the one tested. A tester-controlled target is not the system under test."""
    targets = {t.get("id"): t for t in roe.get("targets") or [] if isinstance(t, dict)}
    tested = {t for r in results for t in r.get("target_ids") or []}
    return sorted(t for t in tested if (targets.get(t, {}).get("build_identity") or {}).get("method") == "none"
                  and targets.get(t, {}).get("environment") != "tester_controlled")


def accepted_without_job(gate_records: Sequence[dict[str, Any]], testcases: dict[str, dict[str, Any]],
                         jobs: dict[str, dict[str, Any]]) -> list[str]:
    """The testcases a G4 of the run accepted that have no job (E-JOB-AUDIT, tools/vchlib/checks_audit.py). Every accept
    counts, not the last decision alone: one that was rejected afterwards, before a job was planned, has no job either,
    and the reference implementation asks one of it. An EXPIRED record decides nothing; a MANUAL testcase is carried out
    by a person."""
    have = {job["testcase_id"] for job in jobs.values()}
    accepted = {x["item_id"] for g in gate_records if g.get("gate") == "G4" and g.get("outcome") != "EXPIRED"
                for x in g.get("decisions") or [] if x.get("decision") == "accept"}
    return sorted(t for t in accepted - have if (testcases.get(t, {}).get("tool_binding") or {}).get("kind") != "MANUAL")


def _ref(root: Path, path: Path, run_id: str) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return f"reports/{run_id}/{path.name}"


def plan_path(out_dir: Path, run_id: str) -> Path:
    """Where the CMD-5 plan of a run is: next to its report manifest, under a name the reference implementation reads."""
    return out_dir / f"commander-plan.{run_id}-cmd5.example.json"


def regression_plan(run_id: str, heads: dict[str, dict[str, Any]], results: Sequence[dict[str, Any]]) -> dict[str, Any] | None:
    """The CMD-5 plan of a run, by a fixed rule (#372): a regression draft for each cluster whose latest verdict is
    CONFIRMED_EXECUTABLE, with the testcases of the results that proved it (E_proof; what R14 asks a regression run to
    pass, docs/05). None when no cluster is one: a run without a proof has no plan.

    `heads`: the latest verdict of each cluster; `results`: the results of the run."""
    by_ref = {content_hash(r): r for r in results}
    drafts: list[dict[str, Any]] = []
    targets: set[str] = set()
    for cid in sorted(heads):
        head = heads[cid]
        if head.get("status") != "CONFIRMED_EXECUTABLE":
            continue
        proofs = [by_ref[x["result_ref"]] for x in (head.get("test_evidence") or {}).get("results") or []
                  if x.get("class") == "E_proof" and x.get("result_ref") in by_ref]
        tests = sorted({str(r["testcase_id"]) for r in proofs})
        if not tests:
            continue
        targets.update(str(t) for r in proofs for t in r.get("target_ids") or [])
        drafts.append({"draft_id": f"FD-{len(drafts) + 1:03d}", "run_kind": "regression", "cluster_ids": [cid], "testcase_ids": tests,
                       "reason": f"{cid} is CONFIRMED_EXECUTABLE: once it is fixed, {', '.join(tests)} run again and pass"})
    if not drafts:
        return None
    plan = {"plan_id": f"plan-{run_id}-cmd5", "decision_node": "CMD-5", "round": 1, "slices": [], "extra_dispatch": [],
            "taxonomies": [], "testcase_ids": sorted({t for d in drafts for t in d["testcase_ids"]}), "target_ids": sorted(targets),
            "budget_tokens": 0,
            "rationale": "a fixed rule, no Commander: a regression draft for each cluster a test proved (CONFIRMED_EXECUTABLE), "
                         "with the testcases that proved it",
            "followup_drafts": drafts}
    validate_record("commander-plan", plan)
    return plan


def _drafts_in_log(events: Sequence[dict[str, Any]], out_dir: Path, run_id: str) -> dict[str, Any] | None:
    """The CMD-5 plan the log of a run pins, read from its file; None when the log pins none."""
    stored = [e for e in events if e["event_type"] == "artifact_stored" and e.get("node") == "CMD-5"
              and e["payload"].get("artifact") == "commander-plan"]
    if not stored:
        return None
    kept = plan_path(out_dir, run_id)
    plan = json.loads(kept.read_text(encoding="utf-8")) if kept.is_file() else None
    if plan is None or content_hash(plan) != stored[-1]["payload"].get("sha256"):
        raise ValueError(f"run {run_id} has its CMD-5 plan {stored[-1]['payload'].get('plan_id')} in the log, and {kept} is not "
                         "the plan it pins")
    return plan


def _pin_plan(writer: AuditWriter, run_id: str, plan: dict[str, Any], at: str, countersigner: AnchorCountersigner,
              verified_tail: str | None) -> dict[str, Any]:
    """The CMD-5 plan is pinned (artifact_stored) with an anchor of its own. Held again, it returns the anchor it wrote."""
    stored = PendingEvent("artifact_stored", at, RUN_CONTROLLER, "CMD-5", "Z1", f"{run_id}:CMD-5:artifact_stored:{plan['plan_id']}",
                          {"artifact": "commander-plan", "plan_id": plan["plan_id"], "sha256": content_hash(plan)})
    return writer.anchor_after([stored], ts=at, node="CMD-5", zone="Z1", reason="cmd5_plan", countersigner=countersigner,
                               verified_tail=verified_tail)


def _note_drafts(record: dict[str, Any], plan: dict[str, Any] | None) -> list[str]:
    """The record names the plan and its drafts, once. Returns the drafts."""
    if plan is None:
        return []
    drafts = [str(d["draft_id"]) for d in plan["followup_drafts"]]
    record["plan_ids"] = list(dict.fromkeys([*(record.get("plan_ids") or []), plan["plan_id"]]))
    record["followup_drafts"] = list(dict.fromkeys([*(record.get("followup_drafts") or []), *drafts]))
    return drafts


def publish_b6_report(root: Path, writer: AuditWriter, record: dict[str, Any], *, report_id: str, at: str,
                      countersigner: AnchorCountersigner, results: Sequence[str], testcases: Sequence[str], threats: Sequence[str],
                      clusters: Sequence[str], verdicts: Sequence[str], out_dir: Path, report_dir: Path,
                      inventory: str | None = None, allow_test_keys: bool = False) -> dict[str, Any]:
    """Write the report of a run with a black-box phase and end the run. `results`, `testcases`, `threats`, `clusters`, `verdicts`,
    `inventory`: files, as paths under `root`. The manifest goes to `out_dir` (report-manifest.<run>.example.json), the
    JSON report, the SARIF and limitations.md to `report_dir`.

    Returns {"report_id", "status", "manifest", "gaps_added", "already", "followup_drafts"}. `followup_drafts`: the
    regression drafts of the run (regression_plan), whose plan is next to the manifest. `already`: the log has the report and the
    record named it before this call; a report the log has and the record does not is named again, and nothing is
    written to the log. Refused (ValueError), before anything is written: the run is not RUNNING, waits at a gate or has
    a job that may still leave a result; a document given is not the one the run's records pin; a cluster with results
    has no verdict; a white-box cluster is not the one its W3 version names, or is not a tool-only one."""
    rid = record["run_id"]
    log = _read_log(root, writer, record, allow_test_keys)
    _refuse_other_run(writer, log, record)
    target = manifest_path(out_dir, rid)
    published = [e for e in log.events if e["event_type"] == "report_published"]
    if published:
        pinned = published[-1]["payload"]
        kept = json.loads(target.read_text(encoding="utf-8")) if target.is_file() else None
        if kept is None or content_hash(kept) != pinned.get("report_manifest_sha256"):
            raise ValueError(f"run {rid} has its report {pinned.get('report_id')} in the log, and {target} is not the manifest "
                             "it pins: a run has one report")
        drafted = _drafts_in_log(log.events, out_dir, rid)
        if drafted is not None:
            note_anchor(record, _pin_plan(writer, rid, drafted, at, countersigner, log.tail))
        if record.get("report_manifest_ref") == pinned["report_manifest_sha256"] and record.get("status") in TERMINAL_STATES:
            return {"report_id": kept["report_id"], "status": record["status"], "manifest": str(target), "gaps_added": [], "already": True,
                    "followup_drafts": _note_drafts(record, drafted)}
        ended = next(e["payload"]["to"] for e in reversed(log.events) if e["event_type"] == "run_status_changed")
        note_anchor(record, writer.anchor_after([], ts=at, node="END", zone="Z1", reason="run_end", countersigner=countersigner))
        record.update(gaps=kept["gaps"], report_manifest_ref=pinned["report_manifest_sha256"], status=ended, current_node=None)
        return {"report_id": kept["report_id"], "status": ended, "manifest": str(target), "gaps_added": [], "already": False,
                "followup_drafts": _note_drafts(record, drafted)}
    if record.get("status") != "RUNNING":
        raise ValueError(f"run {rid} is {record.get('status')}: the report ends a run that is RUNNING")
    if any(g.get("gate_record_id") is None for g in record.get("gate_records") or []):
        raise ValueError(f"run {rid} waits at a gate: it is decided before the run ends")
    jobs = record.get("jobs") or {}
    still = sorted(jid for jid, job in jobs.items() if not job.get("result_ref") and job.get("status") in OPEN_JOB_STATES)
    if still:
        raise ValueError(f"the jobs {still} of run {rid} may still leave a result: a completed run has no job that is not over")

    # ---- the documents: each is the one the records of the run pin
    cases, modeled = _by_id(root, testcases, "testcase", "testcase_id"), _by_id(root, threats, "threat", "threat_id")
    listed = list(dict.fromkeys([*(record.get("testcase_ids") or []), *(job["testcase_id"] for job in jobs.values())]))
    if set(cases) != set(listed):
        raise ValueError(f"the testcases given are {sorted(cases)}, those of run {rid} are {sorted(listed)}: the report covers every one")
    given: dict[str, dict[str, Any]] = {}
    for rel in results:
        doc = _doc(root, rel, "testresult")
        validate_record("testresult", doc)
        if doc["run_id"] != rid or doc["phase"] != "B4" or doc["job_id"] in given:
            raise ValueError(f"{rel} is not the one B4 result of a job of run {rid}")
        given[doc["job_id"]] = doc
    ran = {jid: job for jid, job in jobs.items() if job.get("result_ref")}
    if set(given) != set(ran):
        raise ValueError(f"the results given are of the jobs {sorted(given)}, the run's jobs that left a result are {sorted(ran)}: "
                         "the report lists every result")
    executed: set[str] = set()
    by_cluster: dict[str, list[dict[str, Any]]] = {}
    for jid, job in ran.items():
        result, testcase = given[jid], cases[job["testcase_id"]]
        pinned = _job_events(log, jid)[1]["payload"]
        if content_hash(result) != job["result_ref"] or result_pin_hash(result) != pinned.get("result_sha256"):
            raise ValueError(f"the result given for job {jid} is not the one the job left: it changed")
        if content_hash(testcase) != pinned.get("testcase_sha256"):
            raise ValueError(f"testcase {testcase['testcase_id']} is not the one job {jid} ran (testcase_sha256 of its sandbox_job_end)")
        if is_evidence(result, pinned):
            executed.add(testcase["testcase_id"])
        by_cluster.setdefault(_cluster_of(rid, testcase), []).append(testcase)
    decided: dict[str, dict[str, Any] | None] = {}
    for tcid, testcase in cases.items():
        decided[tcid] = _last_decision(writer, log, "G4", tcid, None)
        last = decided[tcid]
        if tcid not in {job["testcase_id"] for job in ran.values()} and last is not None and last["item_sha256"] != approval_hash(testcase):
            raise ValueError(f"testcase {tcid} is not as the G4 of run {rid} decided it: it changed")
    if set(modeled) != {tc["threat_id"] for tc in cases.values()}:
        raise ValueError(f"the threats given are {sorted(modeled)}, those of the testcases are "
                         f"{sorted({tc['threat_id'] for tc in cases.values()})}")
    for tid, threat in modeled.items():
        accepted = _last_decision(writer, log, "G3", tid, None)
        if accepted is None or accepted["decision"] != "accept" or accepted["item_sha256"] != approval_hash(threat):
            raise ValueError(f"threat {tid} is not as the G3 of run {rid} accepted it")

    config = config_path(root, config_dir_of(record))
    invariants, engagement, roe = (yamlstrict.load((config / name).read_text(encoding="utf-8"))
                                   for name in ("invariants.yaml", "engagement.yaml", "roe.yaml"))
    inv = _doc(root, inventory, "inventory") if inventory is not None else None
    if (inv is None) != (record.get("inventory_ref") is None) or (inv is not None and content_hash(inv) != record["inventory_ref"]):
        raise ValueError(f"the coverage of a report is read from the W0 inventory run {rid} pinned (inventory_ref "
                         f"{record.get('inventory_ref')}): give that inventory, and no other")
    judged = _by_id(root, verdicts, "verdict", "verdict_id")
    if set(judged) != set(record.get("verdicts") or []):
        raise ValueError(f"the verdicts given are {sorted(judged)}, those of run {rid} are {sorted(record.get('verdicts') or [])}")
    # B5 gives each verdict an anchor of its own; W3 and the step that applies G2 anchor theirs together
    by_step = {step: step_anchored(log.events, *anchor) for step, anchor in SHARED_ANCHOR.items()}
    for vid, verdict in judged.items():
        lines = [e for e in log.events if e["event_type"] == "verdict_changed" and e["payload"].get("verdict_id") == vid]
        believed = by_step.get(verdict["readjudicated_by"], log.own)
        if not lines or lines[-1]["seq"] not in believed or lines[-1]["payload"].get("verdict_sha256") != content_hash(verdict):
            raise ValueError(f"verdict {vid} is not the one its verdict_changed pins with an anchor of its own (W3's, and the one "
                             "of a G2 rejection: with the anchor of their step)")
    grouped = _by_id(root, clusters, "cluster", "cluster_id")
    if set(grouped) != set(record.get("cluster_ids") or []):
        raise ValueError(f"the clusters given are {sorted(grouped)}, those of run {rid} are {sorted(record.get('cluster_ids') or [])}")
    for vid, verdict in judged.items():
        if verdict["cluster_id"] not in grouped:
            raise ValueError(f"verdict {vid} is of cluster {verdict['cluster_id']}, which is no cluster of run {rid} "
                             f"({sorted(grouped)})")
    heads = _head_verdicts(list(judged.values()))
    white = sorted(cid for cid, cluster in grouped.items() if cluster["origin"] != "black_box")
    for tcid, testcase in cases.items():
        source = testcase.get("source_cluster_id")
        if source is not None and source not in white:
            raise ValueError(f"testcase {tcid} names the source cluster {source}: no white-box cluster of run {rid} ({white})")
    voted = sorted(cid for cid in white if grouped[cid]["origin"] != "tool_only" or grouped[cid]["member_finding_ids"])
    if voted:
        raise ValueError(f"the cluster(s) {', '.join(voted)} are not tool-only ones (reviewers found them, or they have member "
                         "findings): only a tool-only white-box cluster is reported here yet (#363)")
    for cid, (w3, latest) in _heads(white, {vid: v for vid, v in judged.items() if v["cluster_id"] in white}).items():
        if w3["cluster_sha256"] != content_hash(grouped[cid]):         # its run_id too: W3 adjudicates the clusters of its run
            raise ValueError(f"cluster {cid} is not the one the W3 of run {rid} adjudicated (cluster_sha256 of {w3['verdict_id']}): "
                             "it changed")
        if cid in by_cluster and latest["readjudicated_by"] != "B5_readjudicate":
            raise ValueError(f"cluster {cid} has results and no verdict of them (its latest is {latest['verdict_id']}): `run "
                             "adjudicate` comes before the report")
    for cid in sorted((set(by_cluster) | set(grouped)) - set(white)):
        if cid not in by_cluster:
            raise ValueError(f"cluster {cid} has no result of a job of run {rid}: a black-box cluster is made of results")
        if cid not in grouped or cid not in heads:
            raise ValueError(f"cluster {cid} has results and no verdict: `run adjudicate` comes before the report")
        made = black_box_cluster(record, modeled[by_cluster[cid][0]["threat_id"]], by_cluster[cid], inventory=inv,
                                 invariants=invariants if isinstance(invariants, dict) else None)
        if made != grouped[cid]:
            raise ValueError(f"cluster {cid} is not the one B5 makes of its threat and its testcases: it changed")
    gate_records = [_decided(writer, log, e) for e in log.events if e["event_type"] == "gate_decision"]
    named = {g["gate_record_id"] for g in record.get("gate_records") or []}
    if {g["gate_record_id"] for g in gate_records} != named:
        raise ValueError(f"the gate records of run {rid} are {sorted(named)}, the log decides "
                         f"{sorted(g['gate_record_id'] for g in gate_records)}")
    for tcid in accepted_without_job(gate_records, cases, jobs):
        raise ValueError(f"testcase {tcid} was accepted at G4 and has no job: a completed run has a job for every one (E-JOB-AUDIT)")
    # No result asks for the verdict of a white-box cluster nobody tested, or for the version of a G2 rejection: the log
    # does. A record that lost one (its step stopped before the record was saved) is put right by that step, typed again.
    # (B5's are asked for above: a cluster with results has its verdict.)
    lost = sorted({str(e["payload"].get("verdict_id")) for e in log.events if e["event_type"] == "verdict_changed"
                   and e["seq"] in by_step["W3_adjudicate"] | by_step["G2_apply"]} - set(judged))
    if lost:
        raise ValueError(f"the log of run {rid} has the verdict(s) {', '.join(lost)}, which its record does not name: the step "
                         "that wrote them is typed again first (run seed-threats), and the report has every one")

    # ---- what the report says
    all_results = sorted(given.values(), key=lambda r: str(r["result_id"]))
    in_run = [cases[tcid] for tcid in record.get("testcase_ids") or []]
    expected = expected_gaps(record, testcases={t["testcase_id"]: t for t in in_run}, results=all_results,
                             gate_records=gate_records, events=log.events)
    gaps = with_expected(record.get("gaps") or [], expected)
    added = gaps[len(record.get("gaps") or []):]
    metrics = report_metrics(results=all_results, testcases=in_run, executed=sorted(executed),
                             invariants=invariants if isinstance(invariants, dict) else None, inventory=inv)
    unverified = unverified_targets(all_results, roe)

    rows: list[TraceabilityRow] = []
    for tcid in sorted(cases):
        testcase, threat = cases[tcid], modeled[cases[tcid]["threat_id"]]
        mine = [r for r in all_results if r["testcase_id"] == tcid]
        cid = _cluster_of(rid, testcase)
        found, head = (grouped.get(cid), heads.get(cid)) if mine else (None, None)
        gap = next((g for g in gaps if g["ref"] == tcid), None)
        if not mine and gap is None:
            raise ValueError(f"testcase {tcid} has no result and is not on the untested list")
        last_result = mine[-1] if mine else None
        passed = [y for r in mine for y in r.get("controls") or []]
        at_g4 = decided[tcid]
        for requirement in testcase.get("requirement_ids") or [""]:
            rows.append(TraceabilityRow(
                threat_id=threat["threat_id"],
                taxonomy=", ".join(f"{x.get('scheme')}:{x.get('id')}" for x in threat.get("taxonomy") or []),
                dfd_element_ids=tuple(str(x.get("element_id") if isinstance(x, dict) else x) for x in threat.get("dfd_elements") or []),
                source_cluster_id=testcase.get("source_cluster_id"), cluster_fingerprint=found["fingerprint"] if found else None, source_finding_ids=(),
                requirement_id=str(requirement), requirement_source="threat", asvs_level=None, testcase_id=tcid,
                adapter=(testcase.get("tool_binding") or {}).get("kind"), safety_class=testcase.get("safety_class_computed"),
                g4_decision=at_g4["decision"] if at_g4 else None, result_ids=tuple(str(r["result_id"]) for r in mine),
                outcome=last_result["outcome"] if last_result else None,
                controls_passed=f"{sum(1 for y in passed if y.get('outcome') == 'PASS')}/{len(passed)}" if mine else None,
                fail_oracles=tuple(str(x) for r in mine for x in r.get("fail_oracles") or []),
                evidence_class=((head or {}).get("test_evidence") or {}).get("class"),
                verdict_status=str(head["status"]) if head else NOT_TESTED, provisional=bool((head or {}).get("provisional")),
                baseline_state=None, severity=str((head or {}).get("severity") or (found or {}).get("severity") or "info"),
                observed_build_id=last_result.get("observed_build_id") if last_result else None,
                build_verified=bool(mine) and not (set(last_result.get("target_ids") or []) & set(unverified) if last_result else True),
                gap_kind=gap["kind"] if gap else None, gap_reason=gap["reason"] if gap else None))
    ordered = [grouped[cid] for cid in sorted(grouped)]
    try:
        report = build_b6_report_json(run_record=record, clusters=ordered, verdicts=list(judged.values()), traceability=rows,
                                      test_results=all_results, known_finding_ids=set(), known_testcase_ids=set(cases),
                                      known_result_ids={str(r["result_id"]) for r in all_results})
    except PolicyDenied as exc:
        raise ValueError(str(exc)) from exc
    report.update(report_id=report_id, generated_at=at, metrics=metrics, untested=gaps, build_unverified_targets=unverified)
    sarif = render_b6_sarif(run_record=record, clusters=ordered, verdicts=list(judged.values()))
    files = {"blackbox.json": _json(report), "blackbox.sarif": _json(sarif), "limitations.md": LIMITATIONS}
    # CMD-5, by a fixed rule (#372): the plan with the drafts of the regression runs is pinned with an anchor of its own,
    # before the report. The manifest pins the log as it is before report_published (E-DERIVED), so the two are two steps;
    # a call that stopped between them finds the plan in the log and goes on.
    plan = regression_plan(rid, heads, all_results)
    plan_file = plan_path(out_dir, rid)
    pinned_plan = _drafts_in_log(log.events, out_dir, rid)
    if pinned_plan is not None and pinned_plan != plan:
        raise ValueError(f"run {rid} has its CMD-5 plan {pinned_plan['plan_id']} in the log, and the proofs of the run now give "
                         "another: a verdict or a result changed since")
    if plan is not None:
        cap = ((record.get("budgets") or {}).get("run_total") or {}).get("max_input_tokens")
        if cap is None:
            raise ValueError(f"run {rid} cannot keep its CMD-5 plan {plan['plan_id']}: it has no budget of the whole run "
                             "(budgets.run_total.max_input_tokens)")
        if pinned_plan is None:
            write_text_atomic(plan_file, _json(plan))
        try:
            # a plan the log has (the step was cut before the record was saved) comes back with the anchor it got
            note_anchor(record, _pin_plan(writer, rid, plan, at, countersigner, log.tail))
        except BaseException:
            try:
                kept_plan = any(e["event_type"] == "artifact_stored" and e.get("node") == "CMD-5" for e in writer.events())
            except Exception:
                kept_plan = True                   # a log that cannot be read says nothing: the file stays
            if not kept_plan:
                plan_file.unlink(missing_ok=True)
            raise
        if pinned_plan is None:
            log = _read_log(root, writer, record, allow_test_keys)
    _note_drafts(record, plan)
    artifacts: list[dict[str, str]] = [
        {"kind": "blackbox_report", "ref": _ref(root, report_dir / "blackbox.json", rid), "sha256": sha256_ref(files["blackbox.json"].encode("utf-8"))},
        {"kind": "sarif", "ref": _ref(root, report_dir / "blackbox.sarif", rid), "sha256": sha256_ref(files["blackbox.sarif"].encode("utf-8"))},
        *[{"kind": kind, "ref": str(g["gate_record_id"]), "sha256": str(g["artifact"]["sha256"])}
          for gate, kind in (("G3", "threat_model"), ("G4", "test_plan")) for g in gate_records
          if g.get("gate") == gate and isinstance(g.get("artifact"), dict)],
        *[{"kind": "testresult", "ref": str(r["result_id"]), "sha256": content_hash(r)} for r in all_results],
        *[{"kind": "verdict", "ref": vid, "sha256": content_hash(judged[vid])} for vid in sorted(judged)],
        *[{"kind": "gate_record", "ref": str(g["gate_record_id"]), "sha256": content_hash(g)} for g in gate_records],
        # the manifest's audit_log entry pins `report_published.prev_hash` (expectations.py)
        {"kind": "audit_log", "ref": _ref(root, writer.path, rid), "sha256": log.tail},
    ]
    artifacts.extend({"kind": "followup_draft", "ref": str(d["draft_id"]), "sha256": content_hash(plan)}
                     for d in (plan or {}).get("followup_drafts") or [])
    manifest: dict[str, Any] = {
        "report_id": report_id, "run_id": rid, "generated_at": at, "advisory": record.get("run_kind") == "lane_a",
        "artifacts": artifacts,
        "verdict_counts": {s: sum(1 for v in heads.values() if v.get("status") == s) for s in FINAL_STATUSES},
        "gaps": gaps, "manual_review_clusters": list(record.get("manual_review_clusters") or []),
        "limitations_ref": _ref(root, report_dir / "limitations.md", rid), "metrics": metrics,
        "build_unverified_targets": unverified, "absent_fingerprints": [], "over_cap_items": [], "report_only_clusters": [],
        "evidential": "self_attested" if engagement.get("assurance_profile") == "lite" else "separated",
        "audit_anchor": _ANCHOR_LABEL.get(str(engagement.get("deployment_profile") or "three_zone"), "countersigned"),
    }
    validate_record("report-manifest", manifest)
    manifest_sha = content_hash(manifest)
    terminal = terminal_status(gaps)

    # ---- written: the files, then the three lines of the run's end together, and only then the record names the report
    report_dir.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        write_text_atomic(report_dir / name, text)
    write_text_atomic(target, _json(manifest))
    events = [              PendingEvent("report_published", at, RUN_CONTROLLER, "B6", "Z1", f"{rid}:B6:report_published:{report_id}",
                           {"report_id": report_id, "report_manifest_sha256": manifest_sha}),
              PendingEvent("run_status_changed", at, RUN_CONTROLLER, "END", "Z1", f"{rid}:END:run_status_changed:1",
                           {"from": record["status"], "to": terminal})]
    try:
        # Z3 is asked about the log that was verified above (#281, #277): IntegrityError otherwise, and nothing is written
        anchor = writer.anchor_after(events, ts=at, node="END", zone="Z1", reason="run_end", countersigner=countersigner,
                                     verified_tail=log.tail)
    except BaseException:
        # A manifest nothing published is no report (E-AUDIT-REPORT). One the log has is kept, whatever stopped this
        # step after its lines were written: it cannot be made again, and the next call names it (above).
        try:
            in_log = any(e["event_type"] == "report_published" and e["payload"].get("report_id") == report_id for e in writer.events())
        except Exception:
            in_log = True                          # a log that cannot be read says nothing: the file stays
        if not in_log:
            target.unlink(missing_ok=True)
        raise
    note_anchor(record, anchor)
    record.update(gaps=gaps, report_manifest_ref=manifest_sha, status=terminal, current_node=None)
    return {"report_id": report_id, "status": terminal, "manifest": str(target), "gaps_added": added, "already": False,
            "followup_drafts": _note_drafts(record, plan)}
