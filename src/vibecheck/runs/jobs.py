# SPDX-License-Identifier: Apache-2.0
"""A B4 job planned in the run record before it runs (#295; docs/02 B4, docs/08 section 2.3).

A job is planned on a testcase the run's G4 approved, against one of its targets, with the safety class B3 computes
for it (nodes.validate_b3_artifact). An S2 job waits for its G5 (AWAITING_G5): the G5 names it (job_id) and the G4 that
approved its testcase, and the validator reads the testcase from the job (E-G5-JOB, E-G5-G4). S0 / S1 jobs are PENDING.

What B4 does with the job afterwards (snapshot, sandbox_job_start / _end, restore, executed_jobs, the testresult) is
runs.execute_job (#303): B4 is not in the run's graph yet.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..keys import jsonstrict, yamlstrict
from ..keys.canonical import approval_hash, content_hash
from ..models import validate_record
from .artifacts import load_pinned_seed_manifest
from .manifest import config_dir_of, config_path

PLANNABLE_STATES = ("RUNNING", "WAITING_GATE")


def _doc(root: Path, rel: str, what: str) -> dict[str, Any]:
    path = (root / rel).resolve()
    if Path(rel).is_absolute() or not path.is_relative_to(root.resolve()):
        raise ValueError(f"{what} {rel!r} is not a path inside {root}")
    text = path.read_text(encoding="utf-8")
    doc = jsonstrict.loads(text) if rel.endswith(".json") else yamlstrict.load(text)
    if not isinstance(doc, dict):
        raise ValueError(f"{what} {rel!r} is not a document")
    return doc


def approved_testcase(root: Path, record: dict[str, Any], testcase: str) -> dict[str, Any]:
    """The testcase file `testcase` (a path under `root`), if it is one the run's G4 approves now and as G4 approved it;
    otherwise ValueError. A job is planned on it, and B4 checks it again before the job runs (#303)."""
    rid = record["run_id"]
    tc = _doc(root, testcase, "testcase")
    validate_record("testcase", tc)
    tcid = tc["testcase_id"]
    if tcid not in (record.get("approved_testcase_ids") or []):
        raise ValueError(f"testcase {tcid} is not one the G4 of run {rid} approves now (E-RUN-JOB)")
    if approval_hash(tc) != (record.get("artifact_hashes") or {}).get(tcid):
        raise ValueError(f"{testcase} is not testcase {tcid} as the G4 of run {rid} approved it (artifact_hashes): it "
                         "changed since, and is approved again before a job runs it")
    return tc


def plan_job(root: Path, record: dict[str, Any], *, job_id: str, testcase: str, target_id: str,
             inventory: str | None = None) -> dict[str, Any]:
    """Plan `job_id` on the testcase file `testcase` (a path under `root`) against `target_id`, in the run record, and
    return the job. Refused (ValueError) when the run is not RUNNING or WAITING_GATE, has its regression drafts (#372), the job exists, the testcase is
    not one the run's G4 approves now or has changed since (its approval hash, artifact_hashes), the target is not one of its targets, B3 refuses the testcase, or the class the
    testcase claims is not the one B3 computes (E-RUN-JOB). B3 reads the ROE the run's G0b verified (roe_ref), the
    run's tools.yaml, the seed manifest G0b pinned and, given, the W0 inventory `inventory` (a path under `root`), which
    must be the one W0 pinned for the run (inventory_ref)."""
    from ..nodes import validate_b3_artifact          # nodes import runs: imported where it is used

    rid = record["run_id"]
    if record.get("status") not in PLANNABLE_STATES:
        raise ValueError(f"run {rid} is {record.get('status')}: a job is planned while the run is RUNNING or WAITING_GATE")
    if record.get("followup_drafts"):
        # #372 (review of PR 374): the plan with the drafts is pinned from the proofs the run had, once. A job after it
        # could prove more, and the report, which takes the pinned plan or none, could never end the run
        raise ValueError(f"run {rid} has its regression drafts {record['followup_drafts']} (CMD-5 comes after every job): "
                         "no job is planned afterwards, `run report` ends the run")
    jobs = record.setdefault("jobs", {})
    if job_id in jobs:
        raise ValueError(f"job {job_id} is planned already in run {rid} (E-RUN-JOB)")
    tc = approved_testcase(root, record, testcase)
    tcid = tc["testcase_id"]
    from .b5 import adjudicated                       # b5 imports the job runner, which imports this module
    if adjudicated(record, tc) is not None:
        which = "its B5 verdict" if not tc.get("source_cluster_id") else "a verdict after W3's (of its tests, or of its rejection at G2):"
        raise ValueError(f"the cluster of testcase {tcid}'s threat has {which} {adjudicated(record, tc)}: a verdict lists "
                         "every result of its cluster, so no job is planned on it afterwards (E-RUN-JOB)")
    if target_id not in tc["target_ids"]:
        raise ValueError(f"target {target_id} is not one of testcase {tcid}'s targets {tc['target_ids']} (E-RUN-JOB)")
    config = config_path(root, config_dir_of(record))
    roe = yamlstrict.load((config / "roe.yaml").read_text(encoding="utf-8"))
    if content_hash(roe) != record.get("roe_ref"):
        raise ValueError(f"{config / 'roe.yaml'} is not the ROE the G0b of run {rid} verified (roe_ref): verify it again")
    tools = yamlstrict.load((config / "tools.yaml").read_text(encoding="utf-8"))
    manifest = load_pinned_seed_manifest(root, record, consumer="B3")
    inv = None
    if inventory is not None:          # the W0 inventory of this run (runs.w0.record_w0 pins it), not any file
        inv = _doc(root, inventory, "inventory")
        validate_record("inventory", inv)
        if record.get("inventory_ref") is None or content_hash(inv) != record["inventory_ref"]:
            raise ValueError(f"{inventory} is not the W0 inventory run {rid} pinned (inventory_ref "
                             f"{record.get('inventory_ref')}): B3 reads the run's own inventory")
    b3 = validate_b3_artifact(testcase=tc, roe=roe, tools=tools, manifest=manifest, inventory=inv)
    if not b3.ok:
        raise ValueError(f"B3 refuses testcase {tcid}: " + "; ".join(b3.violations))
    if tc.get("safety_class_computed") != b3.safety_class:
        raise ValueError(f"testcase {tcid} claims {tc.get('safety_class_computed')}, B3 computes {b3.safety_class}: "
                         "the job takes the computed class, and the validator compares it with the claim (E-RUN-JOB)")
    job = {"job_id": job_id, "testcase_id": tcid, "safety_class": b3.safety_class, "target_id": target_id,
           "status": "AWAITING_G5" if b3.safety_class == "S2" else "PENDING", "g5_record_id": None,
           "snapshot_ref": None, "restore_verified": False, "result_ref": None, "skip_reason": None}
    jobs[job_id] = job
    try:
        validate_record("run", record)
    except Exception:
        del jobs[job_id]
        raise
    return job
