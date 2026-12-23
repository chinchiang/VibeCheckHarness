# SPDX-License-Identifier: Apache-2.0
"""What a test run needs to decide G3, G4 and G5 the way the runtime does since #295: the threat G3 decides, the
testcase G4 decides (the example S2 testcase TC-027-01 of threat T-027), the W0 inventory B3 reads its proven reads
from, and the S2 job a G5 decides, planned in the run record (runs.jobs.plan_job).

G3 and G4 decide items one by one (decide_gate items=); G5 decides a job the run record holds AWAITING_G5. The run
record and the audit log are the test's (test_g0b_gate_writer.Run or alike: .root, .record)."""

import json
import shutil

from test_audit_log import ROOT

from vibecheck.keys.canonical import content_hash
from vibecheck.runs.jobs import plan_job

EXAMPLES = "docs/schemas/examples/"
THREAT = EXAMPLES + "threat.t-027.example.json"
TESTCASE = EXAMPLES + "testcase.zap-active.example.json"
THREAT_S0 = EXAMPLES + "threat.t-033.example.json"             # T-033, whose testcase TC-033-01 is S0
S0_CASE = EXAMPLES + "testcase.bola-list.example.json"
INVENTORY = EXAMPLES + "inventory.example.json"
TESTCASE_ID, TARGET = "TC-027-01", "tgt-staging-api"
JOB = "job-s2-001"
ITEMS = {"G3": [THREAT, THREAT_S0], "G4": [TESTCASE]}


def place(root):
    """Put the threats, the testcases and the inventory in the bundle at `root` (test_g0b_gate_writer.fresh removed
    them with the other examples)."""
    for rel in (THREAT, TESTCASE, THREAT_S0, S0_CASE, INVENTORY):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, root / rel)


def items_of(gate):
    return list(ITEMS.get(gate, []))


def pin_inventory(run):
    """The run's W0 inventory, as runs.w0.record_w0 pins it: the example inventory as this run's (its run_id),
    inventory_ref and sbom_ref (the tests do not run W0)."""
    path = run.root / INVENTORY
    inventory = {**json.loads(path.read_text(encoding="utf-8")), "run_id": run.record["run_id"]}
    path.write_text(json.dumps(inventory, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    run.record.update(inventory_ref=content_hash(inventory), sbom_ref=inventory.get("sbom_ref"))


def plan(run, job_id=JOB, *, testcase=TESTCASE, target=TARGET):
    """The S2 job `job_id` on the testcase the run's G4 approved, planned in the run record (its W0 inventory pinned
    first, when it is not)."""
    if run.record.get("inventory_ref") is None:
        pin_inventory(run)
    return plan_job(run.root, run.record, job_id=job_id, testcase=testcase, target_id=target, inventory=INVENTORY)
