# SPDX-License-Identifier: Apache-2.0
"""What a test run needs to decide G3, G4 and G5 the way the runtime does since #295: the threat G3 decides, the
testcase G4 decides (the example S2 testcase TC-027-01 of threat T-027), the W0 inventory B3 reads its proven reads
from, and the S2 job a G5 decides, planned in the run record (runs.jobs.plan_job).

G3 and G4 decide items one by one (decide_gate items=); G5 decides a job the run record holds AWAITING_G5. The run
record and the audit log are the test's (test_g0b_gate_writer.Run or alike: .root, .record)."""

import shutil

from test_audit_log import ROOT

from vibecheck.runs.jobs import plan_job

EXAMPLES = "docs/schemas/examples/"
THREAT = EXAMPLES + "threat.t-027.example.json"
TESTCASE = EXAMPLES + "testcase.zap-active.example.json"
INVENTORY = EXAMPLES + "inventory.example.json"
TESTCASE_ID, TARGET = "TC-027-01", "tgt-staging-api"
JOB = "job-s2-001"
ITEMS = {"G3": [THREAT], "G4": [TESTCASE]}


def place(root):
    """Put the threat, the testcase and the inventory in the bundle at `root` (test_g0b_gate_writer.fresh removed
    them with the other examples)."""
    for rel in (THREAT, TESTCASE, INVENTORY):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, root / rel)


def items_of(gate):
    return list(ITEMS.get(gate, []))


def plan(run, job_id=JOB, *, testcase=TESTCASE, target=TARGET):
    """The S2 job `job_id` on the testcase the run's G4 approved, planned in the run record."""
    return plan_job(run.root, run.record, job_id=job_id, testcase=testcase, target_id=target, inventory=INVENTORY)
