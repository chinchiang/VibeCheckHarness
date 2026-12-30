# SPDX-License-Identifier: Apache-2.0
"""What a run did not test, from its own records (docs/02 B6; issue #362).

The untested list of a report (`run.gaps`) is not filled in by hand: the reference implementation derives the least it
has to hold from the records of the run (tools/vchlib/checks_roe.py::expected_gaps, E-RUN-GAPS), and so does the step
that ends the run. The two are compared on the same bundles by tests/test_issue_362_b6_report.py.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

# tools/vchlib/checks_roe.py: the gap kind of a SKIPPED job follows its skip reason; the others keep their name
SKIP_GAP_KIND = {"g4_rejected": "g4_rejected", "g5_rejected": "g5_skipped", "g5_expired": "g5_skipped",
                 "ownership_failed": "ownership_failed", "seed_reset_failed": "seed_reset_failed",
                 "build_mismatch": "build_mismatch"}
UNRUN_OUTCOMES = ("ERROR", "SKIPPED", "STOPPED", "INVALID")
UNFINISHED_JOB_STATES = ("INTERRUPTED", "STOPPED")
G4_NOT_APPROVED = ("reject", "needs_info")


def _manual(testcase: Mapping[str, Any]) -> bool:
    return (testcase.get("tool_binding") or {}).get("kind") == "MANUAL"


def expected_gaps(record: Mapping[str, Any], *, testcases: Mapping[str, Mapping[str, Any]], results: Sequence[Mapping[str, Any]],
                  gate_records: Sequence[Mapping[str, Any]], events: Sequence[Mapping[str, Any]]) -> dict[tuple[str, str], str]:
    """(kind, ref) -> why, for every entry the records of the run put on its untested list.

    `testcases`: by id, those of `record["testcase_ids"]`; `results`: the testresults of the run; `gate_records`: the
    signed gate records of the run in the order they were decided; `events`: the anchored lines of its log."""
    rid = record["run_id"]
    out: dict[tuple[str, str], str] = {}
    for x in record.get("w4_manual_requirements") or []:
        out[("manual", x["requirement_id"])] = "W4 requirement marked MANUAL"
    listed = [tcid for tcid in record.get("testcase_ids") or [] if tcid in testcases]
    for tcid in listed:
        if _manual(testcases[tcid]):
            out[("manual", tcid)] = "MANUAL testcase"
    g4 = [g for g in gate_records if g.get("gate") == "G4" and g.get("outcome") != "EXPIRED"]
    final: dict[str, str] = {}
    for rec in g4:                                  # the last decision on a testcase is the one that counts
        for x in rec.get("decisions") or []:
            final[x["item_id"]] = x["decision"]
    for tcid, decision in final.items():
        if decision in G4_NOT_APPROVED:
            out[("g4_rejected", tcid)] = f"{decision} at G4"
    if g4:
        for tcid in listed:
            if not _manual(testcases[tcid]) and tcid not in final:
                out[("g4_rejected", tcid)] = "no G4 decision covers the testcase"
    for jid, job in (record.get("jobs") or {}).items():
        if job.get("status") == "SKIPPED":
            reason = job.get("skip_reason")
            out[(SKIP_GAP_KIND.get(reason, reason or "error"), job["testcase_id"])] = f"job {jid} SKIPPED ({reason})"
        elif job.get("status") in UNFINISHED_JOB_STATES:
            out[("stopped", job["testcase_id"])] = f"job {jid} {job['status']} before it finished"
    for o in record.get("ownership_results") or []:
        if o.get("ok") is False:
            out[("ownership_failed", o["target_id"])] = "ownership check failed"
    for r in results:
        if r.get("outcome") in UNRUN_OUTCOMES:
            out[("error", r["testcase_id"])] = f"result {r['result_id']} is {r['outcome']}"
    for gb in gate_records:
        if gb.get("gate") == "GB" and (gb.get("gb") or {}).get("choice") == "stop_phase":
            out[("gb_stopped", gb["gate_record_id"])] = "GB stopped a phase"
    if any(e.get("event_type") == "resume_expired" for e in events):
        out[("expired", rid)] = "the run was closed when the engagement validity ended (resume_expired)"
    return out


def with_expected(gaps: Sequence[Mapping[str, Any]], expected: Mapping[tuple[str, str], str]) -> list[dict[str, Any]]:
    """`gaps` as they are, and after them an entry for every expected (kind, ref) they do not have yet."""
    have = {(g.get("kind"), g.get("ref")) for g in gaps}
    return [dict(g) for g in gaps] + [{"kind": kind, "ref": ref, "reason": why}
                                      for (kind, ref), why in sorted(expected.items()) if (kind, ref) not in have]


def terminal_status(gaps: Sequence[Mapping[str, Any]]) -> str:
    """docs/02 section 1.4: a run whose untested list holds only MANUAL entries is COMPLETED."""
    return "COMPLETED_WITH_GAPS" if any(g.get("kind") != "manual" for g in gaps) else "COMPLETED"
