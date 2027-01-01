# SPDX-License-Identifier: Apache-2.0
"""#372, the first part: a follow-up or regression run can carry a tool-only cluster.

Before: a tool_only cluster needed a tool result of its own run (tool_report_refs), carried or not. A regression run is
on the commit that has the fix: the tool reports nothing there, so a tool-only finding could never be carried, and never
be FIXED. A carried white_box cluster has had no members of its own since v0.7; a carried tool_only cluster now has no
report of its own."""
import copy

import build_variants
import pytest
from conftest import ROOT, doc
from vchlib import checks_trace, seal
from vchlib.bundle import load_variant
from vchlib.checks import run_all

SOURCE, CARRIED = "cluster.k-016.example.json", "docs/schemas/examples/cluster.followup.k-316.example.json"
FOLLOWUP = "run.followup.example.json"
CODES = ("E-CLUSTER-ORIGIN", "E-CLUSTER-CARRY", "E-SARIF-REF")


def carry(b, **changes):
    """The tool-only cluster K-016 of the first run, carried by the follow-up run as K-316."""
    source, run = doc(b, SOURCE).data, doc(b, FOLLOWUP).data
    assert source["origin"] == "tool_only" and source["tool_report_refs"] and source["run_id"] == run["parent_run_id"]
    cluster = {**copy.deepcopy(source), "cluster_id": "K-316", "run_id": run["run_id"], "tool_report_refs": [], "sarif_refs": [],
               "carried_from": {"run_id": source["run_id"], "cluster_id": source["cluster_id"], "fingerprint": source["fingerprint"]},
               **changes}
    run["cluster_ids"] = [*run["cluster_ids"], "K-316"]
    build_variants.add(b, CARRIED, "cluster", cluster)
    return cluster


def said(b, where=CARRIED):
    return [(i.code, i.msg) for i in run_all(b).errors if i.code in CODES and where in i.where]


def test_a_carried_tool_only_cluster_has_no_report_of_its_own(b):
    carry(b)
    assert said(b) == []


def test_the_report_of_the_source_is_not_the_report_of_the_carried_cluster(b):
    carry(b, tool_report_refs=list(doc(b, SOURCE).data["tool_report_refs"]))
    found = said(b)
    assert any(code == "E-CLUSTER-CARRY" and "has no tool_report_refs of its own" in msg for code, msg in found), found


def test_a_tool_only_cluster_that_is_not_carried_still_needs_its_report(b):
    doc(b, SOURCE).data["tool_report_refs"] = []
    assert [msg for code, msg in said(b, SOURCE) if code == "E-CLUSTER-ORIGIN"] == [
        "tool_only cluster needs at least one tool_report_refs entry that resolves to a W1 tool result (E-SARIF-REF)"]


def test_a_carried_cluster_keeps_the_origin_of_its_source(b):
    carry(b, origin="white_box")
    found = said(b)
    assert any(code == "E-CLUSTER-CARRY" and "keeps the source's origin (tool_only)" in msg for code, msg in found), found


def test_a_carried_tool_only_cluster_has_no_members_either(b):
    carry(b, member_finding_ids=["F-017"])
    codes = {code for code, _ in said(b)}
    assert {"E-CLUSTER-ORIGIN", "E-CLUSTER-CARRY"} <= codes


@pytest.fixture
def again(keys):
    """The regression run, where the tool that reported K-016 reports the same once more, and K-316 lists that result."""
    b = load_variant(ROOT, "regression").clone()
    ref = doc(b, SOURCE).data["tool_report_refs"][0]
    first, second = (next(e for e in doc(b, f"audit-event.{run}.example.jsonl").data if e["event_type"] == "tool_invocation_end")
                     for run in ("run-2026-09-23-001", "run-2026-10-07-001"))
    assert first["payload"]["adapter"] == second["payload"]["adapter"] and ref in first["payload_refs"]
    second["payload_refs"] = [ref]
    second["payload"]["sarif_results"] = [copy.deepcopy(next(r for r in first["payload"]["sarif_results"] if r["ref"] == ref))]
    carry(b, sarif_refs=[ref], baseline_state="unchanged")
    seal.reseal(b, keys)
    return b


def test_the_tool_that_reported_the_source_does_not_corroborate_what_it_reported(again):
    """Review of PR 373: the report of K-016 (UNCORROBORATED) was a tool signal and an independent source of K-316."""
    found = said(again)
    assert [code for code, _ in found] == ["E-CLUSTER-ORIGIN"], found
    assert "come from the tool that reported the cluster (['opengrep'])" in found[0][1]


def test_what_still_fires_at_a_confirmed_defect_is_what_contradicts_its_fix(again, monkeypatch):
    """Row 15 of docs/05: the source is confirmed, and the tool that found it is the one that says it is still there."""
    monkeypatch.setattr(checks_trace, "carried_status", lambda *a: "CONFIRMED_CORROBORATED")
    assert said(again) == []


def test_the_reporter_of_a_cluster_carried_twice_is_the_first_one(again):
    """K-316 stands for K-416, which stands for K-016 and has no report either."""
    source = doc(again, SOURCE).data
    build_variants.add(again, "docs/schemas/examples/cluster.middle.example.json", "cluster", {
        **copy.deepcopy(doc(again, CARRIED).data), "cluster_id": "K-416", "run_id": "run-middle", "sarif_refs": []})
    doc(again, CARRIED).data["carried_from"] = {"run_id": "run-middle", "cluster_id": "K-416", "fingerprint": source["fingerprint"]}
    found = said(again)
    assert any(code == "E-CLUSTER-ORIGIN" and "(['opengrep'])" in msg for code, msg in found), found
