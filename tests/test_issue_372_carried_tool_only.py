# SPDX-License-Identifier: Apache-2.0
"""#372, the first part: a follow-up or regression run can carry a tool-only cluster.

Before: a tool_only cluster needed a tool result of its own run (tool_report_refs), carried or not. A regression run is
on the commit that has the fix: the tool reports nothing there, so a tool-only finding could never be carried, and never
be FIXED. A carried white_box cluster has had no members of its own since v0.7; a carried tool_only cluster now has no
report of its own."""
import copy

import build_variants
from conftest import doc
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
