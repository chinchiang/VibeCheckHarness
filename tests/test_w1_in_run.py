# SPDX-License-Identifier: Apache-2.0
"""#103 (BL-13): W1 tool results enter a run -- audit events, tool_results_ref and tool_only clusters.

W1 is MVP-0a's (run_w1 + export_sarif, which binds each result's sarif_ref). As in #100/#109/#111 the oracle is the
existing validator. W1 starts only after a claim, a VERIFIED G0a and an APPROVED G1 (E-GATE-ORDER), and a new run's G1
is checked on a fresh engagement (see tests/test_gate_writer.py), so the run is built there. Results without a file, a
symbol or a CWE bucket form no cluster; they stay traceable through their tool_invocation_end event, which
run.tool_results_ref lists.
"""

import json
import os
import shutil

import pytest
from test_gate_writer import RUN_ID, Run, fresh_engagement, semantic_errors
from test_mvp0a_toolresults import CASES, FIXTURES, run as run_mvp0a_w1
from vchlib.bundle import load_bundle
from vchlib.sarif import export_sarif
from vibecheck.runs.w1 import record_w1

# the results come from MVP-0a's W0 inventory, whose snapshot reader needs POSIX descriptors (as in test_mvp0a_toolresults)
pytestmark = pytest.mark.skipif(not hasattr(os, "fwalk"), reason="W0 snapshot reader requires POSIX descriptors")

W1_AT = "2026-10-21T12:00:00+08:00"      # after G1 (tests/test_gate_writer.py T3), inside the engagement validity


def w1_results(case="findings"):
    return export_sarif(run_mvp0a_w1(FIXTURES / CASES[case]["project"], CASES[case], run_id=RUN_ID)).results


def next_cluster_number(root):
    # cluster ids are looked up across the whole bundle, so the caller numbers them like the anchor counter
    return max((int(d.data["cluster_id"][2:]) for d in load_bundle(root).docs if d.kind == "cluster"), default=0) + 1


def w1_run(tmp_path, results):
    run = Run(fresh_engagement(tmp_path))
    run.claim()
    run.g0a()
    run.g1()
    clusters = record_w1(run.writer, run.record, results, at=W1_AT, countersigner=run.z3(),
                         next_cluster_number=next_cluster_number(run.root), allow_test_keys=True)
    for cluster in clusters:
        (run.examples / f"cluster.{cluster['cluster_id'].lower()}.example.json").write_text(
            json.dumps(cluster, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    events = run.save()
    return run, events, clusters


def test_a_tool_only_run_passes_the_validator(tmp_path):
    results = w1_results()
    # asserted here: a cluster without a CWE is refused when it is written (RecordInvalid), before any check below
    assert [(r.cwe, r.cwe_bucket) for r in results if r.adapter == "rules:rls"] == [(("CWE-862",), "authz")]
    run, events, clusters = w1_run(tmp_path, results)

    assert run.record["tool_results_ref"] is not None
    assert {e["event_type"] for e in events} >= {"tool_invocation_start", "tool_invocation_end"}
    assert len(clusters) == 2 and all(k["origin"] == "tool_only" for k in clusters)
    assert semantic_errors(run.root) == []


def test_every_tool_finding_is_traceable_from_the_run_without_llm_findings(tmp_path):
    results = w1_results()
    run, events, clusters = w1_run(tmp_path, results)
    ends = [e for e in events if e["event_type"] == "tool_invocation_end" and e["node"] == "W1"]
    last_anchor = max(e["seq"] for e in events if e["event_type"] == "audit_anchor")

    assert run.record["findings"] == [] and run.record["cluster_ids"] == [k["cluster_id"] for k in clusters]
    # every result -- the package-existence one without a location too -- is an anchored W1 event's payload ref
    assert {r.sarif_ref for r in results} == {ref for e in ends for ref in e["payload_refs"]}
    assert all(e["seq"] < last_anchor for e in ends)
    assert {(r.adapter, r.tool_version) for r in results} == {(v["adapter"], v["version"]) for v in run.record["tool_versions"]}
    # the results with a location are the clusters' reports
    located = {r.sarif_ref for r in results if r.location and r.location.symbol and r.cwe_bucket}
    assert len(located) == 2 and {ref for k in clusters for ref in k["tool_report_refs"]} == located


def test_a_w1_run_without_results_has_no_tool_results_ref(tmp_path):
    run, events, clusters = w1_run(tmp_path, w1_results("empty"))
    assert clusters == [] and run.record["tool_results_ref"] is None
    assert not any(e["node"] == "W1" for e in events)
    assert semantic_errors(run.root) == []


# ---------------------------------------------------------------- counterexamples: the validator catches each one
def codes_after(run, edit):
    edit(run)
    run.save()
    return {code for code, _, _ in semantic_errors(run.root)}


def test_a_tool_results_ref_that_does_not_match_the_events_is_caught(tmp_path):
    run, _, _ = w1_run(tmp_path, w1_results())
    assert "E-DERIVED" in codes_after(run, lambda r: r.record.update(tool_results_ref="sha256:" + "0" * 64))


def test_a_run_that_records_another_tool_version_is_caught(tmp_path):
    run, _, _ = w1_run(tmp_path, w1_results())
    assert "E-RUN-CONFIG" in codes_after(run, lambda r: r.record["tool_versions"][0].update(version="9.9.9"))


def test_a_cluster_moved_away_from_its_tool_result_is_caught(tmp_path):
    run, _, clusters = w1_run(tmp_path, w1_results())
    k = clusters[0]
    k["canonical_location"]["symbol"] = "somewhere::else"
    path = run.examples / f"cluster.{k['cluster_id'].lower()}.example.json"
    path.write_text(json.dumps(k, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    assert {"E-SARIF-REF", "E-CLUSTER-ORIGIN"} <= codes_after(run, lambda r: None)



# ---------------------------------------------------------------- #118: the toolkit's own secret and SCA checks
def project(tmp_path, case):
    root = tmp_path / "project"
    shutil.copytree(FIXTURES / CASES[case]["project"], root)
    return root, CASES[case]


def secret_and_sca_results(tmp_path):
    """One w0:secrets result (a password literal) and one sca:offline result (a lock entry with an advisory)."""
    secret_root, secret_case = project(tmp_path / "secret", "empty")
    (secret_root / "server.ts").write_text('const SERVER_PASSWORD = "VCH_TEST_ONLY_NONCREDENTIAL_SERVER";\n', encoding="utf-8")
    sca_root, sca_case = project(tmp_path / "sca", "fixed")
    lock_path = sca_root / "package-lock.json"
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    lock["packages"]["node_modules/next/node_modules/vch-fixture-present"] = {"version": "0.9.0"}
    lock_path.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
    results = [*export_sarif(run_mvp0a_w1(secret_root, secret_case, run_id=RUN_ID)).results,
               *export_sarif(run_mvp0a_w1(sca_root, sca_case, run_id=RUN_ID)).results]
    assert sorted(r.adapter for r in results) == ["sca:offline", "w0:secrets"]
    return results


def test_secret_and_sca_results_enter_the_run(tmp_path):
    results = secret_and_sca_results(tmp_path)
    run, events, clusters = w1_run(tmp_path / "run", results)
    ends = [e for e in events if e["event_type"] == "tool_invocation_end" and e["node"] == "W1"]

    assert {e["payload"]["adapter"] for e in ends} == {"sca:offline", "w0:secrets"}
    assert {r.sarif_ref for r in results} == {ref for e in ends for ref in e["payload_refs"]}
    assert run.record["tool_results_ref"] is not None
    # neither has a symbol (W0 keeps no variable name for a secret; an advisory sits on a lock entry): no cluster
    assert clusters == []
    assert semantic_errors(run.root) == []


def test_a_secret_result_is_a_hard_coded_credential(tmp_path):
    secret = next(r for r in secret_and_sca_results(tmp_path) if r.adapter == "w0:secrets")
    assert (secret.cwe, secret.cwe_bucket) == (("CWE-798",), "secrets")
