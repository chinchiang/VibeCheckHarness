# SPDX-License-Identifier: Apache-2.0
"""Regression & acceptance tests for M2 W4 local tests, W5 narrative linter, and report show/export CLIs (#162)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from vibecheck import __main__ as cli
from vibecheck.errors import PolicyDenied
from vibecheck.nodes import (
    W4TestResult,
    build_w4_property_spec,
    has_lockfile,
    run_w4_fake_model_guard_test,
    run_w4_local_rls_test,
)
from vibecheck.reporter import (
    build_whitebox_report_skeleton,
    lint_narrative,
    render_whitebox_markdown,
)
from vibecheck.sandbox import SandboxSpec


# ================================================================ 1. W4 lockfile policy, RLS, fake-model guard, property
def test_w4_lockfile_manual_rls_fake_model_and_property_adapters(tmp_path: Path) -> None:
    no_lock = tmp_path / "no-lock"
    no_lock.mkdir()
    assert not has_lockfile(no_lock)

    # Without lockfile -> MANUAL (no_lockfile)
    res_prop = build_w4_property_spec(job_id="J-1", repo_root=no_lock, adapter="hypothesis:property", target_test="tests/test_prop.py")
    assert isinstance(res_prop, W4TestResult) and res_prop.status == "MANUAL" and "no_lockfile" in res_prop.reason
    res_rls_man = run_w4_local_rls_test(test_id="R-1", repo_root=no_lock, table_name="invoices", migration_sql="CREATE TABLE invoices (id int);")
    assert res_rls_man.status == "MANUAL"

    # With pinned lockfile -> runs deterministically
    locked = tmp_path / "locked"
    locked.mkdir()
    (locked / "package-lock.json").write_text("{}\n", encoding="utf-8")
    assert has_lockfile(locked)

    spec = build_w4_property_spec(job_id="J-2", repo_root=locked, adapter="fast_check:property", target_test="tests/inv.test.ts")
    assert isinstance(spec, SandboxSpec) and spec.limits.network == "none"

    # Local RLS static SQL check NEVER fabricates E_proof or E_pass without disposable PostgreSQL (#171)
    rls_fail = run_w4_local_rls_test(
        test_id="RLS-1",
        repo_root=locked,
        table_name="public.invoices",
        migration_sql="CREATE TABLE public.invoices (id uuid primary key, tenant_id uuid);",
    )
    assert rls_fail.status == "MANUAL" and rls_fail.evidence_class == "E_inc"
    assert rls_fail.positive_control_passed is False

    rls_pass = run_w4_local_rls_test(
        test_id="RLS-2",
        repo_root=locked,
        table_name="public.invoices",
        migration_sql=(
            "CREATE TABLE public.invoices (id uuid primary key, tenant_id uuid);\n"
            "ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;\n"
            "CREATE POLICY tenant_iso ON public.invoices USING (tenant_id = auth.uid());\n"
        ),
    )
    assert rls_pass.status == "MANUAL" and rls_pass.evidence_class is None
    assert rls_pass.positive_control_passed is False

    # Fake-model tool guard (Example B support-agent-app: refund(order_id))
    auth_call: dict[str, Any] = {"tool": "refund", "order_id": "ord-1", "human_confirmed": True}
    inj_call: dict[str, Any] = {"tool": "refund", "order_id": "ord-999", "human_confirmed": False}

    vuln_res = run_w4_fake_model_guard_test(
        test_id="FM-1", repo_root=locked, tool_guard=lambda _c: True, authorized_call=auth_call, injected_call=inj_call,
    )
    assert vuln_res.status == "FAIL" and vuln_res.evidence_class == "E_proof"

    safe_res = run_w4_fake_model_guard_test(
        test_id="FM-2",
        repo_root=locked,
        tool_guard=lambda c: bool(c.get("human_confirmed")),
        authorized_call=auth_call,
        injected_call=inj_call,
    )
    assert safe_res.status == "PASS" and safe_res.evidence_class == "E_pass"


# ================================================================ 2. Narrative linter (§11.17)
def test_narrative_linter_blocks_forbidden_claims_and_unknown_ids() -> None:
    bad_claim = lint_narrative("本次檢查結果顯示系統完全安全，沒有漏洞。", valid_cluster_ids={"K-001"})
    assert not bad_claim.ok and any("沒有漏洞" in v for v in bad_claim.violations)

    bad_en = lint_narrative("The application is fully secure with no vulnerabilities.", valid_cluster_ids={"K-001"})
    assert not bad_en.ok and len(bad_en.violations) >= 2

    bad_id = lint_narrative("請優先修補 K-001 與 K-999，並參考 F-999 與 V-999-1。", valid_cluster_ids={"K-001"}, valid_finding_ids={"F-001"}, valid_verdict_ids={"V-001-1"})
    assert not bad_id.ok
    assert any("K-999" in v for v in bad_id.violations)
    assert any("F-999" in v for v in bad_id.violations)
    assert any("V-999-1" in v for v in bad_id.violations)

    good = lint_narrative("K-001 為高度可能權限問題；其餘項目在測試條件下未重現。", valid_cluster_ids={"K-001"})
    assert good.ok and good.violations == ()

    # render_whitebox_markdown enforces linter
    skel = build_whitebox_report_skeleton(
        run_record={"run_id": "run-1", "engagement_id": "eng-1", "repo_commit": "a" * 40, "status": "COMPLETED"},
        clusters=[{"cluster_id": "K-001", "cwe_bucket": "authz", "canonical_location": {"file": "a.ts", "symbol": "f"}, "fingerprint": "sha256:" + "0" * 64}],
        verdicts=[{"cluster_id": "K-001", "status": "LIKELY", "rules": ["R6"]}],
    )
    with pytest.raises(Exception) as exc:
        render_whitebox_markdown(skel, narrative="保證安全，沒有漏洞！", valid_cluster_ids={"K-001"})
    assert isinstance(exc.value, PolicyDenied)


# ================================================================ 3. CLI: report show & report export
def test_cli_report_show_and_export_json_sarif_markdown(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    run_dir = tmp_path / "runs" / "run-rep-1"
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text(json.dumps({
        "run_id": "run-rep-1",
        "engagement_id": "eng-1",
        "repo_commit": "b" * 40,
        "status": "COMPLETED",
    }), encoding="utf-8")
    (run_dir / "clusters.json").write_text(json.dumps([
        {"cluster_id": "K-001", "origin": "white_box", "cwe_bucket": "authz", "severity": "high",
         "canonical_location": {"file": "routes/invoices.ts", "symbol": "getInvoice", "sink": {"file": "routes/invoices.ts", "line": 42}},
         "fingerprint": "sha256:" + "1" * 64},
        {"cluster_id": "K-002", "origin": "white_box", "cwe_bucket": "injection", "severity": "low",
         "canonical_location": {"file": "routes/invoices.ts", "symbol": "listInvoices", "sink": {"file": "routes/invoices.ts", "line": 10}},
         "fingerprint": "sha256:" + "2" * 64},
    ]), encoding="utf-8")
    (run_dir / "verdicts.json").write_text(json.dumps([
        {"verdict_id": "V-001-1", "cluster_id": "K-001", "status": "LIKELY", "provisional": True, "rules": ["R6"]},
        {"verdict_id": "V-002-1", "cluster_id": "K-002", "status": "REJECTED", "provisional": True, "rules": ["R3"]},
    ]), encoding="utf-8")

    # report show -> exit 0
    rc_show = cli.main(["report", "show", "run-rep-1", "--state-dir", str(tmp_path), "--json"])
    assert rc_show == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["summary"]["counts"]["LIKELY"] == 1
    assert len(shown["summary"]["included_entries"]) == 1  # REJECTED excluded by default

    # Missing run -> exit 6
    assert cli.main(["report", "show", "run-missing", "--state-dir", str(tmp_path)]) == 6
    capsys.readouterr()

    out_dir = tmp_path / "out"
    for fmt, fname in (("json", "whitebox-report.json"), ("sarif", "whitebox-report.sarif"), ("markdown", "whitebox-report.md")):
        rc_exp = cli.main([
            "report", "export", "run-rep-1",
            "--state-dir", str(tmp_path),
            "--format", fmt,
            "--out", str(out_dir),
            "--include-rejected",
            "--json",
        ])
        assert rc_exp == 0
        capsys.readouterr()
        assert (out_dir / fname).is_file()

    exported_json = json.loads((out_dir / "whitebox-report.json").read_text(encoding="utf-8"))
    assert len(exported_json["included_entries"]) == 2  # --include-rejected included K-002
    assert "## 7. 方法與限制" in (out_dir / "whitebox-report.md").read_text(encoding="utf-8")

    # html unsupported in M2 -> exit 7
    assert cli.main(["report", "export", "run-rep-1", "--state-dir", str(tmp_path), "--format", "html", "--out", str(out_dir)]) == 0
    assert (out_dir / "whitebox-report.html").is_file()
    capsys.readouterr()
