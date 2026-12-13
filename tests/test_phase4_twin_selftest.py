# SPDX-License-Identifier: Apache-2.0
"""Phase 4 tests: runnable invoices-app twin example and empirical ScopeProxy + B5 + W1 selftest (C-6/H-6)."""

from __future__ import annotations

from pathlib import Path

from vibecheck.selftest import run_invoices_twin_selftest


def test_invoices_twin_selftest_detects_vulnerable_and_passes_fixed_control():
    summary = run_invoices_twin_selftest(at="2026-12-13T10:00:00+00:00")

    # Real non-placeholder hashes of vulnerable vs fixed twin files
    assert summary.vulnerable_sha256.startswith("sha256:")
    assert summary.fixed_sha256.startswith("sha256:")
    assert summary.vulnerable_sha256 != summary.fixed_sha256
    assert summary.selftest_report["twin_commits"]["vulnerable"] != "0" * 40
    assert summary.selftest_report["twin_commits"]["fixed"] != "1" * 40

    # Real HTTP responses through ScopeProxyHttpServer
    assert summary.vuln_http_status == 200  # cross-tenant IDOR confirmed
    assert summary.fixed_http_status == 403  # fixed control enforces ownership
    assert summary.vuln_b5_status == "CONFIRMED_EXECUTABLE"

    # Real wheel-safe W1 RLS detection: 1 on vulnerable schema.sql, 0 on fixed_schema.sql
    assert summary.vuln_w1_rls_findings == 1
    assert summary.fixed_w1_rls_findings == 0

    # Empirical ST-4 & ST-5 selftest report passes (not NOT_RUN)
    report = summary.selftest_report
    assert report["overall_passed"] is True
    by_id = {row["item"]: row for row in report["items"]}
    assert by_id["ST-4"]["status"] == "RUN" and by_id["ST-4"]["passed"] is True
    assert by_id["ST-5"]["status"] == "RUN" and by_id["ST-5"]["passed"] is True


def test_invoices_twin_selftest_detects_regression_when_fixed_twin_is_broken(tmp_path: Path):
    src_dir = Path(__file__).resolve().parents[1] / "examples" / "invoices-app"
    broken_dir = tmp_path / "broken_twin"
    broken_dir.mkdir()
    (broken_dir / "app.py").write_text((src_dir / "app.py").read_text(encoding="utf-8"), encoding="utf-8")
    (broken_dir / "schema.sql").write_text((src_dir / "schema.sql").read_text(encoding="utf-8"), encoding="utf-8")
    # Break fixed_schema.sql by copying the un-RLS'd vulnerable schema
    (broken_dir / "fixed_schema.sql").write_text((src_dir / "schema.sql").read_text(encoding="utf-8"), encoding="utf-8")

    summary = run_invoices_twin_selftest(app_dir=broken_dir, at="2026-12-13T10:00:00+00:00")
    assert summary.fixed_w1_rls_findings == 1
    assert summary.selftest_report["overall_passed"] is False
