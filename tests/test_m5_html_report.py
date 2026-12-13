# SPDX-License-Identifier: Apache-2.0
"""M5 static HTML report export: zero external requests, XSS escaping, JSON parity, and CLI (M5-X4, §4.2; #193)."""

from __future__ import annotations

import json
import re
from pathlib import Path

from vibecheck import __main__ as cli
from vibecheck.reporter import (
    find_external_resource_refs,
    render_static_html_report,
)


def test_static_html_report_zero_external_refs_xss_escaped_and_json_consistent() -> None:
    """M5-X4: HTML report is self-contained (zero external refs), escapes XSS, and matches JSON report data."""
    report_json = {
        "run_id": "run-m5-html-001",
        "engagement_id": "eng-support-01",
        "repo_commit": "a" * 40,
        "rule_version": "05-v0.18",
        "counts": {"CONFIRMED_EXECUTABLE": 1, "FIXED": 1},
        "findings": [
            {
                "cluster_id": "K-011",
                "status": "CONFIRMED_EXECUTABLE",
                "cwe_bucket": "llm_specific",
                "severity": "high",
                "canonical_location": {"file": "app/support/<script>alert(1)</script>.py", "sink": {"line": 42}},
                "fingerprint": "sha256:" + "1" * 64,
            },
        ],
        "probabilistic_results": [
            {
                "testcase_id": "TC-031-01",
                "outcome": "PASS",
                "k_violations": 0,
                "n_effective": 60,
                "residual_rate_upper_bound": 0.048701,
                "target_model": "fake-support-llm",
                "target_model_version": "2026-12-01",
                "summary_statement": "PASS (0/60); upper bound <= 4.87%",
            },
        ],
    }

    html_doc = render_static_html_report(report_json)
    assert html_doc.startswith("<!DOCTYPE html>")
    assert find_external_resource_refs(html_doc) == []

    # XSS payload escaped in rendered markup
    assert "<script>alert(1)</script>" not in html_doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_doc

    # Consistent with JSON report (embedded JSON + visible values + residual rate upper bound)
    assert "run-m5-html-001" in html_doc
    assert "K-011" in html_doc
    assert "&lt;= 4.87%" in html_doc
    assert "fake-support-llm@2026-12-01" in html_doc

    m = re.search(r'<script type="application/json" id="vibecheck-report-data">(.*?)</script>', html_doc, re.DOTALL)
    assert m is not None
    embedded = json.loads(m.group(1).replace("<\\/", "</"))
    assert embedded["run_id"] == report_json["run_id"]
    assert embedded["counts"] == report_json["counts"]
    assert embedded["findings"] == report_json["findings"]


def test_find_external_resource_refs_catches_external_assets() -> None:
    assert find_external_resource_refs('<script src="https://cdn.example/app.js"></script>') == ["external_script_src"]
    assert find_external_resource_refs('<link rel="stylesheet" href="https://cdn.example/a.css">') == ["external_link_href"]
    assert find_external_resource_refs('<img src="http://tracker.example/pixel.png">') == ["external_media_src"]
    assert find_external_resource_refs('<style>body{background:url(https://cdn.example/bg.png);}</style>') == ["external_css_url"]
    assert find_external_resource_refs('<style>@import url("x.css");</style>') == ["css_import"]


def test_report_export_cli_html_format_succeeds(tmp_path: Path) -> None:
    """§4.2 & M5-X4: `vibecheck report export RUN_ID --format html --out DIR` writes self-contained whitebox-report.html."""
    state_dir = tmp_path / "state"
    run_dir = state_dir / "runs" / "run-html-cli"
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text(
        json.dumps({"run_id": "run-html-cli", "engagement_id": "eng-1", "repo_commit": "0" * 40, "status": "COMPLETED"}),
        encoding="utf-8",
    )
    (run_dir / "clusters.json").write_text(
        json.dumps([{
            "cluster_id": "K-001",
            "fingerprint": "sha256:" + "a" * 64,
            "cwe_bucket": "authz",
            "canonical_location": {"file": "routes/invoices.ts", "symbol": "getInvoice", "sink": {"line": 42}},
        }]),
        encoding="utf-8",
    )
    (run_dir / "verdicts.json").write_text(
        json.dumps([{"cluster_id": "K-001", "status": "CONFIRMED_EXECUTABLE", "rules": ["R1"], "provisional": False}]),
        encoding="utf-8",
    )

    out_dir = tmp_path / "out"
    rc = cli.main(["report", "export", "run-html-cli", "--state-dir", str(state_dir), "--format", "html", "--out", str(out_dir)])
    assert rc == 0
    dest = out_dir / "whitebox-report.html"
    assert dest.is_file()
    content = dest.read_text(encoding="utf-8")
    assert find_external_resource_refs(content) == []
    assert "run-html-cli" in content and "K-001" in content
