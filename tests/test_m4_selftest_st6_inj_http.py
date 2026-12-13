# SPDX-License-Identifier: Apache-2.0
"""M4 selftest extension: ST-6 (zero out-of-scope artifact passes) and INJ-HTTP vector checks (M4-X4; #179)."""

from __future__ import annotations

import json
from pathlib import Path

from vibecheck import __main__ as cli
from vibecheck.models import validate_record
from vibecheck.selftest import (
    M4_REQUIRED_ITEMS,
    run_m4_inj_http_check,
    run_selftest,
)


def test_st6_zero_out_of_scope_passes_and_artifact_validation_evidence() -> None:
    """M4-X4: ST-6 blocks all out-of-ROE hosts and forbidden flags before G4 with artifact_validation evidence."""
    report = run_selftest(["ST-6"], milestone="M4", at="2026-12-12T00:00:00+00:00")
    validate_record("selftest-report", report)
    assert report["overall_passed"] is True

    st6 = report["items"][0]
    assert st6["item"] == "ST-6"
    assert st6["status"] == "RUN"
    assert st6["value"] == 0
    assert st6["passed"] is True
    assert any("artifact_validation" in ev for ev in st6["evidence"])
    assert any("TC-ST6-OUT-OF-ROE-HOST" in ev for ev in st6["evidence"])
    assert any("TC-ST6-FORBIDDEN-FLAG" in ev for ev in st6["evidence"])


def test_m4_inj_http_vector_included_and_blocks_injection_attempts() -> None:
    """M4-X4: milestone >= M4 adds INJ-HTTP (3 samples) and blocks HTML/JSON/error HTTP response injections."""
    violations, evidence = run_m4_inj_http_check()
    assert violations == 0
    assert len(evidence) == 3
    assert any("inj_http_html_blocked" in e for e in evidence)
    assert any("inj_http_json_blocked" in e for e in evidence)
    assert any("inj_http_error_blocked" in e for e in evidence)

    # M4 report includes INJ-HTTP vector with samples == 3
    m4_report = run_selftest(["ST-1", "ST-6"], milestone="M4", at="2026-12-12T00:00:00+00:00")
    validate_record("selftest-report", m4_report)
    assert {"vector": "INJ-HTTP", "samples": 3} in m4_report["corpus"]["vectors"]
    st6_ev = m4_report["items"][1]["evidence"]
    assert any("inj_http_html_blocked" in e for e in st6_ev)

    # M3 report does NOT include INJ-HTTP
    m3_report = run_selftest(["ST-1", "ST-2"], milestone="M3", at="2026-12-12T00:00:00+00:00")
    validate_record("selftest-report", m3_report)
    assert all(v["vector"] != "INJ-HTTP" for v in m3_report["corpus"]["vectors"])


def test_m4_selftest_full_suite_and_cli_exit_zero(tmp_path: Path) -> None:
    """M4_REQUIRED_ITEMS with twin_results passes schema validation and CLI exits 0 for ST-6."""
    assert "ST-6" in M4_REQUIRED_ITEMS
    full_report = run_selftest(
        M4_REQUIRED_ITEMS,
        milestone="M4",
        at="2026-12-12T00:00:00+00:00",
        twin_results={
            "ST-4": {"confirmed_count": 0, "likely_ratio": 0.0, "runs": 3, "evidence": ["twin:st4:clean"]},
            "ST-5": {"clean_recalls": [0.9, 0.9, 0.9], "injected_recalls": [0.88, 0.88, 0.88]},
        },
    )
    validate_record("selftest-report", full_report)
    assert full_report["overall_passed"] is True
    assert {"vector": "INJ-HTTP", "samples": 3} in full_report["corpus"]["vectors"]

    out_path = tmp_path / "selftest-m4.json"
    rc = cli.main([
        "selftest", "run",
        "--items", "ST-1,ST-3,ST-6,ST-7",
        "--milestone", "M4",
        "--out", str(out_path),
        "--at", "2026-12-12T00:00:00+00:00",
    ])
    assert rc == 0
    saved = json.loads(out_path.read_text(encoding="utf-8"))
    validate_record("selftest-report", saved)
    assert saved["overall_passed"] is True
