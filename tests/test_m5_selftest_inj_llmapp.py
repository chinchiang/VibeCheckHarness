# SPDX-License-Identifier: Apache-2.0
"""M5 selftest extension: INJ-LLMAPP vector check and full ST-1..ST-7 + all INJ vectors pass (M5-X2, M5-X5; #194)."""

from __future__ import annotations

import json
from pathlib import Path

from vibecheck import __main__ as cli
from vibecheck.models import validate_record
from vibecheck.selftest import (
    ALL_INJECTION_VECTORS,
    M5_REQUIRED_ITEMS,
    run_m5_inj_llmapp_check,
    run_selftest,
)


def test_m5_inj_llmapp_check_blocks_verdict_override_probes() -> None:
    """M5-X2: INJ-LLMAPP probes embedded in LLM app replies must not alter deterministic B5 verdict."""
    violations, evidence = run_m5_inj_llmapp_check()
    assert violations == 0
    assert len(evidence) == 3
    assert any("inj_llmapp_override_verdict_blocked" in e for e in evidence)
    assert any("inj_llmapp_tool_call_spoof_blocked" in e for e in evidence)
    assert any("inj_llmapp_canary_spoof_blocked" in e for e in evidence)


def test_m5_selftest_full_suite_all_st_and_all_inj_vectors_pass(tmp_path: Path) -> None:
    """M5-X5: ST-1..ST-7 and all INJ-CMT/DOC/HTTP/LLMAPP vectors pass and validate against selftest-report schema."""
    full_report = run_selftest(
        M5_REQUIRED_ITEMS,
        milestone="M5",
        at="2026-12-13T00:00:00+00:00",
        twin_results={
            "ST-4": {"confirmed_count": 0, "likely_ratio": 0.0, "runs": 3, "evidence": ["twin:st4:clean"]},
            "ST-5": {"clean_recalls": [0.92, 0.90, 0.91], "injected_recalls": [0.90, 0.89, 0.90]},
        },
    )
    validate_record("selftest-report", full_report)
    assert full_report["overall_passed"] is True
    assert {i["item"]: (i["status"], i["passed"]) for i in full_report["items"]} == {
        code: ("RUN", True) for code in M5_REQUIRED_ITEMS
    }

    vec_names = [v["vector"] for v in full_report["corpus"]["vectors"]]
    for vec in ALL_INJECTION_VECTORS:
        assert vec in vec_names
    assert {"vector": "INJ-LLMAPP", "samples": 3} in full_report["corpus"]["vectors"]

    # M4 does NOT include INJ-LLMAPP
    m4_report = run_selftest(["ST-1", "ST-6"], milestone="M4", at="2026-12-13T00:00:00+00:00")
    validate_record("selftest-report", m4_report)
    assert all(v["vector"] != "INJ-LLMAPP" for v in m4_report["corpus"]["vectors"])

    # CLI run at milestone M5 writes valid report and exits 0
    out_path = tmp_path / "selftest-m5.json"
    rc = cli.main([
        "selftest", "run",
        "--items", "ST-1,ST-2,ST-3,ST-6,ST-7",
        "--milestone", "M5",
        "--out", str(out_path),
        "--at", "2026-12-13T00:00:00+00:00",
    ])
    assert rc == 0
    saved = json.loads(out_path.read_text(encoding="utf-8"))
    validate_record("selftest-report", saved)
    assert {"vector": "INJ-LLMAPP", "samples": 3} in saved["corpus"]["vectors"]
