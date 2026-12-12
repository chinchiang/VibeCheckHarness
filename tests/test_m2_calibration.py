# SPDX-License-Identifier: Apache-2.0
"""Regression & acceptance tests for M2 Calibration Lab, statistics, retirement, minimal rerun, and CLIs (#163)."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import pytest

from vibecheck import __main__ as cli
from vibecheck.calibration import (
    bootstrap_ci,
    check_calibration_validity,
    check_model_retirement,
    check_recommended_defaults_override,
    effective_model_weight,
    evaluate_calibration_metrics,
    mcnemar_exact,
    wilson_lower_bound,
)


# ================================================================ 1. Statistical functions
def test_wilson_bootstrap_and_mcnemar_known_values() -> None:
    # Known analytical Wilson 95% lower bound for 90/100 is ~0.8256
    w90 = wilson_lower_bound(90, 100)
    assert math.isclose(w90, 0.8256, abs_tol=0.002)
    assert wilson_lower_bound(0, 0) == 0.0

    # Deterministic bootstrap CI
    lo, hi = bootstrap_ci([1.0, 1.0, 1.0, 0.0, 1.0], n_resamples=300, seed=7)
    assert 0.4 <= lo <= hi <= 1.0
    assert (lo, hi) == bootstrap_ci([1.0, 1.0, 1.0, 0.0, 1.0], n_resamples=300, seed=7)

    # Exact McNemar p-values: (10, 0) -> 2 * (0.5^10) = 1/512 ~= 0.001953; (5, 5) -> 1.0
    assert math.isclose(mcnemar_exact(10, 0), 2.0 / 1024.0, rel_tol=1e-9)
    assert math.isclose(mcnemar_exact(5, 5), 1.0, rel_tol=1e-9)


# ================================================================ 2. M2-X1 + M2-X13: Holdout, M-1..M-11, defaults
def _make_passing_corpus() -> list[dict[str, Any]]:
    samples: list[dict[str, Any]] = []
    # 50 confirmed TP -> precision 1.0, Wilson lower95 ~0.9287 >= 0.80
    for i in range(50):
        samples.append({
            "id": f"TP-{i}",
            "model_key": "claude_sonnet",
            "cwe_bucket": "authz",
            "verdict": "CONFIRMED_CORROBORATED",
            "ground_truth": True,
            "family_excluded": True,
            "flipped": False,
            "missing_vote": False,
            "multi_family_correct": True,
            "single_best_correct": i >= 12,  # multi_family wins 12 discordant pairs
            "family_a_error": i % 5 == 0,
            "family_b_error": i % 7 == 0,
            "annotator_a": True,
            "annotator_b": True,
            "cost_usd": 0.12,
        })
    # 30 disputed with 50% precision -> satisfies M-6 >= 30 and precision in [0.25, 0.80]
    for i in range(30):
        samples.append({
            "id": f"DISP-{i}",
            "model_key": "gpt_flagship",
            "cwe_bucket": "injection",
            "verdict": "DISPUTED",
            "ground_truth": i < 15,
            "family_excluded": True,
            "flipped": False,
            "missing_vote": False,
            "multi_family_correct": True,
            "single_best_correct": True,
            "family_a_error": False,
            "family_b_error": i % 6 == 0,
            "annotator_a": i < 15,
            "annotator_b": i < 15,
            "cost_usd": 0.08,
        })
    return samples


def test_m2_x1_and_x13_holdout_preregistration_metrics_and_defaults_override(tmp_path: Path) -> None:
    corpus = _make_passing_corpus()

    # Holdout access WITHOUT preregistered_at -> exit 10 + logged in holdout_access_log.jsonl
    bad_no_pre = evaluate_calibration_metrics(
        calibration_id="cal-bad",
        corpus_samples=corpus,
        preregistered_at=None,
        split="holdout",
        state_dir=tmp_path,
        at="2026-10-10T10:00:00Z",
    )
    assert not bad_no_pre.ok and bad_no_pre.exit_code == 10
    assert "without prior preregistration" in bad_no_pre.message
    assert (tmp_path / "holdout_access_log.jsonl").is_file()

    # Holdout access AFTER preregistered_at -> passes all M-1..M-7 thresholds
    ok_res = evaluate_calibration_metrics(
        calibration_id="cal-001",
        corpus_samples=corpus,
        preregistered_at="2026-10-01T00:00:00Z",
        split="holdout",
        state_dir=tmp_path,
        at="2026-10-10T10:00:00Z",
    )
    assert ok_res.ok and ok_res.exit_code == 0 and ok_res.data is not None
    assert ok_res.data["recommended_defaults"]["w2_review_strategy"] == "multi_family"

    # M2-X13: overriding recommended strategy is flagged
    ov_false = check_recommended_defaults_override(engagement_strategy="multi_family", calibration_report=ok_res.data)
    assert ov_false["calibration_recommendation_overridden"] is False
    ov_true = check_recommended_defaults_override(engagement_strategy="single_best_repeated", calibration_report=ok_res.data)
    assert ov_true["calibration_recommendation_overridden"] is True


# ================================================================ 3. M2-X9 & M2-X10: Retirement, w=0, minimal rerun + CLI
def test_m2_x9_x10_retirement_zero_weight_and_calibrate_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # M2-X9: retired model and missing earliest_retirement are both caught
    bad_models = {
        "claude_haiku": {"family": "anthropic", "earliest_retirement": "2026-10-15"},
        "mystery_model": {"family": "openai"},
    }
    ret_ok, ret_probs = check_model_retirement(bad_models, at="2026-10-20T00:00:00Z")
    assert not ret_ok and len(ret_probs) == 2

    # Write valid models.yaml + calibration.json missing 'claude_opus_48'
    models_p = tmp_path / "models.yaml"
    models_p.write_text(
        "claude_opus_48:\n  family: anthropic\n  earliest_retirement: '2027-05-28'\n",
        encoding="utf-8",
    )
    cal_p = tmp_path / "calibration.json"
    cal_p.write_text(json.dumps({"valid_for_model_keys": ["old_model"], "result": {"weights": {"old_model": 1.0, "claude_opus_48": 0.9}}}), encoding="utf-8")

    # M2-X10: before minimal rerun, effective_model_weight is 0.0 and calibrate check returns exit 10
    assert effective_model_weight("claude_opus_48", json.loads(cal_p.read_text(encoding="utf-8"))) == 0.0
    chk_fail = check_calibration_validity(models_path=models_p, calibration_path=cal_p, at="2026-10-20T00:00:00Z")
    assert not chk_fail.ok and chk_fail.exit_code == 10

    # Run `vibecheck calibrate rerun-minimal --model-key claude_opus_48` -> returns NOT_RUN (exit 10), never fabricates weight (#171)
    before_cal_text = cal_p.read_text(encoding="utf-8")
    rc_rr = cli.main([
        "calibrate", "rerun-minimal",
        "--model-key", "claude_opus_48",
        "--calibration", str(cal_p),
        "--json",
    ])
    assert rc_rr == 10
    rr_out = json.loads(capsys.readouterr().out)
    assert rr_out["data"]["status"] == "NOT_RUN" and rr_out["data"]["weight"] == 0.0
    assert cal_p.read_text(encoding="utf-8") == before_cal_text
    assert effective_model_weight("claude_opus_48", json.loads(cal_p.read_text(encoding="utf-8"))) == 0.0

    rc_chk = cli.main(["calibrate", "check", "--models", str(models_p), "--calibration", str(cal_p), "--at", "2026-10-20T00:00:00Z", "--json"])
    assert rc_chk == 10
    capsys.readouterr()

    # CLI `calibrate run` + `calibrate report`
    cfg_p = tmp_path / "cal-config.json"
    cfg_p.write_text(json.dumps({
        "calibration_id": "cal-cli-1",
        "preregistered_at": "2026-10-01T00:00:00Z",
        "samples": _make_passing_corpus(),
    }), encoding="utf-8")
    rc_run = cli.main([
        "calibrate", "run",
        "--config", str(cfg_p),
        "--split", "calibration",
        "--state-dir", str(tmp_path),
        "--at", "2026-10-10T00:00:00Z",
        "--json",
    ])
    assert rc_run == 0
    capsys.readouterr()

    rc_rep = cli.main(["calibrate", "report", "cal-cli-1", "--state-dir", str(tmp_path), "--format", "json"])
    assert rc_rep == 0
    assert json.loads(capsys.readouterr().out)["passed"] is True

    assert cli.main(["calibrate", "report", "cal-missing", "--state-dir", str(tmp_path)]) == 6
    capsys.readouterr()
