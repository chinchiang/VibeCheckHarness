# SPDX-License-Identifier: Apache-2.0
"""Calibration Lab, M-1..M-11 metrics, model retirement (M2-X9), minimal rerun (M2-X10), and defaults (M2-X13; #163)."""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from ..keys import yamlstrict
from ..keys.registry import parse_dt
from .stats import bootstrap_ci, mcnemar_exact, wilson_lower_bound


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _models_dict(models_doc: dict[str, Any]) -> dict[str, Any]:
    nested = models_doc.get("models")
    if isinstance(nested, dict):
        return nested
    return {k: v for k, v in models_doc.items() if isinstance(v, dict)}


@dataclass(frozen=True)
class CalibrationOpResult:
    ok: bool
    exit_code: int
    message: str
    data: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def check_model_retirement(
    models_doc: dict[str, Any],
    *,
    at: str | None = None,
) -> tuple[bool, list[str]]:
    """Enforce M2-X9: every model alias declares `earliest_retirement` and is not called past retirement."""
    at_dt = parse_dt(at) if at else dt.datetime.now(dt.timezone.utc)
    if at_dt is None:
        at_dt = dt.datetime.now(dt.timezone.utc)
    problems: list[str] = []
    for mk, spec in sorted(_models_dict(models_doc).items()):
        if "earliest_retirement" not in spec:
            problems.append(f"model {mk!r} is missing earliest_retirement field (M2-X9)")
            continue
        ret = spec.get("earliest_retirement")
        if isinstance(ret, str) and ret.strip():
            # Accept YYYY-MM-DD or RFC 3339
            try:
                ret_dt = parse_dt(ret) or dt.datetime.fromisoformat(ret).replace(tzinfo=dt.timezone.utc)
            except ValueError:
                problems.append(f"model {mk!r} has invalid earliest_retirement date: {ret!r}")
                continue
            if at_dt >= ret_dt:
                problems.append(f"model {mk!r} is retired as of {ret} (M2-X9)")
    return (len(problems) == 0, problems)


def effective_model_weight(
    model_key: str,
    calibration_doc: dict[str, Any] | None,
    *,
    bucket: str = "authz",
) -> float:
    """Return calibrated weight for `model_key`, or 0.0 if missing/invalid/uncalibrated (M2-X10)."""
    if not isinstance(calibration_doc, dict):
        return 0.0
    valid_keys = calibration_doc.get("valid_for_model_keys")
    if not isinstance(valid_keys, list) or model_key not in valid_keys:
        return 0.0
    weights = (calibration_doc.get("result") or {}).get("weights") or {}
    if not isinstance(weights, dict):
        return 0.0
    per_model = weights.get(model_key)
    if isinstance(per_model, dict) and isinstance(per_model.get(bucket), (int, float)):
        return float(per_model[bucket])
    if isinstance(per_model, (int, float)):
        return float(per_model)
    return 0.0


def check_calibration_validity(
    *,
    models_path: Path,
    calibration_path: Path | None = None,
    at: str | None = None,
) -> CalibrationOpResult:
    """Verify M2-X9 retirement and M2-X10 `valid_for_model_keys` coverage (`vibecheck calibrate check`)."""
    models_doc = yamlstrict.load(models_path.read_text(encoding="utf-8"))
    if not isinstance(models_doc, dict):
        return CalibrationOpResult(ok=False, exit_code=3, message="models.yaml must be a YAML mapping")

    ret_ok, ret_problems = check_model_retirement(models_doc, at=at)
    affected_models: list[str] = []
    if calibration_path is not None and calibration_path.is_file():
        cal_doc = yamlstrict.load(calibration_path.read_text(encoding="utf-8"))
        valid_keys = set(cal_doc.get("valid_for_model_keys") or []) if isinstance(cal_doc, dict) else set()
        for mk in sorted(_models_dict(models_doc)):
            if mk not in valid_keys:
                affected_models.append(mk)

    ok = ret_ok and len(affected_models) == 0
    return CalibrationOpResult(
        ok=ok,
        exit_code=0 if ok else 10,
        message="calibration valid" if ok else f"calibration check failed: {len(ret_problems)} retirement issue(s), {len(affected_models)} uncalibrated model(s)",
        data={
            "retirement_problems": ret_problems,
            "uncalibrated_models_w_zero": affected_models,
        },
    )


def evaluate_calibration_metrics(
    *,
    calibration_id: str,
    corpus_samples: list[dict[str, Any]],
    preregistered_at: str | None,
    split: str = "calibration",
    state_dir: Path | None = None,
    at: str | None = None,
    min_disputed: int = 30,
    min_votes_per_bucket: int = 20,
) -> CalibrationOpResult:
    """Evaluate M-1..M-11 metrics, holdout access log, and M2-X13 recommended_defaults."""
    now_str = at or _now_iso()
    if split == "holdout":
        if state_dir is not None:
            log_p = Path(state_dir) / "holdout_access_log.jsonl"
            log_p.parent.mkdir(parents=True, exist_ok=True)
            with log_p.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({"calibration_id": calibration_id, "split": "holdout", "accessed_at": now_str, "preregistered_at": preregistered_at}) + "\n")
        if not preregistered_at:
            return CalibrationOpResult(
                ok=False,
                exit_code=10,
                message="M2-X1 violation: holdout split accessed without prior preregistration",
            )
        pre_dt = parse_dt(preregistered_at)
        now_dt = parse_dt(now_str)
        if pre_dt is None or now_dt is None or now_dt < pre_dt:
            return CalibrationOpResult(
                ok=False,
                exit_code=10,
                message="M2-X1 violation: holdout split accessed before preregistered_at timestamp",
            )

    confirmed_tp = sum(1 for s in corpus_samples if s.get("verdict") in ("CONFIRMED_EXECUTABLE", "CONFIRMED_CORROBORATED") and s.get("ground_truth") is True)
    confirmed_total = sum(1 for s in corpus_samples if s.get("verdict") in ("CONFIRMED_EXECUTABLE", "CONFIRMED_CORROBORATED"))
    positives_total = sum(1 for s in corpus_samples if s.get("ground_truth") is True)
    recalled = sum(
        1
        for s in corpus_samples
        if s.get("ground_truth") is True and s.get("verdict") in ("CONFIRMED_EXECUTABLE", "CONFIRMED_CORROBORATED", "LIKELY")
    )
    disputed_samples = [s for s in corpus_samples if s.get("verdict") == "DISPUTED"]
    disputed_count = len(disputed_samples)
    disputed_tp = sum(1 for s in disputed_samples if s.get("ground_truth") is True)
    disputed_precision = (disputed_tp / disputed_count) if disputed_count > 0 else 0.0
    flips = sum(1 for s in corpus_samples if s.get("flipped") is True)
    missing_votes = sum(1 for s in corpus_samples if s.get("missing_vote") is True)
    diversity_degraded = sum(1 for s in corpus_samples if s.get("diversity_degraded") is True)
    fam_excl_ok = sum(1 for s in corpus_samples if s.get("family_excluded", True) is True)

    precision = (confirmed_tp / confirmed_total) if confirmed_total > 0 else 0.0
    wilson_lo = wilson_lower_bound(confirmed_tp, confirmed_total)
    recall = (recalled / positives_total) if positives_total > 0 else 0.0
    fam_excl_rate = (fam_excl_ok / len(corpus_samples)) if corpus_samples else 1.0
    flip_rate = (flips / len(corpus_samples)) if corpus_samples else 0.0
    missing_rate = (missing_votes / len(corpus_samples)) if corpus_samples else 0.0
    degraded_rate = (diversity_degraded / len(corpus_samples)) if corpus_samples else 0.0

    # M-1: per-(model_key, cwe_bucket) non-abstain vote counts (<20 -> near_zero; 05 §4.3 & §5.3)
    bucket_counts: dict[str, int] = {}
    for s in corpus_samples:
        key = f"{s.get('model_key', 'unknown')}:{s.get('cwe_bucket', 'other')}"
        bucket_counts[key] = bucket_counts.get(key, 0) + 1
    near_zero_buckets = sorted(k for k, cnt in bucket_counts.items() if cnt < min_votes_per_bucket)

    # M-2: pairwise error correlation (Cohen's kappa) on optional family error pairs
    def _cohens_kappa(pairs: list[tuple[bool, bool]]) -> float | None:
        if not pairs:
            return None
        n = len(pairs)
        agree = sum(1 for a, b in pairs if a == b)
        p_o = agree / n
        p_a1 = sum(1 for a, _ in pairs if a) / n
        p_b1 = sum(1 for _, b in pairs if b) / n
        p_e = (p_a1 * p_b1) + ((1.0 - p_a1) * (1.0 - p_b1))
        if p_e >= 1.0:
            return 1.0
        return round((p_o - p_e) / (1.0 - p_e), 4)

    err_pairs = [
        (bool(s["family_a_error"]), bool(s["family_b_error"]))
        for s in corpus_samples
        if "family_a_error" in s and "family_b_error" in s
    ]
    m2_kappa = _cohens_kappa(err_pairs)
    m2_diversity_insufficient = (m2_kappa is not None and m2_kappa >= 0.60)

    # M-3: inter-annotator agreement Cohen's kappa (>= 0.70 when annotator labels present)
    ann_pairs = [
        (bool(s["annotator_a"]), bool(s["annotator_b"]))
        for s in corpus_samples
        if "annotator_a" in s and "annotator_b" in s
    ]
    m3_annotator_kappa = _cohens_kappa(ann_pairs)

    # M-4: self-preference gap on known-false candidates + 100% family exclusion audit
    self_false = [s for s in corpus_samples if s.get("ground_truth") is False and s.get("candidate_same_family") is True]
    other_false = [s for s in corpus_samples if s.get("ground_truth") is False and s.get("candidate_same_family") is False]
    m4_self_pref_gap: float | None = None
    if self_false and other_false:
        self_fp = sum(1 for s in self_false if s.get("judge_positive") is True) / len(self_false)
        other_fp = sum(1 for s in other_false if s.get("judge_positive") is True) / len(other_false)
        m4_self_pref_gap = round(self_fp - other_fp, 4)

    # M-8: cost per confirmed true positive (USD)
    cost_samples = [float(s["cost_usd"]) for s in corpus_samples if "cost_usd" in s and s["cost_usd"] is not None]
    m8_cost_per_confirmed_tp: float | None = (
        round(sum(cost_samples) / confirmed_tp, 6) if (cost_samples and confirmed_tp > 0) else None
    )

    # M-9: test false-negative rate (E_pass on true positives)
    tp_tested = [s for s in corpus_samples if s.get("ground_truth") is True and "test_evidence_class" in s]
    m9_test_fn_rate: float | None = (
        round(sum(1 for s in tp_tested if s.get("test_evidence_class") == "E_pass") / len(tp_tested), 4)
        if tp_tested
        else None
    )

    # M-10: operational metrics (schema repairs, latency)
    repairs = [int(s["schema_repairs"]) for s in corpus_samples if "schema_repairs" in s]
    m10_other: dict[str, Any] | str = (
        {"total_schema_repairs": sum(repairs)} if repairs else "NOT_EVALUATED"
    )

    # M-11: verifier true-negative rate (refute rate on known non-defects); flag support_leaning iff < 0.50
    neg_verifier = [s for s in corpus_samples if s.get("ground_truth") is False and "verifier_stance" in s]
    m11_tnr: float | None = (
        round(sum(1 for s in neg_verifier if s.get("verifier_stance") == "refute") / len(neg_verifier), 4)
        if neg_verifier
        else None
    )
    m11_support_leaning = (m11_tnr is not None and m11_tnr < 0.50)

    # Primary hypothesis ④ (multi_family) vs ④′ (single_best_repeated) via McNemar
    b_multi_wins = sum(1 for s in corpus_samples if s.get("multi_family_correct") is True and s.get("single_best_correct") is False)
    c_single_wins = sum(1 for s in corpus_samples if s.get("multi_family_correct") is False and s.get("single_best_correct") is True)
    p_value = mcnemar_exact(b_multi_wins, c_single_wins)
    recommended_strategy = "multi_family" if (b_multi_wins >= c_single_wins) else "single_best_repeated"

    scores = [1.0 if s.get("verdict") in ("CONFIRMED_EXECUTABLE", "CONFIRMED_CORROBORATED", "LIKELY") and s.get("ground_truth") else 0.0 for s in corpus_samples]
    ci_lo, ci_hi = bootstrap_ci(scores)

    failures: list[str] = []
    if precision < 0.90:
        failures.append(f"M-1 precision {precision:.3f} < 0.90")
    if wilson_lo < 0.80:
        failures.append(f"M-1 Wilson lower95 {wilson_lo:.3f} < 0.80")
    if recall < 0.60:
        failures.append(f"M-1 recall {recall:.3f} < 0.60")
    if m2_kappa is None:
        failures.append("M-2 pairwise error kappa NOT_EVALUATED (05 §5.3 requires measured value)")
    if m3_annotator_kappa is None:
        failures.append("M-3 annotator kappa NOT_EVALUATED (05 §5.3 requires kappa >= 0.70)")
    elif m3_annotator_kappa < 0.70:
        failures.append(f"M-3 annotator kappa {m3_annotator_kappa:.3f} < 0.70")
    if fam_excl_rate < 1.0:
        failures.append(f"M-4 family exclusion rate {fam_excl_rate:.3f} < 1.0")
    if flip_rate > 0.10:
        failures.append(f"M-5 flip rate {flip_rate:.3f} > 0.10")
    if disputed_count < min_disputed:
        failures.append(f"M-6 disputed count {disputed_count} < {min_disputed}")
    elif not (0.25 <= disputed_precision <= 0.80):
        failures.append(f"M-6 disputed precision {disputed_precision:.3f} outside [0.25, 0.80]")
    if missing_rate > 0.05:
        failures.append(f"M-7 missing vote rate {missing_rate:.3f} > 0.05")
    if degraded_rate > 0.05:
        failures.append(f"M-7 diversity_degraded rate {degraded_rate:.3f} > 0.05")
    if m8_cost_per_confirmed_tp is None:
        failures.append("M-8 cost per confirmed TP NOT_EVALUATED (05 §5.3 requires measured value)")

    report = {
        "calibration_id": calibration_id,
        "split": split,
        "preregistered_at": preregistered_at,
        "evaluated_at": now_str,
        "metrics": {
            "M1_precision": round(precision, 4),
            "M1_wilson_lower95": round(wilson_lo, 4),
            "M1_recall": round(recall, 4),
            "M1_near_zero_buckets": near_zero_buckets,
            "M2_pairwise_error_kappa": m2_kappa if m2_kappa is not None else "NOT_EVALUATED",
            "M2_diversity_insufficient": m2_diversity_insufficient,
            "M3_annotator_kappa": m3_annotator_kappa if m3_annotator_kappa is not None else "NOT_EVALUATED",
            "M4_family_exclusion_rate": round(fam_excl_rate, 4),
            "M4_self_preference_gap": m4_self_pref_gap if m4_self_pref_gap is not None else "NOT_EVALUATED",
            "M5_flip_rate": round(flip_rate, 4),
            "M6_disputed_count": disputed_count,
            "M6_disputed_precision": round(disputed_precision, 4),
            "M7_missing_vote_rate": round(missing_rate, 4),
            "M7_diversity_degraded_rate": round(degraded_rate, 4),
            "M8_cost_per_confirmed_tp_usd": m8_cost_per_confirmed_tp if m8_cost_per_confirmed_tp is not None else "NOT_EVALUATED",
            "M9_test_false_negative_rate": m9_test_fn_rate if m9_test_fn_rate is not None else "NOT_EVALUATED",
            "M10_other": m10_other,
            "M11_verifier_tnr": m11_tnr if m11_tnr is not None else "NOT_EVALUATED",
            "M11_support_leaning": m11_support_leaning,
            "bootstrap_ci95": [ci_lo, ci_hi],
            "primary_hypothesis_mcnemar_p": round(p_value, 6),
            "primary_hypothesis_discordant": {"multi_wins": b_multi_wins, "single_wins": c_single_wins},
        },
        "recommended_defaults": {
            "w2_review_strategy": recommended_strategy,
        },
        "threshold_failures": failures,
        "passed": len(failures) == 0,
    }
    if state_dir is not None:
        rep_dir = Path(state_dir) / "calibrations"
        rep_dir.mkdir(parents=True, exist_ok=True)
        (rep_dir / f"{calibration_id}.json").write_text(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")

    return CalibrationOpResult(
        ok=len(failures) == 0,
        exit_code=0 if len(failures) == 0 else 10,
        message=f"calibration {calibration_id} ({split}): {'PASSED' if not failures else 'FAILED'}",
        data=report,
    )


def check_recommended_defaults_override(
    *,
    engagement_strategy: str | None,
    calibration_report: dict[str, Any],
) -> dict[str, Any]:
    """Apply M2-X13: return effective strategy and flag when caller overrides calibration recommendation."""
    rec = str(((calibration_report.get("recommended_defaults") or {}).get("w2_review_strategy")) or "multi_family")
    if engagement_strategy is None or engagement_strategy == rec:
        return {"effective_strategy": rec, "calibration_recommendation_overridden": False, "recommended_strategy": rec}
    return {
        "effective_strategy": engagement_strategy,
        "calibration_recommendation_overridden": True,
        "recommended_strategy": rec,
    }


def run_minimal_rerun(
    *,
    model_key: str,
    calibration_path: Path,
) -> CalibrationOpResult:
    """05 §5.8 minimal rerun stub: never fabricates weights or mutates calibration.yaml without real model execution (#171)."""
    if not calibration_path.is_file():
        return CalibrationOpResult(ok=False, exit_code=10, message=f"calibration file not found: {calibration_path}")
    doc = yamlstrict.load(calibration_path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        return CalibrationOpResult(ok=False, exit_code=3, message="invalid calibration file")
    return CalibrationOpResult(
        ok=False,
        exit_code=10,
        message=(
            f"NOT_RUN: minimal rerun for {model_key!r} requires executing 05 §5.8 corpus probes against live/recorded "
            "models; calibration file was not modified and model weight remains 0.0"
        ),
        data={
            "model_key": model_key,
            "status": "NOT_RUN",
            "weight": 0.0,
            "valid_for_model_keys": list(doc.get("valid_for_model_keys") or []),
        },
    )


def load_calibration_report(state_dir: Path, calibration_id: str) -> CalibrationOpResult:
    p = Path(state_dir) / "calibrations" / f"{calibration_id}.json"
    if not p.is_file():
        return CalibrationOpResult(ok=False, exit_code=6, message=f"calibration report {calibration_id!r} not found")
    return CalibrationOpResult(
        ok=True,
        exit_code=0,
        message=f"loaded calibration report {calibration_id!r}",
        data=dict(json.loads(p.read_text(encoding="utf-8"))),
    )
