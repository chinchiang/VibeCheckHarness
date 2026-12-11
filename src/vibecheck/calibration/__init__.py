# SPDX-License-Identifier: Apache-2.0
"""M2 Calibration Lab, statistics (Wilson/bootstrap/McNemar), and model lifecycle guards (#163)."""

from .lab import (
    CalibrationOpResult,
    check_calibration_validity,
    check_model_retirement,
    check_recommended_defaults_override,
    effective_model_weight,
    evaluate_calibration_metrics,
    load_calibration_report,
    run_minimal_rerun,
)
from .stats import bootstrap_ci, mcnemar_exact, wilson_lower_bound

__all__ = [
    "CalibrationOpResult",
    "bootstrap_ci",
    "check_calibration_validity",
    "check_model_retirement",
    "check_recommended_defaults_override",
    "effective_model_weight",
    "evaluate_calibration_metrics",
    "load_calibration_report",
    "mcnemar_exact",
    "run_minimal_rerun",
    "wilson_lower_bound",
]
