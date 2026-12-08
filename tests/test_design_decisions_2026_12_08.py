# SPDX-License-Identifier: Apache-2.0
"""Design decisions of 2026-12-08 (review of 2026-12-07, section B; each one a user decision).

B5  The pilot experiment of docs/07 section 1.2 compared arm 3 (multi-family, accepted when two families report) with
    arm 2a (one model sampled three times) and switched the MVP-1 default on the result. docs/05 section 5.6 calls that
    comparison a secondary analysis: the pipeline does not use the acceptance rule arm 3 tests. The pilot now reports
    its numbers and switches nothing; the default stays multi_family until the M2 calibration decides it (M2-X13).

Each test fails on the text before the edit and passes after.
"""
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]


def doc(name: str) -> str:
    return (ROOT / "docs" / name).read_text(encoding="utf-8")


def pilot_section() -> str:
    return doc("07-roadmap.md").split("### 1.2 ", 1)[1].split("\n### ", 1)[0]


def exit_row(name: str) -> str:
    return next(line for line in doc("07-roadmap.md").splitlines() if line.startswith(f"| {name} |"))


def test_the_pilot_experiment_does_not_switch_the_default():
    section = pilot_section()
    assert "不切換預設" in section and "MVP-1 維持 `w2_review.strategy: multi_family`" in section
    assert "MVP-1 起預設 `single_best_resampled`" not in section
    assert "recommended_defaults" not in section.replace("不寫入 `calibration.yaml` 的 `recommended_defaults`", "")


def test_the_pilot_experiment_says_why_it_is_only_a_reference():
    section = pilot_section()
    assert "次要分析" in section and "05-bias-calibration.md#56" in section
    assert "M2-X13" in section


def test_the_exit_criterion_no_longer_asks_for_a_default_that_follows_the_pilot():
    row = exit_row("MVP0-X6")
    assert "預設值與決定不符" not in row
    assert "不切換預設" in row and "依前導實驗的結果改了預設值" in row


def test_the_calibration_document_names_the_pilot_as_a_secondary_comparison():
    line = next(x for x in doc("05-bias-calibration.md").splitlines() if x.startswith("- **次要分析**（不切換預設）"))
    assert "07-roadmap.md#12" in line and "前導實驗比的就是這一項" in line and "只是參考" in line
