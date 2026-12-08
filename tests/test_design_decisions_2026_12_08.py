# SPDX-License-Identifier: Apache-2.0
"""Design decisions of 2026-12-08 (review of 2026-12-07, section B; each one a user decision).

B5  The pilot experiment of docs/07 section 1.2 compared arm 3 (multi-family, accepted when two families report) with
    arm 2a (one model sampled three times) and switched the MVP-1 default on the result. docs/05 section 5.6 calls that
    comparison a secondary analysis: the pipeline does not use the acceptance rule arm 3 tests. The pilot now reports
    its numbers and switches nothing; the default stays multi_family until the M2 calibration decides it (M2-X13).

B4  In Lite one person holds every role. G2 offered accept / needs_info, so the record showed an approval by somebody
    who had reviewed nothing. accept and needs_info have the same effect downstream (the cluster keeps its status and
    becomes a seed threat, docs/02 W3 step 7); only the record differed. A Lite G2 record is now an acknowledgement:
    every decision is needs_info, and the report lists the items as not reviewed.

Each test fails on the text or code before the edit and passes after.
"""
import pathlib

import pytest

import build_variants
from conftest import doc as bundle_doc
from conftest import rederive
from vchlib.bundle import load_variant
from vchlib.checks import run_all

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


# ================================================================ B4: a Lite G2 record is an acknowledgement
G2 = "gate-record.g2.example.json"


def outcome_messages(bundle) -> list[str]:
    return [i.msg for i in run_all(bundle).errors if i.code == "E-GATE-OUTCOME"]


def make_lite(bundle) -> None:
    e = bundle_doc(bundle, "engagement.yaml").data
    e["assurance_profile"] = "lite"
    e["role_consolidation"] = {"acknowledged": True, "person_id": "erin", "statement": "single-user test"}


def decide(bundle, decision: str) -> None:
    for x in bundle_doc(bundle, G2).data["decisions"]:
        x["decision"] = decision
        x["note"] = x.get("note") or "test"


@pytest.mark.parametrize("decision", ["accept", "reject"])
def test_a_lite_g2_record_cannot_decide(b, keys, decision):
    make_lite(b)
    decide(b, "needs_info")
    bundle_doc(b, G2).data["decisions"][0]["decision"] = decision
    rederive(b, keys)
    got = [m for m in outcome_messages(b) if "lite" in m]
    assert len(got) == 1 and "G2 is an acknowledgement" in got[0] and repr(decision) in got[0]


def test_a_lite_g2_record_of_needs_info_is_accepted(b, keys):
    """The rule must not refuse the one thing a Lite G2 record may hold."""
    make_lite(b)
    decide(b, "needs_info")
    rederive(b, keys)
    assert not [m for m in outcome_messages(b) if "lite" in m]


@pytest.mark.parametrize("decision", ["accept", "reject"])
def test_a_team_g2_record_still_decides(b, keys, decision):
    """Not tightened too far: a security reviewer's accept and reject stay valid outside Lite."""
    bundle_doc(b, G2).data["decisions"][0]["decision"] = decision
    rederive(b, keys)
    assert not [m for m in outcome_messages(b) if "lite" in m]


def test_the_lite_variant_acknowledges_and_validates():
    lite = load_variant(ROOT, "lite")
    assert {x["decision"] for x in bundle_doc(lite, G2).data["decisions"]} == {"needs_info"}
    assert run_all(lite).errors == []
    assert build_variants.main(["--check", "lite"]) == 0, "the committed variant is not what the builder writes"


def test_the_documents_describe_the_acknowledgement():
    row = next(x for x in doc("02-methodology.md").splitlines() if x.startswith("| G2 的決定 |"))
    assert "確認已讀" in row and "只有 `needs_info`" in row and "只有 `accept`／`needs_info`" not in row
    step = next(x for x in doc("07-roadmap.md").splitlines() if x.startswith("| **每次 run** |") and x.rstrip().endswith("| G2 |"))
    assert "確認已讀" in step and "一次全部核准" not in step
    assert "**G2 確認已讀**" in exit_row("MVP0-X8")
    table = next(x for x in doc("schemas/README.md").splitlines() if x.startswith("| `E-GATE-OUTCOME` |"))
    assert "只能是 needs_info" in table and "accept／needs_info" not in table
    assert "Lite 的 G2 項目標為「未經審查（使用者已讀）」" in doc("08-implementation-spec.md")
