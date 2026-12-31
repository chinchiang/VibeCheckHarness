# SPDX-License-Identifier: Apache-2.0
"""#363, the fourth part: MVP1-X1 says what a run does, and names the tests that show it.

Before: it named TC-012-01, a testcase of the examples that no run of the runtime produces."""

import pathlib

from test_scope_proxy_prototype import row

ROOT = pathlib.Path(__file__).resolve().parents[1]


def test_mvp1_x1_is_a_white_box_finding_a_black_box_test_confirms_in_one_run():
    x1 = row("docs/07-roadmap.md", "| MVP1-X1 |")
    planted, _, fixed = x1.partition("修正版")
    assert "TC-012-01" not in x1
    for said in ("白箱階段的工具發現", "種子威脅", "**同一個 run**", "`source_cluster_id`", "FAIL", "**不經 LLM 分析者**",
                 "`CONFIRMED_EXECUTABLE`", "G4 已事先登記解讀", "`COMPLETED`", "參考驗證器不報錯"):
        assert said in planted, said
    assert "PASS" in fixed and "所有 control 都通過" in fixed and "叢集不是 `CONFIRMED_EXECUTABLE`" in fixed
    for tests in ("tests/test_issue_363_b6_white_box.py", "tests/test_issue_363_playwright_run.py"):
        assert f"`{tests}`" in fixed and (ROOT / tests).is_file()
    assert "任一步不符" in fixed


def test_the_tests_mvp1_x1_names_say_each_of_its_sentences():
    http = (ROOT / "tests/test_issue_363_b6_white_box.py").read_text(encoding="utf-8")
    for said in ('("vulnerable", "CONFIRMED_EXECUTABLE", "FAIL"), ("fixed", "UNCORROBORATED", "PASS")', '"COMPLETED"', 'result["interpreted_by"]',
                 '{c["outcome"] for c in result["controls"]} == {"PASS"}', "run.errors() == []", '"source_cluster_id"'):
        assert said in http, said
    tool = (ROOT / "tests/test_issue_363_playwright_run.py").read_text(encoding="utf-8")
    assert "@container_test" in tool and '== "playwright:api"' in tool and '"CONFIRMED_EXECUTABLE", "FAIL"' in tool
