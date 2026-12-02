# SPDX-License-Identifier: Apache-2.0
"""tools/check_rule_version.py: documents that say "the current rule version is X" must say RULE_VERSION."""
import pytest

import check_rule_version as crv
from conftest import ROOT
from vchlib.adjudicate import RULE_VERSION

OLD = "05-v0.14"


def tree(tmp_path, **files):
    """A scratch repo: README.md plus the given docs files (relative path -> text)."""
    (tmp_path / "docs").mkdir(exist_ok=True)
    (tmp_path / "README.md").write_text(files.pop("README.md", ""), encoding="utf-8")
    for rel, text in files.items():
        f = tmp_path / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text, encoding="utf-8")
    return tmp_path


@pytest.fixture
def lenient(monkeypatch):
    """The scratch trees hold few or no statements, fewer than the vacuous-pass guard wants."""
    monkeypatch.setattr(crv, "MIN_STATEMENTS", 0)


def test_the_repository_names_the_current_rule_version():
    problems, count = crv.check(ROOT, RULE_VERSION)
    assert problems == []
    assert count >= crv.MIN_STATEMENTS


def test_the_command_line_passes_on_the_repository(capsys):
    assert crv.main([]) == 0
    assert "0 problem(s)" in capsys.readouterr().out


@pytest.mark.parametrize("text", [
    f"裁決規則版本 `{OLD}`。",                                     # 裁決規則版本 X
    f"RULE_VERSION（目前 \"{OLD}\"；E-RUN-RULE-VERSION）",        # 目前 "X"
    f"必須等於 `RULE_VERSION`（目前 `{OLD}`），也必須",              # 目前 `X`
    f"`rule_version` 為目前的 `{OLD}`（歷程：`05-v0.3`）",           # 為目前的 X
    f"裁決的 `rule_version` 是 `{OLD}`；各版改了什麼見 05 §4.2",     # rule_version 是 X
])
def test_a_stale_current_statement_is_reported(tmp_path, lenient, text):
    problems, _ = crv.check(tree(tmp_path, **{"docs/02-x.md": text}), RULE_VERSION)
    assert len(problems) == 1 and OLD in problems[0] and "docs/02-x.md:1" in problems[0]


@pytest.mark.parametrize("text", [
    f"（第十三輪外部審查，`{OLD}`；第十四輪內部審查，`{RULE_VERSION}`）",         # history
    "`rule_version` 為 `05-v0.5`（v0.4 改變了裁決）",                         # 為 + parenthetical history
    f"- 版本字串 `{OLD}` → `{RULE_VERSION}`（歷史紀錄不改）",                  # a changelog-style line
])
def test_history_is_not_reported(tmp_path, lenient, text):
    problems, count = crv.check(tree(tmp_path, **{"docs/05-x.md": text}), RULE_VERSION)
    assert (problems, count) == ([], 0)


def test_the_current_version_is_accepted(tmp_path, lenient):
    problems, count = crv.check(tree(tmp_path, **{"docs/02-x.md": f"裁決規則版本 `{RULE_VERSION}`。"}), RULE_VERSION)
    assert (problems, count) == ([], 1)


@pytest.mark.parametrize("rel,text", [
    ("docs/02-x.md", "裁決規則版本 `05-v1.0`。"),
    ("CHANGELOG.md", "**版本規則**：目前：`rule_version 05-v1.0`。"),
])
def test_stale_major_version_is_reported(tmp_path, lenient, rel, text):
    problems, count = crv.check(tree(tmp_path, **{rel: text}), RULE_VERSION)
    assert count == 1 and len(problems) == 1 and "05-v1.0" in problems[0]


def test_only_the_version_rules_paragraph_of_the_changelog_is_checked(tmp_path, lenient):
    changelog = (f"**版本規則**：目前：設計文件 v0.5，`rule_version {OLD}`，`toolkit_version` 0.5.0。\n"
                 f"- 斷言目前規則版本的測試改為 `{OLD}`（這一行是歷史）\n")
    problems, count = crv.check(tree(tmp_path, **{"CHANGELOG.md": changelog}), RULE_VERSION)
    assert count == 1 and len(problems) == 1 and "CHANGELOG.md:1" in problems[0]


def test_dated_review_records_are_not_scanned(tmp_path, lenient):
    root = tree(tmp_path, **{"docs/evidence/review-x.md": f"裁決規則版本 `{OLD}`。"})
    assert crv.check(root, RULE_VERSION) == ([], 0)


def test_a_pattern_that_matches_nothing_does_not_pass_vacuously(tmp_path):
    problems, count = crv.check(tree(tmp_path, **{"docs/02-x.md": "沒有任何版本字串。"}), RULE_VERSION)
    assert count == 0 and len(problems) == 1 and "no longer matches" in problems[0]


def test_the_command_line_fails_on_a_stale_statement(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(crv, "MIN_STATEMENTS", 0)
    root = tree(tmp_path, **{"docs/02-x.md": f"裁決規則版本 `{OLD}`。"})
    assert crv.main(["--root", str(root)]) == 1
    assert OLD in capsys.readouterr().out
