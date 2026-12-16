# SPDX-License-Identifier: Apache-2.0
"""Issue #232 (security review of PR 233): a `--tools` or `--licenses` path that is given to `vibecheck roe verify`
and does not exist is an error, not "not given".

`verify_roe` loaded the two optional files with `path.is_file() else None`, so a mistyped path switched off the checks
that read them (E-ROE-TOOLS, L-6) and the ROE still verified with exit code 0.
"""

import pathlib

import pytest
from test_issue_232_roe_rules import AT, EXAMPLES, resigned

import vibecheck.policy as policy
from vibecheck import __main__ as cli


def verify(roe: pathlib.Path, *, tools: pathlib.Path | None, licenses: pathlib.Path | None) -> policy.PolicyResult:
    try:
        return policy.verify_roe(roe, engagement_path=EXAMPLES / "engagement.yaml", registry_path=EXAMPLES / "key-registry.yaml",
                                 toolkit_path=EXAMPLES / "toolkit.yaml", tools_path=tools, licenses_path=licenses, at=AT,
                                 allow_test_keys=True)
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"verify_roe raised {error!r}")


def unknown_tool(d):
    d["activities"]["allowed_tools"].append("notatool")


TOOLS, LICENSES = EXAMPLES / "tools.yaml", EXAMPLES / "licenses.yaml"


def test_the_example_verifies_with_both_files(tmp_path):
    assert verify(resigned(tmp_path, lambda d: None), tools=TOOLS, licenses=LICENSES).exit_code == 0


def test_a_missing_tools_path_is_not_found(tmp_path):
    missing = tmp_path / "tolls.yaml"
    result = verify(resigned(tmp_path, lambda d: None), tools=missing, licenses=LICENSES)
    assert result.exit_code == 6 and not result.ok
    assert result.problems == (f"file not found: {missing}",)


def test_a_missing_licenses_path_is_not_found(tmp_path):
    missing = tmp_path / "licences.yaml"
    result = verify(resigned(tmp_path, lambda d: None), tools=TOOLS, licenses=missing)
    assert result.exit_code == 6 and not result.ok
    assert result.problems == (f"file not found: {missing}",)


def test_a_directory_is_not_a_file(tmp_path):
    assert verify(resigned(tmp_path, lambda d: None), tools=tmp_path, licenses=LICENSES).exit_code == 6
    assert verify(resigned(tmp_path, lambda d: None), tools=TOOLS, licenses=tmp_path).exit_code == 6


def test_a_mistyped_tools_path_no_longer_switches_the_tool_rule_off(tmp_path):
    """The case the review found: an unknown allowed tool verified because the tools path did not exist."""
    roe = resigned(tmp_path, unknown_tool)
    refused = verify(roe, tools=TOOLS, licenses=LICENSES)
    assert refused.exit_code == 5 and any(p.endswith("(E-ROE-TOOLS)") for p in refused.problems)
    assert not verify(roe, tools=tmp_path / "tolls.yaml", licenses=LICENSES).ok


def test_paths_that_are_not_given_are_still_optional(tmp_path):
    assert verify(resigned(tmp_path, lambda d: None), tools=None, licenses=None).exit_code == 0
    assert verify(resigned(tmp_path, unknown_tool), tools=None, licenses=None).exit_code == 0    # E-ROE-TOOLS needs tools.yaml
    assert verify(resigned(tmp_path, lambda d: None), tools=TOOLS, licenses=None).exit_code == 0


def test_an_unreadable_tools_file_is_still_a_config_error(tmp_path):
    broken = tmp_path / "tools.yaml"
    broken.write_text("tools: [unclosed\n", encoding="utf-8")
    assert verify(resigned(tmp_path, lambda d: None), tools=broken, licenses=LICENSES).exit_code == 3


def run_cli(roe: pathlib.Path, *extra: str) -> int:
    try:
        return cli.main(["roe", "verify", str(roe), "--engagement", str(EXAMPLES / "engagement.yaml"), "--key-registry",
                         str(EXAMPLES / "key-registry.yaml"), "--toolkit", str(EXAMPLES / "toolkit.yaml"), "--at", AT,
                         "--allow-test-keys", *extra])
    except SystemExit as stop:
        pytest.fail(f"the CLI exited through SystemExit({stop.code!r})")


def test_the_cli_returns_6_for_a_missing_optional_path(tmp_path, capsys):
    roe = resigned(tmp_path, unknown_tool)
    assert run_cli(roe, "--tools", str(TOOLS), "--licenses", str(LICENSES)) == 5
    assert run_cli(roe, "--tools", str(tmp_path / "tolls.yaml"), "--licenses", str(LICENSES)) == 6
    assert "file not found" in capsys.readouterr().err
    assert run_cli(roe, "--tools", str(TOOLS), "--licenses", str(tmp_path / "licences.yaml")) == 6
    assert run_cli(resigned(tmp_path, lambda d: None)) == 0
