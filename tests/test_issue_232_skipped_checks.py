# SPDX-License-Identifier: Apache-2.0
"""Issue #232 (follow-up of the security reviews): `vibecheck roe verify` says which checks it did not apply because an
optional document (--tools, --licenses, --seed-manifest, --models) was not given.

Before this, a ROE verified with "OK" and exit code 0 and nothing told the operator that the signed seed manifest hash
had not been compared or that the relay models had not been looked up. The exit code and the problems do not change
(the user's decision: a note, not a refusal); the result carries `skipped`, printed as NOTE lines on stderr and as a
`skipped` array with --json. A check is listed only when the ROE has something for it to look at.
"""

import json
import pathlib

import pytest
from test_issue_232_roe_rules import AT, EXAMPLES, resigned, set_in

import vibecheck.policy as policy
from vibecheck import __main__ as cli

FILES = {"tools": EXAMPLES / "tools.yaml", "licenses": EXAMPLES / "licenses.yaml",
         "seed_manifest": EXAMPLES / "seed-manifest.yaml", "models": EXAMPLES / "models.yaml"}
SAME = lambda d: None  # noqa: E731


def verify(roe: pathlib.Path, *given: str, **paths: pathlib.Path) -> policy.PolicyResult:
    chosen = {f"{name}_path": paths.get(name, FILES[name]) if name in given or name in paths else None for name in FILES}
    try:
        return policy.verify_roe(roe, engagement_path=EXAMPLES / "engagement.yaml", registry_path=EXAMPLES / "key-registry.yaml",
                                 toolkit_path=EXAMPLES / "toolkit.yaml", at=AT, allow_test_keys=True, **chosen)
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"verify_roe raised {error!r}")


def flags(result: policy.PolicyResult) -> list[str]:
    """What each note says was missing, in order: the text inside the final '(no ...)'."""
    assert all(note.endswith(")") and ": not checked (no --" in note for note in result.skipped), result.skipped
    return [note.rsplit("(no ", 1)[1].rstrip(")") for note in result.skipped]


ALL = ("tools", "licenses", "seed_manifest", "models")


def test_nothing_is_skipped_when_every_document_is_given(tmp_path):
    result = verify(resigned(tmp_path, SAME), *ALL)
    assert result.ok and result.exit_code == 0 and result.skipped == ()


def test_every_missing_document_is_named(tmp_path):
    result = verify(resigned(tmp_path, SAME))
    assert result.ok and result.exit_code == 0 and result.problems == ()
    assert flags(result) == ["--tools", "--tools or --licenses", "--seed-manifest", "--models"]
    assert [note.split(" ", 1)[0].rstrip(",") for note in result.skipped] == ["E-ROE-TOOLS", "L-6", "E-ROE-SEED-MANIFEST", "E-MODEL-UNKNOWN"]


@pytest.mark.parametrize("missing,expected", [
    ("tools", ["--tools", "--tools"]),              # the tool rule and L-6, which needs both files
    ("licenses", ["--licenses"]),                   # only L-6
    ("seed_manifest", ["--seed-manifest"]),
    ("models", ["--models"]),
])
def test_one_missing_document_skips_only_its_checks(tmp_path, missing, expected):
    result = verify(resigned(tmp_path, SAME), *(name for name in ALL if name != missing))
    assert result.exit_code == 0 and flags(result) == expected


def test_the_seed_manifest_note_names_the_signed_hash(tmp_path):
    note, = verify(resigned(tmp_path, SAME), "tools", "licenses", "models").skipped
    assert note.startswith("E-ROE-SEED-MANIFEST, E-ROE-DB, E-SEED-MANIFEST, E-SEED-SENSITIVE (") and "seed_manifest_sha256" in note


def test_the_models_note_names_both_codes(tmp_path):
    note, = verify(resigned(tmp_path, SAME), "tools", "licenses", "seed_manifest").skipped
    assert note.startswith("E-MODEL-UNKNOWN, E-ROE-RELAY (")


def test_a_check_with_nothing_to_look_at_is_not_listed(tmp_path):
    """No relay models: --models would check nothing. No allowed tools (which the schema refuses, so only the
    function is asked): L-6 would check nothing, and the tool rule still checks denied_modes."""
    assert flags(verify(resigned(tmp_path, set_in("relay", "models", value=[])), "tools", "licenses", "seed_manifest")) == []
    roe = {"activities": {"allowed_tools": []}, "relay": {"models": []}, "db_access": None}
    listed = policy.skipped_roe_checks(roe, tools=None, licenses=None, manifest=None, models=None)
    assert [note.split(" ", 1)[0] for note in listed] == ["E-ROE-TOOLS"]
    assert policy.skipped_roe_checks(roe, tools={}, licenses=None, manifest=None, models=None) == ()
    roe["activities"]["allowed_tools"] = ["nuclei"]
    assert [note.rsplit("(no ", 1)[1] for note in policy.skipped_roe_checks(roe, tools={}, licenses=None, manifest=None, models=None)] == ["--licenses)"]


def test_the_seed_manifest_is_not_listed_without_db_access():
    roe = {"activities": {"allowed_tools": ["nuclei"]}, "relay": {"models": ["m"]}, "db_access": None}
    listed = policy.skipped_roe_checks(roe, tools={}, licenses={}, manifest=None, models={})
    assert listed == ()
    roe["db_access"] = {"target_id": "tgt-db"}
    assert len(policy.skipped_roe_checks(roe, tools={}, licenses={}, manifest=None, models={})) == 1


def test_a_refused_roe_still_lists_what_was_skipped(tmp_path):
    roe = resigned(tmp_path, set_in("relay", "max_turns", value=10 ** 6))
    result = verify(roe, "tools", "licenses")
    assert result.exit_code == 5 and not result.ok and result.problems
    assert flags(result) == ["--seed-manifest", "--models"]


def test_the_notes_do_not_change_the_verdict(tmp_path):
    """Same ok, problems and exit code whether or not something was skipped."""
    for change in (SAME, set_in("relay", "max_turns", value=10 ** 6)):
        roe = resigned(tmp_path, change)
        full, bare = verify(roe, *ALL), verify(roe)
        assert (full.ok, full.exit_code) == (bare.ok, bare.exit_code)
        assert set(bare.problems) <= set(full.problems)
        assert full.skipped == () and len(bare.skipped) == 4


def test_nothing_is_listed_when_verification_stops_early(tmp_path):
    """Exit codes 6, 3 and 4: no policy check ran, so "skipped" would be misleading."""
    roe = resigned(tmp_path, SAME)
    missing = verify(roe, tools=tmp_path / "nowhere.yaml")
    assert missing.exit_code == 6 and missing.skipped == ()
    broken = tmp_path / "tools.yaml"
    broken.write_text("tools: [unclosed\n", encoding="utf-8")
    invalid = verify(roe, tools=broken)
    assert invalid.exit_code == 3 and invalid.skipped == ()
    unsigned = verify(EXAMPLES / "roe.yaml", "tools")
    tampered = tmp_path / "roe2.yaml"
    tampered.write_text(roe.read_text(encoding="utf-8").replace("max_turns: 6", "max_turns: 5"), encoding="utf-8")
    bad_signature = verify(tampered)
    assert bad_signature.exit_code == 4 and bad_signature.skipped == ()
    assert unsigned.exit_code in (0, 4)


def run_cli(roe: pathlib.Path, *extra: str, command: tuple[str, ...] = ("roe", "verify")) -> int:
    try:
        return cli.main([*command, str(roe), "--engagement", str(EXAMPLES / "engagement.yaml"), "--key-registry",
                         str(EXAMPLES / "key-registry.yaml"), "--toolkit", str(EXAMPLES / "toolkit.yaml"), "--at", AT,
                         "--allow-test-keys", *extra])
    except SystemExit as stop:
        pytest.fail(f"the command line was refused: {stop!r}")
    except Exception as error:
        pytest.fail(f"roe verify raised {error!r}")


EVERY = [flag for name, option in (("tools", "--tools"), ("licenses", "--licenses"), ("seed_manifest", "--seed-manifest"), ("models", "--models"))
         for flag in (option, str(FILES[name]))]


def test_the_command_line_prints_the_notes_on_stderr(tmp_path, capsys):
    roe = resigned(tmp_path, SAME)
    assert run_cli(roe) == 0
    out, err = capsys.readouterr()
    assert out == f"OK: {roe} verified\n"
    assert [line.rsplit("(no ", 1)[1] for line in err.splitlines()] == ["--tools)", "--tools or --licenses)", "--seed-manifest)", "--models)"]
    assert all(line.startswith("NOTE: ") for line in err.splitlines())


def test_the_command_line_prints_no_note_when_nothing_was_skipped(tmp_path, capsys):
    assert run_cli(resigned(tmp_path, SAME), *EVERY) == 0
    out, err = capsys.readouterr()
    assert out.startswith("OK: ") and err == ""


def test_the_command_line_prints_the_notes_after_the_failures(tmp_path, capsys):
    assert run_cli(resigned(tmp_path, set_in("relay", "max_turns", value=10 ** 6)), "--tools", str(FILES["tools"]), "--licenses", str(FILES["licenses"])) == 5
    out, err = capsys.readouterr()
    kinds = [line.split(":", 1)[0] for line in err.splitlines()]
    assert out == "" and kinds == ["FAIL"] * kinds.count("FAIL") + ["NOTE", "NOTE"] and kinds.count("FAIL") >= 1


def test_json_carries_the_skipped_array(tmp_path, capsys):
    roe = resigned(tmp_path, SAME)
    assert run_cli(roe, "--json") == 0
    out, err = capsys.readouterr()
    result = json.loads(out)
    assert err == "" and result["ok"] is True and result["exit_code"] == 0 and result["problems"] == []
    assert len(result["skipped"]) == 4 and result["skipped"][2].endswith("(no --seed-manifest)")
    assert run_cli(roe, "--json", *EVERY) == 0
    assert json.loads(capsys.readouterr().out) == {"ok": True, "problems": [], "exit_code": 0, "skipped": []}


def test_other_policy_results_have_an_empty_skipped():
    assert policy.PolicyResult(True, (), 0).skipped == ()
    assert policy.PolicyResult(False, ("x",), 5).to_dict() == {"ok": False, "problems": ("x",), "exit_code": 5, "skipped": ()}
