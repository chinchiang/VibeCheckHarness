# SPDX-License-Identifier: Apache-2.0
"""Issue #232, stage B: `vibecheck roe verify` applies the reference validator's ROE rules that need the seed manifest
(`--seed-manifest`) or models.yaml (`--models`).

Before this, a ROE whose signed `db_access.seed_manifest_sha256` did not match the manifest, whose manifest belonged to
another engagement or database, or whose relay named a model nobody registered, verified with exit code 0. The rules
are ported in `vibecheck.roe_rules` (`seed_manifest_problems`, `relay_model_problems`) and compared here with
tools/vchlib/checks_roe.py on altered copies of the examples, as docs/08 section 2.4 asks. Both files are optional, as
--tools is: not given means the rules are skipped; given and missing is exit code 6.
"""

import copy
import pathlib

import pytest
import yaml
from conftest import doc, unquarantined
from test_issue_232_roe_rules import AT, BASE, EXAMPLES, also, load, resigned, set_in
from vchlib import checks_roe

import vibecheck.policy as policy
from vibecheck import __main__ as cli
from vibecheck import roe_rules
from vibecheck.keys.canonical import content_hash

MANIFEST, MODELS = load(EXAMPLES / "seed-manifest.yaml"), load(EXAMPLES / "models.yaml")
STAGE_B = {"E-ROE-DB", "E-ROE-SEED-MANIFEST", "E-SEED-MANIFEST", "E-SEED-SENSITIVE", "E-MODEL-UNKNOWN", "E-ROE-RELAY"}
SAME = lambda d: None  # noqa: E731


def seed(m, name="u2_order"):
    return m["seeds"][name]


def sensitive(m, kind):
    return next(f for f in seed(m)["sensitive_fields"] if f["kind"] == kind)


def created(m, i=0):
    return m["create_only_endpoints"][i]


# (name, change to the ROE, change to the manifest, change to models.yaml, the code the reference raises)
# The ROE's seed_manifest_sha256 follows the altered manifest unless the case is about the hash itself (`stale`).
REFUSED = [
    ("manifest_ref differs", SAME, set_in("manifest_ref", value="other/seed-manifest.yaml"), SAME, "E-ROE-DB"),
    ("seed_manifest_ref differs", set_in("db_access", "seed_manifest_ref", value="other/seed-manifest.yaml"), SAME, SAME, "E-ROE-DB"),
    ("manifest of another database", SAME, set_in("db_target_id", value="tgt-other-db"), SAME, "E-ROE-DB"),
    ("manifest of another engagement", SAME, set_in("engagement_id", value="eng-someone-else"), SAME, "E-ROE-DB"),
    ("oracle query on an undeclared table", set_in("db_access", "oracle_tables", value=["invoices", "agent_tool_calls"]), SAME, SAME, "E-ROE-DB"),
    ("stale: manifest changed after signing", SAME, set_in("namespace", value="vc-other-{run_id}-"), SAME, "E-ROE-SEED-MANIFEST"),
    ("stale: hash of another manifest", set_in("db_access", "seed_manifest_sha256", value="sha256:" + "0" * 64), SAME, SAME, "E-ROE-SEED-MANIFEST"),
    ("state_changing_reads on the database target",
     SAME, set_in("state_changing_reads", value=[{"target_id": "tgt-staging-db", "method": "GET", "path_template": "/api/x"}]), SAME, "E-SEED-MANIFEST"),
    ("read_only_endpoints on an unknown target", SAME, lambda m: m["read_only_endpoints"][0].__setitem__("target_id", "tgt-nowhere"), SAME, "E-SEED-MANIFEST"),
    ("create_only_endpoints on the database target", SAME, lambda m: created(m).__setitem__("target_id", "tgt-staging-db"), SAME, "E-SEED-MANIFEST"),
    ("created resource path without created_id",
     SAME, lambda m: created(m)["created_resource"].__setitem__("path_templates", ["/api/chat/sessions/all"]), SAME, "E-SEED-MANIFEST"),
    ("phone with too few digits", SAME, lambda m: sensitive(m, "phone").__setitem__("value", "09-123"), SAME, "E-SEED-SENSITIVE"),
    ("account with too few digits", SAME, lambda m: sensitive(m, "account").__setitem__("value", "82-55A"), SAME, "E-SEED-SENSITIVE"),
    ("one sensitive value on two seeds",
     SAME, lambda m: seed(m, "u1_order").__setitem__("sensitive_fields", [{"field": "phone", "kind": "phone", "value": "0912 345 678"}]), SAME,
     "E-SEED-SENSITIVE"),
    ("relay model nobody registered", set_in("relay", "models", value=["nemotron_self", "ghost_model"]), SAME, SAME, "E-MODEL-UNKNOWN"),
    ("relay model removed from models.yaml", SAME, SAME, lambda m: m.pop("nemotron_self"), "E-MODEL-UNKNOWN"),
    ("relay model not allowed for data class C", set_in("relay", "models", value=["nemotron_cloud"]), SAME, SAME, "E-ROE-RELAY"),
]
ADMITTED = [
    ("state_changing_reads on an http target",
     SAME, set_in("state_changing_reads", value=[{"target_id": "tgt-staging-app", "method": "GET", "path_template": "/api/x"}]), SAME),
    ("phone with exactly six digits", SAME, lambda m: sensitive(m, "phone").__setitem__("value", "09-12-34"), SAME),
    ("a short name is not a digit kind", SAME, lambda m: sensitive(m, "name").__setitem__("value", "林"), SAME),
    ("one sensitive value twice on one seed",
     SAME, lambda m: seed(m)["sensitive_fields"].append({"field": "phone2", "kind": "phone", "value": "0912345678"}), SAME),
    ("another allowed relay model", set_in("relay", "models", value=["claude_sonnet", "nemotron_self"]), SAME, SAME),
    ("no relay models", set_in("relay", "models", value=[]), SAME, SAME),
    ("an unused model is removed", SAME, SAME, lambda m: m.pop("nemotron_cloud")),
]


def documents(name, roe_change, manifest_change, models_change):
    roe, manifest, models = copy.deepcopy(BASE["roe"]), copy.deepcopy(MANIFEST), copy.deepcopy(MODELS)
    manifest_change(manifest)
    models_change(models)
    if not name.startswith("stale"):
        roe["db_access"]["seed_manifest_sha256"] = content_hash(manifest)
    roe_change(roe)
    return roe, manifest, models


def runtime_codes(roe, manifest, models) -> set[str]:
    try:
        problems = roe_rules.roe_problems(roe, BASE["engagement"], BASE["toolkit"], BASE["key-registry"], BASE["tools"],
                                          manifest=manifest, models=models)
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"roe_problems raised {error!r}")
    assert all(p.endswith(")") and "(E-" in p for p in problems), problems
    return {p.rsplit("(", 1)[1].rstrip(")") for p in problems}


def reference_codes(bundle, roe, manifest, models) -> set[str]:
    for suffix, data in (("roe.yaml", roe), ("seed-manifest.yaml", manifest), ("models.yaml", models)):
        doc(bundle, suffix).data.clear()
        doc(bundle, suffix).data.update(copy.deepcopy(data))
    return {issue.code for issue in unquarantined(bundle, checks_roe.g_roe)} & STAGE_B


def test_the_cases_cover_every_stage_b_code():
    assert {case[-1] for case in REFUSED} == STAGE_B


def test_the_examples_have_no_problem(b):
    assert runtime_codes(BASE["roe"], MANIFEST, MODELS) == set()
    assert reference_codes(b, BASE["roe"], MANIFEST, MODELS) == set()


@pytest.mark.parametrize("name,roe_change,manifest_change,models_change,code", REFUSED, ids=[c[0] for c in REFUSED])
def test_the_runtime_refuses_what_the_reference_refuses(b, name, roe_change, manifest_change, models_change, code):
    roe, manifest, models = documents(name, roe_change, manifest_change, models_change)
    assert reference_codes(b, roe, manifest, models) == {code}      # the case is about one rule
    assert runtime_codes(roe, manifest, models) == {code}


@pytest.mark.parametrize("name,roe_change,manifest_change,models_change", ADMITTED, ids=[c[0] for c in ADMITTED])
def test_the_runtime_admits_what_the_reference_admits(b, name, roe_change, manifest_change, models_change):
    roe, manifest, models = documents(name, roe_change, manifest_change, models_change)
    assert reference_codes(b, roe, manifest, models) == set()
    assert runtime_codes(roe, manifest, models) == set()


def test_each_refusal_names_what_is_wrong():
    """One problem per broken rule, with the offending value in the text."""
    def problems(i):
        roe, manifest, models = documents(*REFUSED[i][:4])
        return roe_rules.roe_problems(roe, BASE["engagement"], BASE["toolkit"], BASE["key-registry"], BASE["tools"], manifest=manifest, models=models)
    by_name = {case[0]: problems(i) for i, case in enumerate(REFUSED)}
    assert by_name["manifest of another database"] == ["seed manifest db_target_id != roe db_access.target_id (E-ROE-DB)"]
    assert by_name["manifest of another engagement"] == ["seed manifest engagement_id mismatch (E-ROE-DB)"]
    assert by_name["oracle query on an undeclared table"] == [
        "seed manifest oracle query Q-u2-order: table orders not in ROE oracle_tables (E-ROE-DB)"]
    assert len(by_name["one sensitive value on two seeds"]) == 1 and "['u1_order', 'u2_order']" in by_name["one sensitive value on two seeds"][0]
    assert by_name["relay model nobody registered"] == ["relay model 'ghost_model' unknown (E-MODEL-UNKNOWN)"]
    assert by_name["relay model not allowed for data class C"] == ["relay model nemotron_cloud not allowed for the data class (E-ROE-RELAY)"]
    stale = by_name["stale: manifest changed after signing"]
    assert len(stale) == 1 and BASE["roe"]["db_access"]["seed_manifest_sha256"] in stale[0]


def test_without_the_documents_the_rules_are_skipped():
    roe, manifest, models = documents(*REFUSED[5][:4])
    assert runtime_codes(roe, None, None) == set()
    assert runtime_codes(roe, manifest, None) == {"E-ROE-SEED-MANIFEST"}
    roe, manifest, models = documents(*REFUSED[14][:4])
    assert runtime_codes(roe, manifest, None) == set()
    assert runtime_codes(roe, None, models) == {"E-MODEL-UNKNOWN"}


def test_a_roe_without_db_access_still_gets_the_manifest_rules(b):
    roe, manifest, models = documents("x", SAME, lambda m: created(m).__setitem__("target_id", "tgt-staging-db"), SAME)
    roe["db_access"] = None
    assert reference_codes(b, roe, manifest, models) == {"E-SEED-MANIFEST"}
    assert runtime_codes(roe, manifest, models) == {"E-SEED-MANIFEST"}


SHAPES = [
    ("oracle query is a string", "seed manifest", SAME, set_in("oracle_queries", value={"Q": "select"}), SAME),
    ("create_only_endpoints holds a string", "seed manifest", SAME, set_in("create_only_endpoints", value=["POST /x"]), SAME),
    ("sensitive field is a string", "seed manifest", SAME, lambda m: seed(m).__setitem__("sensitive_fields", ["phone"]), SAME),
    ("relay models is a number", "relay models", set_in("relay", "models", value=7), SAME, SAME),
]


@pytest.mark.parametrize("name,section,roe_change,manifest_change,models_change", SHAPES, ids=[c[0] for c in SHAPES])
def test_a_shape_the_schema_refuses_is_one_internal_problem(name, section, roe_change, manifest_change, models_change):
    roe, manifest, models = documents(name, roe_change, manifest_change, models_change)
    try:
        problems = roe_rules.roe_problems(roe, BASE["engagement"], BASE["toolkit"], BASE["key-registry"], BASE["tools"], manifest=manifest, models=models)
    except Exception as error:
        pytest.fail(f"roe_problems raised {error!r}")
    internal = [p for p in problems if p.endswith("(E-INTERNAL)")]
    assert len(internal) == 1 and internal[0].startswith(f"roe.yaml ({section}): could not be checked ("), problems


# ---- end to end through `roe verify` ---------------------------------------------------------------------------------

def written(tmp_path: pathlib.Path, name: str, data: dict) -> pathlib.Path:
    path = tmp_path / name
    path.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
    return path


def verify(roe: pathlib.Path, *, manifest: pathlib.Path | None, models: pathlib.Path | None) -> policy.PolicyResult:
    try:
        return policy.verify_roe(roe, engagement_path=EXAMPLES / "engagement.yaml", registry_path=EXAMPLES / "key-registry.yaml",
                                 toolkit_path=EXAMPLES / "toolkit.yaml", tools_path=EXAMPLES / "tools.yaml",
                                 licenses_path=EXAMPLES / "licenses.yaml", seed_manifest_path=manifest, models_path=models, at=AT,
                                 allow_test_keys=True)
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"verify_roe raised {error!r}")


def signed_case(tmp_path, name, roe_change, manifest_change, models_change):
    roe, manifest, models = documents(name, roe_change, manifest_change, models_change)
    return (resigned(tmp_path, also(roe_change, set_in("db_access", "seed_manifest_sha256", value=roe["db_access"]["seed_manifest_sha256"]))),
            written(tmp_path, "seed-manifest.yaml", manifest), written(tmp_path, "models.yaml", models))


SEEDS, REGISTERED = EXAMPLES / "seed-manifest.yaml", EXAMPLES / "models.yaml"


def test_roe_verify_passes_the_unchanged_examples(tmp_path):
    result = verify(resigned(tmp_path, SAME), manifest=SEEDS, models=REGISTERED)
    assert result.ok and result.exit_code == 0, result.problems


@pytest.mark.parametrize("name,roe_change,manifest_change,models_change,code", REFUSED, ids=[c[0] for c in REFUSED])
def test_roe_verify_refuses_a_signed_roe_that_breaks_a_stage_b_rule(tmp_path, name, roe_change, manifest_change, models_change, code):
    roe, manifest, models = signed_case(tmp_path, name, roe_change, manifest_change, models_change)
    result = verify(roe, manifest=manifest, models=models)
    assert result.exit_code == 5 and not result.ok, result.problems
    assert [p for p in result.problems if p.endswith(f"({code})")], result.problems
    assert all(p.endswith(f"({code})") for p in result.problems), result.problems


def test_the_same_roes_verify_when_the_documents_are_not_given(tmp_path):
    """Skipped, as E-ROE-TOOLS is without --tools: the user's decision for stage B."""
    for index in (5, 14):
        roe, manifest, models = signed_case(tmp_path, *REFUSED[index][:4])
        assert verify(roe, manifest=None, models=None).exit_code == 0
        assert verify(roe, manifest=manifest, models=models).exit_code == 5


def test_a_missing_seed_manifest_path_is_not_found(tmp_path):
    missing = tmp_path / "seed-manifset.yaml"
    result = verify(resigned(tmp_path, SAME), manifest=missing, models=REGISTERED)
    assert result.exit_code == 6 and result.problems == (f"file not found: {missing}",)


def test_a_missing_models_path_is_not_found(tmp_path):
    missing = tmp_path / "model.yaml"
    result = verify(resigned(tmp_path, SAME), manifest=SEEDS, models=missing)
    assert result.exit_code == 6 and result.problems == (f"file not found: {missing}",)


def test_a_seed_manifest_the_schema_refuses_is_a_config_error(tmp_path):
    broken = copy.deepcopy(MANIFEST)
    broken["oracle_queries"] = {"Q": "select"}
    result = verify(resigned(tmp_path, SAME), manifest=written(tmp_path, "seed-manifest.yaml", broken), models=REGISTERED)
    assert result.exit_code == 3 and result.problems[0].startswith("config invalid:")


def test_a_models_file_the_schema_refuses_is_a_config_error(tmp_path):
    broken = copy.deepcopy(MODELS)
    broken["nemotron_self"] = "a model"
    result = verify(resigned(tmp_path, SAME), manifest=SEEDS, models=written(tmp_path, "models.yaml", broken))
    assert result.exit_code == 3 and result.problems[0].startswith("config invalid:")


def run_cli(roe: pathlib.Path, *extra: str) -> int:
    try:
        return cli.main(["roe", "verify", str(roe), "--engagement", str(EXAMPLES / "engagement.yaml"), "--key-registry",
                         str(EXAMPLES / "key-registry.yaml"), "--toolkit", str(EXAMPLES / "toolkit.yaml"), "--at", AT,
                         "--allow-test-keys", *extra])
    except SystemExit as stop:
        pytest.fail(f"the command line was refused: {stop!r}")
    except Exception as error:
        pytest.fail(f"roe verify raised {error!r}")


def test_the_command_line_takes_both_documents(tmp_path, capsys):
    assert run_cli(resigned(tmp_path, SAME), "--seed-manifest", str(SEEDS), "--models", str(REGISTERED)) == 0
    roe, manifest, models = signed_case(tmp_path, *REFUSED[5][:4])
    assert run_cli(roe, "--seed-manifest", str(manifest)) == 5
    assert "(E-ROE-SEED-MANIFEST)" in capsys.readouterr().err
    roe, manifest, models = signed_case(tmp_path, *REFUSED[14][:4])
    assert run_cli(roe, "--models", str(models)) == 5
    assert "(E-MODEL-UNKNOWN)" in capsys.readouterr().err
    assert run_cli(roe) == 0
    assert run_cli(roe, "--models", str(tmp_path / "nowhere.yaml")) == 6
    assert run_cli(roe, "--seed-manifest", str(tmp_path / "nowhere.yaml")) == 6
