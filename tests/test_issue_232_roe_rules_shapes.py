# SPDX-License-Identifier: Apache-2.0
"""Issue #232 (security review): `roe_rules.roe_problems` reports a section it cannot check instead of raising.

A value of a shape the ROE schema does not allow (a mapping where an id belongs, a number where a list belongs) made
`roe_problems` raise TypeError. `vibecheck roe verify` validates the schema first, so it never got that far, but any
other caller would have crashed. Each section is now guarded as the reference validator's doc_guard does: one
E-INTERNAL problem for that section, the others still run.

The same review claimed that toolkit.yaml may leave a stop-condition default out. That was a misreading of the schema;
the last tests pin what the schema really requires.
"""

import copy
import json
import pathlib

import pytest
from test_issue_232_roe_rules import ADMITTED, BASE, REFUSED, VARIANTS, also, altered, http, load, set_in

import vibecheck.policy as policy
from vibecheck import roe_rules

EXAMPLES = pathlib.Path(__file__).resolve().parents[1] / "docs" / "examples"

# (name, change to the ROE, the section that cannot be checked)
SHAPES = [
    ("allowed tool is a mapping", lambda d: d["activities"]["allowed_tools"].append({}), "activities"),
    ("allowed_tools is a number", set_in("activities", "allowed_tools", value=1), "activities"),
    ("denied_modes is a number", set_in("activities", "denied_modes", value=2), "activities"),
    ("target id is a mapping", lambda d: http(d, 2).__setitem__("id", {"method": "header"}), "targets"),
    ("login target id is a mapping", lambda d: d["test_roles"][0]["login"].__setitem__("target_id", {"signer": "dave"}), "targets"),
    ("base_url is a mapping", lambda d: http(d).__setitem__("base_url", {"contacts": []}), "platform"),
    ("db_access target id is a list", set_in("db_access", "target_id", value=[]), "db_access"),
    ("terms confirmer is a mapping", lambda d: d["upstream_llm_providers"][0].__setitem__("terms_confirmed_by", {"role": "x"}), "data handling"),
    ("incident covers is a number", set_in("incident_response", "covers", value=-1), "incident response"),
    ("incident contacts is a number", set_in("incident_response", "contacts", value=float("inf")), "incident response"),
]
IDS = [s[0] for s in SHAPES]


def problems(roe: dict) -> list[str]:
    try:
        return roe_rules.roe_problems(roe, BASE["engagement"], BASE["toolkit"], BASE["key-registry"], BASE["tools"])
    except Exception as error:  # the point of the change: this function does not raise
        pytest.fail(f"roe_problems raised {error!r}")


def marker(section: str) -> str:
    return f"roe.yaml ({section}): could not be checked ("


@pytest.mark.parametrize("name,change,section", SHAPES, ids=IDS)
def test_a_section_that_cannot_be_checked_is_reported(name, change, section):
    found = problems(altered(change))
    internal = [p for p in found if p.endswith("(E-INTERNAL)")]
    assert any(p.startswith(marker(section)) for p in internal), found
    assert all(p.startswith("roe.yaml (") and "Error) (E-INTERNAL)" in p for p in internal), internal


@pytest.mark.parametrize("name,change,section", SHAPES, ids=IDS)
def test_the_other_sections_still_run(name, change, section):
    found = problems(altered(also(change, set_in("relay", "max_turns", value=11), set_in("legal_review", "expires_at", value="2026-10-31T23:59:58+08:00"))))
    assert any(p.endswith("(E-ROE-RELAY)") for p in found), found
    assert any(p.endswith("(E-L4)") for p in found), found


@pytest.mark.parametrize("name,change,section", SHAPES, ids=IDS)
def test_these_shapes_never_reach_the_rules_through_roe_verify(name, change, section):
    """`verify_roe` validates the schema before it applies the rules (exit code 4)."""
    with pytest.raises(policy.RecordInvalid):
        policy.validate_record("roe", altered(change))


def test_a_valid_roe_has_no_internal_problem():
    cases = [("unchanged", lambda d: None, None), *REFUSED, *ADMITTED]
    assert len(cases) > 60
    for name, change, _ in cases:
        assert [p for p in problems(altered(change)) if "E-INTERNAL" in p] == [], name


def test_the_guard_changes_nothing_for_the_example_and_the_variants():
    assert problems(copy.deepcopy(BASE["roe"])) == []
    for variant in ("edge", "lite", "suspend"):
        overlay = VARIANTS / variant / "docs" / "examples"

        def pick(name, overlay=overlay):
            return load(overlay / name if (overlay / name).is_file() else EXAMPLES / name)

        assert roe_rules.roe_problems(pick("roe.yaml"), pick("engagement.yaml"), pick("toolkit.yaml"), pick("key-registry.yaml"),
                                      pick("tools.yaml")) == []


def test_a_registry_that_cannot_be_read_fails_the_sections_that_need_it():
    try:
        found = roe_rules.roe_problems(copy.deepcopy(BASE["roe"]), BASE["engagement"], BASE["toolkit"],
                                       {"entries": [{"person_id": "dave", "roles": 5}]}, BASE["tools"])
    except Exception as error:
        pytest.fail(f"roe_problems raised {error!r}")
    assert sorted(p.split(")")[0] + ")" for p in found) == ["roe.yaml (data handling)", "roe.yaml (incident response)", "roe.yaml (platform)"]
    assert all(p.endswith("(TypeError) (E-INTERNAL)") for p in found), found


# ---- what the toolkit schema requires (the review's second "finding" was wrong) -------------------------------------

STOP_DEFAULTS = sorted(BASE["toolkit"]["stop_condition_defaults"])


def test_the_example_toolkit_sets_every_numeric_stop_condition_a_roe_may_override():
    assert len(STOP_DEFAULTS) == 11
    overridable = set(BASE["roe"]["stop_conditions"]) - {"contacts", "health_url"}
    assert overridable <= set(STOP_DEFAULTS)
    policy.validate_record("toolkit-config", copy.deepcopy(BASE["toolkit"]))


def test_the_published_schema_requires_every_stop_condition_default():
    """docs/schemas is what the reference validator reads; the runtime validates with the models generated from it."""
    schema = json.loads((EXAMPLES.parent / "schemas" / "toolkit-config.schema.json").read_text(encoding="utf-8"))
    assert schema["properties"]["stop_condition_defaults"] == {"$ref": "#/$defs/stop_conditions"}
    stop = schema["$defs"]["stop_conditions"]
    assert sorted(stop["required"]) == STOP_DEFAULTS == sorted(stop["properties"])
    assert stop["additionalProperties"] is False
    assert sorted(stop["properties"]["rate_limited_429"]["required"]) == ["count", "sustain_minutes", "window_seconds"]


@pytest.mark.parametrize("key", STOP_DEFAULTS)
def test_a_toolkit_without_a_stop_condition_default_is_refused_by_the_schema(key):
    toolkit = copy.deepcopy(BASE["toolkit"])
    del toolkit["stop_condition_defaults"][key]
    with pytest.raises(policy.RecordInvalid):
        policy.validate_record("toolkit-config", toolkit)


@pytest.mark.parametrize("field", ["count", "window_seconds", "sustain_minutes"])
def test_a_toolkit_without_a_429_field_is_refused_by_the_schema(field):
    toolkit = copy.deepcopy(BASE["toolkit"])
    del toolkit["stop_condition_defaults"]["rate_limited_429"][field]
    with pytest.raises(policy.RecordInvalid):
        policy.validate_record("toolkit-config", toolkit)


def test_a_toolkit_with_an_unknown_stop_condition_is_refused_by_the_schema():
    toolkit = copy.deepcopy(BASE["toolkit"])
    toolkit["stop_condition_defaults"]["max_typo_ratio"] = 0.5
    with pytest.raises(policy.RecordInvalid):
        policy.validate_record("toolkit-config", toolkit)
