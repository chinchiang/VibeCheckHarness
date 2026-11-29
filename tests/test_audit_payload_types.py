# SPDX-License-Identifier: Apache-2.0
"""The payload of an audit event has a JSON type per field, and the input-shape quarantine follows the `if` / `then`
rules of the schema (wrong-type scan, 2026-11-28; user decision 2026-11-29). Before, most payload fields had no type: an
array or an object in `job_id`, `gate`, `verdict_id`... reached the semantic checks, which used it as a key and raised
(E-INTERNAL, no E-SCHEMA), and a wrong type in a field no check reads was not an error at all. The fields that did have
a type sat under `allOf` / `if` / `then`, where the quarantine did not look."""
import json

import pytest

from conftest import ROOT
from vchlib import checks
from vchlib.bundle import load_variant
from vchlib.checks import _condition_holds, _shape_problems, input_shape_problems, run_all

SCHEMA = json.loads((ROOT / "docs/schemas/audit-event.schema.json").read_text(encoding="utf-8"))
PAYLOAD = SCHEMA["properties"]["payload"]["properties"]


def logs(b):
    return [d for d in b.docs if d.kind == "audit-event"]


def event(b, event_type):
    """(log, index, event) of the first event of this type in the bundle."""
    for d in logs(b):
        for i, e in enumerate(d.data):
            if e["event_type"] == event_type:
                return d, i, e
    raise AssertionError(f"no {event_type} event in the bundle")


def put(e, path, value):
    target = e["payload"]
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value


WRONG = [
    # no type before, and a check used the value as a key: E-INTERNAL without E-SCHEMA
    ("gate_opened", ["gate"], ["zz"], "payload.gate: list"),
    ("gate_decision", ["gate_record_id"], {"zz": 1}, "payload.gate_record_id: dict"),
    ("verdict_changed", ["verdict_id"], ["zz"], "payload.verdict_id: list"),
    ("sandbox_job_end", ["job_id"], ["zz"], "payload.job_id: list"),
    ("sandbox_job_end", ["result_id"], {"zz": 1}, "payload.result_id: dict"),
    ("tool_invocation_end", ["sarif_results"], 7, "payload.sarif_results: int"),
    # no type before, and no check read the value: no error at all
    ("config_loaded", ["file"], 7, "payload.file: int"),
    ("engagement_verified", ["signers"], 7, "payload.signers: int"),
    ("engagement_verified", ["signers", 0], 7, "payload.signers[0]: int"),
    ("redaction_map_created", ["entries"], "zz", "payload.entries: str"),
    ("tool_invocation_start", ["adapter"], None, "payload.adapter: NoneType"),
    ("tool_invocation_end", ["sarif_results", 0, "rule_id"], 7, "payload.sarif_results[0].rule_id: int"),
    ("tool_invocation_end", ["results"], None, "payload.results: NoneType"),
    ("snapshot_restored", ["verified"], "zz", "payload.verified: str"),
    # a type under allOf / if / then: E-SCHEMA before, but the quarantine did not follow the condition
    ("audit_anchor", ["z3_countersignature", "value"], 7, "payload.z3_countersignature.value: int"),
    ("audit_anchor", ["z3_countersignature", "key_fingerprint"], ["zz"], "payload.z3_countersignature.key_fingerprint: list"),
    ("audit_anchor", ["anchor_counter"], "zz", "payload.anchor_counter: str"),
    ("run_created", ["baseline_run_id"], 7, "payload.baseline_run_id: int"),
]


@pytest.mark.parametrize("event_type,path,value,where", WRONG)
def test_a_wrong_typed_payload_field_is_quarantined(b, event_type, path, value, where):
    d, i, e = event(b, event_type)
    put(e, path, value)
    R = run_all(b)
    shape = [x for x in R.errors if x.code == "E-INPUT-SHAPE"]
    assert len(shape) == 1 and shape[0].where == d.path, [(x.where, x.msg[:80]) for x in shape]
    assert f"$[{i}].{where} does not have the schema's type" in shape[0].msg
    assert any(x.code == "E-SCHEMA" and x.where == d.path for x in R.errors)
    assert not [x for x in R.errors if x.code == "E-INTERNAL"], [(x.where, x.msg[:100]) for x in R.errors if x.code == "E-INTERNAL"]
    assert len(R.groups) == len(checks.GROUPS)


NULLABLE = [("spot_check_result", "note"), ("sandbox_job_end", "testcase_sha256"), ("sandbox_job_end", "artifact_sha256"),
            ("sandbox_job_end", "result_sha256"), ("run_created", "baseline_run_id")]


@pytest.mark.parametrize("event_type,name", NULLABLE)
def test_a_field_that_may_have_no_value_takes_null(b, event_type, name):
    d, i, e = event(b, event_type)
    e["payload"][name] = None
    assert input_shape_problems(d, b.schemas[d.kind], b.schemas) == []
    R = run_all(b)
    assert "E-INPUT-SHAPE" not in R.codes()
    assert not [x for x in R.errors if x.code == "E-SCHEMA" and f"payload.{name}" in x.msg]


@pytest.mark.parametrize("value", [7, ["zz"], {"zz": 1}, True])
@pytest.mark.parametrize("event_type,name", NULLABLE[:4])
def test_a_nullable_field_still_has_a_type(b, event_type, name, value):
    d, i, e = event(b, event_type)
    e["payload"][name] = value
    assert len(input_shape_problems(d, b.schemas[d.kind], b.schemas)) == 1


def test_results_is_a_count_or_a_list(b):
    """`results` is the number of results of a tool invocation and the per-target list of an ownership check."""
    for event_type, expected in (("tool_invocation_end", int), ("ownership_check", list)):
        d, i, e = event(b, event_type)
        assert type(e["payload"]["results"]) is expected
        assert input_shape_problems(d, b.schemas[d.kind], b.schemas) == []
    d, i, e = event(b, "ownership_check")
    e["payload"]["results"][0]["ok"] = "zz"
    assert input_shape_problems(d, b.schemas[d.kind], b.schemas) == [f"$[{i}].payload.results[0].ok: str does not have the schema's type"]
    e["payload"]["results"] = "zz"
    assert input_shape_problems(d, b.schemas[d.kind], b.schemas) == [f"$[{i}].payload.results: str does not have the schema's type"]


def test_a_field_the_schema_does_not_name_is_still_allowed(b):
    """The payload stays open: only the JSON type of the named fields is fixed."""
    d, i, e = event(b, "config_loaded")
    e["payload"]["a_new_field"] = [{"zz": 1}]
    assert input_shape_problems(d, b.schemas[d.kind], b.schemas) == []
    R = run_all(b)
    assert "E-INPUT-SHAPE" not in R.codes() and not [x for x in R.errors if x.code == "E-SCHEMA" and x.where == d.path]


def test_the_example_logs_have_no_shape_problem(b):
    assert len(logs(b)) == 3
    for d in logs(b):
        assert input_shape_problems(d, b.schemas[d.kind], b.schemas) == []


@pytest.mark.parametrize("variant", ["edge", "lite", "regression", "suspend"])
def test_the_variant_logs_have_no_shape_problem(variant):
    b = load_variant(ROOT, variant)
    assert logs(b)
    for d in logs(b):
        assert input_shape_problems(d, b.schemas[d.kind], b.schemas) == []


def test_every_payload_field_of_the_examples_has_a_type():
    """A new payload field gets a type in the schema with the example that introduces it."""
    names = set()
    for path in sorted(ROOT.glob("docs/schemas/**/*.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            names |= set(json.loads(line)["payload"]) if line.strip() else set()
    conditional = set()
    for rule in SCHEMA["allOf"]:
        conditional |= set(rule["then"]["properties"]["payload"].get("properties") or {})
    assert len(names) > 50
    assert names - set(PAYLOAD) - conditional == set()
    for name, sub in PAYLOAD.items():
        assert "type" in sub or "anyOf" in sub, name


# ---------------------------------------------------------------- the walk: if / then
STR, INT = {"type": "string"}, {"type": "integer"}
KIND_A = {"properties": {"kind": {"const": "a"}}, "required": ["kind"]}
THEN = {"properties": {"x": STR}}

CONDITIONS = [
    (KIND_A, {"kind": "a"}, True),
    (KIND_A, {"kind": "b"}, False),
    (KIND_A, {}, False),                                                        # required
    ({"properties": {"kind": {"const": "a"}}}, {}, True),                      # not required: an absent name passes
    ({"properties": {"kind": {"enum": ["a", "b"]}}, "required": ["kind"]}, {"kind": "b"}, True),
    ({"properties": {"kind": {"enum": ["a", "b"]}}, "required": ["kind"]}, {"kind": "c"}, False),
    ({"properties": {"kind": {"const": "a"}, "n": {"const": 1}}}, {"kind": "a", "n": 2}, False),   # every property
    ({"properties": {"kind": {"const": "a"}, "n": {"const": 1}}}, {"kind": "a", "n": 1}, True),
    (KIND_A, ["a"], False),                                                     # not an object
    ({"properties": {"kind": {"const": "a"}}}, [], False),
    (None, {"kind": "a"}, False),                                               # no condition
    ({"required": ["kind"]}, {"kind": "a"}, False),                            # nothing to compare: not followed
    ({"properties": {"kind": {"type": "string"}}}, {"kind": "a"}, False),      # a keyword the walk does not evaluate
    ({"properties": {"kind": {"const": "a", "minLength": 1}}}, {"kind": "a"}, False),
    ({"properties": {"kind": {"const": "a"}}, "minProperties": 1}, {"kind": "a"}, False),
    ({"properties": {"kind": {}}}, {"kind": "a"}, False),
]


@pytest.mark.parametrize("cond,value,expected", CONDITIONS)
def test_the_conditions_the_walk_decides(cond, value, expected):
    try:
        got = _condition_holds(value, cond)
    except Exception as exc:  # noqa: BLE001 - a condition the walk cannot decide is "not followed", never an exception
        got = exc
    assert got is expected


IF_THEN = [
    ({"type": "object", "if": KIND_A, "then": THEN}, {"kind": "a", "x": 1}, [["x"]]),
    ({"type": "object", "if": KIND_A, "then": THEN}, {"kind": "b", "x": 1}, []),
    ({"type": "object", "if": KIND_A, "then": THEN, "else": {"properties": {"x": INT}}}, {"kind": "b", "x": "s"}, []),   # else: left alone
    ({"type": "object", "if": KIND_A}, {"kind": "a", "x": 1}, []),
    ({"type": "object", "allOf": [{"if": KIND_A, "then": THEN}, {"if": {"properties": {"kind": {"const": "b"}}}, "then": {"properties": {"y": INT}}}]},
     {"kind": "a", "x": 1, "y": "s"}, [["x"]]),
    ({"type": "object", "if": KIND_A, "then": {"properties": {"p": {"properties": {"q": STR}}}}}, {"kind": "a", "p": {"q": 1}}, [["p", "q"]]),
]


@pytest.mark.parametrize("schema,value,expected", IF_THEN)
def test_the_walk_follows_then_when_the_condition_holds(schema, value, expected):
    out: list = []
    _shape_problems(value, schema, schema, {}, [], out)
    assert [p for p, _ in out] == expected
