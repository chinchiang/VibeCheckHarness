# SPDX-License-Identifier: Apache-2.0
"""The input-shape quarantine (D5) follows the schema to any depth (wrong-type scan, 2026-11-28). Before, only the JSON type
of the top-level fields was checked: a wrong type deeper in a document reached the semantic checks, which raised, so the
E-SCHEMA error that named the field came with one or more E-INTERNAL errors and whole groups were skipped (2,098 of the
13,143 scanned cases). Now such a document is reported once as E-INPUT-SHAPE and hidden from the semantic checks."""
import pytest

from conftest import ROOT, doc
from vchlib import checks
from vchlib.bundle import Doc, load_variant
from vchlib.checks import _shape_problems, input_shape_problems, run_all

KEYS, RUN, ROE, ENG = "key-registry.yaml", "examples/run.example.json", "roe.yaml", "engagement.yaml"
AUDIT = "audit-event.run-2026-09-23-001.example.jsonl"


def entry(d):
    return d.data["entries"][0]


def first_job(d):
    return next(iter(d.data["jobs"]))


DEEP = [
    # a field of an object inside an array (type keyword)
    (KEYS, "$.entries[0].roles: int", lambda d: entry(d).update(roles=7)),
    # an array element whose schema is an enum without a type keyword, behind a $ref into common.schema.json
    (KEYS, "$.entries[0].roles[0]: list", lambda d: entry(d)["roles"].__setitem__(0, ["zz"])),
    # a $ref into another schema file
    (KEYS, "$.entries[0].person_id: dict", lambda d: entry(d).update(person_id={"zz": 1})),
    # the value of an additionalProperties map, behind a $ref into the same file ("#/$defs/job")
    (RUN, "$.jobs.", lambda d: d.data["jobs"].__setitem__(first_job(d), "zz")),
    # two levels below such a reference
    (RUN, "$.budgets.run_total.spent_input_tokens: str", lambda d: d.data["budgets"]["run_total"].update(spent_input_tokens="zz")),
    # null where the schema allows no null
    (ENG, "$.budgets.W.max_cost_usd: NoneType", lambda d: d.data["budgets"]["W"].update(max_cost_usd=None)),
    # one event of an audit log
    (AUDIT, "$[3].seq: str", lambda d: d.data[3].update(seq="zz")),
    (AUDIT, "$[3].idempotency_key: NoneType", lambda d: d.data[3].update(idempotency_key=None)),
]


@pytest.mark.parametrize("suffix,where,mutate", DEEP)
def test_wrong_type_at_any_depth_is_quarantined(b, suffix, where, mutate):
    mutate(doc(b, suffix))
    R = run_all(b)
    shape = [i for i in R.errors if i.code == "E-INPUT-SHAPE"]
    assert len(shape) == 1 and shape[0].where.endswith(suffix), [(i.where, i.msg[:80]) for i in shape]
    assert where in shape[0].msg and "does not have the schema's type" in shape[0].msg
    assert "(the document is skipped by the semantic checks)" in shape[0].msg
    assert any(i.code == "E-SCHEMA" and i.where.endswith(suffix) for i in R.errors)
    assert not [i for i in R.errors if i.code == "E-INTERNAL"], [(i.where, i.msg[:100]) for i in R.errors if i.code == "E-INTERNAL"]
    assert len(R.groups) == len(checks.GROUPS)


NOT_A_TYPE_ERROR = [
    # the schema group reports these; the document still goes to the semantic checks
    (RUN, lambda d: d.data.update(g3_round=3.0)),                               # a float in an integer field (strict integer)
    (KEYS, lambda d: entry(d).update(fingerprint="not a fingerprint")),        # pattern
    (KEYS, lambda d: entry(d)["roles"].__setitem__(0, "no_such_role")),        # enum, right JSON type
    (KEYS, lambda d: entry(d).pop("alg")),                                     # required
    (KEYS, lambda d: entry(d).update(extra_field=1)),                          # additionalProperties: false
    (RUN, lambda d: d.data["budgets"].update(gb_return_node="zz")),            # anyOf: string or null
]


@pytest.mark.parametrize("suffix,mutate", NOT_A_TYPE_ERROR)
def test_other_schema_errors_do_not_quarantine(b, suffix, mutate):
    d = doc(b, suffix)
    mutate(d)
    assert input_shape_problems(d, b.schemas[d.kind], b.schemas) == []
    assert "E-INPUT-SHAPE" not in run_all(b).codes()


def test_valid_bundles_have_no_shape_problem(b):
    bundles = [b] + [load_variant(ROOT, name) for name in ("edge", "lite", "regression", "suspend")]
    for bundle in bundles:
        for d in bundle.docs:
            if d.data is not None and d.kind in bundle.schemas:
                assert input_shape_problems(d, bundle.schemas[d.kind], bundle.schemas) == [], d.path
        assert not run_all(bundle).errors


def test_at_most_five_places_are_listed(b):
    d = doc(b, KEYS)
    for e in d.data["entries"]:
        e["roles"] = 7
    assert len(d.data["entries"]) > 5
    probs = input_shape_problems(d, b.schemas[d.kind], b.schemas)
    assert len(probs) == 5 and probs[0].startswith("$.entries[0].roles: int")


def test_top_level_shapes_are_still_reported(b):
    d = doc(b, KEYS)
    assert input_shape_problems(Doc(d.path, d.kind, [d.data], d.text, None), b.schemas[d.kind], b.schemas) == ["top level is list, expected a mapping"]
    a = doc(b, AUDIT)
    assert input_shape_problems(Doc(a.path, a.kind, [1], a.text, None), b.schemas[a.kind], b.schemas) == ["the audit log must be one JSON object per line"]
    d.data["entries"] = 7
    assert input_shape_problems(d, b.schemas[d.kind], b.schemas) == ["$.entries: int does not have the schema's type"]


# ---------------------------------------------------------------- the walk, on small schemas
def problems(value, schema, schemas=None):
    out: list = []
    _shape_problems(value, schema, schema, schemas or {}, [], out)
    return [p for p, _ in out]


STR, INT = {"type": "string"}, {"type": "integer"}


@pytest.mark.parametrize("schema,value,want", [
    ({"type": "object", "properties": {"a": STR}}, {"a": 1}, [["a"]]),
    ({"type": "object", "properties": {"a": {"type": "object", "properties": {"b": STR}}}}, {"a": {"b": []}}, [["a", "b"]]),
    ({"type": "object", "additionalProperties": STR}, {"x": 1, "y": "ok"}, [["x"]]),
    ({"type": "object", "properties": {"a": INT}, "additionalProperties": STR}, {"a": 1}, []),          # a declared property wins
    ({"type": "object", "patternProperties": {"^n_": INT}}, {"n_a": "x", "other": "x"}, [["n_a"]]),
    ({"type": "object", "properties": {"n_a": STR}, "patternProperties": {"^n_": INT}}, {"n_a": 1}, [["n_a"]]),   # both apply
    ({"type": "array", "items": STR}, ["ok", 2, None], [[1], [2]]),
    ({"type": "array", "prefixItems": [STR, INT], "items": STR}, [1, "x", 3], [[0], [1], [2]]),
    ({"type": "array", "prefixItems": [STR]}, ["x", 3], []),                                              # no items: undecided
    ({"allOf": [{"type": "object", "properties": {"a": STR}}, {"properties": {"b": INT}}]}, {"a": 1, "b": "x"}, [["a"], ["b"]]),
    ({"anyOf": [{"type": "object", "properties": {"a": STR}}, {"type": "null"}]}, {"a": 1}, [["a"]]),
    ({"oneOf": [{"type": "object", "properties": {"a": STR}}, {"type": "null"}]}, {"a": 1}, [["a"]]),
    ({"anyOf": [STR, {"type": "null"}]}, 7, [[]]),
    # two alternatives have the value's type: which one applies is the schema group's question
    ({"anyOf": [{"type": "object", "properties": {"a": STR}}, {"type": "object", "properties": {"a": INT}}]}, {"a": []}, []),
    ({"enum": ["x", "y"]}, ["x"], [[]]),
    ({"enum": ["x", "y"]}, "z", []),
    ({"enum": ["x", None]}, None, []),
    ({"enum": [1, 2]}, 3.5, []),                                                                          # integer and number are one kind
    ({"enum": [True]}, 1, [[]]),                                                                          # a boolean is not a number
    ({"const": "ed25519"}, 7, [[]]),
    ({"const": "ed25519"}, "rsa", []),
    ({"type": "integer"}, 3.0, []),
    ({"type": "integer"}, True, [[]]),
    ({"type": ["string", "null"]}, None, []),
    ({"type": ["string", "null"]}, 7, [[]]),
    ({"properties": {"a": STR}}, {"a": 1}, [["a"]]),                                                      # no type keyword on the object
    ({"description": "anything"}, {"a": [1, {"b": None}]}, []),
    ({"type": "object", "properties": {"a": {"pattern": "^x"}}}, {"a": 7}, []),                           # undecidable: no type
    ({"$ref": "#/$defs/s", "$defs": {"s": {"type": "object", "properties": {"a": {"$ref": "#/$defs/t"}}}, "t": STR}}, {"a": 1}, [["a"]]),
    ({"$ref": "#/$defs/missing"}, {"a": 1}, []),
    ({"$ref": "nowhere.schema.json#/$defs/s"}, {"a": 1}, []),
])
def test_walk(schema, value, want):
    assert problems(value, schema) == want


def test_a_reference_into_another_file_resolves_its_own_local_references():
    other = {"$defs": {"outer": {"type": "object", "properties": {"a": {"$ref": "#/$defs/inner"}}}, "inner": STR}}
    root = {"type": "object", "properties": {"x": {"$ref": "other.schema.json#/$defs/outer"}}, "$defs": {"inner": INT}}
    assert problems({"x": {"a": 1}}, root, {"other": other}) == [["x", "a"]]
    assert problems({"x": {"a": "ok"}}, root, {"other": other}) == []


def test_a_reference_cycle_ends():
    loop = {"$ref": "#/$defs/a", "$defs": {"a": {"$ref": "#/$defs/b"}, "b": {"$ref": "#/$defs/a"}}}
    assert problems({"a": 1}, loop) == []
    nested = {"$ref": "#/$defs/n", "$defs": {"n": {"type": "object", "properties": {"n": {"$ref": "#/$defs/n"}}}}}
    deep: dict = {}
    cur = deep
    for _ in range(60):
        cur["n"] = {}
        cur = cur["n"]
    cur["n"] = 7
    assert problems(deep, nested) == []                     # below the depth limit of the walk: left to the schema group
    assert problems({"n": {"n": 7}}, nested) == [["n", "n"]]
