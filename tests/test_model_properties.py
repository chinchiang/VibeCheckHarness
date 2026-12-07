# SPDX-License-Identifier: Apache-2.0
"""#99: contract tests (b) and (c) of docs/08 section 3 item 5 for the generated Pydantic models.

(b) Hypothesis draws instances from every schema with a root type and each makes the trip of (a): Pydantic ->
model_dump(mode="json", exclude_unset=True) -> jsonschema -> JCS equal to the drawn instance. (c) Every such schema has
counterexamples that both Pydantic and jsonschema refuse.

hypothesis-jsonschema only claims JSON Schema drafts 04/05/07, and the schemas are 2020-12. The strategy therefore draws
from a copy of each schema in which the cross-file $refs are inlined into $defs, every array holds at most
MAX_ITEMS items and the one recursive definition (calibration's threshold.by_bucket) is unrolled once. Each limit only
narrows what is drawn, so every instance is still valid under the original schema, and the test checks that first.
The date-time and uri formats are drawn by DATE_TIMES and URLS instead of the library's own strategies, which rarely give
the forms a model may rewrite (+00:00, -00:00 and Z; an upper-case host without a trailing slash). #99 found the
generated models rewriting exactly those.
Larger arrays and deeper recursion are outside (b). The seed is fixed (derandomize) and the example count is constant,
so a CI run is reproducible.
"""

import copy
import datetime
import json
import pathlib

import pytest

hypothesis = pytest.importorskip("hypothesis")
hypothesis_jsonschema = pytest.importorskip("hypothesis_jsonschema")
pytest.importorskip("pydantic")

from hypothesis import HealthCheck, given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402
from jsonschema import Draft202012Validator  # noqa: E402
from pydantic import ValidationError  # noqa: E402
from referencing import Registry, Resource  # noqa: E402
from vchlib.canonical import jcs  # noqa: E402

from vibecheck.models import SCHEMA_MODELS  # noqa: E402

SCHEMAS = pathlib.Path(__file__).resolve().parents[1] / "docs" / "schemas"
DOCS = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in sorted(SCHEMAS.glob("*.schema.json"))}
REGISTRY = Registry().with_resources([(d.get("$id") or n, Resource.from_contents(d)) for n, d in DOCS.items()]
                                     + [(n, Resource.from_contents(d)) for n, d in DOCS.items()])
KINDS = sorted(SCHEMA_MODELS)
MAX_ITEMS = 2
EXAMPLES = 20
COUNTER_EXAMPLES = 10


# RFC 3339 date-times with every offset form a parser may normalise
DATE_TIMES = st.builds(
    lambda moment, fraction, offset: moment.strftime("%Y-%m-%dT%H:%M:%S") + fraction + offset,
    st.datetimes(min_value=datetime.datetime(2000, 1, 1), max_value=datetime.datetime(2099, 12, 31)),
    st.sampled_from(["", ".5", ".000001"]),
    st.sampled_from(["Z", "z", "+00:00", "-00:00", "+08:00", "-03:30"]))
URLS = st.builds(lambda scheme, host, path: f"{scheme}://{host}{path}", st.sampled_from(["https", "http"]),
                 st.sampled_from(["example.com", "Example.COM", "api.Example.test", "localhost:8443"]),
                 st.sampled_from(["", "/", "/a/B", "/x?q=1"]))
CUSTOM_FORMATS = {"vibecheck-date-time": DATE_TIMES, "vibecheck-uri": URLS}


def strategy(kind):
    return hypothesis_jsonschema.from_schema(drawable_schema(kind), custom_formats=CUSTOM_FORMATS)


def validator(kind):
    return Draft202012Validator(DOCS[f"{kind}.schema.json"], registry=REGISTRY)


def _def_name(document, fragment):
    stem = document.removesuffix(".schema.json").replace("-", "_")
    return f"{stem}__{fragment.rsplit('/', 1)[-1]}" if fragment else f"{stem}__root"


def drawable_schema(kind):
    """The schema of `kind`, self-contained and narrowed as described in the module docstring."""
    name = f"{kind}.schema.json"
    root = copy.deepcopy(DOCS[name])
    defs, todo = {}, []

    def rewrite(node, document):
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str):
                target, _, fragment = ref.partition("#")
                key = _def_name(target or document, fragment)
                if key not in defs:
                    defs[key] = None
                    todo.append((key, target or document, fragment))
                node["$ref"] = f"#/$defs/{key}"
            for value in node.values():
                rewrite(value, document)
        elif isinstance(node, list):
            for value in node:
                rewrite(value, document)

    own_defs = root.pop("$defs", {})
    rewrite(root, name)
    for key, value in own_defs.items():           # the root's own $defs are reached through rewritten refs
        defs.setdefault(_def_name(name, f"/$defs/{key}"), None)
        todo.append((_def_name(name, f"/$defs/{key}"), name, f"/$defs/{key}"))
    while todo:
        key, target, fragment = todo.pop()
        if defs.get(key) is not None:
            continue
        node = DOCS[target]
        for part in (p for p in fragment.split("/") if p):
            node = node[part]
        node = copy.deepcopy(node)
        node.pop("$id", None)
        node.pop("$schema", None)
        rewrite(node, target)
        defs[key] = node
    _unroll_recursion(defs)
    _own_formats(root)
    _own_formats(defs)
    _cap_arrays(root)
    _cap_arrays(defs)
    root.pop("$id", None)
    root["$defs"] = defs
    return root


def _unroll_recursion(defs):
    """calibration's threshold lists per-bucket thresholds of the same shape; the inner ones get no by_bucket."""
    threshold = defs.get("calibration__threshold")
    if threshold is not None:
        inner = copy.deepcopy(threshold)
        inner["properties"].pop("by_bucket")
        defs["calibration__threshold_inner"] = inner
        threshold["properties"]["by_bucket"]["additionalProperties"] = {"$ref": "#/$defs/calibration__threshold_inner"}


def _own_formats(node):
    if isinstance(node, dict):
        if node.get("format") in ("date-time", "uri"):
            node["format"] = f"vibecheck-{node['format']}"
        for value in node.values():
            _own_formats(value)
    elif isinstance(node, list):
        for value in node:
            _own_formats(value)


def _cap_arrays(node):
    if isinstance(node, dict):
        if node.get("type") == "array" or (isinstance(node.get("items"), dict) and "type" not in node):
            node["maxItems"] = max(node.get("minItems", 0), min(node.get("maxItems", MAX_ITEMS), MAX_ITEMS))
        for key, value in node.items():
            if key in ("properties", "patternProperties", "$defs"):
                for sub in value.values():
                    _cap_arrays(sub)
            elif key not in ("enum", "const", "required", "examples", "default"):
                _cap_arrays(value)
    elif isinstance(node, list):
        for value in node:
            _cap_arrays(value)


def round_trip_problem(kind, instance):
    """None when `instance` makes the trip of (a) unchanged, else what went wrong."""
    try:
        parsed = SCHEMA_MODELS[kind].model_validate(instance)
    except ValidationError as refused:
        return f"the model refuses a valid instance: {refused}"
    back = parsed.model_dump(mode="json", exclude_unset=True, by_alias=True)
    errors = [e.message for e in validator(kind).iter_errors(back)]
    if errors:
        return f"the dumped instance is not valid: {errors[:3]}"
    if jcs(back) != jcs(instance):
        return "the round trip changed the instance"
    return None


@pytest.mark.parametrize("kind", KINDS)
def test_a_drawn_instance_survives_a_trip_through_its_model(kind):
    """docs/08 section 3 item 5 (b)."""
    check = validator(kind)

    @settings(max_examples=EXAMPLES, derandomize=True, database=None, deadline=None,
              suppress_health_check=list(HealthCheck))
    @given(strategy(kind))
    def trip(instance):
        assert not list(check.iter_errors(instance)), "the narrowed schema drew an instance the schema refuses"
        problem = round_trip_problem(kind, instance)
        assert problem is None, problem

    trip()


def both_refuse(kind, document):
    """(Pydantic refuses, jsonschema refuses) for `document` as a `kind`."""
    try:
        SCHEMA_MODELS[kind].model_validate(document)
        pydantic_refuses = False
    except ValidationError:
        pydantic_refuses = True
    return pydantic_refuses, bool(list(validator(kind).iter_errors(document)))


REQUIRED = {kind: DOCS[f"{kind}.schema.json"].get("required") or [] for kind in KINDS}


@pytest.mark.parametrize("kind", KINDS)
def test_both_pydantic_and_jsonschema_refuse_the_counterexamples(kind):
    """docs/08 section 3 item 5 (c): every schema's counterexamples -- the document as a list (every schema has an
    object root), and the document without one of its required root fields -- are refused by both. A field that is
    not in the schema is no counterexample: SchemaModel allows extra fields unless the schema forbids them."""
    @settings(max_examples=COUNTER_EXAMPLES, derandomize=True, database=None, deadline=None,
              suppress_health_check=list(HealthCheck))
    @given(strategy(kind), st.data())
    def refuse(instance, data):
        assert both_refuse(kind, [instance]) == (True, True), "a list instead of the document"
        if REQUIRED[kind]:
            field = data.draw(st.sampled_from(REQUIRED[kind]), label="required field removed")
            broken = {key: value for key, value in instance.items() if key != field}
            assert both_refuse(kind, broken) == (True, True), f"the document without {field}"

    refuse()


def test_every_schema_has_a_counterexample():
    assert len(KINDS) == 35 and all(DOCS[f"{kind}.schema.json"].get("type") == "object" for kind in KINDS)
    assert {kind for kind in KINDS if not REQUIRED[kind]} == {"agent-registry", "model-registry"}
