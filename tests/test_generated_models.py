# SPDX-License-Identifier: Apache-2.0
"""#97: the Pydantic models come from docs/schemas (docs/08 section 3, the single source of truth).

The generated files are committed, and regenerating them must not change them; the contract tests show that every
example in docs/schemas/examples survives a trip through the models byte for byte (in JCS).
"""

import importlib.util
import os
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def test_the_committed_models_are_what_the_schemas_generate():
    if os.environ.get("CI"):
        # a skip here used to look like a pass: on CI a missing generator is a broken job, not a reason to skip
        assert importlib.util.find_spec("datamodel_code_generator") is not None, "datamodel-code-generator is not installed on CI"
    pytest.importorskip("datamodel_code_generator")
    result = subprocess.run([sys.executable, str(ROOT / "tools" / "generate_models.py"), "--check"],
                            cwd=ROOT, capture_output=True, text=True, timeout=600)
    assert (result.returncode, result.stderr) == (0, ""), result.stdout[-2000:] + result.stderr[-2000:]
    assert "up to date" in result.stdout


SCHEMAS = ROOT / "docs" / "schemas"
EXAMPLES = sorted(p for p in (SCHEMAS / "examples").iterdir() if p.suffix in (".json", ".jsonl"))


def test_every_schema_with_a_root_type_has_an_exported_model():
    pytest.importorskip("pydantic")
    from vibecheck.models import SCHEMA_MODELS

    # common.schema.json only holds $defs for the others
    expected = {p.name.removesuffix(".schema.json") for p in SCHEMAS.glob("*.schema.json")} - {"common"}
    assert set(SCHEMA_MODELS) == expected


@pytest.mark.parametrize("example", EXAMPLES, ids=lambda p: p.name)
def test_an_example_survives_a_trip_through_its_model(example):
    # docs/08 section 3 rule 5(a): parse -> Pydantic -> model_dump(mode="json", exclude_unset=True) -> jsonschema -> JCS,
    # byte for byte equal to the JCS of the original
    pytest.importorskip("pydantic")
    import json

    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource
    from vchlib.canonical import jcs
    from vibecheck.models import SCHEMA_MODELS

    schemas = {p.name.removesuffix(".schema.json"): json.loads(p.read_text(encoding="utf-8")) for p in SCHEMAS.glob("*.schema.json")}
    registry = Registry().with_resources((s.get("$id") or f"{k}.schema.json", Resource.from_contents(s)) for k, s in schemas.items())
    kind = example.name.split(".")[0]
    validator = Draft202012Validator(schemas[kind], registry=registry)
    text = example.read_text(encoding="utf-8")
    documents = [json.loads(line) for line in text.splitlines() if line.strip()] if example.suffix == ".jsonl" else [json.loads(text)]
    from pydantic import ValidationError

    for number, document in enumerate(documents):
        try:
            parsed = SCHEMA_MODELS[kind].model_validate(document)
        except ValidationError as refused:
            pytest.fail(f"{example.name} #{number}: the model refuses a valid example: {refused}")
        back = parsed.model_dump(mode="json", exclude_unset=True, by_alias=True)
        assert not list(validator.iter_errors(back)), f"{example.name} #{number}"
        assert jcs(back) == jcs(document), f"{example.name} #{number}: the round trip changed the document"
