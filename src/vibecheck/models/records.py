# SPDX-License-Identifier: Apache-2.0
"""validate_record: check a record before the runtime writes it (issue #117).

First the generated model (SCHEMA_MODELS), then JSON Schema 2020-12 with the validator's format checks
(keys.formats). #99 maps date-time and uri to plain strings in the models, so the model alone accepts any string there;
the schema pass is what refuses "not-a-date". The document is only read, never changed.
"""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from pydantic import ValidationError
from referencing import Registry, Resource

from ..keys.formats import format_checker

def schema_dir(module_file: Path) -> Path:
    """Where the JSON Schemas are: inside the installed package (vibecheck/schemas, put there when the wheel is built),
    otherwise docs/schemas of the repository this file runs from. docs/schemas is the single source of truth; the
    package directory exists only in a built wheel, so a checkout never has two copies."""
    packaged = module_file.parents[1] / "schemas"
    checkout = module_file.parents[3] / "docs" / "schemas" if len(module_file.parents) > 3 else None
    for candidate in (packaged, checkout):
        if candidate is not None and any(candidate.glob("*.schema.json")):
            return candidate
    raise FileNotFoundError(f"no JSON Schemas found: looked in {packaged} and {checkout}")


SCHEMAS = schema_dir(Path(__file__).resolve())


class RecordInvalid(ValueError):
    """A record the runtime must not write: what is wrong and where."""

    def __init__(self, kind: str, problems: list[str]) -> None:
        super().__init__(f"{kind} record is invalid: " + "; ".join(problems))
        self.kind, self.problems = kind, problems


@cache
def _validator(kind: str) -> Draft202012Validator:
    documents = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in SCHEMAS.glob("*.schema.json")}
    registry: Registry = Registry().with_resources(
        [(d.get("$id") or name, Resource.from_contents(d)) for name, d in documents.items()]
        + [(name, Resource.from_contents(d)) for name, d in documents.items()])
    return Draft202012Validator(documents[f"{kind}.schema.json"], registry=registry, format_checker=format_checker())


def validate_record(kind: str, document: Any) -> None:
    """Raise RecordInvalid unless `document` is a valid `kind` record (the model, then the schema with its formats)."""
    from . import SCHEMA_MODELS

    try:
        SCHEMA_MODELS[kind].model_validate(document)
    except ValidationError as refused:
        raise RecordInvalid(kind, [f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in refused.errors()]) from refused
    problems = [f"$.{'.'.join(map(str, e.absolute_path))}: {e.message}" for e in _validator(kind).iter_errors(document)]
    if problems:
        raise RecordInvalid(kind, problems)
