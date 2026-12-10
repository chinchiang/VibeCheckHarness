# SPDX-License-Identifier: Apache-2.0
"""#117: the runtime validates a record before it writes it -- the generated model, then the schema with the formats.

#99 keeps date-time and uri as plain strings in the models (AwareDatetime / AnyUrl rewrite them on dump), so the model
alone accepts "not-a-date". validate_record adds what the validator checks: JSON Schema 2020-12 with the date-time,
date and uri format checks ported from tools/vchlib (docs/08 section 2.4). It only checks; the document is not changed.
"""

import copy
import json
import pathlib

import pytest

from vibecheck.models import RecordInvalid, validate_record

ROOT = pathlib.Path(__file__).resolve().parents[1]
EXAMPLES = sorted(p for p in (ROOT / "docs" / "schemas" / "examples").iterdir() if p.suffix in (".json", ".jsonl"))


def documents(path):
    text = path.read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()] if path.suffix == ".jsonl" else [json.loads(text)]


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda p: p.name)
def test_every_example_is_a_valid_record(path):
    kind = path.name.split(".")[0]
    for document in documents(path):
        before = copy.deepcopy(document)
        validate_record(kind, document)
        assert document == before


def run_record():
    return json.loads((ROOT / "docs" / "schemas" / "examples" / "run.example.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("value", ["not-a-date", "2026-10-20T10:00:00", "2026-02-30T10:00:00+08:00", "2026-10-20 10:00:00+08:00"])
def test_a_date_time_out_of_syntax_is_refused(value):
    record = run_record()
    record["gate_records"][0]["opened_at"] = value
    with pytest.raises(RecordInvalid) as refused:
        validate_record("run", record)
    assert "gate_records" in str(refused.value) and "opened_at" in str(refused.value)


def config(name):
    from vibecheck.keys import yamlstrict

    return yamlstrict.load((ROOT / "docs" / "examples" / name).read_text(encoding="utf-8"))


def test_a_date_out_of_syntax_is_refused():
    models = config("models.yaml")
    validate_record("model-registry", models)
    next(iter(models.values()))["earliest_retirement"] = "2026-02-30"     # a date or null; February has no 30th
    with pytest.raises(RecordInvalid) as refused:
        validate_record("model-registry", models)
    assert "earliest_retirement" in str(refused.value)


@pytest.mark.parametrize("value", ["not a url", "relative/path", "https://", "mailto:"])
def test_a_uri_out_of_syntax_is_refused(value):
    roe = config("roe.yaml")
    validate_record("roe", roe)
    target = next(t for t in roe["targets"] if t.get("base_url"))
    target["base_url"] = value
    with pytest.raises(RecordInvalid) as refused:
        validate_record("roe", roe)
    assert "base_url" in str(refused.value)


def test_a_run_record_that_breaks_the_schema_is_not_written(tmp_path):
    """write_run validates every run record it writes: run_init's and each later update (here a G0a decision)."""
    from test_gate_writer import Run, fresh_engagement
    from vibecheck.gates import verify_g0a
    from vibecheck.runs.manifest import write_run

    run = Run(fresh_engagement(tmp_path))
    run.claim()
    run.save()
    path = run.examples / "run.gates.example.json"
    saved = path.read_bytes()
    verify_g0a(run.root, run.writer, run.record, gate_record_id="GR-G0a-gates", opened_at="2026-10-20T10:00:00+08:00",
               at="2026-10-20T10:01:00+08:00", countersigner=run.z3(),
               allow_test_keys=True)
    run.record["gate_records"][-1]["opened_at"] = "not-a-date"

    with pytest.raises(RecordInvalid) as refused:
        write_run(path, run.record)
    assert "opened_at" in str(refused.value) and path.read_bytes() == saved
