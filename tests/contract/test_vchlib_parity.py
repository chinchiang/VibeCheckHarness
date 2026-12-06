# SPDX-License-Identifier: Apache-2.0
"""docs/08 section 2.4: tools/vchlib is the reference implementation; the runtime ports it, it does not rewrite it.

The same inputs go through both copies and must give the same result, so the two cannot drift apart silently.
Ported so far: canonical (JCS and the content hashes), yamlstrict and jsonstrict (#100).
"""

import json
import pathlib

import pytest
from vchlib import canonical as ref_canonical
from vchlib import jsonstrict as ref_jsonstrict
from vchlib import yamlstrict as ref_yamlstrict

from vibecheck.keys import canonical, jsonstrict, yamlstrict

ROOT = pathlib.Path(__file__).resolve().parents[2]
DOCUMENTS = sorted(p for base in ("docs/examples", "docs/schemas/examples") for p in (ROOT / base).rglob("*")
                   if p.suffix in (".yaml", ".json", ".jsonl"))


def load(module_json, module_yaml, path):
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".yaml":
        return [module_yaml.load(text)]
    if path.suffix == ".jsonl":
        return [module_json.loads(line) for line in text.splitlines() if line.strip()]
    return [module_json.loads(text)]


def test_the_documents_cover_every_example_kind():
    assert len(DOCUMENTS) >= 100 and any(p.suffix == ".yaml" for p in DOCUMENTS) and any(p.suffix == ".jsonl" for p in DOCUMENTS)


@pytest.mark.parametrize("path", DOCUMENTS, ids=lambda p: str(p.relative_to(ROOT)))
def test_both_copies_load_and_hash_a_document_alike(path):
    reference = load(ref_jsonstrict, ref_yamlstrict, path)
    ported = load(jsonstrict, yamlstrict, path)
    assert ported == reference
    for value in reference:
        assert canonical.jcs(value) == ref_canonical.jcs(value)
        assert canonical.content_hash(value) == ref_canonical.content_hash(value)
        if isinstance(value, dict):
            assert canonical.signing_payload(value) == ref_canonical.signing_payload(value)
            assert canonical.approval_hash(value) == ref_canonical.approval_hash(value)


NUMBERS = [0, -0.0, 1, -1, 1.5, 1e20, 1e21, 1e-7, 123456789012345680000.0, 9007199254740993.0, 2 ** 53, 0.1, 5e-324,
           1.7976931348623157e308, 1000000000000000100.0, -1000000000000000100.0, 1234567890123456789.0]


@pytest.mark.parametrize("value", NUMBERS + [["a", {"b": 1, "a": [True, None]}], {"€": "é", "😀": 1}, "\u0000\u001f\"\\"])
def test_both_copies_serialise_edge_values_alike(value):
    assert canonical.jcs(value) == ref_canonical.jcs(value)


def test_both_copies_digest_sets_and_text_alike():
    items = [{"id": "b", "sha256": "sha256:" + "1" * 64}, {"id": "a", "sha256": "sha256:" + "2" * 64}]
    assert canonical.set_digest(items) == ref_canonical.set_digest(items)
    assert canonical.text_hash("line\r\nline\n") == ref_canonical.text_hash("line\r\nline\n")
    assert canonical.sha256_ref(b"x") == ref_canonical.sha256_ref(b"x")


@pytest.mark.parametrize("text", ["a: 1\na: 2\n", "a: &x 1\nb: *x\n", "a: yes\n", "a: 2026-01-01\n", "a: 0x10\n", "a: !!str 1\n",
                                  "a: 9007199254740993\n", "a: .nan\n", "{1: a}\n"])
def test_both_strict_yaml_loaders_reject_or_accept_alike(text):
    outcomes = []
    for module in (ref_yamlstrict, yamlstrict):
        try:
            outcomes.append(("loaded", json.dumps(module.load(text), sort_keys=True)))
        except module.StrictYAMLError as refused:
            outcomes.append(("refused", type(refused).__name__))
    assert outcomes[0] == outcomes[1]


@pytest.mark.parametrize("text", ['{"a": 1, "a": 2}', '{"a": NaN}', '{"a": 1e999}', '[9007199254740993]', '{"a": 1}'])
def test_both_strict_json_loaders_reject_or_accept_alike(text):
    outcomes = []
    for module in (ref_jsonstrict, jsonstrict):
        try:
            outcomes.append(("loaded", json.dumps(module.loads(text), sort_keys=True)))
        except ValueError as refused:
            outcomes.append(("refused", type(refused).__name__))
    assert outcomes[0] == outcomes[1]


def test_the_runtime_records_the_reference_rule_version():
    from vchlib.adjudicate import RULE_VERSION as REFERENCE

    from vibecheck.aggregator.rules import RULE_VERSION

    assert RULE_VERSION == REFERENCE
