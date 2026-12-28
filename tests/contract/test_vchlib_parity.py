# SPDX-License-Identifier: Apache-2.0
"""docs/08 section 2.4: tools/vchlib is the reference implementation; the runtime ports it, it does not rewrite it.

The same inputs go through both copies and must give the same result, so the two cannot drift apart silently.
Ported so far: canonical (JCS and the content hashes), yamlstrict and jsonstrict (#100), crypto (#109), and the
registry signature check with its time parsing (#111), the cluster fingerprint and rubric tables (#103), the G1 approval view of the invariants (#119), the validator's format checks (#117), and the safety-class
computation with the oracle and probabilistic-tool tables B5 reads (#211), and the host and path normalisation the Scope
Proxy and `resolve_target` judge scope with (#226).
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


KEY_DIR = ROOT / "tests" / "fixtures" / "TEST_ONLY_private_keys"
AUDIT_LOGS = sorted((ROOT / "docs").rglob("audit-event.*.example.jsonl"))


def test_both_copies_fingerprint_and_load_the_test_keys_alike():
    from vchlib import crypto as ref_crypto

    from vibecheck.keys import crypto

    for pem in sorted(KEY_DIR.glob("*.TEST_ONLY.pem")):
        ours, theirs = crypto.load_private_pem(pem), ref_crypto.load_private_pem(pem)
        assert crypto.fingerprint(crypto.raw_public(ours)) == ref_crypto.fingerprint(ref_crypto.raw_public(theirs))
        assert crypto.b64(crypto.raw_public(ours)) == ref_crypto.b64(ref_crypto.raw_public(theirs))


@pytest.mark.parametrize("log", AUDIT_LOGS, ids=lambda p: str(p.relative_to(ROOT)))
def test_both_copies_sign_and_countersign_audit_events_alike(log):
    from vchlib import crypto as ref_crypto

    from vibecheck.keys import crypto

    key = ref_crypto.load_private_pem(KEY_DIR / "z3_executor.TEST_ONLY.pem")
    public = ref_crypto.b64(ref_crypto.raw_public(key))
    for line in log.read_text(encoding="utf-8").splitlines():
        event = json.loads(line)
        assert crypto.event_payload(event) == ref_crypto.event_payload(event)
        assert crypto.sign_event(event, "z3-executor", key) == ref_crypto.sign_event(event, "z3-executor", key)
        if event["event_type"] == "audit_anchor":
            assert crypto.anchor_payload(event) == ref_crypto.anchor_payload(event)
            assert crypto.countersign_anchor(event, key) == ref_crypto.countersign_anchor(event, key)
            signature = crypto.countersign_anchor(event, key)["value"]
            assert crypto.verify_bytes(public, crypto.anchor_payload(event), signature) is True
            assert ref_crypto.verify_bytes(public, ref_crypto.anchor_payload(event), signature) is True


def _signed_documents():
    """(payload, signature, signature time) of every signed example: engagement, ROE (issued_at) and gate records."""
    out = []
    for name in ("engagement.yaml", "roe.yaml"):
        doc = ref_yamlstrict.load((ROOT / "docs" / "examples" / name).read_text(encoding="utf-8"))
        out += [(name, ref_canonical.signing_payload(doc), sig, doc.get("issued_at")) for sig in doc.get("signatures") or []]
    for path in sorted((ROOT / "docs" / "schemas" / "examples").glob("gate-record.*.example.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        out += [(path.name, ref_canonical.signing_payload(doc), sig, doc.get("timestamp")) for sig in doc.get("signatures") or []]
    return out


SIGNED = _signed_documents()
SIGNATURE_CASES = [
    *[(f"{n} {s['signer']}", p, s, at, None) for n, p, s, at in SIGNED],
    *[(f"{n} {s['signer']} tampered", p + b" ", s, at, None) for n, p, s, at in SIGNED],
    *[(f"{n} {s['signer']} late", p, s, "2031-01-01T00:00:00+08:00", None) for n, p, s, at in SIGNED],
    *[(f"{n} {s['signer']} early", p, s, "2025-01-01T00:00:00Z", None) for n, p, s, at in SIGNED],
    *[(f"{n} {s['signer']} as someone else", p, {**s, "signer": "mallory"}, at, None) for n, p, s, at in SIGNED],
    *[(f"{n} {s['signer']} role {r}", p, s, at, r) for n, p, s, at in SIGNED for r in ("test_lead", "app_owner")],
    ("unknown key", b"x", {"signer": "alice", "key_fingerprint": "ed25519:SHA256:none", "alg": "ed25519", "value": ""},
     "2026-10-01T00:00:00+08:00", None),
    *[(f"no time {n}", p, s, None, None) for n, p, s, at in SIGNED[:1]],
]


def test_the_signature_cases_include_valid_and_invalid_ones():
    from vchlib.bundle import load_bundle
    from vchlib.checks_signatures import silent_verify
    from vchlib.context import Ctx
    from vchlib.timeutil import parse_dt as ref_parse_dt

    c = Ctx(load_bundle(ROOT))
    results = {silent_verify(c, p, s, ref_parse_dt(at) if at else None) for _, p, s, at, role in SIGNATURE_CASES if role is None}
    assert len(SIGNED) >= 4 and results == {True, False}


@pytest.mark.parametrize("name,payload,sig,at,role", SIGNATURE_CASES, ids=[c[0] for c in SIGNATURE_CASES])
def test_both_copies_judge_a_signature_against_the_registry_alike(name, payload, sig, at, role):
    from vchlib.bundle import load_bundle
    from vchlib.checks_signatures import verify_signature
    from vchlib.context import Ctx
    from vchlib.report import Report
    from vchlib.timeutil import parse_dt as ref_parse_dt

    from vibecheck.keys.registry import parse_dt, signature_ok

    registry = ref_yamlstrict.load((ROOT / "docs" / "examples" / "key-registry.yaml").read_text(encoding="utf-8"))
    when = ref_parse_dt(at) if at else None
    assert parse_dt(at) == when
    expected = verify_signature(Report(), Ctx(load_bundle(ROOT)), "", payload, sig, when, role) is not None
    assert signature_ok(registry, payload, sig, parse_dt(at), role) is expected


@pytest.mark.parametrize("value", ["2026-10-01T00:00:00+08:00", "2026-10-01t00:00:00z", "2026-10-01T00:00:00.5-03:30",
                                   "2026-10-01T00:00:00", "2026-02-30T00:00:00Z", "2026-10-01", None, 20261001])
def test_both_copies_parse_signature_times_alike(value):
    from vchlib.timeutil import TimeError
    from vchlib.timeutil import parse_dt as ref_parse_dt

    from vibecheck.keys.registry import parse_dt

    try:
        expected = ref_parse_dt(value)
    except TimeError:
        expected = None
    assert parse_dt(value) == expected


CLUSTERS = sorted((ROOT / "docs").rglob("cluster.*.example.json"))


@pytest.mark.parametrize("path", CLUSTERS, ids=lambda p: str(p.relative_to(ROOT)))
def test_both_copies_fingerprint_a_cluster_alike(path):
    from vchlib import derive

    from vibecheck.aggregator.rules import cluster_fingerprint

    cluster = json.loads(path.read_text(encoding="utf-8"))
    assert cluster_fingerprint(cluster) == derive.cluster_fingerprint(cluster)
    moved = {**cluster, "canonical_location": {**(cluster.get("canonical_location") or {}), "symbol": "elsewhere"}}
    assert cluster_fingerprint(moved) == derive.cluster_fingerprint(moved)


def test_the_runtime_rubric_tables_are_the_references():
    from vchlib import derive

    from vibecheck.aggregator.rules import RUBRIC_BASE, RUBRIC_LEVELS

    assert (RUBRIC_BASE, RUBRIC_LEVELS) == (derive.RUBRIC_BASE, derive.RUBRIC_LEVELS)
    assert len(CLUSTERS) >= 5


@pytest.mark.parametrize("bucket", ["authz", "secrets", "ssrf", "config", "other", "not-a-bucket"])
def test_with_no_resolvable_input_both_copies_rate_a_cluster_alike(bucket):
    """A cluster of a run without inventory, merged DFD or G1 data classification: only the bucket counts."""
    from vchlib import derive
    from vchlib.bundle import Bundle
    from vchlib.derive import Index

    from vibecheck.aggregator.rules import base_severity

    cluster = {"run_id": "run-without-context", "origin": "tool_only", "cwe_bucket": bucket,
               "canonical_location": {"file": "a.ts", "symbol": "a.ts::f"}}
    assert base_severity(bucket) == derive.rubric_severity(Index(Bundle(ROOT)), cluster)


@pytest.mark.parametrize("path", CLUSTERS, ids=lambda p: str(p.relative_to(ROOT)))
def test_both_copies_compute_full_rubric_severity_for_every_example_cluster(path):
    """#127: rubric_inputs and rubric_severity match vchlib.derive on every example cluster in the bundle."""
    from vchlib import derive
    from vchlib.bundle import load_bundle
    from vchlib.derive import Index

    from vibecheck.aggregator.rules import rubric_inputs, rubric_severity

    bundle = load_bundle(ROOT)
    ix = Index(bundle)
    cluster = json.loads(path.read_text(encoding="utf-8"))
    rid = cluster.get("run_id")
    inv_doc = ix.first("inventory", run_id=rid)
    dfd_doc = ix.first("dfd", run_id=rid, viewpoint="merged")
    invariants = bundle.data("invariants")

    ours_inputs = rubric_inputs(cluster, inventory=inv_doc.data if inv_doc else None,
                                merged_dfd=dfd_doc.data if dfd_doc else None, invariants=invariants)
    assert ours_inputs == derive.rubric_inputs(ix, cluster)
    ours_sev = rubric_severity(cluster, inventory=inv_doc.data if inv_doc else None,
                               merged_dfd=dfd_doc.data if dfd_doc else None, invariants=invariants)
    assert ours_sev == derive.rubric_severity(ix, cluster)


INVARIANTS = sorted((ROOT / "docs").rglob("invariants.yaml"))


@pytest.mark.parametrize("path", INVARIANTS, ids=lambda p: str(p.relative_to(ROOT)))
def test_both_copies_hash_the_invariants_approval_view_alike(path):
    doc = ref_yamlstrict.load(path.read_text(encoding="utf-8"))
    resigned = {**doc, "signoff": {"gate_record_id": "GR-G1-other", "status": "ACCEPTED"},
                "invariants": [{**i, "signoff": {"gate": "G1", "gate_record_id": "GR-G1-other", "status": "ACCEPTED"}}
                               for i in doc["invariants"]]}
    edited = {**doc, "invariants": [{**doc["invariants"][0], "text": "edited"}, *doc["invariants"][1:]]}
    for variant in (doc, resigned, edited):
        assert canonical.invariants_approval_hash(variant) == ref_canonical.invariants_approval_hash(variant)
    assert canonical.invariants_approval_hash(resigned) == canonical.invariants_approval_hash(doc)
    assert canonical.invariants_approval_hash(edited) != canonical.invariants_approval_hash(doc)


FORMAT_VALUES = [
    "2026-10-20T10:00:00+08:00", "2026-10-20t10:00:00z", "2026-10-20T10:00:00.123456-03:30", "2026-10-20T10:00:00",
    "2026-02-30T10:00:00Z", "2026-10-20 10:00:00+08:00", "2026-10-20", "2026-02-29", "2024-02-29", "2026-1-1",
    "20261020", "https://example.com", "http://localhost:8080/x", "HTTPS://Example.COM", "https://", "mailto:",
    "urn:isbn:0451450523", "relative/path", "https://exa mple.com", "https://[::1]/", "https://[::1", "1http://x",
    "", " ", None, 20261020, ["2026-10-20"],
]


@pytest.mark.parametrize("value", FORMAT_VALUES, ids=repr)
def test_both_copies_judge_the_formats_alike(value):
    from vchlib import report, timeutil

    from vibecheck.keys import formats

    assert formats.is_datetime(value) is timeutil.is_datetime(value)
    assert formats.is_date(value) is report.is_date(value)
    assert formats.is_uri(value) is report.is_uri(value)
    assert set(formats.FORMATS) == report.FORMATS
    ours, theirs = formats.format_checker(), report.format_checker()
    for name in formats.FORMATS:
        assert ours.conforms(value, name) is theirs.conforms(value, name)


def test_both_copies_judge_key_registry_entries_alike():
    """registry_problems must flag the same registry-entry defects as vchlib checks_integrity.g_key_registry."""
    import copy

    from vchlib.bundle import load_bundle
    from vchlib.checks_integrity import g_key_registry
    from vchlib.context import Ctx
    from vchlib.report import Report

    from vibecheck.keys.registry import registry_problems

    base_bundle = load_bundle(ROOT)
    base_reg = ref_yamlstrict.load((ROOT / "docs" / "examples" / "key-registry.yaml").read_text(encoding="utf-8"))
    toolkit = ref_yamlstrict.load((ROOT / "docs" / "examples" / "toolkit.yaml").read_text(encoding="utf-8"))

    def mutate(fn):
        reg = copy.deepcopy(base_reg)
        fn(reg)
        b = copy.deepcopy(base_bundle)
        for d in b.docs:
            if d.kind == "key-registry":
                d.data = reg
        r = Report()
        g_key_registry(r, Ctx(b))
        ref_codes = {i.code for i in r.issues if i.level == "error"}
        return ref_codes, registry_problems(reg, toolkit)

    cases = [
        ("clean", lambda d: None, None),
        ("dup_fp", lambda d: d["entries"].append(copy.deepcopy(d["entries"][0])), "E-KR-DUP"),
        ("bad_fp", lambda d: d["entries"][0].update(fingerprint="ed25519:SHA256:bad"), "E-KR-FP"),
        ("bad_alg", lambda d: d["entries"][0].update(alg="rsa"), "E-KR-ALG"),
        ("revoked_no_reason", lambda d: d["entries"][0].update(revoked_at="2026-09-14T00:00:00+08:00", revocation_reason=None), "E-KR-REVOCATION"),
        ("revoked_after_issued", lambda d: d["entries"][0].update(revoked_at="2026-09-16T00:00:00+08:00", revocation_reason="retired"), "E-KR-REVOCATION"),
        ("bad_validity", lambda d: d["entries"][0].update(not_before="2027-01-01T00:00:00Z", not_after="2026-01-01T00:00:00Z"), "E-KR-VALIDITY"),
        ("automation_key", lambda d: d["entries"][0].update(person_id="run-controller"), "E-KR-AUTOMATION"),
        ("service_extra_role", lambda d: next(e for e in d["entries"] if e["person_id"] == "z3-executor").update(roles=["z3_executor", "test_lead"]), "E-KR-SERVICE"),
    ]
    for name, fn, expected_code in cases:
        ref_codes, runtime_problems = mutate(fn)
        if expected_code is None:
            assert ref_codes == set() and runtime_problems == [], (name, ref_codes, runtime_problems)
        else:
            assert expected_code in ref_codes, (name, ref_codes)
            assert runtime_problems != [], (name, runtime_problems)


VERDICTS = sorted((ROOT / "docs" / "schemas" / "examples").glob("verdict.*.example.json"))


def _outcome_fields(out):
    return (out.status, out.row, out.rules, out.status_cap, out.advisory, out.annotations, out.sources, out.decided)


@pytest.mark.parametrize("path", VERDICTS, ids=lambda p: str(p.relative_to(ROOT)))
def test_both_copies_adjudicate_every_example_verdict_alike(path):
    """#126: vibecheck.aggregator.adjudicate matches vchlib.adjudicate on every example verdict in the bundle."""
    from dataclasses import asdict

    from vchlib import adjudicate as ref_adj
    from vchlib.bundle import load_bundle
    from vchlib.context import Ctx
    from vchlib.verdict import derive_verdict

    from vibecheck.aggregator import Inputs, adjudicate, trace_statuses

    bundle_root = path.parents[3] if "variants" in path.parts else ROOT
    c = Ctx(load_bundle(bundle_root))
    version = json.loads(path.read_text(encoding="utf-8"))
    derived = derive_verdict(c, version)
    assert derived is not None
    ref_inputs = derived.inputs
    rt_inputs = Inputs(**asdict(ref_inputs))
    ref_out = ref_adj.adjudicate(ref_inputs)
    rt_out = adjudicate(rt_inputs)
    assert _outcome_fields(rt_out) == _outcome_fields(ref_out)
    assert trace_statuses(rt_out) == ref_adj.trace_statuses(ref_out)


def test_both_copies_adjudicate_hypothesis_inputs_alike():
    """#126: property test over arbitrary Inputs (zero votes, missing votes, strong tool, black-box proofs, etc.)."""
    from hypothesis import given, settings
    from hypothesis import strategies as st
    from vchlib import adjudicate as ref_adj

    from vibecheck.aggregator import EVIDENCE_ORDER, Inputs, adjudicate, trace_statuses

    ev_st = st.sets(st.sampled_from(EVIDENCE_ORDER))
    theta_st = st.one_of(st.none(), st.floats(min_value=0.0, max_value=10.0, allow_nan=False, allow_infinity=False))
    score_st = st.floats(min_value=-10.0, max_value=10.0, allow_nan=False, allow_infinity=False)
    phase_st = st.sampled_from([None, "W3", "G2", "W4", "B5"])
    status_st = st.sampled_from([None, "CONFIRMED_EXECUTABLE", "CONFIRMED_CORROBORATED", "LIKELY",
                                 "UNCORROBORATED", "DISPUTED", "REJECTED", "FIXED"])

    @settings(max_examples=200, deadline=None)
    @given(
        lane_a=st.booleans(),
        g2_rejected=st.booleans(),
        proof_overrides_g2=st.booleans(),
        all_snippets_fail=st.booleans(),
        evidence=ev_st,
        fail_u_independent=st.booleans(),
        weighted_support=st.booleans(),
        weighted_refute=st.booleans(),
        score=score_st,
        strong_tool=st.booleans(),
        weak_sarif=st.booleans(),
        theta_confirm=theta_st,
        theta_reject=theta_st,
        independent_families=st.integers(min_value=0, max_value=4),
        diversity_degraded=st.booleans(),
        g3_rejected=st.booleans(),
        phase=phase_st,
        prev_status=status_st,
        regression_fixed=st.booleans(),
        later_member_overlap=st.booleans(),
        carried_status=status_st,
        oracle_unreviewed=st.booleans(),
        high_severity=st.booleans(),
        analyst_disagrees=st.booleans(),
    )
    def check(**kwargs):
        ref_out = ref_adj.adjudicate(ref_adj.Inputs(**kwargs))
        rt_out = adjudicate(Inputs(**kwargs))
        assert _outcome_fields(rt_out) == _outcome_fields(ref_out)
        assert trace_statuses(rt_out) == ref_adj.trace_statuses(ref_out)

    # Explicit decision-table boundaries that uniform random booleans rarely reach together.
    boundaries = [
        {"g2_rejected": True, "evidence": {"E_proof"}, "proof_overrides_g2": False},
        {"weighted_refute": True, "score": -3.0, "theta_reject": 2.0, "independent_families": 1, "high_severity": True},
        {"strong_tool": True, "diversity_degraded": True},
        {"strong_tool": True, "evidence": {"E_pass_weak"}},
        {"carried_status": "CONFIRMED_CORROBORATED"},
    ]
    for case in boundaries:
        ref_out = ref_adj.adjudicate(ref_adj.Inputs(**case))
        rt_out = adjudicate(Inputs(**case))
        assert _outcome_fields(rt_out) == _outcome_fields(ref_out)
        assert trace_statuses(rt_out) == ref_adj.trace_statuses(ref_out)

    check()


def test_the_safety_class_port_is_the_reference_code():
    """#211: src/vibecheck/safety.py is tools/vchlib/safety.py below the module docstring, statement for statement. The
    runtime had a rewrite of docs/04 section 5 that had drifted (the registry shape, created_resource, seed side
    effects); an identical copy cannot drift without this test failing."""
    import ast

    def code(path):
        tree = ast.parse((ROOT / path).read_text(encoding="utf-8"))
        assert isinstance(tree.body[0], ast.Expr) and isinstance(tree.body[0].value, ast.Constant)   # the docstring
        return ast.dump(ast.Module(body=tree.body[1:], type_ignores=[]))

    assert code("src/vibecheck/safety.py") == code("tools/vchlib/safety.py")


def test_the_graphql_document_port_is_the_reference_code():
    """#315: src/vibecheck/graphql_doc.py is tools/vchlib/graphql_doc.py below the module docstring, statement for
    statement. The Scope Proxy judges a GraphQL request by it; what both copies say of a request is compared in
    tests/test_issue_315_graphql.py."""
    import ast

    def code(path):
        tree = ast.parse((ROOT / path).read_text(encoding="utf-8"))
        assert isinstance(tree.body[0], ast.Expr) and isinstance(tree.body[0].value, ast.Constant)   # the docstring
        return ast.dump(ast.Module(body=tree.body[1:], type_ignores=[]))

    assert code("src/vibecheck/graphql_doc.py") == code("tools/vchlib/graphql_doc.py")


def test_the_time_window_port_is_the_reference_code():
    """#226: src/vibecheck/timeutil.py is tools/vchlib/timeutil.py below the module docstring, statement for statement.
    The runtime had its own window arithmetic in policy.py, with no comparison against the reference."""
    import ast

    def code(path):
        tree = ast.parse((ROOT / path).read_text(encoding="utf-8"))
        assert isinstance(tree.body[0], ast.Expr) and isinstance(tree.body[0].value, ast.Constant)   # the docstring
        return ast.dump(ast.Module(body=tree.body[1:], type_ignores=[]))

    assert code("src/vibecheck/timeutil.py") == code("tools/vchlib/timeutil.py")


def test_the_runtime_has_one_toolkit_denylist():
    from vchlib import safety as ref_safety

    from vibecheck import config, safety

    assert safety.TOOLKIT_DENYLIST == ref_safety.TOOLKIT_DENYLIST == config.TOOLKIT_DENYLIST


@pytest.mark.parametrize("path", sorted((ROOT / "docs/schemas/examples").glob("testcase.*.json")), ids=lambda p: p.name)
def test_both_copies_compute_the_safety_class_of_an_example_testcase_alike(path):
    from vchlib import safety as ref_safety

    from vibecheck import safety

    roe, tools, manifest = (ref_yamlstrict.load((ROOT / "docs/examples" / name).read_text(encoding="utf-8"))
                            for name in ("roe.yaml", "tools.yaml", "seed-manifest.yaml"))
    testcase = ref_jsonstrict.loads(path.read_text(encoding="utf-8"))
    assert safety.compute_safety_class(testcase, roe, tools, manifest) == ref_safety.compute_safety_class(testcase, roe, tools, manifest)


def test_b5_reads_the_reference_oracle_and_probabilistic_tool_tables():
    from vchlib import derive

    import importlib

    from vibecheck.aggregator import EVIDENCE_ORDER

    b5 = importlib.import_module("vibecheck.nodes.b5_readjudicate")   # the package re-exports a function of this name

    assert b5.ORACLE_TYPES == derive.ORACLE_TYPES and b5.DETERMINISTIC_ORACLES == derive.DETERMINISTIC_ORACLES
    assert b5.PROBABILISTIC_TOOLS == derive.PROBABILISTIC_TOOLS
    assert {"E_proof", "E_fail_u", "E_pass", "E_pass_weak", "E_inc"} == set(EVIDENCE_ORDER)


SCOPE_HOSTS = ["127.0.0.1", "127.1", "2130706433", "[::1]", "[0:0:0:0:0:0:0:1]", "[::ffff:10.0.0.5]", "10.0.0.5",
               "0x7f.0.0.1", "0177.0.0.1", "api.example.com", "API.Example.com.", "sub.api.example.com", "example.org"]
SCOPE_EXCLUSIONS = ["127.0.0.1", "::1", "[::1]", "10.0.0.5", "::ffff:10.0.0.5", "*.example.com", "api.example.com.",
                    "0x7f.0.0.1", "example.net"]
SCOPE_CASES = [(host, excluded) for host in SCOPE_HOSTS for excluded in SCOPE_EXCLUSIONS]


def test_the_scope_cases_include_refusals_and_admissions():
    from vchlib import safety as ref_safety

    verdicts = {ref_safety.host_of(f"http://{h}:8080") is None or ref_safety.host_excluded(h, [x]) for h, x in SCOPE_CASES}
    assert verdicts == {True, False} and len(SCOPE_CASES) >= 100


@pytest.mark.parametrize("host, excluded", SCOPE_CASES)
def test_the_scope_proxy_and_the_reference_judge_a_host_alike(host, excluded):
    """#226: docs/08 section 11.7, the Scope Proxy uses the reference's normalisation. A target the reference cannot
    read (`host_of` is None) or finds in `exclusions.hosts` is out of scope for `resolve_target` and for the crawl
    proxy; every other target, requested under its own spelling, is in scope."""
    from vchlib import safety as ref_safety

    from vibecheck.errors import ScopeViolation
    from vibecheck.policy import resolve_target
    from vibecheck.scope_proxy import B1CrawlRule, ScopeProxy

    base = f"http://{host}:8080"
    refused = ref_safety.host_of(base) is None or ref_safety.host_excluded(ref_safety.host_of(base), [excluded])
    roe = {"targets": [{"id": "tgt", "kind": "http", "base_url": base}], "exclusions": {"hosts": [excluded]}}
    try:
        resolve_target(roe, base + "/x")
        resolved = True
    except ScopeViolation:
        resolved = False
    assert resolved is not refused
    rule = B1CrawlRule(target_id="tgt", base_url=base, excluded_hosts=(excluded,))
    assert ScopeProxy(rule).check_b1_request("GET", base + "/x").allowed is not refused


def test_the_scope_proxy_normalises_with_the_ported_reference_functions():
    from vibecheck import policy, safety
    from vibecheck.scope_proxy import proxy

    assert (proxy.norm_host, proxy.host_excluded, proxy.normalize_for_match, proxy.path_may_match, proxy.path_chars_ok) == \
        (safety.norm_host, safety.host_excluded, safety.normalize_for_match, safety.path_may_match, safety.path_chars_ok)
    assert not any(hasattr(policy, name) for name in ("norm_host", "host_excluded", "norm_path", "path_matches_exclusion"))


ROE_URLS = ["https://a.example", "HTTPS://A.example/x", "http://a.example", "HTTP://a.example", "http://localhost", "http://LOCALHOST:8080",
            "http://127.0.0.1:3000", "http://[::1]", "http://[::1]:8080/x", "http://127.0.0.2", "http://127.1", "http://localhost.example",
            "https://u:p@a.example", "https://a.example@b.example", "https://a.example\\@b.example", "http://localhost\\x",
            "ftp://a.example", "a.example", "https://", "https://a b.example", "", None, 5, "https://[::1", "//a.example/x"]


@pytest.mark.parametrize("url", ROE_URLS, ids=repr)
def test_both_copies_judge_a_roe_url_alike(url):
    """#226: the ROE URL rule (E-ROE-URL) that `vibecheck roe verify` applies is the reference's, message included."""
    from vchlib import report

    from vibecheck.keys import formats

    assert formats.url_problem(url) == report.url_problem(url)
    assert formats.LOCAL_HTTP_HOSTS == report.LOCAL_HTTP_HOSTS


def test_the_roe_url_cases_include_refusals_and_admissions():
    from vchlib import report

    verdicts = [report.url_problem(url) is None for url in ROE_URLS]
    assert verdicts.count(True) >= 5 and verdicts.count(False) >= 10
