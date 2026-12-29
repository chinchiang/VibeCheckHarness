# SPDX-License-Identifier: Apache-2.0
"""Issue #236: the three ROE rules that need a testcase or the W0 inventory are checked by B3 before G4.

The reference validator reports E-ROE-WHOAMI (a test role a testcase uses has no whoami check), the testcase rule of
E-ROE-PLATFORM (a class above S0 on a shared-platform target without a technical_proof) and E-SEED-SIDE-EFFECT (a W0
endpoint that writes and that the seed manifest would let be read as a read). The runtime had no check point for them.
The decision of 2026-12-22 puts them in `validate_b3_artifact`: a testcase that breaks one does not reach G4, and an
inventory the seed manifest misreads refuses every testcase. Each case below runs the runtime and the reference
`checks_roe.g_roe` on the same altered copy of the example bundle.
"""

from __future__ import annotations

import copy
import inspect
import pathlib
from collections.abc import Callable
from typing import Any

import pytest
import yaml
from conftest import doc, proven_reads, unquarantined
from vchlib import checks_roe

from writing_case import put_in
from vibecheck import roe_rules
from vibecheck.nodes import validate_b3_artifact
from vibecheck.runs.artifacts import PinnedSeedManifest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = yaml.safe_load((ROOT / "docs" / "examples" / "tools.yaml").read_text(encoding="utf-8"))
CODES = ("E-ROE-WHOAMI", "E-ROE-PLATFORM", "E-SEED-SIDE-EFFECT")
SHARED_HOST = "https://acme-invoices.vercel.app"


def cases_of(bundle) -> list[dict[str, Any]]:
    return [d.data for d in bundle.docs if d.kind == "testcase"]


def codes_of(violations) -> set[str]:
    return {v.rsplit("(", 1)[1].rstrip(")") for v in violations if v.endswith(")") and "(E-" in v} & set(CODES)


def runtime(bundle, *, with_inventory: bool = True) -> dict[str, set[str]]:
    """testcase_id -> the three codes validate_b3_artifact reports for it."""
    roe = doc(bundle, "roe.yaml").data
    manifest = PinnedSeedManifest.unverified_for_test(copy.deepcopy(doc(bundle, "seed-manifest.yaml").data))
    inventory = doc(bundle, "inventory.example.json").data if with_inventory else None
    return {tc["testcase_id"]: codes_of(validate_b3_artifact(testcase=tc, roe=roe, tools=TOOLS, manifest=manifest,
                                                             inventory=inventory).violations)
            for tc in cases_of(bundle)}


def reference(bundle) -> dict[str, list[str]]:
    """code -> the reference messages of the three rules (E-ROE-PLATFORM: its testcase rule only)."""
    out: dict[str, list[str]] = {code: [] for code in CODES}
    for issue in unquarantined(bundle, checks_roe.g_roe):
        if issue.code == "E-ROE-PLATFORM" and "only S0 is allowed there" not in issue.msg:
            continue
        if issue.code in out:
            out[issue.code].append(issue.msg)
    return out


def flagged(by_case: dict[str, set[str]], code: str) -> set[str]:
    return {tc for tc, codes in by_case.items() if code in codes}


# ---------------------------------------------------------------- the alterations
def no_whoami(role: str) -> Callable[[Any], None]:
    def change(bundle):
        for r in doc(bundle, "roe.yaml").data["test_roles"]:
            if r["role"] == role:
                r.pop("whoami", None)
    return change


def on_shared_platform(*, technical_proof: bool) -> Callable[[Any], None]:
    def change(bundle):
        roe = doc(bundle, "roe.yaml").data
        target = next(t for t in roe["targets"] if t["id"] == "tgt-staging-api")
        target["base_url"] = SHARED_HOST
        target["ownership_proof"] = {"method": "platform_project", "platform": "vercel", "project_ref": "prj_acme_invoices",
                                     "evidence_ref": "vault://engagements/eng-acme-invoices-2026q4/vercel-project"}
        if technical_proof:
            target["ownership_proof"]["technical_proof"] = {
                "method": "response_header", "token_ref": "vault://engagements/eng-acme-invoices-2026q4/ownership-token"}
        roe["platform_policies"] = [{"platform": "vercel", "accepted_by": roe["signatories"][0]["person_id"]}]
    return change


def writing_get(*, declared: bool) -> Callable[[Any], None]:
    def change(bundle):
        for ep in doc(bundle, "inventory.example.json").data["endpoints"]:
            if (ep.get("method"), ep.get("path")) == ("GET", "/api/invoices"):
                ep["writes"] = True
        if declared:
            doc(bundle, "seed-manifest.yaml").data.setdefault("state_changing_reads", []).append(
                {"target_id": "tgt-staging-api", "method": "GET", "path_template": "/api/invoices"})
    return change


def writing_endpoint_read_only(bundle) -> None:
    doc(bundle, "seed-manifest.yaml").data.setdefault("read_only_endpoints", []).append(
        {"target_id": "tgt-staging-api", "method": "PUT", "path_template": "/api/invoices/{invoice}"})


CASES: dict[str, tuple[Callable[[Any], None], str | None]] = {
    "whoami removed from a used role": (no_whoami("tenantA_user"), "E-ROE-WHOAMI"),
    "whoami removed from a role testcases use with another": (no_whoami("U1"), "E-ROE-WHOAMI"),
    "shared platform without technical_proof": (on_shared_platform(technical_proof=False), "E-ROE-PLATFORM"),
    "shared platform with technical_proof": (on_shared_platform(technical_proof=True), None),
    "a GET that writes, not declared": (writing_get(declared=False), "E-SEED-SIDE-EFFECT"),
    "a GET that writes, declared": (writing_get(declared=True), None),
    "a writing endpoint listed read-only": (writing_endpoint_read_only, "E-SEED-SIDE-EFFECT"),
}


def test_the_example_bundle_breaks_none_of_the_three_rules(base_bundle):
    assert all(not msgs for msgs in reference(base_bundle).values())
    assert all(not codes for codes in runtime(base_bundle.clone()).values())


@pytest.mark.parametrize("name", list(CASES))
def test_b3_refuses_what_the_reference_refuses(name, base_bundle):
    change, code = CASES[name]
    bundle = base_bundle.clone()
    change(bundle)
    ref, got = reference(bundle), runtime(bundle)
    for each in CODES:
        assert bool(ref[each]) is (each == code), (each, ref[each])
        assert bool(flagged(got, each)) is (each == code), (each, got)


def test_whoami_refuses_exactly_the_testcases_that_use_the_role(base_bundle):
    bundle = base_bundle.clone()
    no_whoami("U1")(bundle)
    users = {tc["testcase_id"] for tc in cases_of(bundle) if "U1" in (tc.get("data_needed") or {}).get("roles", [])}
    assert users and flagged(runtime(bundle), "E-ROE-WHOAMI") == users


def test_a_shared_platform_target_refuses_the_testcases_above_s0_the_reference_names(base_bundle):
    bundle = base_bundle.clone()
    put_in(next(tc for tc in cases_of(bundle) if tc["testcase_id"] == "TC-012-01"))     # as a test that writes: S1
    on_shared_platform(technical_proof=False)(bundle)
    named = {tc["testcase_id"] for tc in cases_of(bundle) if any(tc["testcase_id"] in m for m in reference(bundle)["E-ROE-PLATFORM"])}
    got = flagged(runtime(bundle), "E-ROE-PLATFORM")
    assert got == named and len(got) >= 2
    s0 = [tc["testcase_id"] for tc in cases_of(bundle) if tc.get("safety_class_computed") == "S0" and "tgt-staging-api" in tc["target_ids"]]
    assert s0 and not set(s0) & got                                    # S0 stays allowed there


def test_the_class_judged_is_the_one_b3_computes_not_the_one_the_testcase_claims(base_bundle):
    bundle = base_bundle.clone()
    put_in(next(tc for tc in cases_of(bundle) if tc["testcase_id"] == "TC-012-01"))     # as a test that writes: S1
    on_shared_platform(technical_proof=False)(bundle)
    tc = next(tc for tc in cases_of(bundle) if tc["testcase_id"] == "TC-012-01")
    tc["safety_class_computed"] = "S0"                                  # an LLM-written testcase may say anything
    res = validate_b3_artifact(testcase=tc, roe=doc(bundle, "roe.yaml").data, tools=TOOLS,
                               manifest=PinnedSeedManifest.unverified_for_test(doc(bundle, "seed-manifest.yaml").data),
                               inventory=doc(bundle, "inventory.example.json").data)
    assert res.safety_class == "S1"
    assert "E-ROE-PLATFORM" in codes_of(res.violations) and res.ok is False


def test_an_inventory_the_seed_manifest_misreads_refuses_every_testcase(base_bundle):
    bundle = base_bundle.clone()
    writing_get(declared=False)(bundle)
    got = runtime(bundle)
    assert got and all("E-SEED-SIDE-EFFECT" in codes for codes in got.values())
    assert all(not codes for codes in runtime(bundle, with_inventory=False).values())   # without the inventory: not checked


def test_paths_are_compared_by_shape():
    """/api/invoices/{id} in W0 and /api/invoices/{invoice} in the manifest are the same endpoint."""
    inventory = {"endpoints": [{"method": "GET", "path": "/api/invoices/{id}", "writes": True}]}
    declared = {"state_changing_reads": [{"method": "GET", "path_template": "/api/invoices/{invoice}"}]}
    assert roe_rules.seed_side_effect_problems(inventory, declared) == []
    assert len(roe_rules.seed_side_effect_problems(inventory, {})) == 1
    read_only = {"state_changing_reads": declared["state_changing_reads"],
                 "read_only_endpoints": [{"method": "GET", "path_template": "/api/invoices/{x}"}]}
    assert [p.rsplit("(", 1)[1] for p in roe_rules.seed_side_effect_problems(inventory, read_only)] == ["E-SEED-SIDE-EFFECT)"]


# ---------------------------------------------------------------- code review of PR #296
def test_the_reads_the_inventory_proves_come_only_with_the_inventory(base_bundle):
    """B3 took proven_reads apart from the inventory: a caller could classify by the inventory and skip the check that
    the seed manifest reads it right. The reads are now derived from `inventory` itself, as the reference does."""
    assert "proven_reads" not in inspect.signature(validate_b3_artifact).parameters
    inventory = doc(base_bundle, "inventory.example.json").data
    assert roe_rules.proven_reads(inventory) == proven_reads(base_bundle) != set()
    unknown = {"endpoints": [{"method": "GET", "path": "/a", "writes": True}, {"method": "HEAD", "path": "/b", "writes": None},
                             {"method": "POST", "path": "/c", "writes": False}, {"method": "GET", "path": "/d/{id}", "writes": False}]}
    assert roe_rules.proven_reads(unknown) == {("GET", "/d/{}")}           # a write, an unknown and a POST prove nothing


def test_a_read_the_inventory_proves_is_s0_only_while_the_manifest_reads_it_right(base_bundle):
    bundle = base_bundle.clone()
    tc = next(tc for tc in cases_of(bundle) if tc["testcase_id"] == "TC-033-01")
    roe, manifest = doc(bundle, "roe.yaml").data, PinnedSeedManifest.unverified_for_test(doc(bundle, "seed-manifest.yaml").data)
    inventory = doc(bundle, "inventory.example.json").data
    proven = validate_b3_artifact(testcase=tc, roe=roe, tools=TOOLS, manifest=manifest, inventory=inventory)
    assert (proven.safety_class, proven.ok) == ("S0", True)
    unproven = validate_b3_artifact(testcase=tc, roe=roe, tools=TOOLS, manifest=manifest)
    assert unproven.safety_class != "S0"                                # the S0 rests on the inventory
    writing_get(declared=False)(bundle)
    misread = validate_b3_artifact(testcase=tc, roe=roe, tools=TOOLS, manifest=manifest, inventory=inventory)
    assert misread.ok is False and "E-SEED-SIDE-EFFECT" in codes_of(misread.violations)


@pytest.mark.parametrize("bad", [[{"id": "tgt-staging-api"}], ["tgt-staging-api", ["tgt-staging-api"]], [None, 7]],
                         ids=["a dict", "a list", "no strings"])
def test_target_ids_that_are_not_strings_are_refused_not_raised(bad, base_bundle):
    """On main the classifier made such a testcase S3; the shared-platform rule then built set(target_ids) and raised."""
    bundle = base_bundle.clone()
    on_shared_platform(technical_proof=False)(bundle)
    tc = dict(next(tc for tc in cases_of(bundle) if tc["testcase_id"] == "TC-012-01"), target_ids=bad)
    try:
        res = validate_b3_artifact(testcase=tc, roe=doc(bundle, "roe.yaml").data, tools=TOOLS,
                                   manifest=PinnedSeedManifest.unverified_for_test(doc(bundle, "seed-manifest.yaml").data))
    except TypeError as error:                                          # a crash is the defect, asserted as such
        raise AssertionError(f"validate_b3_artifact raised {error!r} instead of refusing the testcase") from error
    assert res.safety_class == "S3" and res.ok is False
