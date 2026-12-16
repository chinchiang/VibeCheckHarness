# SPDX-License-Identifier: Apache-2.0
"""Issue #232: `vibecheck roe verify` applies the reference validator's ROE rules that the documents it loads decide.

A signed ROE with a stop condition looser than the toolkit default, a validity outside the engagement's, relay caps
above the toolkit's, another data class, inconsistent targets and more passed `roe verify` while
`tools/validate_schemas.py` refused it. `vibecheck.roe_rules` ports those rules; every case below is run through the
runtime and through the reference `checks_roe.g_roe` on the same altered documents.
"""

import copy
import pathlib

import pytest
import yaml
from conftest import doc, unquarantined
from vchlib import checks_roe

import vibecheck.policy as policy
from vibecheck import roe_rules
from vibecheck.keys import crypto, yamlstrict

ROOT = pathlib.Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "docs" / "examples"
VARIANTS = EXAMPLES / "variants"
KEYS = ROOT / "tests" / "fixtures" / "TEST_ONLY_private_keys"
AT = "2026-10-05T21:00:00+08:00"


def load(path: pathlib.Path) -> dict:
    return yamlstrict.load(path.read_text(encoding="utf-8"))


BASE = {name: load(EXAMPLES / f"{name}.yaml") for name in ("roe", "engagement", "toolkit", "key-registry", "tools")}


def http(d, i=0):
    return [t for t in d["targets"] if t["kind"] == "http"][i]


def database(d):
    return next(t for t in d["targets"] if t["kind"] == "database")


def set_in(*path, value):
    def change(d):
        node = d
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value
    return change


def also(*changes):
    def change(d):
        for one in changes:
            one(d)
    return change


POLICY = {"platform": "vercel", "accepted_by": "dave", "accepted_at": "2026-09-28T10:00:00+08:00",
          "policy_ref": "doc:vercel-aup", "policy_sha256": "sha256:" + "0" * 64}
PROJECT = {"method": "platform_project", "platform": "vercel", "project_ref": "prj_1", "evidence_ref": "doc:proof", "token_ref": None}

# (name, change to the ROE, reference error code the change must raise)
REFUSED = [
    ("engagement version", set_in("engagement", "version", value=2), "E-ROE-ENGAGEMENT"),
    ("validity reversed", also(set_in("validity", "not_before", value="2026-10-31T23:59:59+08:00"),
                               set_in("validity", "not_after", value="2026-10-01T00:00:00+08:00")), "E-ROE-VALIDITY"),
    ("validity equal", set_in("validity", "not_after", value="2026-10-01T00:00:00+08:00"), "E-ROE-VALIDITY"),
    ("validity starts before the engagement", set_in("validity", "not_before", value="2026-09-19T23:59:59+08:00"), "E-ROE-VALIDITY"),
    ("validity ends after the engagement", set_in("validity", "not_after", value="2026-11-01T00:00:00+08:00"), "E-ROE-VALIDITY"),
    ("stop ratio looser", set_in("stop_conditions", "max_5xx_ratio", value=0.06), "E-ROE-STOP"),
    ("stop latency looser", set_in("stop_conditions", "max_p95_latency_ms", value=3001), "E-ROE-STOP"),
    ("stop min_window_requests higher", set_in("stop_conditions", "min_window_requests", value=21), "E-ROE-STOP"),
    ("stop 429 count looser", set_in("stop_conditions", "rate_limited_429", value={"count": 4, "window_seconds": 60, "sustain_minutes": 5}), "E-ROE-STOP"),
    ("stop 429 window shorter", set_in("stop_conditions", "rate_limited_429", value={"count": 3, "window_seconds": 59, "sustain_minutes": 5}), "E-ROE-STOP"),
    ("stop contacts empty", set_in("stop_conditions", "contacts", value=[]), "E-ROE-STOP"),
    ("relay turns above the toolkit", set_in("relay", "max_turns", value=11), "E-ROE-RELAY"),
    ("relay spend per job above the toolkit", set_in("relay", "max_spend_usd_per_job", value=2.5), "E-ROE-RELAY"),
    ("relay spend per run above the toolkit", set_in("relay", "max_spend_usd_per_run", value=21), "E-ROE-RELAY"),
    ("relay adaptive outside full", set_in("relay", "mode", value="adaptive"), "E-ROE-RELAY-MODE"),
    ("data class differs", set_in("data_handling", "data_class", value="P"), "E-ROE-DATA-CLASS"),
    ("retention above the toolkit maximum", set_in("data_handling", "retention_days", value=91), "E-RETENTION"),
    ("upstream terms confirmed by a stranger", lambda d: d["upstream_llm_providers"][0].__setitem__("terms_confirmed_by", "nobody"), "E-PERSON-UNKNOWN"),
    ("duplicate target id", lambda d: http(d, 2).__setitem__("id", http(d, 0)["id"]), "E-ROE-TARGETS"),
    ("http target with an endpoint", lambda d: http(d).__setitem__("endpoint", "x.example.com:1"), "E-ROE-TARGETS"),
    ("database target with a base_url", lambda d: database(d).__setitem__("base_url", "https://db.staging.example.com"), "E-ROE-TARGETS"),
    ("login target unknown", lambda d: d["test_roles"][0]["login"].__setitem__("target_id", "tgt-nope"), "E-ROE-TARGETS"),
    ("build identity with an extra field", lambda d: http(d)["build_identity"].__setitem__("path", "/version"), "E-ROE-TARGETS"),
    ("build identity missing its field", lambda d: http(d)["build_identity"].__setitem__("header_name", None), "E-ROE-TARGETS"),
    ("database target proved by dns_txt", lambda d: database(d)["ownership_proof"].__setitem__("method", "dns_txt"), "E-ROE-TARGETS"),
    ("http target proved by db_comment", lambda d: http(d)["ownership_proof"].__setitem__("method", "db_comment"), "E-ROE-TARGETS"),
    ("ownership proof without a token", lambda d: http(d)["ownership_proof"].__setitem__("token_ref", None), "E-ROE-TARGETS"),
    ("edge range on a database target", lambda d: database(d).__setitem__("edge_ip_ranges", ["151.101.0.0/22"]), "E-ROE-EDGE-RANGE"),
    ("private edge range", lambda d: http(d).__setitem__("edge_ip_ranges", ["10.0.0.0/8"]), "E-ROE-EDGE-RANGE"),
    ("db_access endpoint string differs", set_in("db_access", "endpoint", value="DB.staging.example.com:5432"), "E-ROE-DB"),
    ("db_access points at an http target", set_in("db_access", "target_id", value="tgt-staging-api"), "E-ROE-DB"),
    ("db_access not attested", set_in("db_access", "oracle_readonly_attested", value=False), "E-ROE-DB"),
    ("allowed tool unknown", lambda d: d["activities"]["allowed_tools"].append("notatool"), "E-ROE-TOOLS"),
    ("denied mode unregistered", lambda d: d["activities"]["denied_modes"].append("zap:nomode"), "E-ROE-TOOLS"),
    ("incident response missing", set_in("incident_response", value=None), "E-ROE-INCIDENT"),
    ("incident contact is a stranger", set_in("incident_response", "contacts", value=["dave", "nobody"]), "E-ROE-INCIDENT"),
    ("incident contacts empty", set_in("incident_response", "contacts", value=[]), "E-ROE-INCIDENT"),
    ("incident covers incomplete", set_in("incident_response", "covers", value=["data_exposure", "staging_outage"]), "E-ROE-INCIDENT"),
    ("legal review attested after the start", set_in("legal_review", "attested_at", value="2026-10-01T00:00:01+08:00"), "E-L4"),
    ("legal review expires before the end", set_in("legal_review", "expires_at", value="2026-10-31T23:59:58+08:00"), "E-L4"),
    ("shared platform without a policy", lambda d: http(d).__setitem__("base_url", "https://acme-staging.vercel.app"), "E-ROE-PLATFORM"),
    ("shared platform proved by dns_txt", also(lambda d: http(d).__setitem__("base_url", "https://acme-staging.vercel.app"),
                                               set_in("platform_policies", value=[POLICY])), "E-ROE-PLATFORM"),
    ("shared platform proved by dns_txt naming the platform", also(lambda d: http(d).__setitem__("base_url", "https://acme-staging.vercel.app"),
                                                                   lambda d: http(d)["ownership_proof"].__setitem__("platform", "vercel"),
                                                                   set_in("platform_policies", value=[POLICY])), "E-ROE-PLATFORM"),
    ("shared platform with a project proof but no policy", also(lambda d: http(d).__setitem__("base_url", "https://acme-staging.vercel.app"),
                                                                lambda d: http(d).__setitem__("ownership_proof", dict(PROJECT))), "E-ROE-PLATFORM"),
    ("shared platform proved for another platform", also(lambda d: http(d).__setitem__("base_url", "https://acme-staging.vercel.app"),
                                                         lambda d: http(d).__setitem__("ownership_proof", dict(PROJECT, platform="netlify")),
                                                         set_in("platform_policies", value=[POLICY])), "E-ROE-PLATFORM"),
    ("platform project without evidence", lambda d: http(d).__setitem__("ownership_proof", dict(PROJECT, evidence_ref=None)), "E-ROE-PLATFORM"),
    ("platform policy accepted by a stranger", set_in("platform_policies", value=[dict(POLICY, accepted_by="nobody")]), "E-ROE-PLATFORM"),
    ("technical proof of the wrong kind", also(lambda d: http(d).__setitem__("base_url", "https://acme-staging.vercel.app"),
                                               lambda d: http(d).__setitem__("ownership_proof", dict(PROJECT, technical_proof={"method": "db_comment", "token_ref": "vault://t"})),
                                               set_in("platform_policies", value=[POLICY])), "E-ROE-PLATFORM"),
]

# (name, change, code that must NOT be raised): values on the allowed side of each boundary
ADMITTED = [
    ("unchanged", lambda d: None, None),
    ("validity equal to the engagement's", set_in("validity", "not_before", value="2026-09-20T00:00:00+08:00"), "E-ROE-VALIDITY"),
    ("stop ratio stricter", set_in("stop_conditions", "max_5xx_ratio", value=0.01), "E-ROE-STOP"),
    ("stop ratio equal to the default", set_in("stop_conditions", "max_5xx_ratio", value=0.05), "E-ROE-STOP"),
    ("stop 429 window longer", set_in("stop_conditions", "rate_limited_429", value={"count": 2, "window_seconds": 120, "sustain_minutes": 5}), "E-ROE-STOP"),
    ("relay caps at the toolkit's", also(set_in("relay", "max_turns", value=10), set_in("relay", "max_spend_usd_per_run", value=20)), "E-ROE-RELAY"),
    ("retention at the toolkit maximum", set_in("data_handling", "retention_days", value=90), "E-RETENTION"),
    ("public edge range on an http target", lambda d: http(d).__setitem__("edge_ip_ranges", ["151.101.0.0/22"]), "E-ROE-EDGE-RANGE"),
    ("build identity none", lambda d: http(d).__setitem__("build_identity", {"method": "none", "header_name": None, "path": None, "json_pointer": None}), "E-ROE-TARGETS"),
    ("legal review attested at the start", set_in("legal_review", "attested_at", value="2026-10-01T00:00:00+08:00"), "E-L4"),
    ("legal review expires at the end", set_in("legal_review", "expires_at", value="2026-10-31T23:59:59+08:00"), "E-L4"),
    ("incident contacts reordered", set_in("incident_response", "contacts", value=["carol"]), "E-ROE-INCIDENT"),
    ("shared platform with a project proof and a policy",
     also(lambda d: http(d).__setitem__("base_url", "https://acme-staging.vercel.app"),
          lambda d: http(d).__setitem__("ownership_proof", dict(PROJECT, technical_proof={"method": "response_header", "token_ref": "vault://t"})),
          set_in("platform_policies", value=[POLICY])), "E-ROE-PLATFORM"),
    ("no db_access", set_in("db_access", value=None), "E-ROE-DB"),
]

PORTED = {code for _, _, code in REFUSED}


def altered(change) -> dict:
    roe = copy.deepcopy(BASE["roe"])
    change(roe)
    return roe


def runtime_codes(roe: dict, **other) -> set[str]:
    docs = dict(BASE, **other)
    try:
        problems = roe_rules.roe_problems(roe, docs["engagement"], docs["toolkit"], docs["key-registry"], docs["tools"])
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"roe_problems raised {error!r}")
    assert all(p.endswith(")") and "(E-" in p for p in problems), problems
    return {p.rsplit("(", 1)[1].rstrip(")") for p in problems}


def reference_codes(bundle, roe: dict) -> set[str]:
    doc(bundle, "roe.yaml").data.clear()
    doc(bundle, "roe.yaml").data.update(copy.deepcopy(roe))
    return {issue.code for issue in unquarantined(bundle, checks_roe.g_roe)}


def test_the_cases_cover_every_ported_code_and_both_sides():
    assert PORTED == {"E-ROE-ENGAGEMENT", "E-ROE-VALIDITY", "E-ROE-STOP", "E-ROE-RELAY", "E-ROE-RELAY-MODE", "E-ROE-DATA-CLASS",
                      "E-RETENTION", "E-PERSON-UNKNOWN", "E-ROE-TARGETS", "E-ROE-EDGE-RANGE", "E-ROE-DB", "E-ROE-TOOLS",
                      "E-ROE-INCIDENT", "E-L4", "E-ROE-PLATFORM"}
    assert len(REFUSED) >= 40 and len(ADMITTED) >= 10


def test_the_example_roe_has_no_problem(b):
    assert runtime_codes(BASE["roe"]) == set()
    assert reference_codes(b, BASE["roe"]) & PORTED == set()


@pytest.mark.parametrize("name,change,code", REFUSED, ids=[c[0] for c in REFUSED])
def test_the_runtime_refuses_what_the_reference_refuses(b, name, change, code):
    roe = altered(change)
    assert code in reference_codes(b, roe), "the case does not exercise the reference rule"
    assert code in runtime_codes(roe)


@pytest.mark.parametrize("name,change,code", REFUSED + ADMITTED, ids=[c[0] for c in REFUSED + ADMITTED])
def test_the_runtime_and_the_reference_raise_the_same_ported_codes(b, name, change, code):
    roe = altered(change)
    assert runtime_codes(roe) == reference_codes(b, roe) & PORTED


@pytest.mark.parametrize("name,change,code", ADMITTED, ids=[c[0] for c in ADMITTED])
def test_the_runtime_admits_the_allowed_side_of_each_boundary(name, change, code):
    assert code not in runtime_codes(altered(change))


def test_without_tools_yaml_only_the_tool_rule_is_skipped():
    roe = altered(also(lambda d: d["activities"]["allowed_tools"].append("notatool"), set_in("relay", "max_turns", value=11)))
    assert runtime_codes(roe) == {"E-ROE-TOOLS", "E-ROE-RELAY"}
    assert runtime_codes(roe, tools=None) == {"E-ROE-RELAY"}


def test_adaptive_relay_is_allowed_in_the_full_profile():
    roe = altered(set_in("relay", "mode", value="adaptive"))
    assert runtime_codes(roe, engagement=dict(BASE["engagement"], assurance_profile="full")) == set()
    assert runtime_codes(roe, engagement=dict(BASE["engagement"], assurance_profile="lite")) == {"E-ROE-RELAY-MODE"}


def test_a_service_identity_is_not_a_person():
    registry = copy.deepcopy(BASE["key-registry"])
    services = [e["person_id"] for e in registry["entries"] if "z3_executor" in e.get("roles", [])]
    assert services, "the example registry has a z3_executor identity"
    assert not set(services) & roe_rules.registry_persons(registry)
    roe = altered(set_in("incident_response", "contacts", value=[services[0]]))
    assert runtime_codes(roe) == {"E-ROE-INCIDENT"}


def test_a_version_mismatch_is_reported_once_when_the_id_also_differs():
    """policy.verify_roe already reports a wrong engagement id; the ported rule adds only the version."""
    assert "E-ROE-ENGAGEMENT" not in runtime_codes(altered(also(set_in("engagement", "id", value="eng-other"), set_in("engagement", "version", value=2))))


# ---- end to end through `roe verify` ---------------------------------------------------------------------------------

def resigned(tmp_path: pathlib.Path, change) -> pathlib.Path:
    roe = yaml.safe_load((EXAMPLES / "roe.yaml").read_text(encoding="utf-8"))
    change(roe)
    roe["signatures"] = [crypto.sign_document(roe, pid, crypto.load_private_pem(KEYS / f"{pid}.TEST_ONLY.pem"))
                         for pid in ("alice", "carol", "dave", "grace")]
    path = tmp_path / "roe.yaml"
    path.write_text(yaml.safe_dump(roe, allow_unicode=True), encoding="utf-8")
    return path


def verify(path: pathlib.Path, *, tools: bool = True) -> policy.PolicyResult:
    try:
        return policy.verify_roe(path, engagement_path=EXAMPLES / "engagement.yaml", registry_path=EXAMPLES / "key-registry.yaml",
                                 toolkit_path=EXAMPLES / "toolkit.yaml", tools_path=EXAMPLES / "tools.yaml" if tools else None,
                                 licenses_path=EXAMPLES / "licenses.yaml" if tools else None, at=AT, allow_test_keys=True)
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"verify_roe raised {error!r}")


def test_roe_verify_passes_the_unchanged_example(tmp_path):
    result = verify(resigned(tmp_path, lambda d: None))
    assert result.ok and result.exit_code == 0, result.problems


END_TO_END = [c for c in REFUSED if c[0] in {
    "engagement version", "validity ends after the engagement", "stop ratio looser", "stop 429 window shorter",
    "relay turns above the toolkit", "relay adaptive outside full", "data class differs", "duplicate target id",
    "db_access endpoint string differs", "allowed tool unknown", "incident covers incomplete",
    "legal review expires before the end", "shared platform without a policy", "upstream terms confirmed by a stranger"}]


def test_the_end_to_end_cases_were_all_found():
    assert len(END_TO_END) == 14


@pytest.mark.parametrize("name,change,code", END_TO_END, ids=[c[0] for c in END_TO_END])
def test_roe_verify_refuses_a_signed_roe_that_breaks_a_ported_rule(tmp_path, name, change, code):
    result = verify(resigned(tmp_path, change))
    assert not result.ok and result.exit_code == 5, result.problems
    assert any(p.endswith(f"({code})") for p in result.problems), result.problems


def test_roe_verify_without_tools_yaml_does_not_apply_the_tool_rule(tmp_path):
    path = resigned(tmp_path, lambda d: d["activities"]["allowed_tools"].append("notatool"))
    assert verify(path, tools=False).ok
    assert not verify(path).ok


@pytest.mark.parametrize("variant", ["edge", "lite", "suspend"])
def test_the_variant_roes_have_no_problem(variant):
    overlay = VARIANTS / variant / "docs" / "examples"

    def pick(name):
        return load(overlay / name if (overlay / name).is_file() else EXAMPLES / name)

    assert (overlay / "roe.yaml").is_file()
    assert roe_rules.roe_problems(pick("roe.yaml"), pick("engagement.yaml"), pick("toolkit.yaml"), pick("key-registry.yaml"),
                                  pick("tools.yaml")) == []
