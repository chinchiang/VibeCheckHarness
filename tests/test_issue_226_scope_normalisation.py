# SPDX-License-Identifier: Apache-2.0
"""Issue #226 item 1: the Scope Proxy and the ROE checks compare hosts and paths with vibecheck.safety, the port of
tools/vchlib/safety.py (docs/08 sections 2.4 and 11.7: one normalisation).

`policy.py` had its own `norm_host`, which compared IP literals as strings: an ROE that excluded `127.0.0.1` still
admitted a target written `127.1`, `2130706433` or `[::ffff:127.0.0.1]`, and an exclusion written `[::1]` matched
nothing. `vchlib.safety` is the reference; every case below is answered the way it answers.
"""

import pathlib

import pytest
import yaml
from vchlib import safety as reference

import vibecheck.policy as policy
from vibecheck import safety
from vibecheck.errors import PolicyDenied, ScopeViolation
from vibecheck.gateway import client as gateway_client
from vibecheck.keys import crypto
from vibecheck.nodes import b1_modeling, b3_artifacts
from vibecheck.scope_proxy import B1CrawlRule, ScopeProxy
from vibecheck.scope_proxy import proxy as proxy_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "docs" / "examples"
KEYS = ROOT / "tests" / "fixtures" / "TEST_ONLY_private_keys"

# (host as the ROE target and the request write it, host as exclusions.hosts writes it)
SAME_ADDRESS = [
    ("127.1", "127.0.0.1"),
    ("2130706433", "127.0.0.1"),
    ("[::ffff:10.0.0.5]", "10.0.0.5"),
    ("[0:0:0:0:0:0:0:1]", "::1"),
    ("[::1]", "[::1]"),
    ("[::1]", "0:0:0:0:0:0:0:1"),
    ("10.0.0.5", "::ffff:10.0.0.5"),
    ("API.Example.com.", "api.example.com"),
    ("sub.example.com", "*.Example.COM."),
]
AMBIGUOUS = ["0x7f.0.0.1", "0177.0.0.1", "0x7f000001", "127.0.0.01"]
OTHER_ADDRESS = [("127.0.0.2", "127.0.0.1"), ("10.0.0.6", "::ffff:10.0.0.5"), ("example.com", "*.example.com")]


def roe_of(host: str, excluded: list[str], paths: tuple[str, ...] = ()) -> dict:
    return {"targets": [{"id": "tgt", "kind": "http", "base_url": f"http://{host}:8080"}],
            "exclusions": {"hosts": excluded, "paths": list(paths)}}


def resolves(roe: dict, url: str) -> bool:
    try:
        policy.resolve_target(roe, url)
    except (ScopeViolation, PolicyDenied):
        return False
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"resolve_target raised {error!r} for {url!r}")
    return True


def crawl_allowed(host: str, excluded: list[str], path: str = "/x", paths: tuple[str, ...] = ()) -> bool:
    base = f"http://{host}:8080"
    try:
        rule = B1CrawlRule(target_id="tgt", base_url=base, excluded_hosts=tuple(excluded), excluded_paths=paths)
        return ScopeProxy(rule).check_b1_request("GET", base + path).allowed
    except Exception as error:
        pytest.fail(f"check_b1_request raised {error!r} for {base + path!r}")


@pytest.mark.parametrize("host, excluded", SAME_ADDRESS)
def test_an_excluded_address_is_refused_however_the_target_spells_it(host, excluded):
    assert reference.host_excluded(reference.host_of(f"http://{host}:8080"), [excluded]) is True
    assert resolves(roe_of(host, [excluded]), f"http://{host}:8080/x") is False


@pytest.mark.parametrize("host, excluded", SAME_ADDRESS)
def test_the_crawl_proxy_refuses_an_excluded_address_however_it_is_spelled(host, excluded):
    assert crawl_allowed(host, [excluded]) is False


@pytest.mark.parametrize("host, excluded", OTHER_ADDRESS)
def test_an_address_that_is_not_excluded_still_resolves(host, excluded):
    assert reference.host_excluded(reference.host_of(f"http://{host}:8080"), [excluded]) is False
    assert resolves(roe_of(host, [excluded]), f"http://{host}:8080/x") is True
    assert crawl_allowed(host, [excluded]) is True


@pytest.mark.parametrize("host", AMBIGUOUS)
def test_a_host_in_hexadecimal_or_leading_zero_form_is_refused(host):
    assert reference.ambiguous_ip_host(host) and reference.host_of(f"http://{host}:8080") is None
    assert resolves(roe_of(host, []), f"http://{host}:8080/x") is False
    assert crawl_allowed(host, []) is False


@pytest.mark.parametrize("host", AMBIGUOUS)
def test_an_ambiguous_request_host_does_not_reach_a_plainly_written_target(host):
    assert resolves(roe_of("127.0.0.1", []), f"http://{host}:8080/x") is False
    rule = B1CrawlRule(target_id="tgt", base_url="http://127.0.0.1:8080", same_origin_only=False)
    assert ScopeProxy(rule).check_b1_request("GET", f"http://{host}:8080/x").allowed is False


def test_two_spellings_of_one_address_are_one_target():
    assert resolves(roe_of("127.0.0.1", []), "http://127.1:8080/x") is True
    assert resolves(roe_of("[::1]", []), "http://[0:0:0:0:0:0:0:1]:8080/x") is True
    rule = B1CrawlRule(target_id="tgt", base_url="http://127.0.0.1:8080")
    assert ScopeProxy(rule).check_b1_request("GET", "http://127.1:8080/x").allowed is True


@pytest.mark.parametrize("path", ["/\uff41dmin/x", "/admin%09/x", "/admin%00/x", "/admin%7F/x", "/%EF%BD%81dmin/x", "/\ufb01le"])
def test_a_path_with_a_control_character_or_outside_nfkc_is_refused(path):
    from urllib.parse import unquote
    assert reference.path_chars_ok(unquote(path)) is False
    assert crawl_allowed("127.0.0.1", [], path) is False
    assert resolves(roe_of("127.0.0.1", []), "http://127.0.0.1:8080" + path) is False


@pytest.mark.parametrize("path", ["/\u4e2d\u6587/x", "/admin/x", "/caf\u00e9"])
def test_a_path_in_nfkc_form_is_still_served(path):
    assert crawl_allowed("127.0.0.1", [], path, paths=("/secret/*",)) is True
    assert resolves(roe_of("127.0.0.1", [], ("/secret/*",)), "http://127.0.0.1:8080" + path) is True


def test_a_placeholder_segment_in_a_request_counts_as_any_segment():
    assert reference.path_may_match("/{id}/billing", "/admin/billing") is True
    assert crawl_allowed("127.0.0.1", [], "/{id}/billing", paths=("/admin/billing",)) is False
    assert resolves(roe_of("127.0.0.1", [], ("/admin/billing",)), "http://127.0.0.1:8080/{id}/billing") is False


def test_the_runtime_keeps_no_second_copy_of_the_normalisation():
    for name in ("norm_host", "host_excluded", "norm_path", "path_matches_exclusion"):
        assert not hasattr(policy, name), f"policy.{name} is a second copy of vibecheck.safety"
    assert proxy_module.norm_host is safety.norm_host and proxy_module.host_excluded is safety.host_excluded
    assert proxy_module.path_may_match is safety.path_may_match
    assert proxy_module.normalize_for_match is safety.normalize_for_match
    assert b3_artifacts.norm_host is safety.norm_host and b3_artifacts.host_excluded is safety.host_excluded
    assert gateway_client.norm_host is safety.norm_host
    assert b1_modeling.norm_path is safety.normalize_for_match


@pytest.mark.parametrize("host, excluded", [*SAME_ADDRESS[:5], ("0x7f.0.0.1", "192.0.2.1")])
def test_b3_refuses_a_tool_argument_that_names_an_excluded_or_ambiguous_host(host, excluded):
    roe = {**roe_of(host, [excluded]), "allowed_safety_classes": ["S0", "S1"]}
    testcase = {"testcase_id": "TC-1", "request_allowlist": []}
    try:
        result = b3_artifacts.validate_b3_artifact(testcase=testcase, roe=roe, tools={"tools": {}}, tool_args=[f"http://{host}:8080/x"])
    except Exception as error:
        pytest.fail(f"validate_b3_artifact raised {error!r}")
    assert any("out-of-ROE host" in v for v in result.violations), result.violations


def resigned(tmp_path: pathlib.Path, change) -> pathlib.Path:
    doc = yaml.safe_load((EXAMPLES / "roe.yaml").read_text(encoding="utf-8"))
    change(doc)
    doc["signatures"] = [crypto.sign_document(doc, pid, crypto.load_private_pem(KEYS / f"{pid}.TEST_ONLY.pem"))
                         for pid in ("alice", "carol", "dave", "grace")]
    path = tmp_path / "roe.yaml"
    path.write_text(yaml.safe_dump(doc, allow_unicode=True), encoding="utf-8")
    return path


def verify(path: pathlib.Path) -> policy.PolicyResult:
    try:
        return policy.verify_roe(path, engagement_path=EXAMPLES / "engagement.yaml",
                                 registry_path=EXAMPLES / "key-registry.yaml", toolkit_path=EXAMPLES / "toolkit.yaml",
                                 at="2026-10-05T21:00:00+08:00", allow_test_keys=True)
    except Exception as error:
        pytest.fail(f"verify_roe raised {error!r}")


def http_target(doc: dict) -> dict:
    return next(t for t in doc["targets"] if t.get("kind") == "http")


def test_roe_verify_passes_the_unchanged_example(tmp_path):
    result = verify(resigned(tmp_path, lambda doc: None))
    assert result.ok, result.problems


@pytest.mark.parametrize("host, excluded", [("[::ffff:192.0.2.7]", "192.0.2.7"), ("[2001:db8:0:0:0:0:0:1]", "[2001:db8::1]"),
                                            ("[2001:db8::1]", "[2001:db8::1]")])
def test_roe_verify_refuses_a_target_the_roe_excludes_under_another_spelling(tmp_path, host, excluded):
    def change(doc):
        http_target(doc)["base_url"] = f"https://{host}"
        doc.setdefault("exclusions", {}).setdefault("hosts", []).append(excluded)
    result = verify(resigned(tmp_path, change))
    assert any("is in exclusions.hosts" in p for p in result.problems), result.problems


def test_roe_verify_refuses_an_ambiguous_target_host(tmp_path):
    def change(doc):
        http_target(doc)["base_url"] = "https://0x7f.0.0.1"
    result = verify(resigned(tmp_path, change))
    assert any("invalid HTTP base_url" in p for p in result.problems), result.problems
