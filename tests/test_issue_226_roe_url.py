# SPDX-License-Identifier: Apache-2.0
"""Issue #226 follow-up: `vibecheck roe verify` applies the ROE URL rule of the reference validator (E-ROE-URL, docs/08
section 2.5: `targets[].base_url` and `stop_conditions.health_url` are https://; http:// only for localhost,
127.0.0.1 and [::1]; no backslash, no userinfo) and refuses an `exclusions.hosts` entry written as an IPv4 address
in hexadecimal or leading-zero form, which `safety.host_matches` never matches and so excludes nothing.

`vchlib.report.url_problem` is the reference; the runtime had no such check, so a signed ROE with a plain-http
staging target passed `roe verify`.
"""

import json
import pathlib

import pytest
import yaml
from vchlib import report as reference
from vchlib import safety as reference_safety

import vibecheck.__main__ as cli
import vibecheck.policy as policy
from vibecheck.keys import crypto

ROOT = pathlib.Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "docs" / "examples"
KEYS = ROOT / "tests" / "fixtures" / "TEST_ONLY_private_keys"
AT = "2026-10-05T21:00:00+08:00"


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
                                 at=AT, allow_test_keys=True)
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"verify_roe raised {error!r}")


def with_base_url(url: str):
    def change(doc):
        next(t for t in doc["targets"] if t.get("kind") == "http")["base_url"] = url
    return change


def with_health_url(url: str):
    def change(doc):
        doc.setdefault("stop_conditions", {})["health_url"] = url
    return change


def with_excluded_host(host: str):
    def change(doc):
        doc.setdefault("exclusions", {}).setdefault("hosts", []).append(host)
    return change


REFUSED_URLS = ["http://staging.example.com", "http://10.0.0.5:8080", "HTTP://staging.example.com", "http://127.0.0.2",
                "http://localhost.example.com", "https://user:pw@staging.example.com", "https://staging.example.com@evil.example"]
ADMITTED_URLS = ["https://staging.example.com", "HTTPS://staging.example.com/app", "https://staging.example.com/#frag",
                 "http://localhost:8080", "http://LOCALHOST:8080", "http://127.0.0.1", "http://[::1]:3000"]


def test_roe_verify_passes_the_unchanged_example(tmp_path):
    result = verify(resigned(tmp_path, lambda doc: None))
    assert result.ok and result.exit_code == 0, result.problems


@pytest.mark.parametrize("url", REFUSED_URLS)
def test_roe_verify_refuses_a_base_url_the_reference_refuses(tmp_path, url):
    assert reference.url_problem(url) is not None
    result = verify(resigned(tmp_path, with_base_url(url)))
    assert result.exit_code == 5 and any("base_url" in p and "E-ROE-URL" in p for p in result.problems), result.problems


@pytest.mark.parametrize("url", ADMITTED_URLS)
def test_roe_verify_admits_a_base_url_the_reference_admits(tmp_path, url):
    assert reference.url_problem(url) is None
    result = verify(resigned(tmp_path, with_base_url(url)))
    assert not any("E-ROE-URL" in p for p in result.problems), result.problems
    assert result.ok, result.problems


@pytest.mark.parametrize("url", [u + "/health" for u in REFUSED_URLS[:4]] + ["https://user:pw@h.example/health"])
def test_roe_verify_refuses_a_health_url_the_reference_refuses(tmp_path, url):
    assert reference.url_problem(url) is not None
    result = verify(resigned(tmp_path, with_health_url(url)))
    assert result.exit_code == 5 and any("health_url" in p and "E-ROE-URL" in p for p in result.problems), result.problems


@pytest.mark.parametrize("url", ["https://staging.example.com/health", "http://localhost:8080/health", "http://[::1]/health"])
def test_roe_verify_admits_a_health_url_the_reference_admits(tmp_path, url):
    assert reference.url_problem(url) is None
    result = verify(resigned(tmp_path, with_health_url(url)))
    assert result.ok, result.problems


def test_a_base_url_with_a_backslash_is_refused(tmp_path):
    url = "https://staging.example.com\\@evil.example"
    assert "backslash" in (reference.url_problem(url) or "")
    result = verify(resigned(tmp_path, with_base_url(url)))
    assert not result.ok and any("backslash" in p for p in result.problems), result.problems


@pytest.mark.parametrize("host", ["0x7f.0.0.1", "0177.0.0.1", "0x7f000001", "*.0x7f.0.0.1", "127.0.0.01"])
def test_roe_verify_refuses_an_exclusion_that_matches_no_host(tmp_path, host):
    assert reference_safety.host_excluded(host.removeprefix("*."), [host]) is False   # the entry does not match even itself
    result = verify(resigned(tmp_path, with_excluded_host(host)))
    assert result.exit_code == 5 and any("exclusions.hosts entry" in p for p in result.problems), result.problems


@pytest.mark.parametrize("host", ["127.1", "2130706433", "10.0.0.5", "[::1]", "*.internal.example.com", "db.example.com"])
def test_roe_verify_admits_an_exclusion_that_can_match(tmp_path, host):
    result = verify(resigned(tmp_path, with_excluded_host(host)))
    assert result.ok, result.problems


def test_the_cli_refuses_a_plain_http_staging_target(tmp_path, capsys):
    path = resigned(tmp_path, with_base_url("http://staging.example.com"))
    try:
        code = cli.main(["roe", "verify", str(path), "--engagement", str(EXAMPLES / "engagement.yaml"),
                         "--key-registry", str(EXAMPLES / "key-registry.yaml"), "--toolkit", str(EXAMPLES / "toolkit.yaml"),
                         "--at", AT, "--allow-test-keys", "--json"])
    except Exception as error:
        pytest.fail(f"roe verify raised {error!r}")
    out = json.loads(capsys.readouterr().out)
    assert code == 5 and out["ok"] is False and any("E-ROE-URL" in p for p in out["problems"]), out
