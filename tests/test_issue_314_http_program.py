# SPDX-License-Identifier: Apache-2.0
"""#314: the program of an http:request testcase is data. B3, the executor and the reference validator read the same one, and
whatever cannot be run as it was approved is refused before the target is touched.

Before: tools.yaml had no such tool, and tool_binding.params could hold anything."""

import copy
import importlib
import json
import pathlib
import sys

import pytest
import yaml

from vibecheck.executor import http_program as programs
from vibecheck.executor.stop_conditions import StopConditionConfig, StopConditionMonitor
from vibecheck.keys.canonical import content_hash
from vibecheck.nodes import validate_b3_artifact
from vibecheck.runs.artifacts import PinnedSeedManifest

ROOT = pathlib.Path(__file__).resolve().parents[1]
CASE = json.loads((ROOT / "examples/invoices-app/testcase.cross-tenant-read.json").read_text(encoding="utf-8"))
ROE, SEEDS, TOOLS, TOOLKIT = (yaml.safe_load((ROOT / "docs/examples" / f"{n}.yaml").read_text(encoding="utf-8"))
                              for n in ("roe", "seed-manifest", "tools", "toolkit"))
ROE["activities"]["allowed_tools"].append("http")
READS = {("GET", "/api/invoices/{}")}
OK = [{"status_in": [200]}]


def case(change=None, *, rehash=True):
    tc = copy.deepcopy(CASE)
    if change:
        change(tc, tc["tool_binding"]["params"])
    if rehash:
        tc["artifact_sha256"] = content_hash(tc["tool_binding"]["params"])
    return tc


def said(change=None, *, roe=ROE, reads=READS, **options):
    return "; ".join(programs.problems(case(change, **options), roe, SEEDS, reads))


def test_the_example_can_be_run():
    assert said() == ""
    program = programs.load(CASE, SEEDS)
    assert [c.control_id for c in program.controls] == ["CTL-01", "CTL-02"]
    assert (program.test.path, program.test.headers, program.test.body) == ("/api/invoices/inv-b", (("X-Tenant", "tenant-a"),), None)


# ================================================================ refused
def params(path, value):
    """Set one field of the program: "test.request", "requests.0.headers"."""
    def change(tc, p):
        *way, last = path.split(".")
        for key in way:
            p = p[int(key)] if isinstance(p, list) else p[key]
        p[int(last) if isinstance(p, list) else last] = value
    return change


def field(**fields):
    return lambda tc, p: tc.update(fields)


def inside(name, **fields):
    return lambda tc, p: tc[name].update(fields)


def entry(**fields):
    return lambda tc, p: tc["request_allowlist"][0].update(fields)


REFUSED = {
    "adapter": (inside("tool_binding", adapter="playwright:api"), "no executor runs playwright:api"),
    "kind": (inside("tool_binding", kind="BUILTIN_CHECK"), "not BUILTIN_CHECK"),
    "oracle": (inside("oracle", types=["CANARY"]), "must be STATUS_AND_BODY alone"),
    "two_oracles": (inside("oracle", types=["STATUS_AND_BODY", "STATE_DIFF"]), "must be STATUS_AND_BODY alone"),
    "db_oracle": (inside("oracle", oracle_query_id="Q-u2-order"), "must be STATUS_AND_BODY alone"),
    "roles": (inside("data_needed", roles=["tenantA_user"]), "#313"),
    "multi_turn": (field(multi_turn=True), "relay"),
    "graphql": (entry(graphql_operation="query"), "#315"),
    "created": (entry(path="/api/invoices/{created:one}"), "#315"),
    "created_ref": (entry(object_refs=["{created:one}"]), "#315"),
    "action": (entry(server_action={"action_id": "abcdefgh", "args": []}), "#315"),
    "empty": (inside("tool_binding", params={}), "not a program: requests: Field required"),
    "unknown_field": (params("script", "rm -rf"), "not a program: script: Extra inputs"),
    "a_regex": (params("test.pass_when", [{"body_matches": ".*"}]), "test.pass_when.0.body_matches: Extra inputs"),
    "method": (params("requests.0.method", "TRACE"), "requests.0.method"),
    "path_query": (params("requests.0.path", "/api/invoices/inv-a?x=1"), "requests.0.path"),
    "no_condition": (params("test.pass_when", []), "test.pass_when"),
    "two_in_one": (params("controls.0.conditions", [{"status_in": [200], "body_contains": "x"}]), "exactly one of"),
    "none_in_one": (params("controls.0.conditions", [{"status_in": [200]}, {}]), "exactly one of"),
    "no_status": (params("test.pass_when", [{"body_lacks": "inv-b"}]), "test.pass_when: no condition on the status"),
    "error_status": (params("test.pass_when", [{"status_in": [403, 500]}]), "[500] are not in expected_error_statuses"),
    "rate_status": (params("controls.0.conditions", [{"status_in": [429]}]), "[429] are not in expected_error_statuses"),
    "same_verdict": (params("test.pass_when", CASE["tool_binding"]["params"]["test"]["fail_when"]), "are the same"),
    "other_control": (params("controls.1.conditions", OK), "CTL-02 is oracle_can_fail: its conditions must be the test's own"),
    "control_left_out": (lambda tc, p: p["controls"].pop(0) and p["requests"].pop(0), "not, each once, the controls"),
    "control_twice": (params("controls.1.control_id", "CTL-01"), "not, each once, the controls"),
    "request_not_there": (params("test.request", "nowhere"), "those the controls and the test use"),
    "request_unused": (params("test.request", "own_invoice"), "those the controls and the test use"),
    "request_again": (lambda tc, p: p["requests"].append(p["requests"][0]), "those the controls and the test use"),
    "request_twice": (params("requests.2.id", "own_invoice"), "those the controls and the test use"),
    "head_body": (params("requests.2.method", "HEAD"), "a HEAD has no body"),
    "credential": (params("requests.0.headers", {"Authorization": "Bearer abc"}), "carry a credential"),
    "cookie": (params("requests.0.headers", {"Cookie": "sid=1"}), "carry a credential"),
    "api_key": (params("requests.0.headers", {"X-Api-Key": "1"}), "carry a credential"),
    "host": (params("requests.0.headers", {"Host": "other"}), "['Host'] cannot be set"),
    "proxy_header": (params("requests.0.headers", {"Proxy-Connection": "close"}), "cannot be set"),
    "injected_header": (params("requests.0.headers", {"X-A": "1\r\nX-B: 2"}), "['X-A'] cannot be set"),
    "underscore": (params("requests.0.headers", {"X_A": "1"}), "['X_A'] cannot be set"),
    "too_many": (inside("trials", n=5), "sends 7 requests (2 controls, 5 trials), max_requests is 6"),
    "unknown_seed": (params("requests.0.path", "/api/invoices/{seed:nobody}"), "is not a seed"),
    "part_of_a_text": (params("test.pass_when", [{"status_in": [403]}, {"body_lacks": "id {seed:tenant_b_invoice}"}]), "is not a seed"),
    "not_allowed_path": (params("requests.2.path", "/api/users/inv-b"), "cross_tenant: the Scope Proxy would refuse it (allowlist)"),
    "not_allowed_method": (params("requests.0.method", "OPTIONS"), "would refuse it (allowlist)"),
    "other_target": (params("requests.0.target_id", "tgt-canary"), "would refuse it (allowlist)"),
    "encoded_path": (params("requests.0.path", "/api/invoices/%2e%2e"), "would refuse it"),
    "method_override": (params("requests.0.query", {"_method": "DELETE"}), "would refuse it (method_override)"),
    "body_on_a_read": (params("requests.0.body", {"a": 1}), "would refuse it (body_on_read)"),
    "path_override": (params("requests.0.headers", {"X-Original-URL": "/admin"}), "would refuse it (path)"),
}


@pytest.mark.parametrize("name", REFUSED)
def test_what_cannot_be_run_is_refused(name):
    change, why = REFUSED[name]
    assert why in said(change)


def test_a_program_that_is_not_the_approved_artifact():
    assert "artifact_sha256 is not the hash" in said(params("test.pass_when", [{"status_in": [200, 403]}]), rehash=False)


def test_an_excluded_path_and_an_unproven_read():
    roe = copy.deepcopy(ROE)
    roe["exclusions"]["paths"].append("/api/invoices/inv-b")
    assert "owner_reads: the Scope Proxy would refuse it (excluded)" in said(roe=roe)
    assert "would refuse it (allowlist)" in said(reads=None)


def test_a_refusal_does_not_repeat_what_was_written():
    assert "hunter2" not in said(params("requests.0.headers", {"Authorization": "hunter2"})) + said(params("test", "hunter2"))


# ================================================================ seeds, query and body
def seeded(tc, p):
    tc["request_allowlist"].append({**tc["request_allowlist"][0], "method": "PATCH", "path": "/api/invoices/{seed:tenant_a_invoice}"})
    p["requests"][0].update(method="PATCH", path="/api/invoices/{seed:tenant_a_invoice}", query={"q": "a b&c"},
                            body={"id": "{seed:tenant_a_invoice}", "tags": ["{seed:tenant_a_invoice}", "é", 1, None]})
    p["test"]["pass_when"] = [{"status_in": [403]}, {"body_lacks": "{seed:tenant_b_invoice}"}]


def test_a_seed_is_its_id_everywhere():
    assert said(seeded) == ""
    program = programs.load(case(seeded), SEEDS)
    first = program.controls[0].request
    assert first.path == "/api/invoices/inv-a-0001?q=a+b%26c" and dict(first.headers)["Content-Type"] == "application/json"
    assert json.loads(first.body) == {"id": "inv-a-0001", "tags": ["inv-a-0001", "é", 1, None]}
    assert program.pass_when[1].body_lacks == "inv-b-0001"


def test_a_write_to_another_object_is_refused():
    def other(tc, p):
        seeded(tc, p)
        p["requests"][0]["body"]["id"] = "{seed:tenant_b_invoice}"
    assert "own_invoice: the Scope Proxy would refuse it (binding)" in said(other)


# ================================================================ the answers
def judged(body, status=200, kind="application/json", encoding=""):
    return programs.Judged(status, body if isinstance(body, bytes) else body.encode(), kind, encoding)


def conditions(*given):
    return [programs.Condition.model_validate(c) for c in given]


HAS, LACKS = {"body_contains": "林雅婷"}, {"body_lacks": "林雅婷"}


@pytest.mark.parametrize("given, answer, holds", [
    ({"status_in": [200, 204]}, judged("", 204), True), ({"status_in": [200]}, judged("", 403), False),
    (HAS, judged('{"n": "林雅婷"}'), True), (LACKS, judged('{"n": "林雅婷"}'), False),
    (HAS, judged(json.dumps({"n": ["林雅婷"]})), True), (LACKS, judged(json.dumps({"n": [{"林雅婷": 1}]})), False),
    (LACKS, judged("<p>nobody</p>", kind="text/html"), True), (LACKS, judged(""), None),
    (LACKS, judged('{"n": 1, "n": 2}'), None), (LACKS, judged("x", kind="text/html", encoding="gzip"), None), (LACKS, judged(b"\xff\xfe", kind="text/html"), None),
    (LACKS, judged("", encoding="identity", kind=""), True), (LACKS, judged("[" * 100000), None),
], ids=range(13))
def test_the_body_and_the_status(given, answer, holds):
    """None: it cannot be judged, so neither PASS nor FAIL follows from it."""
    if holds is None:
        with pytest.raises(programs.NotReadable):
            programs.holds(conditions(given), answer)
    else:
        assert programs.holds(conditions(given), answer) is holds


@pytest.mark.parametrize("pointer, value, holds", [
    ("/a/0/b", 1, True), ("/a/0/b", True, False), ("/a/0/b", 1.0, False), ("/a/1", None, False), ("/a/-1", 1, False), ("/x~1y", "z", True),
    ("/none", None, True), ("/missing", None, False), ("/a/0/b/c", 1, False), ("/a/00/b", 1, False)], ids=range(10))
def test_a_value_of_the_json(pointer, value, holds):
    body = judged('{"a": [{"b": 1}], "x/y": "z", "none": null}')
    assert programs.holds(conditions({"json_equals": {"pointer": pointer, "value": value}}), body) is holds


def test_a_status_that_does_not_fit_needs_no_body():
    assert programs.holds(conditions({"status_in": [200]}, LACKS), judged(b"\xff", 403)) is False


# ================================================================ B3 and the reference validator
def b3(tc, roe=ROE):
    inventory = json.loads((ROOT / "docs/schemas/examples/inventory.example.json").read_text(encoding="utf-8"))
    return validate_b3_artifact(testcase=tc, roe=roe, tools=TOOLS, manifest=PinnedSeedManifest.unverified_for_test(SEEDS), inventory=inventory)


def test_b3_reads_the_program():
    seen = b3(case())
    assert (seen.ok, seen.safety_class, seen.violations) == (True, "S0", ())
    seen = b3(case(params("requests.2.path", "/api/users/inv-b")))
    assert not seen.ok and "would refuse it (allowlist)" in "; ".join(seen.violations)
    roe = copy.deepcopy(ROE)
    roe["activities"]["allowed_tools"].remove("http")
    assert b3(case(), roe).safety_class == "S3"


@pytest.mark.parametrize("change, rehash, says", [
    (None, True, None), (params("test.request", "own_invoice"), False, "content hash"), (inside("tool_binding", kind="BUILTIN_CHECK"), True, "GENERATED_SCRIPT"),
    (inside("tool_binding", params={}), True, "no requests"), (params("requests.0.path", "/api/users/1"), True, "['own_invoice']"),
    (params("requests.0.path", "/api/invoices/"), True, "['own_invoice']"), (params("requests.0.method", "POST"), True, "['own_invoice']"),
    (entry(path="/api/invoices/{seed:tenant_a_invoice}"), True, "not in the request_allowlist"),
], ids=range(8))
def test_the_reference_validator_reads_it_too(change, rehash, says):
    sys.path.insert(0, str(ROOT / "tools"))
    rules, report = (importlib.import_module(f"vchlib.{n}") for n in ("checks_testcases", "report"))
    R = report.Report()
    rules.tool_binding_rules(R, case(change, rehash=rehash), "tc")
    found = [str(e) for e in R.errors]
    assert found == [] if says is None else len(found) == 1 and "E-TC-TOOL" in found[0] and says in found[0], found


# ================================================================ the thresholds
def test_the_thresholds_of_the_toolkit_and_the_roe():
    defaults = TOOLKIT["stop_condition_defaults"]
    assert StopConditionConfig.of(defaults, {}) == StopConditionConfig()
    got = StopConditionConfig.of(defaults, {"max_consecutive_5xx": 2, "health_fail_count": 1, "out_of_scope_blocked_per_job": 1, "contacts": ["x"],
                                            "rate_limited_429": {"count": 2, "window_seconds": 120, "sustain_minutes": 1}})
    assert (got.max_consecutive_5xx, got.max_health_failures, got.max_job_blocked_requests) == (2, 1, 1)
    assert (got.rate_429_threshold, got.rate_429_window_seconds, got.rate_429_sustain_seconds) == (2, 120, 60)


def record(monitor, count=1, *, target="t", status=200, latency=10.0, now=0.0):
    for _ in range(count):
        seen = monitor.record_http_response(job_id="j", target_id=target, status_code=status, latency_ms=latency, now_s=now)
    return seen


def test_latency_is_judged_from_twenty_requests_on():
    """docs/03 section 7.3. Before, the first slow answer stopped the run."""
    monitor = StopConditionMonitor(baselines_ms={"t": 100.0})
    assert not record(monitor, 19, latency=350.0).triggered
    assert record(monitor, latency=350.0).condition == "p95_latency"
    assert not record(monitor, 30, target="other", latency=350.0).triggered


def test_the_429s_have_a_window_of_their_own():
    monitor = StopConditionMonitor(StopConditionConfig(rate_429_window_seconds=300))
    assert [record(monitor, status=429, now=t).action for t in (0, 100, 200)] == ["continue", "continue", "throttle_half"]
    monitor = StopConditionMonitor()
    assert [record(monitor, status=429, now=t).action for t in (0, 100, 200)] == ["continue"] * 3
