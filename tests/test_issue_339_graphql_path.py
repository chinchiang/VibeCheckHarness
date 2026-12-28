# SPDX-License-Identifier: Apache-2.0
"""#339: a path that differs from a declared GraphQL path only in the case of its letters is that GraphQL path.

Before: the ROE declares /graphql, and an allow-list entry for POST /GraphQL without graphql_operation was an ordinary
JSON write, for the validator and for the Scope Proxy of a job. A router that does not tell the two apart (Express, by
default) serves the GraphQL endpoint there, so any mutation went out with none of the rules of a GraphQL request."""

import copy
import json

import pytest
from test_issue_314_http_executor import READS
from test_issue_315_created_ids import ask, entry
from test_issue_315_graphql import CASE, READ, ROE, SEEDS, WRITE, body, graphql_gate, ok
from test_v03_scope import TC_LIST, declare_graphql, level, req
from vchlib import safety as reference

from conftest import doc
from vibecheck import safety
from vibecheck.executor import http_program as programs
from vibecheck.keys.canonical import content_hash

BOTH = pytest.mark.parametrize("module", [safety, reference], ids=["runtime", "reference"])
GQL = {"tgt": {"/graphql", "/api/v2/Graph"}}
ANY = {"query": 'mutation { purge(id: "other") }', "variables": {"id": "inv-b"}}


@BOTH
@pytest.mark.parametrize("path", ["/graphql", "/GraphQL", "/GRAPHQL", "/api/v2/graph", "/API/V2/GRAPH", "/graphq%6C", "//graphql", "/x/../GraphQL"])
def test_a_declared_graphql_path_in_any_case(module, path):
    assert module.is_graphql_path("tgt", path, GQL)
    assert module.graphql_declared({"target_id": "tgt", "method": "POST", "path": path}, GQL)


@BOTH
@pytest.mark.parametrize("target, path", [("tgt", "/graphql2"), ("tgt", "/api/graphql"), ("tgt", "/"), ("tgt", ""), ("tgt", None),
                                          ("other", "/graphql"), (None, "/graphql")])
def test_another_path_is_no_graphql_path(module, target, path):
    assert not module.is_graphql_path(target, path, GQL)
    assert not module.is_graphql_path(target, path, None) and not module.is_graphql_path("tgt", "/graphql", {})


@BOTH
def test_graphql_is_declared_over_get_and_post_alone(module):
    assert module.graphql_declared({"target_id": "tgt", "method": "GET", "path": "/GraphQL"}, GQL)
    assert not module.graphql_declared({"target_id": "tgt", "method": "PUT", "path": "/GraphQL"}, GQL)


# ================================================================ the safety class
@pytest.mark.parametrize("path", ["/graphql", "/GraphQL"])
def test_a_request_to_a_declared_graphql_path_says_what_it_asks(b, path):
    declare_graphql(b)
    tc = copy.deepcopy(doc(b, TC_LIST).data)
    tc["request_allowlist"] = [{**req("tgt-staging-api", "POST", path), "object_refs": ["{seed:tenant_b_invoice}"], "server_action": None}]
    lv, trace = level(b, tc)
    assert lv == "S3" and "a request to a declared GraphQL path says what it asks (graphql_operation)" in trace[0], trace
    tc["request_allowlist"][0]["path"] = "/api/rpc"
    assert "declared GraphQL path" not in " ".join(level(b, tc)[1])


def test_the_label_counts_on_the_declared_path_in_any_case(b):
    declare_graphql(b)
    tc = copy.deepcopy(doc(b, TC_LIST).data)
    tc["request_allowlist"] = [req("tgt-staging-api", "POST", "/GraphQL", op="query")]
    assert level(b, tc)[0] == "S1"
    tc["request_allowlist"] = [req("tgt-staging-api", "POST", "/other", op="query")]
    assert level(b, tc)[0] == "S3"
    tc["request_allowlist"] = [req("tgt-staging-api", "GET", "/GraphQL")]
    lv, trace = level(b, tc)
    assert lv == "S3" and "GraphQL only over POST" in trace[0]


# ================================================================ the gate
@pytest.mark.parametrize("path", ["/GraphQL", "/GRAPHQL", "/graphql"])
def test_the_gate_takes_no_ordinary_request_on_a_graphql_path(path):
    plain = entry("POST", path, object_refs=["{seed:theirs}"])
    assert ask(graphql_gate(plain), "POST", path, ANY) == "graphql"
    assert ask(graphql_gate(plain), "POST", path, {"id": "inv-b"}) == "graphql"


def test_the_gate_still_takes_an_ordinary_request_elsewhere():
    plain = entry("POST", "/rpc", object_refs=["{seed:theirs}"])
    assert ask(graphql_gate(plain), "POST", "/rpc", {"id": "inv-b"}) is None


def test_a_labelled_request_in_another_case_is_judged_by_its_document():
    labelled = entry("POST", "/GraphQL", **ok(), object_refs=["{seed:theirs}"])
    it = graphql_gate(labelled)
    assert ask(it, "POST", "/GraphQL", body(variables={"id": "inv-b"})) is None
    assert ask(it, "POST", "/GraphQL", body(variables={"id": "inv-c"})) == "binding"
    assert ask(it, "POST", "/GraphQL", body(WRITE, {"id": "inv-b", "amount": 1})) == "graphql_document"
    assert ask(it, "POST", "/GraphQL", ANY) == "graphql_document"
    assert ask(it, "POST", "/graphql", body(variables={"id": "inv-b"})) == "allowlist"      # the entry is for the other spelling


# ================================================================ the program of a job
def test_a_program_with_an_ordinary_request_on_a_graphql_path_is_refused():
    case = copy.deepcopy(CASE)
    assert programs.problems(case, ROE, SEEDS, READS) == []
    for request in case["tool_binding"]["params"]["requests"]:
        request["path"] = "/GraphQL"
    case["request_allowlist"][0].update(path="/GraphQL", graphql_operation=None, graphql_document_sha256=None)
    case["artifact_sha256"] = content_hash(case["tool_binding"]["params"])
    said = "; ".join(programs.problems(case, ROE, SEEDS, READS))
    assert "the Scope Proxy would refuse it (graphql)" in said, said


def test_a_program_that_labels_the_other_spelling_runs():
    case = copy.deepcopy(CASE)
    for request in case["tool_binding"]["params"]["requests"]:
        request["path"] = "/GraphQL"
    case["request_allowlist"][0]["path"] = "/GraphQL"
    case["artifact_sha256"] = content_hash(case["tool_binding"]["params"])
    assert json.dumps(case["request_allowlist"][0]["graphql_document_sha256"]) == json.dumps(ok(READ)["graphql_document_sha256"])
    assert programs.problems(case, ROE, SEEDS, READS) == []
