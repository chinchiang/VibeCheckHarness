# SPDX-License-Identifier: Apache-2.0
"""#315, second part: the Scope Proxy of a job reads the document of a GraphQL request (BL-35).

Before: every GraphQL request was refused, by the executor and by the proxy. Now a request goes out when its document is
the approved one (graphql_document_sha256), the operation the server will pick is of the declared kind, and the objects
it names come through variables that are seeds or objects the job made."""

import copy
import hashlib
import json
import pathlib

import pytest
from pgtest import postgres  # noqa: F401 -- a fixture (db)
from test_issue_303_execute_job import problems, result
from test_issue_310_job_proxy import PYTHON, pytestmark  # noqa: F401 -- the mark skips this file without a proxy
from test_issue_312_ownership import APP, Site, says
from test_issue_314_http_executor import JOB_ID, READS, Job, command
from test_issue_314_writing_job import twin
from test_issue_315_created_ids import Through, _Writes, ask, entry, gate, ran
from vchlib import graphql_doc as reference

from vibecheck import graphql_doc
from vibecheck.executor import http_program as programs
from vibecheck.keys.canonical import content_hash

ROOT = pathlib.Path(__file__).resolve().parents[1]
CASE = json.loads((ROOT / "examples/invoices-app/testcase.cross-tenant-graphql.json").read_text(encoding="utf-8"))
BOTH = pytest.mark.parametrize("module", [graphql_doc, reference], ids=["runtime", "reference"])
READ = "query Invoice($id: ID!) { invoice(id: $id) { invoice_id owner amount_usd } }"
WRITE = "mutation SetAmount($id: ID!, $amount: Int!) { setAmount(id: $id, amount_usd: $amount) { invoice_id amount_usd } }"
SCHEMA = "{ __schema { types { name } } }"


def sha(text):
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def seen(module, text):
    return [(o.kind, o.name, o.fields, o.literal_ids, o.id_variables) for o in module.operations(text)]


# ================================================================ the reader
READABLE = {
    "anonymous": ("{ a b }", [("query", None, ("a", "b"), (), ())]),
    "named": (READ, [("query", "Invoice", ("invoice",), (), ("id",))]),
    "mutation": (WRITE, [("mutation", "SetAmount", ("setAmount",), (), ("id",))]),
    "alias": ("{ mine: invoice(id: $x) { id } }", [("query", None, ("invoice",), (), ("x",))]),
    "two": ("query A { a } mutation B { b }", [("query", "A", ("a",), (), ()), ("mutation", "B", ("b",), (), ())]),
    "fragment": ("query A { ...F } fragment F on Query { __schema { x } ...G } fragment G on Query { g(id: 7) }",
                 [("query", "A", ("__schema", "g"), ("id",), ())]),
    "inner_fragment": ("{ a { ...F } } fragment F on A { b(owner_id: $o) }", [("query", None, ("a",), (), ("o",))]),
    "inline": ("{ ... on Query { a } ... @skip(if: $s) { b } }", [("query", None, ("a", "b"), (), ())]),
    "strings": ('{ a(s: "} { # \\" \\u00e9", t: """x " y \\""" } {""") # } {\n }', [("query", None, ("a",), (), ())]),
    "commas_and_bom": ("\ufeffquery,Q,{,a,}", [("query", "Q", ("a",), (), ())]),
    "values": ("{ a(n: -1.5e3, b: true, e: RED, l: [1, [2]], o: {k: null}) }", [("query", None, ("a",), (), ())]),
    "types": ("query Q($a: [[Int!]]!, $b: String = \"x\" @d(k: 1)) @live { a(x: $a) }", [("query", "Q", ("a",), (), ())]),
    "literal_id": ('{ invoice(id: "inv-b") { id } }', [("query", None, ("invoice",), ("id",), ())]),
    "literal_in_object": ("{ a(where: {invoice_id: 7}) }", [("query", None, ("a",), ("invoice_id",), ())]),
    "object_under_id": ("{ a(where: {id: {eq: $x}}) }", [("query", None, ("a",), ("id",), ())]),
    "list_under_ids": ("{ a(ids: [$x, 3]) }", [("query", None, ("a",), ("ids",), ("x",))]),
    "directive_id": ("{ a @as(userId: 5) }", [("query", None, ("a",), ("userId",), ())]),
    "id_by_type": ("query Q($which: ID!) { a(x: $which) }", [("query", "Q", ("a",), (), ("which",))]),
    "id_in_a_list_type": ("query Q($w: [ID!]!) { a(x: $w) }", [("query", "Q", ("a",), (), ("w",))]),
    "id_by_name": ("query Q($tenant_id: String) { a(x: $tenant_id) }", [("query", "Q", ("a",), (), ("tenant_id",))]),
    "default_of_an_id": ('query Q($w: ID = "inv-b") { a(x: $w) }', [("query", "Q", ("a",), ("a default value",), ("w",))]),
    "id_inside_a_default": ('query Q($w: In = {id: "inv-b"}) { a(w: $w) }', [("query", "Q", ("a",), ("a default value",), ())]),
    "id_deep_inside_a_default": ("query Q($w: [In] = [{where: {tenant_id: 9}}]) { a(w: $w) }", [("query", "Q", ("a",), ("a default value",), ())]),
    "flag_inside_a_default": ("query Q($w: In = {withId: true, n: 3}) { a(w: $w) }", [("query", "Q", ("a",), (), ())]),
    "flags_named_as_ids": ("{ a(includeId: true, key: TITLE, parent_id: null, withIds: false) }", [("query", None, ("a",), (), ())]),
    "a_list_of_flags_under_ids": ("{ a(ids: [A]) }", [("query", None, ("a",), ("ids",), ())]),
    "default_of_another": ('query Q($w: Int = 3) { a(x: $w) }', [("query", "Q", ("a",), (), ())]),
}


@BOTH
@pytest.mark.parametrize("name", sorted(READABLE))
def test_what_the_reader_sees_in_a_document(module, name):
    text, expected = READABLE[name]
    assert seen(module, text) == expected


UNREADABLE = {
    "empty": "", "blank": " \n", "no_brace": "query Q", "open": "{ a ", "open_string": '{ a(s: "x) }', "open_block": '{ a(s: """x) }',
    "newline_in_string": '{ a(s: "x\ny") }', "bad_escape": '{ a(s: "\\x") }', "number_then_name": "{ a(x: 1abc) }", "leading_zero": "{ a(x: 01) }",
    "other_character": "{ a ; b }", "type_system": "type X { a: Int }", "schema": "schema { query: Q }", "extend": "extend type X { a: Int }",
    "described": '"""about""" query { a }', "empty_selection": "{ }", "empty_arguments": "{ a() }", "empty_variables": "query Q() { a }",
    "no_value": "{ a(x: ) }", "no_colon": "{ a(x 1) }", "variable_in_default": "query Q($a: Int = $b) { a }", "variable_twice": "query Q($a: Int, $a: Int) { a }",
    "missing_fragment": "{ ...F }", "fragment_twice": "{ a } fragment F on Q { a } fragment F on Q { b }", "fragment_on": "fragment on on Q { a } { a }",
    "only_a_fragment": "fragment F on Q { a }", "two_anonymous": "{ a } { b }", "anonymous_beside": "{ a } query B { b }", "name_twice": "query A { a } query A { b }",
    "trailing": "{ a } }", "unclosed_list": "{ a(x: [1) }", "unclosed_type": "query Q($a: [Int) { a }",
    "deep": "{" + "a{" * 70 + "b" + "}" * 71, "deep_value": "{ a(x: " + "[" * 70 + "]" * 70 + ") }", "deep_type": "query Q($a: " + "[" * 70 + "Int" + "]" * 70 + ") { a }",
    "long": "{ a } #" + "x" * 70000, "many": "{ " + "a " * 20001 + "}",
}


@BOTH
@pytest.mark.parametrize("name", sorted(UNREADABLE))
def test_what_the_reader_cannot_tell_the_meaning_of_it_refuses(module, name):
    with pytest.raises(module.Unreadable):
        module.operations(UNREADABLE[name])
    assert module.operations("{ a }")


@BOTH
def test_fragments_that_spread_each_other_end(module):
    text = "{ ...F } fragment F on Q { a ...G } fragment G on Q { b ...F }"
    assert seen(module, text) == [("query", None, ("a", "b"), (), ())]


@BOTH
def test_the_operation_a_server_picks(module):
    two = "query A { a } mutation B { b }"
    assert module.selected(two, "B").kind == "mutation" and module.selected(two, "A").fields == ("a",)
    assert module.selected("{ a }", None).kind == "query" and module.selected("query A { a }", None).name == "A"
    for text, name in ((two, None), (two, "C"), (two, ""), ("{ a }", "A"), ("query A { a } subscription S { s }", "A"), ("subscription { s }", None)):
        with pytest.raises(module.Unreadable):
            module.selected(text, name)


KIND = [
    ("{ a }", "query", None), ("{ a __typename }", "query", None), (SCHEMA, "introspection", None), ('{ __type(name: "X") { n } __typename }', "introspection", None),
    ("mutation { a }", "mutation", None),
    ("mutation { a }", "query", "a mutation, declared query"), ("mutation { __schema { x } }", "introspection", "a mutation, declared introspection"),
    ("{ a }", "mutation", "a query, declared a mutation"), (SCHEMA, "query", "asks for the schema"), ('{ a t: __type(name: "X") { n } }', "query", "asks for the schema"),
    ("{ a __schema { x } }", "introspection", "asks for ['a']"), ("{ ...F } fragment F on Q { a }", "introspection", "asks for ['a']"),
    ("{ ...F } fragment F on Q { __schema { x } }", "query", "asks for the schema"), ("{ a }", "subscription", "graphql_operation 'subscription'"),
    ("{ a }", "None", "graphql_operation 'None'"),
]


@BOTH
@pytest.mark.parametrize("text, declared, wrong", KIND, ids=range(len(KIND)))
def test_an_operation_is_of_the_declared_kind(module, text, declared, wrong):
    said = module.kind_problem(module.selected(text, None), declared)
    assert said is None if wrong is None else wrong in str(said)


# ================================================================ the rule of a request
def ok(text=READ, operation="query", **more):
    return {"graphql_operation": operation, "graphql_document_sha256": sha(text), **more}


def body(text=READ, variables=None, name=None, **more):
    return {"query": text, **({} if variables is None else {"variables": variables}), **({} if name is None else {"operationName": name}), **more}


IDS = {"inv-a", "inv-b", "17"}
REQUESTS = {
    "read": (body(variables={"id": "inv-b"}), ok(), False, None),
    "read_named": (body(variables={"id": "inv-b"}, name="Invoice"), ok(), False, None),
    "an_integer": (body(variables={"id": 17}), ok(), False, None),
    "no_object": (body("{ a }"), ok("{ a }"), False, None),
    "variables_null": ({"query": "{ a }", "variables": None, "operationName": None}, ok("{ a }"), False, None),
    "introspection": (body(SCHEMA), ok(SCHEMA, "introspection"), False, None),
    "flags_named_as_ids": (body('query Q($n: Int) { a(includeId: true, key: TITLE, first: $n) }', {"n": 1}), ok('query Q($n: Int) { a(includeId: true, key: TITLE, first: $n) }'), False, None),
    "write": (body(WRITE, {"id": "inv-b", "amount": 1}), ok(WRITE, "mutation"), True, None),
    "write_by_a_named_variable": (body("mutation M($input: In!) { set(input: $input) }", {"input": {"invoice_id": "inv-a", "n": 1}}),
                                  ok("mutation M($input: In!) { set(input: $input) }", "mutation"), True, None),
    "a_batch": ([body(variables={"id": "inv-b"})], ok(), False, "graphql"),
    "a_text": (READ, ok(), False, "graphql"),
    "nothing": (None, ok(), False, "graphql"),
    "extensions": (body(variables={"id": "inv-b"}, extensions={"persistedQuery": {"version": 1, "sha256Hash": "0" * 64}}), ok(), False, "graphql"),
    "persisted": ({"extensions": {"persistedQuery": {"version": 1, "sha256Hash": "0" * 64}}, "variables": {"id": "inv-b"}}, ok(), False, "graphql"),
    "another_key": (body(variables={"id": "inv-b"}, id="inv-b"), ok(), False, "graphql"),
    "no_query": ({"variables": {"id": "inv-b"}}, ok(), False, "graphql"),
    "query_is_a_list": ({"query": [READ]}, ok(), False, "graphql"),
    "name_is_a_number": (body(variables={"id": "inv-b"}, name=1), ok(), False, "graphql"),
    "variables_are_a_list": (body(variables=["inv-b"]), ok(), False, "graphql"),
    "another_document": (body(READ + " ", {"id": "inv-b"}), ok(), False, "graphql_document"),
    "not_pinned": (body(variables={"id": "inv-b"}), {"graphql_operation": "query", "graphql_document_sha256": None}, False, "graphql_document"),
    "pin_missing": (body(variables={"id": "inv-b"}), {"graphql_operation": "query"}, False, "graphql_document"),
    "unreadable": (body("{ a "), ok("{ a "), False, "graphql_document"),
    "a_subscription": (body("subscription { s }"), ok("subscription { s }", "query"), False, "graphql_document"),
    "which_of_two": (body("query A { a } mutation B { b }"), ok("query A { a } mutation B { b }"), False, "graphql_document"),
    "no_such_name": (body(variables={"id": "inv-b"}, name="Other"), ok(), False, "graphql_document"),
    "the_other_of_two": (body("query A { a } mutation B { b }", name="B"), ok("query A { a } mutation B { b }"), False, "graphql_operation"),
    "a_mutation_as_a_query": (body(WRITE, {"id": "inv-b", "amount": 1}), ok(WRITE), False, "graphql_operation"),
    "a_query_as_a_mutation": (body(variables={"id": "inv-b"}), ok(READ, "mutation"), True, "graphql_operation"),
    "the_schema_as_a_query": (body(SCHEMA), ok(SCHEMA), False, "graphql_operation"),
    "data_as_introspection": (body("{ a }"), ok("{ a }", "introspection"), False, "graphql_operation"),
    "an_id_in_the_text": (body('{ invoice(id: "inv-b") { id } }'), ok('{ invoice(id: "inv-b") { id } }'), False, "binding"),
    "an_id_by_default": (body('query Q($w: ID = "inv-b") { a(x: $w) }', {"w": "inv-b"}), ok('query Q($w: ID = "inv-b") { a(x: $w) }'), False, "binding"),
    "an_id_inside_a_default": (body('query Q($w: In = {id: "inv-c"}) { a(w: $w) }'), ok('query Q($w: In = {id: "inv-c"}) { a(w: $w) }'), False, "binding"),
    "an_id_inside_a_default_with_a_value": (body('query Q($w: In = {id: "inv-c"}) { a(w: $w) }', {"w": {"id": "inv-a"}}), ok('query Q($w: In = {id: "inv-c"}) { a(w: $w) }'), False, "binding"),
    "a_flag_as_a_variable": (body("query Q($f: Boolean) { a(includeId: $f) }", {"f": True}), ok("query Q($f: Boolean) { a(includeId: $f) }"), False, "binding"),
    "not_a_seed": (body(variables={"id": "inv-c"}), ok(), False, "binding"),
    "no_value": (body(), ok(), False, "binding"),
    "a_null": (body(variables={"id": None}), ok(), False, "binding"),
    "a_list": (body(variables={"id": ["inv-b"]}), ok(), False, "binding"),
    "a_true": (body(variables={"id": True}), ok(), False, "binding"),
    "another_name": (body("query Q($which: ID!) { a(x: $which) }", {"which": "inv-c"}), ok("query Q($which: ID!) { a(x: $which) }"), False, "binding"),
    "by_the_argument": (body("query Q($w: String) { a(owner_id: $w) }", {"w": "inv-c"}), ok("query Q($w: String) { a(owner_id: $w) }"), False, "binding"),
    "in_a_fragment": (body("{ ...F } fragment F on Q { a(id: $w) }", {"w": "inv-c"}), ok("{ ...F } fragment F on Q { a(id: $w) }"), False, "binding"),
    "an_id_inside_an_input": (body("query Q($in: In) { a(in: $in) }", {"in": {"invoice_id": "inv-c"}}), ok("query Q($in: In) { a(in: $in) }"), False, "binding"),
    "ids_inside_an_input": (body("query Q($in: In) { a(in: $in) }", {"in": {"ids": ["inv-a"]}}), ok("query Q($in: In) { a(in: $in) }"), False, "binding"),
    "an_extra_variable": (body("{ a }", {"id": "inv-c"}), ok("{ a }"), False, "binding"),
    "a_write_of_nothing": (body("mutation { purge }"), ok("mutation { purge }", "mutation"), True, "binding"),
    "a_write_without_an_object": (body("mutation M($n: Int) { set(n: $n) }", {"n": 1}), ok("mutation M($n: Int) { set(n: $n) }", "mutation"), True, "binding"),
}


@BOTH
@pytest.mark.parametrize("name", sorted(REQUESTS))
def test_a_graphql_request_is_judged_by_its_document(module, name):
    sent, declared, write, rule = REQUESTS[name]
    found = module.request_problem(sent, declared, IDS, write)
    assert (found is None) if rule is None else (found is not None and found[0] == rule), found
    assert module.request_problem(REQUESTS["read"][0], REQUESTS["read"][1], IDS, False) is None


@BOTH
def test_a_block_string_ends_where_graphql_says(module):
    # an escaped triple quote is inside the string: what follows it is text, not a field with an id
    text = '{ a(s: """x \\""" , id: 7 """) }'
    assert module.request_problem(body(text), ok(text), IDS, False) is None
    assert module.request_problem(body('{ a(s: """x""", id: 7) }'), ok('{ a(s: """x""", id: 7) }'), IDS, False)[0] == "binding"


@BOTH
def test_a_write_that_makes_an_object_names_none(module):
    assert module.request_problem(body("mutation { open }"), ok("mutation { open }", "mutation"), set(), False) is None
    assert module.request_problem(body("mutation { open }"), ok("mutation { open }", "mutation"), set(), True)[0] == "binding"


def test_both_copies_judge_alike():
    for sent, declared, write, _ in REQUESTS.values():
        assert graphql_doc.request_problem(sent, declared, IDS, write) == reference.request_problem(sent, declared, IDS, write)


# ================================================================ the gate
GQL = {"graphql_paths": {APP: ["/graphql"]}, "resolve": {"{seed:theirs}": "inv-b", "{seed:mine}": "inv-a"}}
QUERY = entry("POST", "/graphql", **ok(), object_refs=["{seed:theirs}", "{seed:mine}"])
MUTATION = entry("POST", "/graphql", **ok(WRITE, "mutation"), object_refs=["{seed:theirs}"])


def graphql_gate(*entries, **changes):
    return gate(*(entries or (QUERY,)), **{**GQL, **changes})


def test_the_gate_lets_out_the_declared_document():
    it = graphql_gate()
    assert ask(it, "POST", "/graphql", body(variables={"id": "inv-b"})) is None
    assert ask(it, "POST", "/graphql", body(variables={"id": "inv-a"}, name="Invoice")) is None


GATE = {
    "not_a_seed": (body(variables={"id": "inv-c"}), "binding"),
    "another_document": (body("query Invoice($id: ID!) { invoice(id: $id) { invoice_id owner amount_usd secret } }", {"id": "inv-b"}), "graphql_document"),
    "a_mutation": (body(WRITE, {"id": "inv-b", "amount": 1}), "graphql_document"),
    "a_batch": ([body(variables={"id": "inv-b"})], "graphql"),
    "extensions": (body(variables={"id": "inv-b"}, extensions={}), "graphql"),
    "an_id_beside": (body(variables={"id": "inv-b"}, id="inv-c"), "graphql"),
}


@pytest.mark.parametrize("name", sorted(GATE))
def test_the_gate_refuses_what_the_document_rule_refuses(name):
    sent, rule = GATE[name]
    assert ask(graphql_gate(), "POST", "/graphql", sent) == rule


def test_the_gate_takes_each_entry_by_its_own_document():
    it = graphql_gate(QUERY, MUTATION)
    assert ask(it, "POST", "/graphql", body(variables={"id": "inv-a"})) is None
    assert ask(it, "POST", "/graphql", body(WRITE, {"id": "inv-b", "amount": 1})) is None
    # the mutation names theirs alone; the rule that is told is that of the first entry
    assert ask(it, "POST", "/graphql", body(WRITE, {"id": "inv-a", "amount": 1})) == "graphql_document"
    assert ask(graphql_gate(MUTATION), "POST", "/graphql", body(WRITE, {"id": "inv-a", "amount": 1})) == "binding"
    assert ask(it, "POST", "/graphql", body(WRITE, {"id": "inv-b", "amount": 1}, name="Invoice")) == "graphql_document"


def test_a_query_string_on_a_graphql_path_is_refused():
    """A server may read the operation from there (?query=) and not from the body the gate judged."""
    it = graphql_gate()
    for target in ("/graphql?query=mutation%7Bpurge%7D", "/graphql?operationName=Other", "/graphql?x=1"):
        assert ask(it, "POST", target, body(variables={"id": "inv-b"})) == "graphql", target


def test_a_graphql_path_without_a_declaration_is_refused():
    plain = entry("POST", "/graphql", object_refs=["{seed:theirs}"])
    assert ask(graphql_gate(plain), "POST", "/graphql", body(variables={"id": "inv-b"})) == "graphql"
    assert ask(graphql_gate(plain), "POST", "/graphql", {"id": "inv-b"}) == "graphql"


def test_a_declaration_on_a_path_the_roe_does_not_declare_is_refused():
    assert ask(graphql_gate(graphql_paths={}), "POST", "/graphql", body(variables={"id": "inv-b"})) == "graphql"
    assert ask(graphql_gate(graphql_paths={"tgt-other": ["/graphql"]}), "POST", "/graphql", body(variables={"id": "inv-b"})) == "graphql"


def test_graphql_goes_out_as_json_over_post():
    it = graphql_gate(QUERY, entry("GET", "/graphql", **ok()))
    assert ask(it, "GET", "/graphql") == "graphql"
    form = b"query=" + READ.encode()
    head = [("Host", "localhost:3000"), ("Proxy-Authorization", __import__("test_issue_310_job_rules").basic("job-1:secret")),
            ("Content-Type", "application/x-www-form-urlencoded"), ("Content-Length", str(len(form)))]
    from vibecheck.scope_proxy.job_rules import Refused
    with pytest.raises(Refused) as refused:
        it.check_body(it.check_head("POST", "http", "localhost", 3000, "/graphql", head), form)
    assert refused.value.rule == "graphql"


def test_a_mutation_names_an_object_at_the_gate():
    purge = entry("POST", "/graphql", **ok("mutation { purge }", "mutation"), object_refs=["{seed:theirs}"])
    assert ask(graphql_gate(purge), "POST", "/graphql", body("mutation { purge }")) == "binding"
    assert ask(graphql_gate(purge), "POST", "/graphql", body("mutation { purge }", {"id": "inv-b"})) is None


def test_a_server_action_is_no_graphql_request():
    both = entry("POST", "/graphql", **ok(), object_refs=["{seed:theirs}"], server_action={"action_id": "action-0001", "args": []})
    assert ask(graphql_gate(both), "POST", "/graphql", body(variables={"id": "inv-b"})) == "graphql"


def test_a_made_object_is_named_by_a_variable():
    opens = entry("POST", "/api/chat/sessions", step_id="open_session")
    document = "query Messages($session_id: ID!) { messages(session_id: $session_id) { text } }"
    reads = entry("POST", "/graphql", **ok(document), object_refs=["{created:open_session}"])
    it = graphql_gate(opens, reads)
    assert ask(it, "POST", "/graphql", body(document, {"session_id": "chat-0001"})) == "binding"
    it.bind(ask(it, "POST", "/api/chat/sessions", {}), 201, [("Content-Type", "application/json")], b'{"id": "chat-0001"}')
    assert ask(it, "POST", "/graphql", body(document, {"session_id": "chat-0001"})) is None
    assert ask(it, "POST", "/graphql", body(document, {"session_id": "chat-0002"})) == "binding"


# ================================================================ the real proxy and the executor
def graphql_site(readers=("tenant-a", "tenant-b")):
    """POST /graphql of a target with the invoices inv-a-0001 (tenant-a) and inv-b-0001 (tenant-b)."""
    owners = {"inv-a-0001": "tenant-a", "inv-b-0001": "tenant-b"}

    def serve(handler):
        asked = json.loads(handler.server.bodies[-1])
        which, who = asked["variables"]["id"], handler.headers.get("X-Tenant")
        if owners[which] == who or who in readers and readers != ("owner",):
            says(json.dumps({"data": {"invoice": {"invoice_id": which, "owner": owners[which]}}}), 200, ("Content-Type", "application/json"))(handler)
        else:
            says(json.dumps({"data": {"invoice": None}, "errors": [{"message": "forbidden"}]}), 200, ("Content-Type", "application/json"))(handler)
    return serve


class _Posts(_Writes):
    def do_POST(self):
        self.server.bodies.append(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        self.server.requests.append((f"POST {self.path}", {k.lower(): v for k, v in self.headers.items()}))
        self.server.answer(self)


@pytest.fixture
def site():
    it = Site(graphql_site())
    it.RequestHandlerClass, it.bodies = _Posts, []
    yield it
    it.shutdown()
    it.server_close()


SEEDS = {"reseed_per_trial": False, "create_only_endpoints": [], "state_changing_reads": [], "read_only_endpoints": [],
         "seeds": {"tenant_a_invoice": {"id": "inv-a-0001", "path_templates": ["/api/invoices/{id}", "/graphql"]},
                   "tenant_b_invoice": {"id": "inv-b-0001", "path_templates": ["/api/invoices/{id}", "/graphql"]}}}


def job_of(tmp_path, site, *, n=1, change=None):
    case = copy.deepcopy(CASE)
    if change:
        change(case, case["tool_binding"]["params"])
        case["artifact_sha256"] = content_hash(case["tool_binding"]["params"])
    fields = {k: case[k] for k in ("tool_binding", "request_allowlist", "controls", "oracle", "artifact_sha256", "data_needed")}
    job = Job(tmp_path, site, n=n, seeds=SEEDS, **fields)
    job.target["graphql_paths"] = ["/graphql"]
    return job


def test_a_graphql_job_finds_the_cross_tenant_read(tmp_path, site):
    seen_ = ran(job_of(tmp_path, site))
    assert (seen_.outcome, seen_.k, seen_.request_count, seen_.controls) == ("FAIL", 1, 3, {"CTL-01": "PASS", "CTL-02": "PASS"})
    sent = [json.loads(b) for b in site.bodies]
    assert [s["variables"]["id"] for s in sent] == ["inv-a-0001", "inv-b-0001", "inv-b-0001"]
    assert {s["query"] for s in sent} == {READ} and [h["x-tenant"] for _, h in site.requests][-1] == "tenant-a"


def test_a_graphql_job_passes_where_the_other_tenant_is_refused(tmp_path, site):
    site.answer = graphql_site(readers=("owner",))
    seen_ = ran(job_of(tmp_path, site))
    assert (seen_.outcome, seen_.k, seen_.request_count) == ("PASS", 0, 3)


def edit(path, value):
    def change(tc, p):
        *way, last = path.split(".")
        for key in way:
            p = p[int(key)] if isinstance(p, list) else p[key]
        p[int(last) if isinstance(p, list) else last] = value
    return change


BAD_PROGRAMS = {
    "another_document": (edit("requests.2.body.query", READ.replace("owner", "owner secret")), "request cross_tenant: the Scope Proxy would refuse it (graphql_document)"),
    "a_mutation_under_the_label": (lambda tc, p: (p["requests"][2]["body"].update(query=WRITE, operationName="SetAmount"),
                                                  tc["request_allowlist"][0].update(graphql_document_sha256=sha(WRITE))),
                                   "the Scope Proxy would refuse it (graphql_operation)"),
    "an_id_that_is_no_seed": (edit("requests.2.body.variables.id", "inv-b-0001"), None),
    "an_id_of_nobody": (edit("requests.2.body.variables.id", "inv-z"), "request cross_tenant: the Scope Proxy would refuse it (binding)"),
    "a_batch": (lambda tc, p: p["requests"][2].update(body=[p["requests"][2]["body"]]), "request cross_tenant: the Scope Proxy would refuse it (graphql)"),
    "extensions": (edit("requests.2.body.extensions", {"persistedQuery": {}}), "request cross_tenant: the Scope Proxy would refuse it (graphql)"),
    "a_query_string": (edit("requests.2.query", {"query": "mutation{purge}"}), "request cross_tenant: the Scope Proxy would refuse it"),
    "a_server_action": (lambda tc, p: tc["request_allowlist"][0].update(server_action={"action_id": "abcdefgh", "args": []}), "Server Actions are not supported yet"),
}
ROE = {"targets": [{"id": APP, "kind": "http", "base_url": "http://localhost:3000", "graphql_paths": ["/graphql"]}],
       "exclusions": {"paths": [], "hosts": []}, "test_roles": []}


@pytest.mark.parametrize("name", sorted(BAD_PROGRAMS))
def test_a_graphql_program_the_proxy_would_refuse_is_said_before_anything_is_sent(name):
    change, says_ = BAD_PROGRAMS[name]
    case = copy.deepcopy(CASE)
    assert programs.problems(case, ROE, SEEDS, READS) == []
    change(case, case["tool_binding"]["params"])
    case["artifact_sha256"] = content_hash(case["tool_binding"]["params"])
    said = "; ".join(programs.problems(case, ROE, SEEDS, READS))
    assert said == "" if says_ is None else says_ in said


def test_without_the_declared_path_the_program_is_refused():
    roe = {**ROE, "targets": [{k: v for k, v in ROE["targets"][0].items() if k != "graphql_paths"}]}
    assert "the Scope Proxy would refuse it" in "; ".join(programs.problems(CASE, roe, SEEDS, READS))


def test_the_proxy_keeps_what_it_refuses_from_the_target(tmp_path, site):
    through = Through(job_of(tmp_path, site), seed_manifest=SEEDS)
    good = CASE["tool_binding"]["params"]["requests"][2]["body"]
    seeded = {**good, "variables": {"id": "inv-b-0001"}}
    try:
        assert through.send("POST", "/graphql", body=seeded) == 200
        for sent, rule in (({**seeded, "variables": {"id": "inv-z"}}, "binding"), ({**seeded, "query": WRITE}, "graphql_document"),
                           ([seeded], "graphql"), ({**seeded, "extensions": {}}, "graphql"), ({**seeded, "operationName": "Other"}, "graphql_document")):
            assert through.send("POST", "/graphql", body=sent) == rule
        assert through.send("POST", "/graphql?query=%7Ba%7D", body=seeded) in ("graphql", "allowlist", "query")
        assert through.send("GET", "/graphql") in ("graphql", "allowlist")
        assert len(site.requests) == 1
        text = through.log.read_text(encoding="utf-8")
        assert "inv-b-0001" not in text and "invoice_id" not in text
    finally:
        through.close()


# ================================================================ the example app, from the command to the result
def test_the_example_app_answers_its_two_operations():
    from app import READ_INVOICE, SET_AMOUNT, InvoicesTwinServer

    import urllib.request

    def call(app, tenant, sent):
        request = urllib.request.Request(app.base_url + "/graphql", method="POST", data=json.dumps(sent).encode(),
                                         headers={"X-Tenant": tenant, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=5) as answer:      # noqa: S310 -- a local test server
                return answer.status, json.loads(answer.read())
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read())
    assert (READ_INVOICE, SET_AMOUNT) == (READ, WRITE)
    for mode, cross in (("vulnerable", {"data": {"invoice": {"invoice_id": "inv-b", "owner": "tenant-b", "amount_usd": 9900}}}),
                        ("fixed", {"data": {"invoice": None}, "errors": [{"message": "forbidden"}]})):
        with InvoicesTwinServer(mode=mode) as app:
            assert call(app, "tenant-a", body(variables={"id": "inv-a"}))[1]["data"]["invoice"]["owner"] == "tenant-a"
            assert call(app, "tenant-a", body(variables={"id": "inv-b"})) == (200, cross)
            assert call(app, "tenant-a", body(variables={"id": "inv-z"}))[1]["errors"] == [{"message": "not_found"}]
            assert call(app, "tenant-b", body(WRITE, {"id": "inv-b", "amount": 5}))[1] == {"data": {"setAmount": {"invoice_id": "inv-b", "amount_usd": 5}}}
            assert call(app, "tenant-b", body(variables={"id": "inv-b"}))[1]["data"]["invoice"]["amount_usd"] == 5
            assert call(app, "tenant-a", body(WRITE, {"id": "inv-b", "amount": 6}))[1].get("errors") == (None if mode == "vulnerable" else [{"message": "forbidden"}])
            for sent in (body("{ invoices { id } }", {"id": "inv-a"}), body(WRITE, {"id": "inv-b", "amount": "5"}), {"variables": {}}, [], body()):
                assert call(app, "tenant-a", sent)[0] == 400, sent


@pytest.mark.parametrize("mode, outcome", [("vulnerable", "FAIL"), ("fixed", "PASS")])
def test_the_example_app_from_the_command_to_the_result(tmp_path, monkeypatch, capfd, db, mode, outcome):  # noqa: F811
    def declared(kind, doc):
        if kind == "roe":
            next(x for x in doc["targets"] if x["id"] == APP)["graphql_paths"] = ["/graphql"]
        elif kind == "seeds":
            for key in ("tenant_a_invoice", "tenant_b_invoice"):
                doc["seeds"][key]["path_templates"].append("/graphql")
    run, app = twin(tmp_path, monkeypatch, db, mode, testcase=CASE, change=declared)
    assert command(run, monkeypatch) == 0, capfd.readouterr().err
    app.stop()
    tr = result(run, JOB_ID)
    assert (tr["outcome"], tr["trials"]["k"], tr["request_count"]) == (outcome, int(mode == "vulnerable"), 3)
    assert tr["precondition_reached"]["value"] is True and tr["positive_control"]["value"] is True
    assert run.record["jobs"][JOB_ID]["status"] == "EXECUTED" and problems(run) == []
