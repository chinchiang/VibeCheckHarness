# SPDX-License-Identifier: Apache-2.0
"""BL-35 (#315): what a GraphQL request asks for, read from its document. Reference implementation; the runtime copy is
src/vibecheck/graphql_doc.py, the same code below this docstring (tests/contract/test_vchlib_parity.py).

`graphql_operation` of an allow-list entry is what the designer of the test says the request does. The Scope Proxy
sends the request only when the document says the same: the document is the one that was approved (its sha256 is
graphql_document_sha256), the operation the server will pick is one, and it is of the declared kind. This is not a GraphQL
implementation: it reads the tokens and the outline of the document, enough to tell the operations apart and to see
where an object is named. What it cannot read it refuses.

An object is named through the variables, never in the text: an argument or input field whose name is that of an id
takes a variable, and the value of that variable is a seed or an object the job made (safety.request_binding_problem
reads the names of the variables themselves the same way)."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from . import safety

MAX_BYTES = 64 * 1024
MAX_TOKENS = 20000
MAX_DEPTH = 64
KINDS = ("query", "mutation", "subscription")
INTROSPECTION_FIELDS = frozenset({"__schema", "__type", "__typename"})
REQUEST_KEYS = frozenset({"query", "variables", "operationName"})

_TOKEN = re.compile(r"""
    (?P<ignored>[\ufeff\t\n\r ,]+|\#[^\n\r]*)
  | (?P<block>\"\"\"(?:\\\"\"\"|(?!\"\"\")(?s:.))*\"\"\")
  | (?P<string>"(?:[^"\\\n\r]|\\(?:["\\/bfnrt]|u[0-9A-Fa-f]{4}))*")
  | (?P<number>-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?(?![A-Za-z0-9_.]))
  | (?P<name>[_A-Za-z][_0-9A-Za-z]*)
  | (?P<punct>\.\.\.|[!$&():=@\[\]{|}])
""", re.VERBOSE)


class Unreadable(ValueError):
    """The document is not one this reader can tell the meaning of."""


@dataclass(frozen=True)
class Operation:
    """One operation of a document, with what the fragments it spreads add to it. `fields`: the fields of its outermost
    selection. `literal_ids`: the arguments and input fields named like an id whose value is written in the text.
    `id_variables`: the variables that are the value of such an argument or field, or are of the type ID."""

    kind: str
    name: str | None
    fields: tuple[str, ...]
    literal_ids: tuple[str, ...]
    id_variables: tuple[str, ...]


def document_sha256(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _tokens(text: str) -> list[tuple[str, str]]:
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise Unreadable("the document is too long")
    out, at = [], 0
    while at < len(text):
        m = _TOKEN.match(text, at)
        if m is None:
            raise Unreadable(f"character {at} begins nothing of a GraphQL document")
        at = m.end()
        if m.lastgroup != "ignored":
            out.append(("string" if m.lastgroup == "block" else str(m.lastgroup), m.group()))
            if len(out) > MAX_TOKENS:
                raise Unreadable("the document has too many tokens")
    return out


def _is_id(name: str) -> bool:
    return safety.is_id_key(name) or safety.is_ids_key(name)


class _Reader:
    def __init__(self, text: str) -> None:
        self.tokens, self.at = _tokens(text), 0

    def peek(self) -> tuple[str, str]:
        return self.tokens[self.at] if self.at < len(self.tokens) else ("end", "")

    def take(self, kind: str | None = None, text: str | None = None) -> str:
        found = self.peek()
        if (kind is not None and found[0] != kind) or (text is not None and found[1] != text):
            raise Unreadable(f"{found[1] or 'the end'!r} where {text or kind} belongs")
        self.at += 1
        return found[1]

    def has(self, text: str) -> bool:
        return self.peek()[0] in ("punct", "name") and self.peek()[1] == text

    # ---------------------------------------------------------------- the outline
    def document(self) -> tuple[list[dict], dict[str, dict]]:
        operations, fragments = [], {}
        while self.peek()[0] != "end":
            if self.has("{"):
                operations.append({"kind": "query", "name": None, **self._part(([], False))})
            elif self.peek() == ("name", "fragment"):
                self.take()
                name = self.take("name")
                if name == "on" or name in fragments:
                    raise Unreadable(f"fragment {name!r}")
                self.take("name", "on")
                self.take("name")
                fragments[name] = self._part(([], False))
            elif self.peek()[0] == "name" and self.peek()[1] in KINDS:
                kind = self.take()
                called = self.take() if self.peek()[0] == "name" else None
                declared = self._variables() if self.has("(") else ([], False)
                operations.append({"kind": kind, "name": called, **self._part(declared)})
            else:
                raise Unreadable(f"{self.peek()[1]!r} begins no operation and no fragment")
        return operations, fragments

    def _part(self, declared: tuple[list[str], bool]) -> dict:
        """The directives and the selection of an operation or a fragment. `declared`: what `_variables` returns."""
        found = {"fields": [], "spreads": [], "literal": ["a default value"] if declared[1] else [], "variables": list(declared[0])}
        self._directives(found)
        self._selection(found, 1, True)
        return found

    def _variables(self) -> tuple[list[str], bool]:
        """(the variables that name an object: by their type ID or by their name, whether a default value names an object: it is
        that of such a variable, or an id is written inside it)."""
        names, ids, default = [], [], False
        self.take("punct", "(")
        while not self.has(")"):
            self.take("punct", "$")
            name = self.take("name")
            self.take("punct", ":")
            is_id = self._type(1) == "ID" or _is_id(name)
            if name in names:
                raise Unreadable(f"variable ${name} twice")
            names.append(name)
            ids += [name] if is_id else []
            if self.has("="):
                self.take()
                inside: dict = {"literal": [], "variables": []}
                self._value(inside, None, 1, constant=True)
                default = default or is_id or bool(inside["literal"])      # the server takes it when no value is sent
            self._directives({"literal": [], "variables": []})
        self.take("punct", ")")
        if not names:
            raise Unreadable("no variable between the parentheses")
        return ids, default

    def _type(self, depth: int) -> str:
        """The name of the type, whatever lists it is in."""
        if depth > MAX_DEPTH:
            raise Unreadable("the document is nested too deep")
        if self.has("["):
            self.take()
            name = self._type(depth + 1)
            self.take("punct", "]")
        else:
            name = self.take("name")
        if self.has("!"):
            self.take()
        return name

    def _directives(self, found: dict) -> None:
        while self.has("@"):
            self.take()
            self.take("name")
            if self.has("("):
                self._arguments(found, 1)

    def _selection(self, found: dict, depth: int, outermost: bool) -> None:
        if depth > MAX_DEPTH:
            raise Unreadable("the document is nested too deep")
        self.take("punct", "{")
        if self.has("}"):
            raise Unreadable("an empty selection")
        while not self.has("}"):
            if self.has("..."):
                self.take()
                if self.peek()[0] == "name" and self.peek()[1] != "on":
                    found["spreads"].append((self.take(), outermost))
                    self._directives(found)
                    continue
                if self.has("on"):
                    self.take()
                    self.take("name")
                self._directives(found)
                self._selection(found, depth + 1, outermost)
                continue
            name = self.take("name")
            if self.has(":"):
                self.take()
                name = self.take("name")          # the one before was an alias
            if outermost:
                found["fields"].append(name)
            if self.has("("):
                self._arguments(found, depth)
            self._directives(found)
            if self.has("{"):
                self._selection(found, depth + 1, False)
        self.take("punct", "}")

    def _arguments(self, found: dict, depth: int) -> None:
        self.take("punct", "(")
        if self.has(")"):
            raise Unreadable("no argument between the parentheses")
        while not self.has(")"):
            name = self.take("name")
            self.take("punct", ":")
            self._value(found, name, depth + 1)
        self.take("punct", ")")

    def _value(self, found: dict, name: str | None, depth: int, constant: bool = False) -> None:
        """`name`: the argument or input field this is the value of."""
        if depth > MAX_DEPTH:
            raise Unreadable("the document is nested too deep")
        named = name is not None and _is_id(name)
        if self.has("$"):
            if constant:
                raise Unreadable("a variable in a default value")
            self.take()
            variable = self.take("name")
            if named:
                found["variables"].append(variable)
            return
        if named and self.peek()[0] != "name":
            found["literal"].append(name)             # true, false, null and an enum value name no object
        if self.has("["):
            self.take()
            while not self.has("]"):
                self._value(found, name, depth + 1, constant)
            self.take()
        elif self.has("{"):
            self.take()
            while not self.has("}"):
                field = self.take("name")
                self.take("punct", ":")
                self._value(found, field, depth + 1, constant)
            self.take()
        elif self.peek()[0] in ("string", "number", "name"):
            self.take()
        else:
            raise Unreadable(f"{self.peek()[1] or 'the end'!r} where a value belongs")


def operations(text: str) -> list[Operation]:
    """The operations of a document. Unreadable when the text is not an executable document this reader knows, when it
    spreads a fragment that is not there, or when fragments spread each other in a circle."""
    found, fragments = _Reader(text).document()
    if not found:
        raise Unreadable("no operation")
    names = [o["name"] for o in found]
    if len(set(names)) != len(names) or (None in names and len(names) > 1):
        raise Unreadable("two operations of one name, or one without a name beside another")
    out = []
    for operation in found:
        fields, literal, variables = list(operation["fields"]), list(operation["literal"]), list(operation["variables"])
        left, seen = list(operation["spreads"]), set()
        while left:
            name, outermost = left.pop()
            if name not in fragments:
                raise Unreadable(f"fragment {name!r} is not in the document")
            if (name, outermost) in seen:
                continue
            seen.add((name, outermost))
            if len(seen) > MAX_TOKENS:
                raise Unreadable("too many fragments")
            part = fragments[name]
            fields += part["fields"] if outermost else []
            literal += part["literal"]
            variables += part["variables"]
            left += [(spread, outermost and inner) for spread, inner in part["spreads"]]
        out.append(Operation(operation["kind"], operation["name"], tuple(fields), tuple(sorted(set(literal))),
                             tuple(sorted(set(variables)))))
    return out


def selected(text: str, operation_name: str | None) -> Operation:
    """The operation a server executes: the one of that name, or the only one. Unreadable when there is none such."""
    found = operations(text)
    if any(o.kind == "subscription" for o in found):
        raise Unreadable("a subscription")
    if operation_name is None:
        if len(found) != 1:
            raise Unreadable("several operations and no operationName")
        return found[0]
    named = [o for o in found if o.name == operation_name]
    if len(named) != 1:
        raise Unreadable(f"no operation {operation_name!r}")
    return named[0]


def kind_problem(operation: Operation, declared: str) -> str | None:
    """Why the operation is not what graphql_operation declares, or None."""
    fields = set(operation.fields)
    if declared == "mutation":
        return None if operation.kind == "mutation" else f"a {operation.kind}, declared a mutation"
    if operation.kind != "query":
        return f"a {operation.kind}, declared {declared}"
    if declared == "introspection":
        return None if fields <= INTROSPECTION_FIELDS else f"declared introspection, and asks for {sorted(fields - INTROSPECTION_FIELDS)}"
    if declared == "query":
        return f"declared a query, and asks for the schema ({sorted(fields & {'__schema', '__type'})})" if fields & {"__schema", "__type"} else None
    return f"graphql_operation {declared!r}"


def request_problem(body, entry: dict, allowed: set[str], require_binding: bool = False) -> tuple[str, str] | None:
    """Why the Scope Proxy does not send this GraphQL request, as (rule, detail), or None. `body`: the JSON of a POST to a
    declared GraphQL path; `entry`: the allow-list entry it is sent under; `allowed`: the ids its object_refs stand for;
    `require_binding`: it is a write that must name an object.

    - graphql: not one request of query, variables and operationName (a batch, a persisted query, extensions);
    - graphql_document: not the approved document, or one this reader cannot tell the meaning of;
    - graphql_operation: the operation that is executed is not of the declared kind;
    - binding: an object is named in the text, or by a variable that is not a seed or made object of the request."""
    if not isinstance(body, dict) or not set(body) <= REQUEST_KEYS:
        return "graphql", "the body is not an object of query, variables and operationName"
    text, name, variables = body.get("query"), body.get("operationName"), body.get("variables")
    if not isinstance(text, str) or not (name is None or isinstance(name, str)) or not (variables is None or isinstance(variables, dict)):
        return "graphql", "query is a string, operationName a string or null, variables an object or null"
    if not entry.get("graphql_document_sha256") or document_sha256(text) != entry.get("graphql_document_sha256"):
        return "graphql_document", "the document is not the one of graphql_document_sha256"
    try:
        operation = selected(text, name)
    except Unreadable as error:
        return "graphql_document", str(error)
    wrong = kind_problem(operation, str(entry.get("graphql_operation")))
    if wrong:
        return "graphql_operation", wrong
    if operation.literal_ids:
        return "binding", f"{list(operation.literal_ids)} name an object in the text of the document: an id is a variable"
    variables = variables or {}
    for variable in operation.id_variables:
        value = variables.get(variable)
        if isinstance(value, bool) or not isinstance(value, (str, int)) or str(value) not in allowed:
            return "binding", f"variable ${variable} names an object and is not a seed or created object of this request"
    named = safety.request_binding_problem(None, variables, allowed, require_binding and not operation.id_variables, "POST")
    return ("binding", named) if named else None
