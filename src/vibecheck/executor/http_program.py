# SPDX-License-Identifier: Apache-2.0
"""The program of an `http:request` testcase: the requests of a job and how their answers are judged (docs/08 section 2.3,
#314).

It is data in tool_binding.params, so the G4 that approves the testcase approves every request and every condition; no
code of a testcase is ever run. B3 reads it (nodes.validate_b3_artifact), and the executor again before it touches the
target. Each request is also put to the rules of the Scope Proxy itself, so what the proxy would refuse is found here.

A request names the test role it is sent as (`role`, one of data_needed.roles), never a credential: the executor adds the
headers of that role when it sends the request (runs.sessions, #313)."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Annotated, Any, Literal
from urllib.parse import urlencode

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .. import safety
from ..keys import jsonstrict
from ..keys.canonical import content_hash
from ..scope_proxy.job_rules import NOT_FORWARDED, JobGate, JobScope, Refused, Target
from .dispatch import SendPermit
from .ledger import JobLease

ADAPTER = "http:request"
ORACLE = "STATUS_AND_BODY"
_HEADER = re.compile(r"[A-Za-z][A-Za-z0-9-]*")
_HEADER_VALUE = re.compile(r"[!-~]([ -~]*[!-~])?")
# A credential comes from the Session Provider (#313), never from a testcase that people and models read.
_CREDENTIAL = re.compile(r"authorization|cookie|token|secret|password|session|api-?key|credential", re.I)
_OURS = frozenset({"host", "content-type", "content-length", "content-encoding", "transfer-encoding", "connection", "accept-encoding",
                   "expect", "upgrade", "te", "trailer"})
_UNSENDABLE = re.compile(r"[\s\x00-\x1f\x7f]")               # http.client sends no such path


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class JsonEquals(_Model):
    pointer: Annotated[str, Field(pattern=r"^(/([^~/]|~[01])*)*$")]
    value: str | int | float | bool | None


class Condition(_Model):
    """Exactly one of the four."""

    status_in: Annotated[list[Annotated[int, Field(ge=200, le=599)]], Field(min_length=1)] | None = None
    body_contains: Annotated[str, Field(min_length=1)] | None = None
    body_lacks: Annotated[str, Field(min_length=1)] | None = None
    json_equals: JsonEquals | None = None


Conditions = Annotated[list[Condition], Field(min_length=1)]


class RequestSpec(_Model):
    id: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,31}$")]
    target_id: str
    method: Literal["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]
    path: Annotated[str, Field(pattern=r"^/[^?#]*$")]
    headers: dict[str, str] = {}
    role: str | None = None                  # the ROE test role it is sent as
    query: dict[str, str] = {}
    body: Any = None                         # sent as JSON; null: no body


class ControlSpec(_Model):
    control_id: str
    request: str
    conditions: Conditions


class TrialSpec(_Model):
    request: str
    fail_when: Conditions
    pass_when: Conditions


class ProgramSpec(_Model):
    requests: Annotated[list[RequestSpec], Field(min_length=1)]
    controls: Annotated[list[ControlSpec], Field(min_length=1)]
    test: TrialSpec


@dataclass(frozen=True)
class Request:
    """A request as it is sent, but for the headers of its `role`: every {seed:key} is the id of the seed. `path` has its
    query."""

    id: str
    target_id: str
    method: str
    path: str
    headers: tuple[tuple[str, str], ...]
    body: bytes | None
    role: str | None = None


@dataclass(frozen=True)
class Control:
    control_id: str
    request: Request
    conditions: tuple[Condition, ...]


@dataclass(frozen=True)
class Program:
    controls: tuple[Control, ...]
    test: Request
    fail_when: tuple[Condition, ...]
    pass_when: tuple[Condition, ...]


class NotReadable(Exception):
    """An answer that cannot be judged: neither that something is in it nor that it is not."""


# ------------------------------------------------------------------ the program

class _Seeds:
    def __init__(self, manifest: Mapping[str, Any] | None) -> None:
        seeds = (manifest or {}).get("seeds") or {}
        self.ids = {"{seed:" + key + "}": seed["id"] for key, seed in seeds.items()
                    if isinstance(seed.get("id"), str) and seed["id"]}

    def fill(self, value: Any) -> Any:
        """`value` with the ids of the seeds; a placeholder is a whole string."""
        if isinstance(value, dict):
            return {self.fill(k): self.fill(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.fill(v) for v in value]
        if not isinstance(value, str) or ("{seed:" not in value and "{created:" not in value):
            return value
        if value not in self.ids:
            raise ValueError(f"{value!r} is not a seed of the manifest ({{created:}} waits for #315)")
        return self.ids[value]

    def conditions(self, given: Sequence[Condition]) -> tuple[Condition, ...]:
        return tuple(Condition.model_validate(self.fill(c.model_dump(exclude_unset=True))) for c in given)

    def request(self, r: RequestSpec) -> Request:
        """What a seed has filled in is judged like what the testcase says itself: nothing of it is seen again before it is sent."""
        path = "/" + "/".join(self.fill(s) for s in r.path.split("/")[1:])
        query, body, headers = self.fill(r.query), self.fill(r.body), self.fill(r.headers)
        if _UNSENDABLE.search(path):
            raise ValueError(f"request {r.id}: its path has a space or a control character")
        bad = sorted(k for k, v in headers.items() if not _HEADER_VALUE.fullmatch(v))
        if bad:
            raise ValueError(f"request {r.id}: the headers {bad} cannot be set to such a value")
        return Request(r.id, r.target_id, r.method, path + ("?" + urlencode(query) if query else ""),
                       tuple(headers.items()) + (() if body is None else (("Content-Type", "application/json"),)),
                       None if body is None else json.dumps(body, ensure_ascii=False).encode(), r.role)


def _spec(testcase: Mapping[str, Any]) -> ProgramSpec:
    try:
        return ProgramSpec.model_validate(testcase["tool_binding"]["params"])
    except ValidationError as error:
        said = [f"{'.'.join(str(p) for p in e['loc']) or 'params'}: {e['msg']}" for e in error.errors(include_input=False, include_url=False)]
        raise ValueError("tool_binding.params is not a program: " + "; ".join(said)) from None


def load(testcase: Mapping[str, Any], manifest: Mapping[str, Any] | None) -> Program:
    """The program of a testcase that has no `problems`."""
    spec, seeds = _spec(testcase), _Seeds(manifest)
    requests = {r.id: seeds.request(r) for r in spec.requests}
    return Program(tuple(Control(c.control_id, requests[c.request], seeds.conditions(c.conditions)) for c in spec.controls),
                   requests[spec.test.request], seeds.conditions(spec.test.fail_when), seeds.conditions(spec.test.pass_when))


def problems(testcase: Mapping[str, Any], roe: Mapping[str, Any], manifest: dict[str, Any] | None,
             proven_reads: set[tuple[str, str]] | None) -> list[str]:
    """Why the testcase cannot be run as an http:request job; [] when it can."""
    out = _not_supported(testcase)
    try:
        spec = _spec(testcase)
        out += _structure(spec, testcase) + _roles(spec, testcase, roe)
        if out:
            return out
        program = load(testcase, manifest)
    except ValueError as error:
        return [*out, str(error)]
    for request in dict.fromkeys([*(c.request for c in program.controls), program.test]):
        rule = _proxy_refuses(request, testcase, roe, manifest, proven_reads)
        if rule is not None:
            out.append(f"request {request.id}: the Scope Proxy would refuse it ({rule})")
    return out


def _not_supported(tc: Mapping[str, Any]) -> list[str]:
    binding, oracle = tc["tool_binding"], tc["oracle"]
    said = [
        (binding["adapter"] != ADAPTER, f"no executor runs {binding['adapter']}: only {ADAPTER}"),
        (binding["kind"] != "GENERATED_SCRIPT", f"{ADAPTER} is a GENERATED_SCRIPT, not {binding['kind']}"),
        (tc["artifact_sha256"] != content_hash(binding["params"]), "artifact_sha256 is not the hash of tool_binding.params"),
        (oracle["types"] != [ORACLE] or oracle["oracle_query_id"] is not None, f"the oracle must be {ORACLE} alone"),
        (bool(tc["multi_turn"]), "multi_turn needs the relay"),
        (any(e.get("graphql_operation") or e.get("server_action") or safety.created_refs(e["path"])
             or any(ref.startswith("{created:") for ref in e.get("object_refs") or []) for e in tc["request_allowlist"]),
         "request_allowlist: GraphQL, Server Actions and {created:} are not supported yet (#315)"),
    ]
    return [why for wrong, why in said if wrong]


def _structure(spec: ProgramSpec, tc: Mapping[str, Any]) -> list[str]:
    out: list[str] = []
    ids, kinds = [r.id for r in spec.requests], {c["control_id"]: c["kind"] for c in tc["controls"]}
    by_id = {r.id: r for r in spec.requests}
    used = [c.request for c in spec.controls] + [spec.test.request]
    if len(set(ids)) != len(ids) or set(ids) != set(used):
        out.append(f"requests {sorted(ids)} are not, each once, those the controls and the test use {sorted(set(used))}")
    if sorted(c.control_id for c in spec.controls) != sorted(kinds):
        out.append(f"params.controls are not, each once, the controls of the testcase {sorted(kinds)}")
    for control in spec.controls:
        # the control shows that the oracle itself can say so, not that some other condition can
        same = {"oracle_can_fail": spec.test.fail_when, "oracle_can_pass": spec.test.pass_when}.get(str(kinds.get(control.control_id)))
        if same is not None and control.conditions != same:
            out.append(f"{control.control_id} is {kinds[control.control_id]}: its conditions must be the test's own")
    if spec.test.fail_when == spec.test.pass_when:
        out.append("test: fail_when and pass_when are the same")
    expected = set(tc.get("expected_error_statuses") or [])
    judged = [(f"control {c.control_id}", c.request, c.conditions) for c in spec.controls] \
        + [("test.fail_when", spec.test.request, spec.test.fail_when), ("test.pass_when", spec.test.request, spec.test.pass_when)]
    for name, request, conditions in judged:
        if any(len(c.model_dump(exclude_none=True)) != 1 for c in conditions):
            out.append(f"{name}: a condition has exactly one of status_in, body_contains, body_lacks and json_equals")
        statuses = [s for c in conditions for s in c.status_in or []]
        if not statuses:                      # an error page has none of what is looked for either
            out.append(f"{name}: no condition on the status")
        wrong = sorted({s for s in statuses if s == 429 or s >= 500} - expected)
        if wrong:
            out.append(f"{name}: the statuses {wrong} are not in expected_error_statuses")
        if request in by_id and by_id[request].method == "HEAD" and any(c.status_in is None for c in conditions):
            out.append(f"{name}: the answer to a HEAD has no body to judge")
    for r in spec.requests:
        # the proxy drops some without a word: the target would not get the request that is judged
        bad = sorted(k for k in r.headers if not _HEADER.fullmatch(k) or k.lower() in _OURS | NOT_FORWARDED
                     or k.lower().startswith("proxy-"))
        secret = sorted(k for k in r.headers if _CREDENTIAL.search(k))
        if bad:
            out.append(f"request {r.id}: the headers {bad} cannot be set")
        if secret:
            out.append(f"request {r.id}: the headers {secret} carry a credential, which a testcase must not hold (#313)")
    needed, limit = len(spec.controls) + tc["trials"]["n"], tc["rate_limit"]["max_requests"]
    if needed > limit:
        out.append(f"the job sends {needed} requests ({len(spec.controls)} controls, {tc['trials']['n']} trials), max_requests is {limit}")
    return out


def _roles(spec: ProgramSpec, tc: Mapping[str, Any], roe: Mapping[str, Any]) -> list[str]:
    """What is wrong with the roles the requests are sent as. That a role cannot sign in is no problem of the testcase: its
    jobs are skipped (login_unavailable)."""
    needed, known = list(tc["data_needed"]["roles"]), {r.get("role"): r for r in roe.get("test_roles") or []}
    used = {r.role for r in spec.requests if r.role is not None}
    out = [f"data_needed.roles {sorted(set(needed) - used)}: no request is sent as them"] if set(needed) - used else []
    for r in spec.requests:
        if r.role is None:
            continue
        if r.role not in needed:
            out.append(f"request {r.id}: its role {r.role} is not in data_needed.roles")
        elif r.role not in known:
            out.append(f"request {r.id}: {r.role} is no test role of the ROE")
        elif known[r.role]["login"]["target_id"] != r.target_id:        # its token is for that target, and no other gets it
            out.append(f"request {r.id}: {r.role} signs in at {known[r.role]['login']['target_id']}, not at {r.target_id}")
    return out


def _proxy_refuses(r: Request, tc: Mapping[str, Any], roe: Mapping[str, Any], manifest: dict[str, Any] | None,
                   proven_reads: set[tuple[str, str]] | None) -> str | None:
    """The rule by which the proxy of the job would refuse this request, or None. The address of the target does not matter."""
    scope = JobScope(
        run_id="check", job_id="check", token_sha256=hashlib.sha256(b"check").hexdigest(),
        targets=(Target(r.target_id, "localhost", 80, "127.0.0.1"),), allowlist=tuple(tc["request_allowlist"]),
        resolve=_Seeds(manifest).ids, excluded_paths=tuple((roe.get("exclusions") or {}).get("paths") or ()),
        graphql_paths={t: sorted(paths) for t, paths in safety.graphql_paths(dict(roe)).items()}, seed_manifest=manifest,
        proven_reads=tuple(sorted(proven_reads or ())), max_requests=1, expires_at="9999-12-31T00:00:00+00:00",
        permit=SendPermit("", JobLease("check", "check", "check", 0, ""), ""))
    gate, token = JobGate(scope), base64.b64encode(b"check:check").decode()
    headers = [("Host", "localhost"), ("Proxy-Authorization", f"Basic {token}"), *r.headers]
    try:
        gate.check_body(gate.check_head(r.method, "http", "localhost", 80, r.path, headers), r.body or b"")
    except Refused as refused:
        return refused.rule
    return None


# ------------------------------------------------------------------ the answers

@dataclass(frozen=True)
class Judged:
    """What the conditions look at. `content_type` and `encoding`: the headers of the answer, "" without them."""

    status: int
    body: bytes
    content_type: str = ""
    encoding: str = ""


def holds(conditions: Sequence[Condition], answer: Judged) -> bool:
    """Every condition holds. NotReadable when the status fits and the body cannot be judged."""
    if any(c.status_in is not None and answer.status not in c.status_in for c in conditions):
        return False
    return all(_holds(c, answer) for c in conditions if c.status_in is None)


def _holds(c: Condition, answer: Judged) -> bool:
    text = body_text(answer)
    if c.json_equals is not None:
        found, value = _at(_json(text), c.json_equals.pointer)
        return found and safety.json_equal(value, c.json_equals.value)
    wanted = c.body_contains if c.body_contains is not None else c.body_lacks
    assert wanted is not None
    return any(wanted in part for part in _parts(text, answer.content_type)) == (c.body_contains is not None)


def body_text(answer: Judged) -> str:
    if answer.encoding.strip().lower() not in ("", "identity"):
        raise NotReadable("the body is compressed")
    try:
        return answer.body.decode("utf-8")
    except UnicodeDecodeError:
        raise NotReadable("the body is not UTF-8") from None


def _json(text: str) -> Any:
    try:
        return jsonstrict.loads(text)
    except (ValueError, RecursionError):
        raise NotReadable("the body is not JSON that can be read one way only") from None


def strings(text: str) -> list[str]:
    """The text, and each string of it when it is JSON."""
    return _parts(text, "")


def _parts(text: str, content_type: str) -> list[str]:
    """Where a text is looked for: the body, and each string of a JSON body, which may spell it with escapes."""
    try:
        left, parts = [_json(text)], [text]
    except NotReadable:
        if "json" in content_type.lower():
            raise
        return [text]
    while left:
        value = left.pop()
        if isinstance(value, str):
            parts.append(value)
        elif isinstance(value, dict):
            parts += value
            left += value.values()
        elif isinstance(value, list):
            left += value
    return parts


def _at(doc: Any, pointer: str) -> tuple[bool, Any]:
    for token in pointer.split("/")[1:]:
        key = token.replace("~1", "/").replace("~0", "~")
        if isinstance(doc, dict) and key in doc:
            doc = doc[key]
        elif isinstance(doc, list) and re.fullmatch(r"0|[1-9][0-9]{0,8}", key) and int(key) < len(doc):
            doc = doc[int(key)]
        else:
            return False, None
    return True, doc


def text_at(body: str, pointer: str) -> str | None:
    """The string at `pointer` of a JSON text, or None."""
    found, value = _at(_json(body), pointer)
    return value if found and isinstance(value, str) else None
