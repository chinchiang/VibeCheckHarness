# SPDX-License-Identifier: Apache-2.0
"""The program of an `http:request` testcase: the requests of a job and how their answers are judged (docs/08 section 2.3,
#314).

A condition may be on the state of the database (#349): whether the answer of the oracle query that the testcase names
is another one after the request than before it. The program says no more than that; who asks the database is not here.

It is data in tool_binding.params, so the G4 that approves the testcase approves every request and every condition; no
code of a testcase is ever run. B3 reads it (nodes.validate_b3_artifact), and the executor again before it touches the
target. Each request is also put to the rules of the Scope Proxy itself, so what the proxy would refuse is found here.

A request names the test role it is sent as (`role`, one of data_needed.roles), never a credential: the executor adds the
headers of that role when it sends the request (runs.sessions, #313).

`setup` (#315): create requests that are sent once, in their order, before the controls. The answer to each names a new
object, which the requests after it mean by {created:step}; so such a request can be written out only once that answer is
there (`Draft`)."""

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
from ..scope_proxy.job_rules import NOT_FORWARDED, JobGate, JobScope, Refused, Target, created_steps
from .dispatch import SendPermit
from .ledger import JobLease

ADAPTER = "http:request"
TOOL_ADAPTER = "playwright:api"            # the same program, sent by a tool in a container (#318)
ADAPTERS = (ADAPTER, TOOL_ADAPTER)
ORACLE = "STATUS_AND_BODY"
STATE_ORACLE = "STATE_DIFF"                 # what the approved query of the testcase answers, before and after a request (#349)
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
    """Exactly one of the five. `state`: what the oracle query of the testcase answers is another thing after the request than
    before it, or the same (#349)."""

    status_in: Annotated[list[Annotated[int, Field(ge=200, le=599)]], Field(min_length=1)] | None = None
    body_contains: Annotated[str, Field(min_length=1)] | None = None
    body_lacks: Annotated[str, Field(min_length=1)] | None = None
    json_equals: JsonEquals | None = None
    state: Literal["changed", "unchanged"] | None = None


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
    setup: list[str] = []                    # the create requests, sent once before the controls (#315)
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

class Unbound(ValueError):
    """A {created:step} whose create request has not been answered yet."""


def seed_ids(manifest: Mapping[str, Any] | None) -> dict[str, str]:
    seeds = (manifest or {}).get("seeds") or {}
    return {"{seed:" + key + "}": seed["id"] for key, seed in seeds.items() if isinstance(seed.get("id"), str) and seed["id"]}


class _Seeds:
    """`created`: step -> the id of the object its create request made."""

    def __init__(self, manifest: Mapping[str, Any] | None, created: Mapping[str, str] | None = None) -> None:
        self.ids = {**seed_ids(manifest), **{"{created:" + step + "}": found for step, found in (created or {}).items()}}

    def fill(self, value: Any) -> Any:
        """`value` with the ids of the seeds; a placeholder is a whole string."""
        if isinstance(value, dict):
            return {self.fill(k): self.fill(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.fill(v) for v in value]
        if not isinstance(value, str) or ("{seed:" not in value and "{created:" not in value):
            return value
        if value not in self.ids:
            if safety.CREATED_REF_RE.match(value):
                raise Unbound(f"{value!r}: no setup request before it makes that object")
            raise ValueError(f"{value!r} is not a seed of the manifest, nor the object of a setup step")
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


@dataclass(frozen=True)
class Setup:
    """A create request of `setup`. `endpoint`: what the seed manifest declares of the object it makes."""

    step: str
    request: str
    endpoint: dict[str, Any]


def _steps_of(r: RequestSpec, testcase: Mapping[str, Any], manifest: Mapping[str, Any] | None) -> list[tuple[str, dict[str, Any]]]:
    """(the step, its create endpoint) of each allow-list entry this request can be written from, in their order."""
    return [(e["step_id"], endpoint) for e in testcase["request_allowlist"]
            if (e["target_id"], e["method"], e["path"]) == (r.target_id, r.method, r.path) and isinstance(e.get("step_id"), str)
            and (endpoint := safety._create_endpoint(manifest, e))]


def _step_of(r: RequestSpec, testcase: Mapping[str, Any], manifest: Mapping[str, Any] | None,
             made: Sequence[str] = ()) -> tuple[str, dict[str, Any]] | None:
    """The step this request makes: of the entries it can be written from, the first whose step is not in `made`. So two
    requests of one create endpoint make the objects of two steps, in the order of the allow-list; the proxy of the job
    reads them the same way (JobGate.check_body)."""
    return next((found for found in _steps_of(r, testcase, manifest) if found[0] not in made), None)


class Draft:
    """The program of a testcase that has no `problems`, before its create requests have been answered."""

    def __init__(self, testcase: Mapping[str, Any], manifest: Mapping[str, Any] | None) -> None:
        self.spec, self._manifest = _spec(testcase), manifest
        self._requests = {r.id: r for r in self.spec.requests}
        setup: list[Setup] = []
        for rid in self.spec.setup:
            found = _step_of(self._requests[rid], testcase, manifest, [s.step for s in setup]) if rid in self._requests else None
            if found is not None:
                setup.append(Setup(found[0], rid, found[1]))
        self.setup = tuple(setup)

    def spec_of(self, request_id: str) -> RequestSpec:
        return self._requests[request_id]

    def request(self, request_id: str, created: Mapping[str, str]) -> Request:
        """Unbound when it means an object that `created` does not have."""
        return _Seeds(self._manifest, created).request(self._requests[request_id])

    def program(self, created: Mapping[str, str]) -> Program:
        seeds, spec = _Seeds(self._manifest, created), self.spec
        requests = {r.id: seeds.request(r) for r in spec.requests if r.id not in spec.setup}
        return Program(tuple(Control(c.control_id, requests[c.request], seeds.conditions(c.conditions)) for c in spec.controls),
                       requests[spec.test.request], seeds.conditions(spec.test.fail_when), seeds.conditions(spec.test.pass_when))


def load(testcase: Mapping[str, Any], manifest: Mapping[str, Any] | None, created: Mapping[str, str] | None = None) -> Program:
    """The program of a testcase that has no `problems`. `created`: the objects of its setup steps."""
    return Draft(testcase, manifest).program(created or {})


def parser_rewrites(path: str) -> bool:
    """A URL parser (WHATWG, as Node.js 22 has it) would send another path, with its query, than this one: it writes some
    characters as %XX, takes \\ for /, and resolves the segments . and .. (also written %2e). The tool of a playwright:api
    job has such a parser; the client of http:request sends a path as it is."""
    place, _, query = path.partition("?")
    if any(c in place for c in '"<>`{}\\#') or any(c in query for c in "\"<>'#") or any(not "!" <= c <= "~" for c in path):
        return True
    return any(segment.lower().replace("%2e", ".") in (".", "..") for segment in place.split("/"))


def declared(testcase: Mapping[str, Any]) -> bool:
    """The testcase is a program of this kind, so `problems` has a say before G4. A playwright:api testcase has this one form
    (decided 2026-12-29, #346): one without requests, a script of old, is refused like any program that has none."""
    binding = testcase.get("tool_binding") or {}
    return binding.get("adapter") in ADAPTERS


def problems(testcase: Mapping[str, Any], roe: Mapping[str, Any], manifest: dict[str, Any] | None,
             proven_reads: set[tuple[str, str]] | None) -> list[str]:
    """Why the testcase cannot be run as an http:request or playwright:api job; [] when it can."""
    out = _not_supported(testcase)
    try:
        spec = _spec(testcase)
        out += _structure(spec, testcase) + _setup(spec, testcase, manifest) + _roles(spec, testcase, roe)
        out += _state(spec, testcase, roe, manifest, proven_reads)
        if out:
            return out
        draft = Draft(testcase, manifest)
        # what the proxy says of a request that means a new object does not depend on which id that object gets
        standing = {s.step: f"new-{i}" for i, s in enumerate(draft.setup)}
        requests = [draft.request(r.id, standing) for r in spec.requests]
        draft.program(standing)
    except ValueError as error:
        return [*out, str(error)]
    for request in requests:
        if testcase["tool_binding"]["adapter"] == TOOL_ADAPTER and parser_rewrites(request.path):
            out.append(f"request {request.id}: {TOOL_ADAPTER} would send another path than {request.path!r}: its URL parser rewrites "
                       "\" < > ` { } \\ and the segments . and ..")
        rule = _proxy_refuses(request, testcase, roe, manifest, proven_reads, standing)
        if rule is not None:
            out.append(f"request {request.id}: the Scope Proxy would refuse it ({rule})")
    return out


def _not_supported(tc: Mapping[str, Any]) -> list[str]:
    binding, oracle = tc["tool_binding"], tc["oracle"]
    said = [
        (binding["adapter"] not in ADAPTERS, f"no executor runs {binding['adapter']}: only {' and '.join(ADAPTERS)}"),
        (binding["kind"] != "GENERATED_SCRIPT", f"{binding['adapter']} is a GENERATED_SCRIPT, not {binding['kind']}"),
        (tc["artifact_sha256"] != content_hash(binding["params"]), "artifact_sha256 is not the hash of tool_binding.params"),
        (set(oracle["types"]) not in ({ORACLE}, {ORACLE, STATE_ORACLE}), f"the oracle must be {ORACLE}, alone or with {STATE_ORACLE}"),
        (bool(tc["multi_turn"]), "multi_turn needs the relay"),
        (any(e.get("server_action") for e in tc["request_allowlist"]), "request_allowlist: Server Actions are not supported yet"),
    ]
    return [why for wrong, why in said if wrong]


def _structure(spec: ProgramSpec, tc: Mapping[str, Any]) -> list[str]:
    out: list[str] = []
    ids, kinds = [r.id for r in spec.requests], {c["control_id"]: c["kind"] for c in tc["controls"]}
    by_id = {r.id: r for r in spec.requests}
    used = [*spec.setup, *(c.request for c in spec.controls), spec.test.request]
    if len(set(ids)) != len(ids) or set(ids) != set(used):
        who = "the setup, the controls and the test" if spec.setup else "the controls and the test"
        out.append(f"requests {sorted(ids)} are not, each once, those {who} use {sorted(set(used))}")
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
            out.append(f"{name}: a condition has exactly one of status_in, body_contains, body_lacks, json_equals and state")
        if len({c.state for c in conditions if c.state is not None}) > 1:
            out.append(f"{name}: the state cannot be both changed and unchanged")
        statuses = [s for c in conditions for s in c.status_in or []]
        if not statuses:                      # an error page has none of what is looked for either
            out.append(f"{name}: no condition on the status")
        wrong = sorted({s for s in statuses if s == 429 or s >= 500} - expected)
        if wrong:
            out.append(f"{name}: the statuses {wrong} are not in expected_error_statuses")
        if request in by_id and by_id[request].method == "HEAD" and any(c.status_in is None and c.state is None for c in conditions):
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
    needed, limit = len(spec.setup) + len(spec.controls) + tc["trials"]["n"], tc["rate_limit"]["max_requests"]
    first = f"{len(spec.setup)} of the setup, " if spec.setup else ""
    sends = f"{needed} requests ({first}{len(spec.controls)} controls, {tc['trials']['n']} trials)"
    if needed > limit:
        out.append(f"the job sends {sends}, max_requests is {limit}")
    elif replayed(tc) and needed > replay_requests(tc):
        # found before the job runs: a FAIL whose replays the proxy refuses would be no evidence, for a reason nobody sees
        out.append(f"a replay sends {sends} as the job does, rate_limit.max_requests_per_trial is {replay_requests(tc)}")
    return out


def replayed(testcase: Mapping[str, Any]) -> bool:
    """Whether a FAIL of the testcase is run again (docs/04 section 4.4): it says how often, and its target answers the
    same thing twice. A sampled one is not replayed here: its replay is one trial, a record that demotes nothing; one whose
    threat is an LLM component declares that it is sampled (E-TC-TRIALS)."""
    trials = testcase["trials"]
    sampled = trials.get("sampling") == "sampled" or testcase.get("multi_turn") is True or "target_model" in (trials.get("record") or [])
    return (trials.get("replay_n") or 0) > 0 and not sampled


def replay_requests(testcase: Mapping[str, Any]) -> int:
    """How many requests one replay may send: what safety.request_budget counts for it, so that the S1 cap of the ROE
    bounds what a job and its replays send together."""
    limit = testcase["rate_limit"]
    each = limit.get("max_requests_per_trial")
    return each if type(each) is int and 0 < each <= limit["max_requests"] else limit["max_requests"]


def watches_state(conditions: Sequence[Condition]) -> bool:
    return any(c.state is not None for c in conditions)


def state_query(testcase: Mapping[str, Any]) -> str | None:
    """The id of the oracle query that a declared testcase has conditions on, or None."""
    if not declared(testcase):
        return None
    try:
        spec = _spec(testcase)
    except ValueError:
        return None
    judged = [spec.test.fail_when, spec.test.pass_when, *(c.conditions for c in spec.controls)]
    return testcase["oracle"]["oracle_query_id"] if any(map(watches_state, judged)) else None


def _state(spec: ProgramSpec, tc: Mapping[str, Any], roe: Mapping[str, Any], manifest: dict[str, Any] | None,
           proven_reads: set[tuple[str, str]] | None) -> list[str]:
    """What is wrong with the conditions on the state of the database and the query that tells it (#349). The query is one of
    the seed manifest, so who signed the ROE signed it, and the testcase names its hash, so G4 approved that text."""
    oracle, out = tc["oracle"], []
    of_test = watches_state(spec.test.fail_when) or watches_state(spec.test.pass_when)
    anywhere = of_test or any(watches_state(c.conditions) for c in spec.controls)
    named, typed = oracle["oracle_query_id"], STATE_ORACLE in oracle["types"]
    if not (of_test == typed == (named is not None)) or anywhere != of_test:
        return [f"a condition on the state in test.fail_when or test.pass_when, {STATE_ORACLE} in oracle.types and an "
                "oracle.oracle_query_id go together: all three, or none and no such condition in a control either"]
    if named is None:
        return []
    query = ((manifest or {}).get("oracle_queries") or {}).get(named)
    access = roe.get("db_access") or {}
    if query is None:
        return [f"oracle.oracle_query_id {named} is none of the oracle_queries of the seed manifest"]
    if oracle["oracle_query_sha256"] != query["sql_sha256"]:
        out.append(f"oracle.oracle_query_sha256 is not the sql_sha256 of {named} in the seed manifest")
    if query["table"] not in tc["data_needed"]["db_tables"] or query["table"] not in (access.get("oracle_tables") or []):
        out.append(f"{named} reads the table {query['table']}, which must be in data_needed.db_tables and in db_access.oracle_tables of the ROE")
    gql = safety.graphql_paths(dict(roe))
    if not any(safety.is_mutation(e, gql, manifest, proven_reads) for e in tc["request_allowlist"]):
        # run execute-job asks the database for a job that writes only: one that is approved and never run helps nobody
        out.append("a condition on the state is for a testcase that writes: every request of the request_allowlist is a read")
    if tc["trials"]["n"] > 1 and not (manifest or {}).get("reseed_per_trial"):
        # the second trial writes what the first one wrote: the row stays as it is, which reads like a write that was refused
        out.append(f"a condition on the state with {tc['trials']['n']} trials needs reseed_per_trial in the seed manifest: without it "
                   "a trial would see what the one before it wrote")
    seeds = (manifest or {}).get("seeds") or {}
    missing = sorted(p[len("seed:"):] for p in query["params"] if p.startswith("seed:") and p[len("seed:"):] not in seeds)
    if missing:
        out.append(f"{named} names the seeds {missing}, which are not in the seed manifest")
    return out


def _setup(spec: ProgramSpec, tc: Mapping[str, Any], manifest: Mapping[str, Any] | None) -> list[str]:
    """What is wrong with the create requests and with what refers to the objects they make (#315)."""
    out: list[str] = []
    by_id, later = {r.id: r for r in spec.requests}, {c.request for c in spec.controls} | {spec.test.request}
    if len(set(spec.setup)) != len(spec.setup) or set(spec.setup) & later:
        out.append(f"setup {spec.setup}: a create request is sent once, and is neither a control nor the test")
    made: list[str] = []
    for rid in spec.setup:
        found = _step_of(by_id[rid], tc, manifest, made) if rid in by_id else None
        if found is None and rid in by_id and _steps_of(by_id[rid], tc, manifest):
            out.append(f"setup {rid}: the requests before it have made every step of the allow-list that it can be written from")
        elif found is None:
            out.append(f"setup {rid}: no create request of the allow-list with a step_id (a create_only_endpoints entry of the seed manifest)")
        else:
            out += [f"setup {rid}: {{created:{step}}} is made after it, or not at all" for step in _refs(by_id[rid]) if step not in made]
            made.append(found[0])
    for r in spec.requests:
        if r.id not in spec.setup:
            out += [f"request {r.id}: {{created:{step}}} is made by no setup request" for step in _refs(r) if step not in made]
    referred = created_steps(tc["request_allowlist"])
    out += [f"the allow-list refers to {{created:{step}}}, which no setup request makes" for step in sorted(referred - set(made))]
    again = sorted({step for r in spec.requests if r.id not in spec.setup for step, _ in _steps_of(r, tc, manifest) if step in referred})
    if again:
        out.append(f"the steps {again} make objects that requests refer to: the proxy lets each be made once, so their requests belong in setup")
    return out


def reset_takes_the_setup_away(testcase: Mapping[str, Any], roe: Mapping[str, Any], manifest: dict[str, Any] | None,
                               proven_reads: set[tuple[str, str]] | None) -> str | None:
    """Why a program with a setup cannot be run where the seeds are put back before each trial (reseed_per_trial), or None.
    A restore of the snapshot, or a script that empties a table, takes the new object away: the test would then be answered
    404 for an object that is not there, which reads like a refusal. So the seeds are not put back between the setup and
    the trial; that is right only when there is one trial, and the controls before it change nothing."""
    spec = _spec(testcase)
    if not spec.setup or not (manifest or {}).get("reseed_per_trial"):
        return None
    if testcase["trials"]["n"] != 1:
        return (f"its setup makes objects, and the seed manifest puts the seeds back before each trial (reseed_per_trial): what "
                f"was made may be gone by then, so such a job has one trial, not {testcase['trials']['n']} (#315)")
    by_id, gql = {r.id: r for r in spec.requests}, safety.graphql_paths(dict(roe))
    writes = sorted(c.control_id for c in spec.controls if _writes(by_id[c.request], testcase, gql, manifest, proven_reads))
    if writes:
        return (f"its setup makes objects, so the seeds are not put back before the trial (reseed_per_trial), and the controls "
                f"{writes} are not proven reads: the trial would see what they changed (#315)")
    return None


def _writes(r: RequestSpec, tc: Mapping[str, Any], gql: dict[str, set[str]], manifest: dict[str, Any] | None,
            proven_reads: set[tuple[str, str]] | None) -> bool:
    entries = [e for e in tc["request_allowlist"] if (e["target_id"], e["method"], e["path"]) == (r.target_id, r.method, r.path)]
    return not entries or any(safety.is_mutation(e, gql, manifest, proven_reads) for e in entries)


def _refs(r: RequestSpec) -> list[str]:
    """The steps a request means by {created:step}, wherever it is written."""
    left, out = [r.path.split("/"), r.query, r.body, r.headers], []
    while left:
        value = left.pop()
        if isinstance(value, dict):
            left += [*value, *value.values()]
        elif isinstance(value, list):
            left += value
        elif isinstance(value, str) and (m := safety.CREATED_REF_RE.match(value)):
            out.append(m.group(1))
    return sorted(set(out))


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
                   proven_reads: set[tuple[str, str]] | None, created: Mapping[str, str] | None = None) -> str | None:
    """The rule by which the proxy of the job would refuse this request, or None. The address of the target does not matter.
    `created`: the ids that stand for the objects of the setup steps in `r`."""
    scope = JobScope(
        run_id="check", job_id="check", token_sha256=hashlib.sha256(b"check").hexdigest(),
        targets=(Target(r.target_id, "localhost", 80, "127.0.0.1"),), allowlist=tuple(tc["request_allowlist"]),
        resolve=_Seeds(manifest, created).ids, excluded_paths=tuple((roe.get("exclusions") or {}).get("paths") or ()),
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


def holds(conditions: Sequence[Condition], answer: Judged, changed: bool | None = None) -> bool:
    """Every condition holds. NotReadable when the status fits and the body cannot be judged, or the state of the database
    was not told (`changed` is None) and a condition is on it."""
    if any(c.status_in is not None and answer.status not in c.status_in for c in conditions):
        return False
    if changed is None and watches_state(conditions):
        raise NotReadable("the state of the database is not known")
    if any(c.state is not None and (c.state == "changed") != changed for c in conditions):
        return False
    return all(_holds(c, answer) for c in conditions if c.status_in is None and c.state is None)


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
