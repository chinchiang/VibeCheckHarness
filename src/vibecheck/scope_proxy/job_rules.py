# SPDX-License-Identifier: Apache-2.0
"""What one B4 job may send through the Scope Proxy, and the log of it (docs/08 section 11.7, #310).

No mitmproxy here: mitm_process hands over what it parsed and does what the answer says. Whatever cannot be read, or is
not supported yet, is refused. The comparison with the allow-list and the object binding are vibecheck.safety's, the
port of the reference.

{created:step} (#315, BL-35): the gate reads the id of a new object from the answer to the create request itself, and
takes nobody's word for it. A step is asked for once in a job, so it names one object."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from .. import graphql_doc, safety
from ..executor.dispatch import SendPermit
from ..executor.ledger import JobLease
from ..keys import jsonstrict
from ..keys.canonical import content_hash

Headers = list[tuple[str, str]]

# A server or framework may take the path from one of these instead of the request line, past the exclusions.
PATH_OVERRIDE_HEADERS = frozenset({"x-original-url", "x-rewrite-url"})
NOT_FORWARDED = safety.METHOD_OVERRIDE_HEADERS | {"proxy-authorization", "proxy-connection", "connection", "keep-alive", "te"}
# Two spellings only: tools and Python read a backslash or extra slashes as different hosts.
# PHP and others trim such a parameter name or rewrite it: "user id" and "user[id]" arrive as another name than the one judged.
_UNSURE_NAME = re.compile(r"[\[\s\x00-\x1f\x7f]")
_LOCATION = re.compile(r"(?:/|https?://(?!/))[!-\[\]-~]*", re.I)
CREATED_LIMIT = 1 << 20                      # an answer that says which object was made is not longer


class Refused(Exception):
    """`rule` names the rule. It is logged and shown to the tool, so it never holds a value of the request."""

    def __init__(self, rule: str) -> None:
        super().__init__(rule)
        self.rule = rule


@dataclass(frozen=True)
class Target:
    target_id: str
    host: str
    port: int
    ip: str                                  # the address every request of the job goes to; the name is not resolved again


@dataclass(frozen=True)
class JobScope:
    """Fixed when the job is opened. `resolve`: "{seed:key}" -> the id of the seed."""

    run_id: str
    job_id: str
    token_sha256: str
    targets: tuple[Target, ...]
    allowlist: tuple[dict[str, Any], ...]
    resolve: dict[str, str]
    excluded_paths: tuple[str, ...]
    graphql_paths: dict[str, list[str]]
    seed_manifest: dict[str, Any] | None
    proven_reads: tuple[tuple[str, str], ...]
    max_requests: int
    expires_at: str
    permit: SendPermit                       # the lease of the job and the stop file, asked before every request (#311)
    # "token": a request shows the token of the job. "socket" (#318): the proxy listens where only the tool container of this
    # job gets to, so the way a request came in says whose it is, and nothing the request carries does.
    entry: str = "token"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, given: Mapping[str, Any]) -> JobScope:
        permit = given["permit"]
        return cls(**{**given, "permit": SendPermit(**{**permit, "lease": JobLease(**permit["lease"])}), "targets": tuple(Target(**t) for t in given["targets"]), "allowlist": tuple(given["allowlist"]),
                      "excluded_paths": tuple(given["excluded_paths"]),
                      "proven_reads": tuple((method, shape) for method, shape in given["proven_reads"])})


@dataclass(frozen=True)
class Asked:
    """A request whose head passed: what is left to check is its query and its body."""

    target: Target
    method: str
    path: str
    query: str
    headers: tuple[tuple[str, str], ...]
    entries: tuple[dict[str, Any], ...]      # the allow-list entries its target, method and path match


@dataclass(frozen=True)
class Creating:
    """A create request that went out: `step` gets the id its answer names. `endpoint`: what the seed manifest declares."""

    step: str
    target_id: str
    endpoint: dict[str, Any]


def created_from(status: int, headers: Headers, data: bytes | None, endpoint: dict[str, Any], taken: set[str]) -> tuple[str | None, str | None]:
    """(the id of the object the answer to a create request names, None), or (None, why): the rule of safety.created_id,
    for an answer that says the object was made (2xx) in JSON that can be read one way only."""
    if not 200 <= status <= 299:
        return None, "status"
    types = _values(headers, "content-type")
    kind = types[0].split(";")[0].strip().lower() if len(types) == 1 else ""
    if _values(headers, "content-encoding") or not (kind == "application/json" or kind.endswith("+json")):
        return None, "content"
    if data is None or len(data) > CREATED_LIMIT:
        return None, "size"
    try:
        document = jsonstrict.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):
        return None, "json"
    return safety.created_id(document, endpoint, taken)


def created_steps(allowlist: Any) -> set[str]:
    """The steps some request of the allow-list refers to as {created:step}."""
    refs = [ref for e in allowlist for ref in [*safety.segments(e["path"]), *(e.get("object_refs") or [])] if isinstance(ref, str)]
    return {m.group(1) for ref in refs if (m := safety.CREATED_REF_RE.match(ref))}


class RequestLog:
    """One JSON line for each decision. After a line that could not be written whole, nothing is written any more, so
    everything that asks for a line is refused."""

    def __init__(self, path: Path) -> None:
        self._fd = os.open(path, os.O_WRONLY | os.O_APPEND)
        self._broken = False

    @property
    def broken(self) -> bool:
        return self._broken

    def write(self, line: dict[str, Any]) -> None:
        if self._broken:
            raise OSError("the request log is broken")
        data = json.dumps({"at": datetime.now(UTC).isoformat(timespec="milliseconds"), **line}).encode() + b"\n"
        self._broken = True
        if os.write(self._fd, data) != len(data):
            raise OSError("the request log was cut")
        self._broken = False


def _values(headers: Headers, name: str) -> list[str]:
    return [v for k, v in headers if k.lower() == name]


def _authority(host: str, port: int) -> set[str]:
    name = f"[{host}]" if ":" in host else host
    return {f"{name}:{port}", *([name] if port == 80 else [])}


def _framing_ok(headers: Headers) -> bool:
    lengths = _values(headers, "content-length")
    return not _values(headers, "transfer-encoding") and len(lengths) <= 1 and all(v.isascii() and v.isdigit() for v in lengths)


def _pairs(text: str) -> dict[str, Any]:
    """The parameters of a query or a form; a repeated one becomes a list."""
    if ";" in text:                          # a separator for some servers, part of the value for others
        raise Refused("unreadable")
    out: dict[str, Any] = {}
    try:
        for key, value in parse_qsl(text, keep_blank_values=True, errors="strict"):
            out[key] = value if key not in out else [*(out[key] if isinstance(out[key], list) else [out[key]]), value]
    except ValueError as exc:
        raise Refused("unreadable") from exc
    return out


def _body(headers: tuple[tuple[str, str], ...], data: bytes, server_action: bool) -> tuple[Any, bool]:
    """(the body, whether it is a form). None is an empty body."""
    given = list(headers)
    types = _values(given, "content-type")
    if _values(given, "content-encoding") or len(types) > 1:
        raise Refused("unreadable")
    if not data:
        return None, False
    kind, *parameters = [p.strip().lower() for p in (types or [""])[0].split(";")]
    if any(p not in ("charset=utf-8", 'charset="utf-8"') for p in parameters):
        raise Refused("unreadable")
    try:
        text = data.decode("utf-8")
        if kind == "application/x-www-form-urlencoded" and not server_action:
            return _pairs(text), True
        # a browser sends the arguments of a Server Action as text/plain
        if kind == "application/json" or kind.endswith("+json") or (server_action and kind == "text/plain"):
            return jsonstrict.loads(text), False
    except ValueError as exc:
        raise Refused("unreadable") from exc
    raise Refused("unreadable")


def _overrides_method(parameters: Any) -> bool:
    return isinstance(parameters, dict) and any(
        re.sub(r"[\s.\[]", "_", k.strip()).lower() in safety.METHOD_OVERRIDE_PARAMS for k in parameters)     # as PHP reads the name


class JobGate:
    """The decisions about one job. `check_head`, then `check_body`; only after both may the request go out."""

    def __init__(self, scope: JobScope, now: Callable[[], datetime] = lambda: datetime.now(UTC)) -> None:
        self.scope = scope
        self._now = now
        self._expires = datetime.fromisoformat(scope.expires_at)
        self._graphql = {target: set(paths) for target, paths in scope.graphql_paths.items()}
        self._proven = set(scope.proven_reads)
        self._sent = 0
        self._asked: set[str] = set()                 # the steps whose create request went out, whatever came of it
        self._created: dict[str, tuple[str, str]] = {}     # "{created:step}" -> (the target it was made at, its id)

    def resolve(self, target_id: str) -> dict[str, str]:
        """What a placeholder stands for in a request to this target: the object of a step is at the target that made it."""
        return {**self.scope.resolve, **{ref: found for ref, (at, found) in self._created.items() if at == target_id}}

    def _authenticated(self, headers: Headers) -> bool:
        given = _values(headers, "proxy-authorization")
        if len(given) != 1 or not given[0].lower().startswith("basic "):
            return False
        try:
            name, _, token = base64.b64decode(given[0][6:], validate=True).decode("ascii").partition(":")
        except ValueError:
            return False
        return name == self.scope.job_id and hmac.compare_digest(hashlib.sha256(token.encode()).hexdigest(), self.scope.token_sha256)

    def _not_expired(self) -> None:
        if self._now() >= self._expires:
            raise Refused("expired")

    def check_head(self, method: str, scheme: str, host: str, port: int, target: str, headers: Headers) -> Asked:
        """`target` is the path with its query as the client wrote it."""
        if self.scope.entry != "socket" and not self._authenticated(headers):
            raise Refused("token")
        self._not_expired()
        if method == "CONNECT" or _values(headers, "upgrade") or _values(headers, "http2-settings"):
            raise Refused("protocol")
        if not _framing_ok(headers) or [v.lower() for v in _values(headers, "expect")] not in ([], ["100-continue"]):
            raise Refused("framing")                  # mitmproxy answers that one Expect itself and forwards any other
        if any("_" in k for k, _ in headers):         # CGI and WSGI servers may read X_Original_URL as X-Original-URL
            raise Refused("header")
        name = host.strip("[]").lower()
        to = next((t for t in self.scope.targets if scheme == "http" and (t.host, t.port) == (name, port)), None)
        hosts = [h.lower() for h in _values(headers, "host")]
        if to is None or len(hosts) != 1 or hosts[0] not in _authority(to.host, to.port):
            raise Refused("host")
        path, _, query = target.partition("?")
        if any(k.lower() in PATH_OVERRIDE_HEADERS for k, _ in headers) or not target.isascii() or "#" in target:
            raise Refused("path")
        if any(safety.path_may_match(path, pattern) for pattern in self.scope.excluded_paths):
            raise Refused("excluded")
        entries = tuple(e for e in self.scope.allowlist if safety.allowlist_match(
            to.target_id, method, path, [e], self.resolve(to.target_id), self._graphql, self.scope.seed_manifest, self._proven) is not None)
        if not entries:
            raise Refused("allowlist")
        return Asked(to, method, path, query, tuple(headers), entries)

    def check_body(self, asked: Asked, data: bytes) -> Creating | None:
        """Raises Refused, or counts the request as sent. Creating: its answer is to name the object of a step (`bind`)."""
        self._not_expired()                           # the body may have taken its time
        problems = [self._entry_problem(asked, entry, data) for entry in asked.entries]
        if None not in problems:
            raise Refused(problems[0] or "allowlist")
        steps = [c for entry, problem in zip(asked.entries, problems, strict=True)
                 if problem is None and (c := self._creating(asked, entry)) is not None]
        # two create requests of one endpoint make the objects of two steps, in the order of the allow-list
        creating = next((c for c in steps if c.step not in self._asked), None)
        if steps and creating is None:
            raise Refused("created_twice")            # a second object would be one the requests that follow do not mean
        if self._sent >= self.scope.max_requests:
            raise Refused("max_requests")
        self._sent += 1
        if creating is not None:
            self._asked.add(creating.step)
        return creating

    def _creating(self, asked: Asked, entry: dict[str, Any]) -> Creating | None:
        """A step nothing refers to names no object, so its request may be sent again as before."""
        step, endpoint = entry.get("step_id"), safety._create_endpoint(self.scope.seed_manifest, entry)
        if not isinstance(step, str) or step not in created_steps(self.scope.allowlist) or endpoint is None:
            return None
        return Creating(step, asked.target.target_id, endpoint)

    def bind(self, creating: Creating, status: int, headers: Headers, data: bytes | None) -> dict[str, Any]:
        """The line of the request log about the answer to a create request. `created`: the step names that object from
        now on. The log has the hash of the id, as of any path segment the allow-list does not spell out."""
        taken = {*self.scope.resolve.values(), *(found for _, found in self._created.values())}
        found, why = created_from(status, headers, data, creating.endpoint, taken)
        if found is None:
            return {"event": "not_created", "step": creating.step, "target_id": creating.target_id, "why": why}
        self._created["{created:" + creating.step + "}"] = (creating.target_id, found)
        return {"event": "created", "step": creating.step, "target_id": creating.target_id,
                "id_sha256": "sha256:" + hashlib.sha256(found.encode()).hexdigest(),
                "declaration_sha256": content_hash(creating.endpoint)}

    def may_write(self, asked: Asked) -> bool:
        return any(safety.is_mutation(entry, self._graphql, self.scope.seed_manifest, self._proven) for entry in asked.entries)

    def _entry_problem(self, asked: Asked, entry: dict[str, Any], data: bytes) -> str | None:
        try:
            self._check_entry(asked, entry, data)
        except Refused as refused:
            return refused.rule
        return None

    def _check_entry(self, asked: Asked, entry: dict[str, Any], data: bytes) -> None:
        declared = entry.get("graphql_operation") is not None
        if not declared and safety.is_graphql_path(asked.target.target_id, asked.path, self._graphql):
            raise Refused("graphql")                       # nothing says what it may ask for
        if declared and (asked.method != "POST" or asked.query or not safety.graphql_declared(entry, self._graphql)):
            raise Refused("graphql")                       # in a query string, a server may read another operation
        if data and asked.method in ("GET", "HEAD", "OPTIONS"):
            raise Refused("body_on_read")
        action = entry.get("server_action")
        query = _pairs(asked.query)
        body, form = _body(asked.headers, data, action is not None)
        if _overrides_method(query) or _overrides_method(body):
            raise Refused("method_override")
        names = _values(list(asked.headers), safety.SERVER_ACTION_HEADER)
        if len(names) > 1 or (names and action is None):
            raise Refused("server_action")
        refs = list(entry.get("object_refs") or [])
        write = safety.is_mutation(entry, self._graphql, self.scope.seed_manifest, self._proven)
        if declared:
            if action is not None:
                raise Refused("graphql")
            self._check_graphql(asked, entry, body, form, write)
            return
        if form and any(_UNSURE_NAME.search(k) for k in body) or (write or refs) and any(_UNSURE_NAME.search(k) for k in query):
            raise Refused("binding")                       # which object it names depends on the framework
        if not write and not refs:
            return
        segments = safety.segments(entry["path"])
        resolve = self.resolve(asked.target.target_id)
        allowed = {resolve[r] for r in [*segments, *refs] if r in resolve}
        if action is not None:
            if safety.server_action_problem(dict(asked.headers), body, action, resolve):
                raise Refused("server_action")
            body = None
        needs_object = write and action is None and not any(safety.is_placeholder(s) for s in segments) \
            and safety._create_endpoint(self.scope.seed_manifest, entry) is None
        if safety.request_binding_problem(query, body, allowed, needs_object, asked.method):
            raise Refused("binding")

    def _check_graphql(self, asked: Asked, entry: dict[str, Any], body: Any, form: bool, write: bool) -> None:
        """BL-35 (#315): the document is the approved one, the operation the server picks is of the declared kind, and the
        objects it names are those of the entry (graphql_doc.request_problem). A read is judged too: its variables say
        which object is read."""
        resolve = self.resolve(asked.target.target_id)
        allowed = {resolve[r] for r in entry.get("object_refs") or [] if r in resolve}
        needs_object = write and safety._create_endpoint(self.scope.seed_manifest, entry) is None
        problem = ("graphql", "a form") if form else graphql_doc.request_problem(body, entry, allowed, needs_object)
        if problem is not None:
            raise Refused(problem[0])

    def check_answer(self, to: Target, status: int, locations: list[str]) -> None:
        """An answer the tool must not see: an interim one, which mitmproxy takes for the last and drops the real one, a
        protocol switch, or a redirect that is not plainly inside its target."""
        if status < 200:
            raise Refused("protocol")
        if 300 <= status <= 399 and locations and not (len(locations) == 1 and stays_inside(locations[0], to.host, to.port)):
            raise Refused("redirect")

    def shown_path(self, target: str) -> str:
        """The path for the log: a segment that no allow-list entry spells out may be an id or a secret, so its hash."""
        known = {s for e in self.scope.allowlist for s in safety.segments(e["path"])}
        return "/" + "/".join(s if s in known else f"~{hashlib.sha256(s.encode()).hexdigest()[:12]}"
                              for s in safety.segments(target.partition("?")[0]))


def stays_inside(location: str, host: str, port: int, scheme: str = "http") -> bool:
    """An absolute path, or a URL with exactly this scheme, host and port."""
    if not _LOCATION.fullmatch(location) or location.startswith("//"):
        return False
    if location.startswith("/"):
        return True
    try:
        to = urlsplit(location)
        port_of = to.port or (443 if to.scheme == "https" else 80)
        return "@" not in to.netloc and (to.scheme, to.hostname, port_of) == (scheme, host, port)
    except ValueError:
        return False
