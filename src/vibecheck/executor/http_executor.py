# SPDX-License-Identifier: Apache-2.0
"""The executor of B4 for `http:request` jobs (docs/08 section 2.3, docs/03 sections 5.8 and 7.3; #314).

Every request goes through the Scope Proxy of the job, which decides what gets out. What is decided here is when a request
is sent (the rate, the stop conditions) and what an answer means (http_program). What was sent, and which 403 is the
proxy's, is taken from the proxy's request log. Observations name requests, statuses and verdicts, never what a target
answered.

The build id, the latency baseline (the reads of the controls) and the health checks go through a second proxy, which lets
out those reads only: they do not count against the max_requests of the testcase. The stop conditions go on from what the
job before this one saw (JobStep.stop_state).

The create requests of a program (`setup`, #315) are sent once, before the controls. The id of the object each of them made
is read from its answer by the rule the proxy reads it by (job_rules.created_from); without it nothing more is sent, and
the job has no verdict.

A request that is sent as a test role gets the headers of that role here (runs.sessions, #313), and nowhere else: they are
in no testcase, no log and no observation."""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import ExitStack, contextmanager, suppress
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from .. import safety
from ..errors import SandboxInfraError
from ..runs.artifacts import seed_manifest_doc
from ..runs.execute_job import JobObservation, JobStep
from ..runs.sessions import ApiTokenSessions, role_of
from ..runs.target_checks import CannotCheck
from ..sandbox.tool_container import ToolContainers, ToolUnavailable
from ..scope_proxy.client import Answer, AnswerRefused, JobClient, NotSent, read_entry
from ..scope_proxy.job_proxy import JobProxies, ProxyNotStarted, local_address
from ..scope_proxy.job_rules import created_from
from . import http_program as programs
from . import playwright_api
from .dispatch import SendPermit
from .ledger import StaleLease
from .stop_conditions import StopConditionConfig, StopConditionMonitor, StopDecision, p95

ANSWER_SECONDS = 10.0
ANSWER_LIMIT = 10 * 2 ** 20                  # what the proxy lets through too
BASELINE_READS = 5
_SENDABLE = re.compile(r"/[!-\"$-~]*")
_NAP = 1.0                                   # how long a stop, or the end of the lease, may go unnoticed while nothing is sent


def _by_tool(testcase: Mapping[str, Any]) -> bool:
    return bool(testcase["tool_binding"]["adapter"] == programs.TOOL_ADAPTER)


def _build_path(target: dict[str, Any]) -> str | None:
    """Where the build id of a target is read (it may have a query), or None. A header is on every answer: "/" unless the ROE
    names a path."""
    how = target["build_identity"]
    return None if how["method"] == "none" else how["path"] or "/"


def _health(step: JobStep) -> tuple[dict[str, Any], str] | None:
    """The target and the path of the ROE's health_url, or None without one; ValueError when it is not on a local target."""
    url = (step.roe.get("stop_conditions") or {}).get("health_url")
    if url is None:
        return None
    asked = urlsplit(url)
    for target in step.roe["targets"]:
        if target["kind"] == "http":
            mine = urlsplit(target["base_url"])
            if (mine.scheme, mine.hostname, mine.port) == (asked.scheme, asked.hostname, asked.port) and not asked.query:
                local_address(target["id"], step.roe)
                return target, asked.path or "/"
    raise ValueError("stop_conditions.health_url is not on a target of the ROE that can be reached (a local one over http, no query)")


class HttpExecutor:
    """Executor. `python`: the one that has mitmproxy. `sessions`: what signs a request in as a test role; None when the
    secret store is not there."""

    def __init__(self, python: str, *, sessions: ApiTokenSessions | None = None, containers: ToolContainers | None = None, clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
                 now: Callable[[], datetime] = lambda: datetime.now(UTC)) -> None:
        self._python, self._clock, self._sleep, self._now, self._sessions = python, clock, sleep, now, sessions
        self._containers = containers
        self._free, self._gap = clock(), 0.0  # when the ROE's rate allows the next request; the time between the last two

    def problem(self, job: dict[str, Any], testcase: dict[str, Any], targets: list[dict[str, Any]], step: JobStep) -> str | None:
        manifest = seed_manifest_doc(step.manifest)
        said = programs.problems(testcase, step.roe, manifest, step.proven_reads)
        if _by_tool(testcase) and (why := playwright_api.problem(targets, self._containers)) is not None:
            said.append(why)
        if not said and (gone := programs.reset_takes_the_setup_away(testcase, step.roe, manifest, step.proven_reads)):
            said.append(gone)
        reads = [(t["id"], path) for t in targets if (path := _build_path(t)) is not None]
        if not said:
            said += self._role_problems(testcase, step)
        try:
            for target in targets:
                local_address(target["id"], step.roe)
            health = _health(step)
            if health is not None:
                reads.append((health[0]["id"], health[1]))
                if health[0]["id"] not in step.verified:
                    said.append(f"stop_conditions.health_url is on {health[0]['id']}, whose ownership this batch has not shown: "
                                "run ownership-check for it first")
        except Exception as error:  # noqa: BLE001 -- ScopeViolation, ValueError: whatever keeps a target from being reached
            said.append(str(error))
        excluded = (step.roe.get("exclusions") or {}).get("paths") or ()
        said += [f"{tid}: the ROE has {path} in exclusions.paths, and it is read for the build id or the health of the target"
                 for tid, path in reads if any(safety.path_may_match(path.partition("?")[0], pattern) for pattern in excluded)]
        said += [f"{tid}: {path!r} is read for the build id or the health of the target, and cannot be sent: ASCII without a space or #"
                 for tid, path in reads if not _SENDABLE.fullmatch(path)]
        if _by_tool(testcase):
            said += [f"{tid}: {path!r} is read for the build id or the health of the target, and {programs.TOOL_ADAPTER} would send another path"
                     for tid, path in reads if _SENDABLE.fullmatch(path) and programs.parser_rewrites(path)]
        return "; ".join(said) or None

    def _role_problems(self, testcase: dict[str, Any], step: JobStep) -> list[str]:
        roles = sorted({r.role for r in programs.Draft(testcase, seed_manifest_doc(step.manifest)).spec.requests if r.role is not None})
        if self._sessions is None:
            return [f"its requests are sent as the test roles {roles}, whose tokens are in the secret store: set "
                    "VIBECHECK_Z3_SECRET_STORE (docs/08 section 5.3)"] if roles else []
        return [f"{name}: {problem}" for name in roles
                if (problem := self._sessions.token_problem(role_of(step.roe, name) or {})) is not None]

    def headers(self, request: programs.Request, step: JobStep) -> tuple[tuple[str, str], ...]:
        """Those of the request, and of the role it is sent as."""
        if request.role is None:
            return request.headers
        role = role_of(step.roe, request.role)
        if self._sessions is None or role is None or role["login"]["target_id"] != request.target_id:
            raise ValueError(f"request {request.id} cannot be sent as {request.role}")
        return request.headers + self._sessions.headers(role)

    def observe_build_id(self, target: dict[str, Any], step: JobStep, permit: SendPermit) -> str | None:
        path, how = _build_path(target), target["build_identity"]
        assert path is not None
        with self._reads([(target["id"], path)], step, permit) as client:
            self._wait(step, permit)
            answer = _read(client, target, path)
        if how["method"] == "header":
            return answer.header(how["header_name"])
        if answer.status != 200:
            raise OSError(f"{path} answers {answer.status}, not 200")
        try:
            return programs.text_at(programs.body_text(_judged(answer)), how["json_pointer"])
        except programs.NotReadable as error:
            raise OSError(f"{path}: {error}") from None

    def run(self, job: dict[str, Any], testcase: dict[str, Any], targets: list[dict[str, Any]], step: JobStep,
            permit: SendPermit) -> JobObservation:
        return _Run(self, job, testcase, targets, step, permit).go()

    def _wait(self, step: JobStep, permit: SendPermit) -> None:
        """Until the ROE's rate allows a request. StaleLease when the job may not send any more."""
        while (left := self._free - self._clock()) > 0:
            permit.check()
            self._sleep(min(left, _NAP))
        self._sent(step)

    def _sent(self, step: JobStep, slower: int = 1) -> None:
        self._gap = slower / step.roe["rate_limits"]["per_host_rps"]
        self._free = self._clock() + self._gap

    def _tool_answered(self) -> None:
        """A request a tool sent got to the target some time before now, later than it was handed over: the next one is
        counted from now, so that the target sees no two closer than the rate allows."""
        self._free = max(self._free, self._clock() + self._gap)

    @contextmanager
    def _client(self, proxies: JobProxies, step: JobStep, job: str, testcase: Mapping[str, Any], permit: SendPermit,
                seeds: Mapping[str, Any] | None, proven: set[tuple[str, str]] | None, by_tool: bool) -> Iterator[JobClient]:
        """What sends the requests of `testcase` through a proxy of its own, opened here. Once this has yielded, the caller
        closes that proxy (close_job), inside the block; when it raises instead, no proxy is left open."""
        given: dict[str, Any] = {"expires_at": step.deadline, "permit": permit, "seed_manifest": seeds, "proven_reads": proven}
        if not by_tool:
            end = proxies.open_job(step.run_id, job, testcase, step.roe, **given)
            yield JobClient(end, proxies.request_log(step.run_id, job))
            return
        entry = proxies.open_tool_job(step.run_id, job, testcase, step.roe, **given)
        with ExitStack() as stack:
            try:
                tool = stack.enter_context(playwright_api.session(entry, job, ANSWER_LIMIT, self._containers))
            except BaseException:
                proxies.close_job(step.run_id, job)
                raise
            yield playwright_api.PlaywrightClient(tool, proxies.request_log(step.run_id, job), self._tool_answered)

    @contextmanager
    def _reads(self, reads: Sequence[tuple[str, str]], step: JobStep, permit: SendPermit,
               ids: Mapping[str, str] | None = None, by_tool: bool = False) -> Iterator[JobClient]:
        """A proxy that lets out these reads and nothing else. CannotCheck when it is not the target that keeps us from them.
        `ids`: what the {seed:key} segments of the paths stand for; the request log has the hash of such a segment.
        `by_tool`: the reads are sent as the requests of a playwright:api job are, so that they take as long."""
        proxies, job = JobProxies(step.log_dir, python=self._python), permit.lease.job_id
        entries = [read_entry(tid, path) for tid, path in dict.fromkeys((tid, path.partition("?")[0]) for tid, path in reads)]
        seeds = {"seeds": {key: {"id": found} for key, found in ids.items()}} if ids else None
        opening = self._client(proxies, step, job, {"request_allowlist": entries, "rate_limit": {"max_requests": 10 ** 6}}, permit, seeds,
                               {("GET", safety.path_shape(entry["path"]) or "") for entry in entries}, by_tool)
        try:
            client = opening.__enter__()
        except StaleLease:
            raise
        except SandboxInfraError as error:
            if isinstance(error, (ProxyNotStarted, ToolUnavailable)):
                raise CannotCheck(str(error)) from error
            raise                             # the target cannot be resolved, or nothing answers there
        except Exception as error:
            raise CannotCheck(str(error)) from error
        try:
            yield client
        except NotSent as error:
            permit.check()
            raise CannotCheck(str(error)) from error
        finally:
            try:
                proxies.close_job(step.run_id, job)
            finally:
                opening.__exit__(None, None, None)


def _read(client: JobClient, target: dict[str, Any], path: str, headers: Sequence[tuple[str, str]] = ()) -> Answer:
    try:
        return client.send("GET", target["base_url"].rstrip("/") + path, headers=headers, seconds=ANSWER_SECONDS, limit=ANSWER_LIMIT)
    except AnswerRefused as refused:
        raise OSError(str(refused)) from None


def _judged(answer: Answer) -> programs.Judged:
    return programs.Judged(answer.status, answer.body, answer.header("Content-Type"), answer.header("Content-Encoding"))


class _Late(ValueError):
    """The testing window ended before the job did."""


class _Stopped(Exception):
    """A stop condition ended the job before this request was sent."""


class _Run:
    """One job on its way."""

    def __init__(self, executor: HttpExecutor, job: dict[str, Any], testcase: dict[str, Any], targets: list[dict[str, Any]],
                 step: JobStep, permit: SendPermit) -> None:
        self.ex, self.job_id, self.testcase, self.targets, self.step, self.permit = executor, job["job_id"], testcase, targets, step, permit
        self.manifest, self.by_tool = seed_manifest_doc(step.manifest), _by_tool(testcase)
        self.draft = programs.Draft(testcase, self.manifest)
        self.query = programs.state_query(testcase)
        if self.query is not None and step.state_of is None:
            raise ValueError(f"its conditions are on the state of the database ({self.query}), and nothing here can ask it")
        self.config = StopConditionConfig.of(step.stop_defaults, step.roe.get("stop_conditions") or {})
        self.monitor = StopConditionMonitor(self.config)
        if step.stop_state is not None:
            self.monitor.load(step.stop_state, executor._clock(), executor._now().timestamp())
        self.base_url = {t["id"]: t["base_url"].rstrip("/") for t in step.roe["targets"] if t["kind"] == "http"}
        self.interval, self.slower = 1 / testcase["rate_limit"]["requests_per_second"], 2 if self.monitor.rate_halved else 1
        self.next = executor._clock()         # when the testcase's own rate allows the next request
        checked = self.monitor.health_checked_at          # by the job before this one, maybe
        self.health, self.health_at = _health(step), executor._clock() if checked is None else checked + step.health_interval_seconds
        self.stops: list[StopDecision] = []
        self.said: list[str] = []
        self.client: JobClient
        self.reads: JobClient | None = None

    def go(self) -> JobObservation:
        step, trials = self.step, self.testcase["trials"]["n"]
        # below that many requests no latency is judged, so none is measured either
        self.measured = self.targets if len(self.draft.spec.controls) + trials >= self.config.min_window_requests else []
        baseline = [(t, asked) for t in self.measured if (asked := self._controls_read(t))]
        reads = [(t["id"], r.path) for t, asked in baseline for r in asked]
        reads += [] if self.health is None else [(self.health[0]["id"], self.health[1])]
        if not reads:
            return self._job()
        with self.ex._reads(reads, step, self.permit, by_tool=self.by_tool) as self.reads:
            self.monitor.baselines_ms = {t["id"]: self._baseline(self.reads, t, asked) for t, asked in baseline}
            return self._job()

    def _controls_read(self, target: dict[str, Any]) -> list[programs.Request]:
        """The GETs of the controls: how fast the target answers what this job asks of it. The request of the test is not sent
        before the controls have passed, and one that means an object of the setup cannot be sent before that is made."""
        asked = []
        for request_id in dict.fromkeys(c.request for c in self.draft.spec.controls):
            with suppress(programs.Unbound):
                asked.append(self.draft.request(request_id, {}))
        return [r for r in asked if r.method == "GET" and r.target_id == target["id"]]

    def _baseline(self, reads: JobClient, target: dict[str, Any], asked: list[programs.Request]) -> float:
        """0 when nothing was answered: only the absolute limit holds then, and the job finds out what is wrong."""
        seen = []
        for i in range(max(BASELINE_READS, len(asked))):
            request = asked[i % len(asked)]
            self.ex._wait(self.step, self.permit)
            with suppress(OSError):
                seen.append(1000 * _read(reads, target, request.path, self.ex.headers(request, self.step)).seconds)
        return p95(seen)

    def _baseline_of_the_made(self, created: Mapping[str, str]) -> None:
        """The baseline of a target whose controls read an object of the setup: those reads can be sent only now. They go
        out as the others do, through a proxy of their own that knows the object by a name, so that no log has its id."""
        names = {"{created:" + step + "}": f"made_{i}" for i, step in enumerate(created)}
        ids = {**{ref[len("{seed:"):-1]: found for ref, found in programs.seed_ids(self.manifest).items()},
               **{names["{created:" + step + "}"]: found for step, found in created.items()}}
        late: list[tuple[dict[str, Any], list[str], list[programs.Request]]] = []
        for target in self.measured:
            spec = [r for rid in dict.fromkeys(c.request for c in self.draft.spec.controls)
                    if (r := self.draft.spec_of(rid)).method == "GET" and r.target_id == target["id"]]
            if any(names.keys() & set(r.path.split("/")) for r in spec):
                templates = ["/".join("{seed:" + names[s] + "}" if s in names else s for s in r.path.split("/")) for r in spec]
                late.append((target, templates, [self.draft.request(r.id, created) for r in spec]))
        if not late or len(set(ids)) != len(programs.seed_ids(self.manifest)) + len(created):
            return
        with self.ex._reads([(t["id"], path) for t, templates, _ in late for path in templates], self.step, self.permit, ids, self.by_tool) as reads:
            for target, _, asked in late:
                self.monitor.baselines_ms[target["id"]] = self._baseline(reads, target, asked)

    def _job(self) -> JobObservation:
        proxies = JobProxies(self.step.log_dir, python=self.ex._python)
        outcome, controls, k, decided, traffic = self._once(proxies, self.testcase)
        early = traffic.stopped_early
        if early:
            if not any(s.scope == "run" for s in self.stops):
                raise SandboxInfraError("the Scope Proxy ended by itself, so what the job saw may be its doing")
            outcome, k, decided = "STOPPED" if outcome != "INVALID" else outcome, 0, 0
        again: list[tuple[str, str]] = []
        if outcome == "FAIL" and not self.stops and programs.replayed(self.testcase):
            again = self._replays(proxies)
        stop = next((s for s in self.stops if s.scope == "run"), self.stops[0] if self.stops else None)
        return JobObservation(
            outcome=outcome, controls=controls, k=k, n_effective=decided, observations=tuple(self.said) or ("no request was sent",),
            request_count=traffic.sent, request_log_sha256=traffic.request_log_sha256,
            fail_oracles=self._fail_oracles() if outcome == "FAIL" else (),
            replays=len(again), replay_k=[seen for seen, _ in again].count("FAIL"), replay_logs=tuple(log for _, log in again),
            stop_reason="; ".join(dict.fromkeys(f"{s.condition}: {s.reason}" for s in self.stops)) or None,
            stop=None if stop is None else {"condition": stop.condition, "scope": stop.scope, "target_id": stop.target_id, "detail": stop.reason},
            stop_state=self.monitor.state(self.ex._clock(), self.ex._now().timestamp()))

    def _once(self, proxies: JobProxies, allowed: Mapping[str, Any]) -> tuple[str, dict[str, str], int, int, Any]:
        """The requests of the job, through a proxy of their own that lets out what `allowed` says, and what it counted."""
        step = self.step
        with self.ex._client(proxies, step, self.job_id, allowed, self.permit, seed_manifest_doc(step.manifest),
                             step.proven_reads, self.by_tool) as self.client:
            try:
                outcome, controls, k, decided = self._requests()
            finally:
                traffic = proxies.close_job(step.run_id, self.job_id)
        return outcome, controls, k, decided, traffic

    def _replays(self, proxies: JobProxies) -> list[tuple[str, str]]:
        """(the outcome, the hash of the request log) of each replay of a job that failed (docs/04 section 4.4): the whole of
        it once more, the setup and the controls too, as only a replay whose controls passed says anything. Each goes
        through a proxy of its own with its own number of requests (programs.replay_requests), which the max_requests of
        the testcase do not count; the target is put back before each, when the job writes. All of them, or none: a
        replay that a stop condition, the end of the window or the proxy kept from its end counts for nothing, and neither
        do those before it (E-RESULT-TRIALS). `said` has one line of each."""
        n, said = self.testcase["trials"]["replay_n"], self.said
        allowed = {**self.testcase, "rate_limit": {**self.testcase["rate_limit"], "max_requests": programs.replay_requests(self.testcase)}}
        done: list[tuple[str, str]] = []
        why = None
        for i in range(1, n + 1):
            self.said = []
            try:
                if self.step.replay_reset is not None:
                    self._refuse_late()
                    self.step.replay_reset()
                outcome, _, _, _, traffic = self._once(proxies, allowed)
            except (_Late, _Stopped, NotSent) as error:
                # in words of ours: what the proxy says of a request it refused may name what was asked for
                why = ("a stop condition" if isinstance(error, _Stopped) else "the testing window ended" if isinstance(error, _Late)
                       else "the Scope Proxy refused a request")
            else:
                if traffic.stopped_early or self.stops or outcome == "STOPPED":
                    why = "a stop condition" if self.stops else "the Scope Proxy ended by itself"
            finally:
                self.said = said
            if why is not None:
                self.said.append(f"replay {i} of {n} did not get to its end ({why}): no replay is counted")
                return []
            done.append((outcome, traffic.request_log_sha256))
            self.said.append(f"replay {i} of {n}: {outcome}")
        return done

    def _fail_oracles(self) -> tuple[str, ...]:
        """The oracles whose conditions fail_when has: all of them held in a trial that failed."""
        on_state = programs.watches_state(self.draft.spec.test.fail_when)
        return (programs.ORACLE, programs.STATE_ORACLE) if on_state else (programs.ORACLE,)

    def _requests(self) -> tuple[str, dict[str, str], int, int]:
        """(outcome, controls, failed trials, trials with a verdict). Nothing is tested after a control that did not pass, and
        nothing is sent after a stop condition. What the trials before a stop have shown stays."""
        controls = {c.control_id: "NOT_RUN" for c in self.draft.spec.controls}
        verdicts: list[bool | None] = []
        n = self.testcase["trials"]["n"]
        with suppress(_Stopped):
            created = self._setup()
            if created is None:
                return "ERROR", controls, 0, 0
            program = self.draft.program(created)
            self._baseline_of_the_made(created)
            for control in program.controls:
                answer, changed = self._watched(control.control_id, control.request, control.conditions)
                held = self._holds(control.conditions, answer, changed)
                controls[control.control_id] = "ERROR" if held is None else "PASS" if held else "FAIL"
                self.said[-1] += f" -> {controls[control.control_id]}"
                if not held:
                    break
            while set(controls.values()) == {"PASS"} and len(verdicts) < n:
                # what the controls and the trial before it changed. Not after a setup: it would take away what that made;
                # such a job has one trial, and controls that change nothing (programs.reset_takes_the_setup_away)
                if self.step.reseed is not None and not self.draft.setup:
                    self._refuse_late()
                    self.step.reseed()
                answer, changed = self._watched(f"trial {len(verdicts) + 1}", program.test, program.fail_when, program.pass_when)
                fails, passes = self._holds(program.fail_when, answer, changed), self._holds(program.pass_when, answer, changed)
                verdicts.append(None if fails is None or fails == passes else fails)
                self.said[-1] += {True: " -> FAIL", False: " -> PASS", None: " -> no verdict"}[verdicts[-1]]
        k, decided = verdicts.count(True), len(verdicts) - verdicts.count(None)
        if set(controls.values()) != {"PASS"}:
            return "INVALID", controls, 0, 0
        if k >= self.testcase["trials"]["fail_k_min"]:
            return "FAIL", controls, k, decided
        if len(verdicts) < n:
            return "STOPPED", controls, k, decided
        return "PASS" if decided == n else "ERROR", controls, k, decided

    def _setup(self) -> dict[str, str] | None:
        """step -> the id of the object its create request made; None when one of them made none that can be named, and
        nothing may follow it (docs/08 section 11.6, step 4). `said` never has the id: the target chose it."""
        created: dict[str, str] = {}
        seeds = set(programs.seed_ids(self.manifest).values())
        for setup in self.draft.setup:
            answer = self._exchange(f"setup {setup.step}", self.draft.request(setup.request, created))
            found, why = (None, "answer") if answer is None else created_from(
                answer.status, list(answer.headers), answer.body, setup.endpoint, seeds | set(created.values()))
            self.said[-1] += " -> created" if found is not None else f" -> no object that can be named ({why}); nothing more is sent"
            if found is None:
                return None
            created[setup.step] = found
        return created

    @staticmethod
    def _holds(conditions: Sequence[programs.Condition], answer: Answer | None, changed: bool | None = None) -> bool | None:
        """None: there is no answer, or it cannot be judged."""
        try:
            return None if answer is None else programs.holds(conditions, _judged(answer), changed)
        except programs.NotReadable:
            return None

    def _watched(self, name: str, request: programs.Request, *judged_by: Sequence[programs.Condition]) -> tuple[Answer | None, bool | None]:
        """(the answer, whether the oracle query answers another thing after the request than before it). The second is None
        when no condition is on it, or it could not be told; the request is not sent when it cannot be told beforehand, as
        nothing could be said of what it did. `said` has a line either way, and never what the query answered."""
        if not any(map(programs.watches_state, judged_by)):
            return self._exchange(name, request), None
        before = self._state(name, request)
        if before is None:
            return None, None
        answer = self._exchange(name, request)
        after = None if answer is None else self._state(name, request)
        if after is None:
            return answer, None
        self.said[-1] += f"; {self.query} {'changed' if after != before else 'unchanged'}"
        return answer, after != before

    def _state(self, name: str, request: programs.Request) -> str | None:
        """What the oracle query answers now, as a hash; None, and a line in `said`, when it could not be asked."""
        assert self.step.state_of is not None
        self.permit.check()
        self._refuse_late()
        try:
            return self.step.state_of()
        except Exception as error:  # noqa: BLE001 -- whatever kept the database from answering: the request has no verdict
            self.said.append(f"{name} ({request.id}): {self.query} could not be asked ({type(error).__name__})")
            return None

    # -- one request

    def _exchange(self, name: str, request: programs.Request) -> Answer | None:
        """The answer, or None without one; `said` has a line of it either way. _Stopped when it was not sent."""
        self._turn()
        if self.stops:
            raise _Stopped
        answer, status, failed, started = None, None, False, self.ex._clock()
        try:
            answer = self.client.send(request.method, self.base_url[request.target_id] + request.path,
                                      headers=self.ex.headers(request, self.step),
                                      body=request.body, seconds=ANSWER_SECONDS, limit=ANSWER_LIMIT)
            status = answer.status
            self.said.append(f"{name} ({request.id}): status {status}")
        except NotSent:
            self._refuse_late()               # the window ended while the request was on its way: the proxy says expired
            raise
        except AnswerRefused as refused:
            self.said.append(f"{name} ({request.id}): {refused}")
            self._judge(self.monitor.record_blocked_request(job_id=self.job_id))
        except OSError as error:
            failed = True
            self.said.append(f"{name} ({request.id}): no answer ({type(error).__name__})")
        now = self.ex._clock()
        if self.by_tool:                      # as _tool_answered, for the rate of the testcase
            self.next = max(self.next, now + self.slower * self.interval)
        self._judge(self.monitor.record_http_response(
            job_id=self.job_id, target_id=request.target_id, status_code=status, conn_error=failed, now_s=now,
            latency_ms=1000 * (answer.seconds if answer is not None else now - started),
            expected_error_statuses=self.testcase.get("expected_error_statuses") or ()))
        if answer is not None:
            body = answer.body.decode("utf-8", "replace")
            self._judge(self.monitor.check_response_pii(job_id=self.job_id, response_body=programs.strings(body),
                                                        manifest=self.step.manifest))
        return answer

    def _judge(self, decision: StopDecision) -> None:
        if decision.action == "throttle_half":
            self.slower = 2
        elif decision.triggered:
            self.stops.append(decision)

    def _refuse_late(self) -> None:
        """Nothing is done for a job that a stop condition or the end of its window has ended."""
        if self.stops:
            raise _Stopped
        if self.ex._now() >= datetime.fromisoformat(self.step.deadline):
            raise _Late(f"the testing window ended at {self.step.deadline}, before the job did")

    def _turn(self) -> None:
        """Wait until the next request may go out, by the rate of the testcase and that of the ROE. A health check is made
        when it is due, whatever the rate of the testcase."""
        ex = self.ex
        while not self.stops:
            self.permit.check()
            self._refuse_late()
            now = ex._clock()
            if now >= ex._free:
                if self.health is not None and now >= self.health_at:
                    self.health_at = now + self.step.health_interval_seconds
                    ex._sent(self.step, self.slower)
                    self._probe(*self.health)
                    continue
                if now >= self.next:
                    self.next = now + self.slower * self.interval
                    ex._sent(self.step, self.slower)
                    return
            due = max(ex._free, min(self.next, self.health_at) if self.health is not None else self.next)
            ex._sleep(min(max(due - now, 0.001), _NAP))

    def _probe(self, target: dict[str, Any], path: str) -> None:
        assert self.reads is not None
        try:
            ok = 200 <= _read(self.reads, target, path).status <= 299
        except OSError:
            ok = False
        self._judge(self.monitor.record_health_check(ok=ok, now_s=self.ex._clock()))
