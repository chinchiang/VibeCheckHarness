# SPDX-License-Identifier: Apache-2.0
"""`playwright:api` jobs: the requests of an http:request program, sent by Playwright in a tool container (docs/08 sections
2.3 and 11.7; #318).

The program, the rate, the stop conditions and the verdict are the executor's (http_executor): only what sends a request
differs. The tool is the APIRequestContext of playwright-core, driven by DRIVER: one line in, one request, one line out.
It runs in a container without a network (sandbox.tool_container) and reaches the entry of its job at the Scope Proxy and
nothing else (JobProxies.open_tool_job), so what gets out is decided where it is for every job.

The driver follows no redirect, sends a request once, keeps nothing between two requests (a context each) and asks for an
answer that is not compressed, as the client of http:request does. The headers of a test role reach it on its standard
input and are written nowhere. A tool that ends, or says what cannot be read, ends the job: ToolEnded, not an answer of the
target."""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ..sandbox import tool_container as tools
from ..sandbox.tool_container import ToolContainers, ToolEnded, ToolSession, ToolSpec, ToolStarted, ToolUnavailable
from ..scope_proxy import job_proxy
from ..scope_proxy.client import Answer, JobClient
from ..scope_proxy.job_proxy import ProxyNotStarted, ToolEntry

ADAPTER = "playwright:api"
START_SECONDS = 60.0                         # until the container says that it listens
SLACK_SECONDS = 10.0                         # what the tool may take beyond the time limit of a request
HOSTS = ("localhost", "127.0.0.1")           # what the forwarder in the container listens on
# a base_url the URL parser of the tool leaves as it is: no upper case, no :80, no user, no path
_BASE = re.compile(r"http://(localhost|127\.0\.0\.1)(:(?!80$)[1-9][0-9]{0,4})?")

DRIVER = r"""'use strict';
const { request } = require('playwright-core');
const lines = require('readline').createInterface({ input: process.stdin });
function say(what) { process.stdout.write(JSON.stringify(what) + '\n'); }
(async () => {
  await (await request.newContext()).dispose();      // what the first request would wait for otherwise
  say({ ready: true });
  for await (const line of lines) {
    let out, api, started = process.hrtime.bigint();
    try {
      const r = JSON.parse(line);
      if (new URL(r.url).href !== r.url) throw new Error('another URL');      // what is sent is what was asked for, or nothing
      api = await request.newContext();
      started = process.hrtime.bigint();
      const answer = await api.fetch(r.url, {
        method: r.method, headers: { ...r.headers, 'accept-encoding': 'identity' },
        data: r.body === null ? undefined : Buffer.from(r.body, 'base64'),
        maxRedirects: 0, maxRetries: 0, failOnStatusCode: false, timeout: r.ms,
      });
      const body = await answer.body();
      out = { status: answer.status(), headers: answer.headersArray().map((h) => [h.name, h.value]),
              body: body.subarray(0, r.limit + 1).toString('base64') };
    } catch (error) {
      out = { error: String(error && error.message) === 'another URL' ? 'rewritten'
        : /timeout|timed out/i.test(String(error && error.message)) ? 'timeout' : 'failed' };
    }
    out.ms = Number(process.hrtime.bigint() - started) / 1e6;
    if (api) await api.dispose().catch(() => {});
    say(out);
  }
})();
"""


def problem(targets: Iterable[Mapping[str, Any]], containers: ToolContainers | None = None) -> str | None:
    """Why no playwright:api job on these targets can be run here, or None. Nothing is started."""
    said, targets = [], list(targets)
    for target in targets:
        base = str(target.get("base_url", ""))
        if (host := urlsplit(base).hostname) not in HOSTS:
            said.append(f"{target.get('id')}: {ADAPTER} reaches a target by {' or '.join(HOSTS)} only, not {host}")
        elif not _BASE.fullmatch(base.rstrip("/")):
            said.append(f"{target.get('id')}: {ADAPTER} would send another URL than {base!r} says: write it as http://{host}:<port>, "
                        "without the port when it is 80")
    ports = [urlsplit(str(t.get("base_url", ""))).port or 80 for t in targets]
    if len(set(ports)) != len(ports):
        said.append(f"{ADAPTER} cannot tell two targets of a job on one port apart")
    try:
        job_proxy._own_network()
        package, file = tools.playwright_core()
        tools.checked(package, file)
    except (ProxyNotStarted, ToolUnavailable) as error:
        said.append(str(error))
    why = (containers or ToolContainers()).problem(tools.NODE)
    return "; ".join(said + ([why] if why else [])) or None


@contextmanager
def session(entry: ToolEntry, job_id: str, limit: int, containers: ToolContainers | None = None) -> Iterator[ToolSession]:
    """The driver in a container of its own that has the entry of the job. ToolUnavailable when it does not start."""
    spec = ToolSpec(job_id, tools.NODE, ("node", f"{tools.FILES}/driver.js"), entry.directory, {"driver.js": DRIVER},
                    (tools.playwright_core(),))
    opened = (containers or ToolContainers()).open(spec, max_line=2 * limit + 2 ** 20)
    try:
        try:
            ready = json.loads(opened.ask(None, START_SECONDS))
        except (ToolEnded, ValueError) as error:
            raise ToolUnavailable(f"the container of {ADAPTER} did not start") from error
        if ready != {"ready": True}:
            raise ToolUnavailable(f"the container of {ADAPTER} did not start")
        yield opened
    finally:
        opened.close()


def tool_of(started: ToolStarted) -> dict[str, Any]:
    """What ran, for a record: nothing of a request."""
    return {"adapter": ADAPTER, "image_digest": started.image_digest, "packages": dict(started.packages),
            "files_sha256": dict(started.files_sha256)}


class PlaywrightClient(JobClient):
    """JobClient whose requests are sent by the tool of a session. `log`: the request log of the proxy of its entry."""

    def __init__(self, tool: ToolSession, log: Path, answered: Callable[[], None] = lambda: None) -> None:
        super().__init__(None, log)
        self._tool, self._answered = tool, answered

    def _fetch(self, method: str, url: str, *, seconds: float, limit: int, headers: Iterable[tuple[str, str]],
               body: bytes | None) -> Answer:
        asked = {"method": method, "url": url, "headers": dict(headers), "ms": int(seconds * 1000), "limit": limit,
                 "body": None if body is None else base64.b64encode(body).decode("ascii")}
        try:
            said = self._tool.ask(json.dumps(asked).encode("ascii"), seconds + SLACK_SECONDS)
        finally:
            self._answered()
        try:
            answer = json.loads(said)
            took = float(answer["ms"]) / 1000
            if "error" in answer:
                if answer["error"] == "rewritten":                 # http_program.parser_rewrites did not foresee it
                    raise ValueError("it would have sent another URL")
                if answer["error"] == "timeout":
                    raise TimeoutError(f"no answer within {seconds:g} seconds")
                raise OSError("no answer that can be read")
            status, got = answer["status"], base64.b64decode(answer["body"], validate=True)
            names = tuple((str(name), str(value)) for name, value in answer["headers"])
            if type(status) is not int or not 100 <= status <= 599 or len(got) > limit + 1 or took < 0:
                raise ValueError("not an answer")
        except (ValueError, KeyError, TypeError) as error:
            self._tool.close()
            if str(error) == "it would have sent another URL":
                raise ToolEnded(f"the tool of {ADAPTER} sent nothing: its URL parser would have asked for another URL than it was given") from None
            raise ToolEnded("the tool container said what cannot be read") from None
        return Answer(status, names, got, took)
