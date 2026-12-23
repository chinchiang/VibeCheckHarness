# SPDX-License-Identifier: Apache-2.0
"""THROWAWAY prototype (BL-32), candidate A: mitmproxy with the gate's rules as an addon (mitmdump -s this_file)."""
import functools
import logging
import sys
from collections.abc import Callable
from pathlib import Path

from mitmproxy import http

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rules  # noqa: E402


def _headers(message: http.Message) -> rules.Headers:
    return [(k.decode("latin-1"), v.decode("latin-1")) for k, v in message.headers.fields]


def _refuse(flow: http.HTTPFlow, problem: str) -> None:
    flow.response = http.Response.make(403, problem.encode(), {"Content-Type": "text/plain"})
    flow.metadata["refused"] = True


def _fail_closed(hook: Callable) -> Callable:
    """mitmproxy only logs an exception of an addon and lets the request, or the answer, go on: every hook refuses it."""
    @functools.wraps(hook)
    def guarded(self, flow: http.HTTPFlow) -> None:
        try:
            hook(self, flow)
        except Exception as error:
            if "closed" in rules.OFF:
                raise
            _refuse(flow, rules.crashed(error))
    return guarded


class _OwnRefusals(logging.Handler):
    """A request mitmproxy cannot parse at all reaches no addon: it answers 400 and only logs why. No other line of that
    log is a refusal."""

    def emit(self, line: logging.LogRecord) -> None:
        if "Bad HTTP request line" in line.getMessage() or "Invalid header" in line.getMessage():
            rules.record(False, f"mitmproxy: {line.getMessage()}", None, "-", "-")


class Gate:
    def load(self, _loader) -> None:
        logging.getLogger("mitmproxy.proxy.server").addHandler(_OwnRefusals())

    @_fail_closed
    def http_connect(self, flow: http.HTTPFlow) -> None:
        rules.record(False, "CONNECT is not part of stage one", rules.job_of(_headers(flow.request)), "CONNECT", flow.request.pretty_url)
        _refuse(flow, "CONNECT refused")

    @_fail_closed
    def requestheaders(self, flow: http.HTTPFlow) -> None:
        r = flow.request
        if flow.error:                                      # mitmproxy refuses it itself, right after this call
            return rules.record(False, f"mitmproxy: {flow.error.msg.split(', refusing')[0]}", rules.job_of(_headers(r)), r.method, r.url)
        job, problem = rules.decide(r.method, r.scheme, r.host, r.port, r.path, _headers(r), flow.client_conn.sockname[1])
        if problem:
            return _refuse(flow, problem)
        flow.metadata["job"] = job
        for name in ("Proxy-Authorization", "Proxy-Connection"):
            r.headers.pop(name, None)

    @_fail_closed
    def response(self, flow: http.HTTPFlow) -> None:
        if not flow.metadata.get("refused") and flow.response is not None:
            problem = rules.redirect_problem(flow.metadata["job"], flow.response.status_code,
                                             flow.response.headers.get_all("Location"))
            if problem:
                _refuse(flow, problem)


addons = [Gate()]
