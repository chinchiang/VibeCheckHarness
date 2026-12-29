# SPDX-License-Identifier: Apache-2.0
"""The proxy process of one job: mitmproxy with the rules of job_rules (docs/08 section 11.7, #310).

Only this file imports mitmproxy, and only the interpreter of its own environment runs it (requirements-mitmproxy.txt);
job_proxy starts it. It builds its own Master with the few addons it needs: nothing is loaded with `-s`, so mitmproxy has
no file to reload while it runs. It reads its job from stdin, prints its port, and ends when stdin closes, so it does not
outlive the process that opened the job.

The entry of a tool container (#318, section 11.7: one listener for each job): job_proxy starts this process in a network
namespace of its own. There it listens for each target of the job, as a reverse proxy that asks for no token, and nothing
but a Unix socket of the job's directory leads to that listener. What it sends to a target leaves through a socket too.

mitmproxy logs an exception of a hook and lets the request go on, so every hook here refuses instead. It also answers some
requests itself without calling any hook (no Host, a line it cannot parse): a connection therefore carries one request, and
one that ends without a decision is logged as a refusal."""

from __future__ import annotations

import asyncio
import contextlib
import functools
import hashlib
import json
import os
import socket
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from mitmproxy import http, options
from mitmproxy.addons import core, next_layer, proxyserver
from mitmproxy.master import Master

from ..executor.dispatch import SendRefused
from .job_rules import NOT_FORWARDED, Asked, Headers, JobGate, JobScope, Refused, RequestLog

BODY_LIMIT = "10m"
_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "CONNECT"})


def _headers(message: http.Message) -> Headers:
    return [(k.decode("latin-1"), v.decode("latin-1")) for k, v in message.headers.fields]


def _fail_closed(hook: Callable[[Any, http.HTTPFlow], None]) -> Callable[[Any, http.HTTPFlow], None]:
    @functools.wraps(hook)
    def guarded(self: Any, flow: http.HTTPFlow) -> None:
        try:
            hook(self, flow)
        except Exception as error:
            rule = error.rule if isinstance(error, (Refused, SendRefused)) else "check_failed"
            flow.response = http.Response.make(403, json.dumps({"refused": rule}), {"Content-Type": "application/json", "Connection": "close"})
            flow.metadata["refused"] = True
            with contextlib.suppress(Exception):            # refused all the same when it cannot be logged
                self.log_refusal(flow, rule)
    return guarded


class Gate:
    def __init__(self, scope: JobScope, log: RequestLog, server: proxyserver.Proxyserver, listeners: dict[int, Any] | None = None) -> None:
        self.gate = JobGate(scope)
        self.server = server
        self.log = log
        self.listeners = listeners                          # the entry of a tool container: the port it came in by -> the target
        self.addresses = {(t.ip, t.port) for t in scope.targets}
        self.undecided: set[str] = set()                    # connections without a line in the log so far
        self.writes: dict[str, str] = {}                    # connection -> its write that has no answer yet

    def log_refusal(self, flow: http.HTTPFlow, rule: str) -> None:
        method, path = flow.request.method, None
        if rule != "check_failed":                          # what broke the check would break this too
            path = self.gate.shown_path(flow.request.path)
        self.log.write({"event": "refused", "id": flow.id, "rule": rule, "method": method if method in _METHODS else "other", "path": path})
        self.undecided.discard(flow.client_conn.id)

    # --- connections -----------------------------------------------------------------------------------------------
    def client_connected(self, client: Any) -> None:
        self.undecided.add(client.id)

    def client_disconnected(self, client: Any) -> None:
        self.writes.pop(client.id, None)
        if client.id in self.undecided:
            self.undecided.discard(client.id)
            self.log.write({"event": "refused", "id": client.id, "rule": "unreadable", "method": "other", "path": None})

    def done(self) -> None:
        for connection in sorted(self.undecided):
            self.log.write({"event": "refused", "id": connection, "rule": "unreadable", "method": "other", "path": None})
        self.undecided.clear()

    def server_connect(self, data: Any) -> None:
        if tuple(data.server.address or ())[:2] not in self.addresses:
            data.server.error = "not an address of this job"

    def server_connected(self, data: Any) -> None:
        """The target may have let us wait for the connection, and the run was stopped meanwhile: ask again. mitmproxy sends
        the request right after this hook whatever it says or raises, but it writes nothing to a socket that is closing."""
        try:
            self.gate.scope.permit.check()
        except Exception:
            self.server.connections[data.client.id].transports[data.server].writer.close()

    # --- requests --------------------------------------------------------------------------------------------------
    @_fail_closed
    def http_connect(self, flow: http.HTTPFlow) -> None:
        raise Refused("protocol")

    @_fail_closed
    def requestheaders(self, flow: http.HTTPFlow) -> None:
        r = flow.request
        if flow.error:                                      # mitmproxy refuses it itself, right after this call
            raise Refused("unreadable")
        if self.listeners is None:
            flow.metadata["asked"] = self.gate.check_head(r.method, r.scheme, r.host, r.port, r.path, _headers(r))
            return
        to = self.listeners[flow.client_conn.sockname[1]]
        # a request line that names a place of its own: a reverse proxy sends it to the target whatever it says
        if r.authority or (r.scheme, r.host, r.port) != ("http", to.ip, to.port):
            raise Refused("host")
        flow.metadata["asked"] = self.gate.check_head(r.method, "http", to.host, to.port, r.path, _headers(r))

    @_fail_closed
    def request(self, flow: http.HTTPFlow) -> None:
        if flow.metadata.get("refused"):
            return
        r, asked = flow.request, flow.metadata["asked"]
        body = r.raw_content
        if body is None or r.trailers:
            raise Refused("unreadable")
        flow.metadata["creating"] = self.gate.check_body(asked, body)
        self.permit(flow, asked)
        dropped = sorted({k.lower() for k in r.headers if k.lower() in NOT_FORWARDED})
        for name in dropped:
            r.headers.pop(name)
        self.log.write({"event": "sent", "id": flow.id, "method": r.method, "target_id": asked.target.target_id,
                        "path": self.gate.shown_path(r.path), "body_sha256": "sha256:" + hashlib.sha256(body).hexdigest(),
                        "removed_headers": [n for n in dropped if n.startswith("x-")]})
        self.undecided.discard(flow.client_conn.id)
        r.data.host = asked.target.ip                       # the Host header stays as the client wrote it
        flow.metadata["sent"] = True

    def permit(self, flow: http.HTTPFlow, asked: Asked) -> None:
        """The last check before the request goes out. A write is in the journal then, and there it stays without an outcome
        until its answer is here: one that never gets it lets no other write of the job follow (docs/03 section 5.8)."""
        permit = self.gate.scope.permit
        if not self.gate.may_write(asked):
            permit.check()
            return
        operation = f"{self.gate.scope.run_id}/{self.gate.scope.job_id}/{flow.id}"
        permit.begin_write(operation, self.writes.values())
        self.writes[flow.client_conn.id] = operation

    @_fail_closed
    def response(self, flow: http.HTTPFlow) -> None:
        if flow.metadata.get("refused") or flow.response is None:
            return
        write = self.writes.pop(flow.client_conn.id, None)
        if write is not None and flow.response.status_code >= 200:      # an interim answer says nothing of the outcome
            self.gate.scope.permit.end_write(write, f"http:{flow.response.status_code}")
        self.gate.check_answer(flow.metadata["asked"].target, flow.response.status_code, flow.response.headers.get_all("Location"))
        for name in ("Alt-Svc", "Keep-Alive", "Proxy-Connection"):
            flow.response.headers.pop(name, None)
        flow.response.headers["Connection"] = "close"
        self.log.write({"event": "answered", "id": flow.id, "status": flow.response.status_code})
        creating = flow.metadata.get("creating")
        if creating is not None:                # the answer the tool gets: one that was refused above names no object
            self.log.write({**self.gate.bind(creating, flow.response.status_code, _headers(flow.response), flow.response.raw_content),
                            "id": flow.id})

    def error(self, flow: http.HTTPFlow) -> None:
        self.writes.pop(flow.client_conn.id, None)
        if flow.metadata.get("sent"):
            self.log.write({"event": "no_answer", "id": flow.id})
        elif not flow.metadata.get("refused"):
            self.log_refusal(flow, "unreadable")


def _loopback_up() -> None:
    """A new network namespace has a loopback device that is down."""
    if sys.platform == "win32":
        raise SystemExit("the entry of a tool container needs the network namespaces of Linux")
    import fcntl
    import struct
    with socket.socket() as s:
        fcntl.ioctl(s, 0x8914, struct.pack("16sh", b"lo", 0x41))                 # SIOCSIFFLAGS: IFF_UP | IFF_RUNNING


async def _join(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, connect: Callable[[], Any]) -> None:
    """Both ways between a connection and the one `connect` opens, until both ends are done."""
    try:
        far_reader, far_writer = await connect()
    except OSError:
        writer.close()
        return

    async def copy(source: asyncio.StreamReader, sink: asyncio.StreamWriter) -> None:
        while data := await source.read(65536):
            sink.write(data)
            await sink.drain()
        if sink.can_write_eof():
            sink.write_eof()

    try:
        await asyncio.gather(copy(reader, far_writer), copy(far_reader, writer))
    except (OSError, RuntimeError):
        pass
    finally:
        for end in (writer, far_writer):
            end.close()


async def _bridges(listeners: dict[int, Any], sockets: dict[str, dict[str, str]]) -> list[Any]:
    if sys.platform == "win32":
        raise SystemExit("the entry of a tool container needs the network namespaces of Linux")
    out = []
    for port, t in listeners.items():
        # out: the address of the target in this namespace leads to the socket behind which job_proxy connects to it
        leave = functools.partial(asyncio.open_unix_connection, sockets["out"][t.target_id])
        out.append(await asyncio.start_server(functools.partial(_join, connect=leave), t.ip, t.port))
        # in: the socket of the tool container leads to the listener of this target
        enter = functools.partial(asyncio.open_connection, "127.0.0.1", port)
        path = sockets["in"][t.target_id]
        out.append(await asyncio.start_unix_server(functools.partial(_join, connect=enter), path))
        os.chmod(path, 0o600)
    return out


def _first_free(taken: set[int]) -> int:
    port = 20000
    while port in taken:
        port += 1
    taken.add(port)
    return port


async def serve(given: dict[str, Any]) -> None:
    log = RequestLog(Path(given["log"]))
    scope, sockets, listeners = JobScope.from_dict(given["scope"]), given.get("sockets"), None
    if (scope.entry == "socket") != (sockets is not None):
        raise SystemExit("the entry of the job and the sockets it was given do not go together")
    modes = ["regular@127.0.0.1:0"]
    if sockets is not None:
        _loopback_up()
        taken = {t.port for t in scope.targets}
        listeners = {_first_free(taken): t for t in scope.targets}
        modes = [f"reverse:http://{'[' + t.ip + ']' if ':' in t.ip else t.ip}:{t.port}@127.0.0.1:{port}" for port, t in listeners.items()]
    master = Master(options.Options(mode=modes, http2=False, http3=False, websocket=False, rawtcp=False))
    server = proxyserver.Proxyserver()
    gate = Gate(scope, log, server, listeners)
    master.addons.add(core.Core(), server, next_layer.NextLayer(), gate)
    master.options.update(connection_strategy="lazy", body_size_limit=BODY_LIMIT, validate_inbound_headers=True,
                          keep_host_header=True)            # a reverse proxy would write the address of the target into Host
    bridges: list[Any] = []

    async def tell() -> None:
        while len(server.listen_addrs()) < len(modes):
            await asyncio.sleep(0.01)
        if listeners is None:
            print(json.dumps({"port": server.listen_addrs()[0][1]}), flush=True)
            return
        bridges.extend(await _bridges(listeners, sockets or {}))
        print(json.dumps({"sockets": sorted((sockets or {})["in"])}), flush=True)

    def until_closed() -> None:
        sys.stdin.read()
        master.shutdown()

    telling = asyncio.create_task(tell())
    threading.Thread(target=until_closed, daemon=True).start()
    await master.run()
    telling.cancel()
    if log.broken:                                          # refusals are missing in it: close_job must not call this a clean end
        raise SystemExit("the request log is broken")


def main() -> None:
    asyncio.run(serve(json.loads(sys.stdin.readline())))
