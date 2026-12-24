# SPDX-License-Identifier: Apache-2.0
"""Real local HTTP forward proxy wrapping fail-closed ScopeProxy (Phase 3A C-3 / BL-32)."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .job_rules import stays_inside
from .proxy import ScopeProxy, _origin_tuple

_HOP_BY_HOP_HEADERS: frozenset[str] = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
})

# The largest request body the proxy reads and discards so that the connection stays usable. A longer one is left
# unread and the connection is closed after the answer.
MAX_DRAINED_BODY: int = 1024 * 1024


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib would follow a redirect by itself, to a place no rule has looked at (docs/08 section 8.2, N-17)."""

    def redirect_request(self, *_: Any) -> None:
        return None


# {}: a proxy of the environment (HTTP_PROXY) would get the requests, and with them the credentials of the crawl
_OPENER = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))


class ScopeProxyHttpServer:
    """Real stdlib ThreadingHTTPServer enforcing `ScopeProxy.check_b1_request` on every outbound HTTP request."""

    def __init__(
        self,
        scope_proxy: ScopeProxy,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        upstream_timeout_s: float = 15.0,
    ) -> None:
        self.scope_proxy = scope_proxy
        self._upstream_timeout_s = float(upstream_timeout_s)
        self._server = ThreadingHTTPServer((host, port), self._make_handler())
        self._thread: threading.Thread | None = None

    @property
    def address(self) -> tuple[str, int]:
        addr = self._server.server_address
        return (str(addr[0]), int(addr[1]))

    @property
    def proxy_url(self) -> str:
        host, port = self.address
        return f"http://{host}:{port}"

    def start(self) -> str:
        if self._thread is None:
            self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
            self._thread.start()
        return self.proxy_url

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None

    def __enter__(self) -> ScopeProxyHttpServer:
        self.start()
        return self

    def __exit__(self, *_: Any) -> None:
        self.stop()

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        proxy_engine = self.scope_proxy
        timeout_s = self._upstream_timeout_s

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                # Silence stderr access logs; audit trail lives in proxy_engine.events.
                _ = format, args

            def _resolve_target_url(self) -> str:
                if self.path.startswith(("http://", "https://")):
                    return self.path
                base = proxy_engine.rule.base_url.rstrip("/")
                suffix = self.path if self.path.startswith("/") else "/" + self.path
                return base + suffix

            def _discard_body(self) -> None:
                """Read the request body and drop it: the proxy forwards none (only S0 reads pass). Left unread, the
                body is parsed as the next request on a connection that stays open, and closing a socket that still
                holds it resets the connection on Windows before the client has read the answer. A body whose length
                is unknown or over the limit is not read; the connection is closed after the answer instead."""
                lengths = self.headers.get_all("Content-Length") or []
                if self.headers.get("Transfer-Encoding") is not None or len(lengths) > 1:
                    self.close_connection = True
                    return
                if not lengths:
                    return
                declared = lengths[0].strip()
                if not (declared.isascii() and declared.isdigit()) or int(declared) > MAX_DRAINED_BODY:
                    self.close_connection = True
                    return
                remaining = int(declared)
                while remaining > 0:
                    chunk = self.rfile.read(min(remaining, 65536))
                    if not chunk:               # the client stopped sending: nothing more can follow on this connection
                        self.close_connection = True
                        return
                    remaining -= len(chunk)

            def end_headers(self) -> None:
                if self.close_connection:
                    self.send_header("Connection", "close")
                super().end_headers()

            def _refuse(self, reason: str, target_url: str) -> None:
                body = json.dumps(
                    {"blocked": True, "reason": reason, "url": target_url},
                    ensure_ascii=False,
                ).encode("utf-8")
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _handle_any(self) -> None:
                self._discard_body()
                target_url = self._resolve_target_url()
                decision = proxy_engine.check_b1_request(self.command, target_url)
                if not decision.allowed:
                    self._refuse(decision.reason, target_url)
                    return

                fwd_headers = {
                    k: v
                    for k, v in self.headers.items()
                    if k.lower() not in _HOP_BY_HOP_HEADERS
                }
                req = urllib.request.Request(target_url, headers=fwd_headers, method=self.command)
                try:
                    with _OPENER.open(req, timeout=timeout_s) as resp:
                        data = resp.read()
                        self.send_response(int(resp.status))
                        for hk, hv in resp.getheaders():
                            if hk.lower() not in _HOP_BY_HOP_HEADERS and hk.lower() != "content-length":
                                self.send_header(hk, hv)
                        self.send_header("Content-Length", str(len(data)))
                        self.end_headers()
                        if self.command != "HEAD":
                            self.wfile.write(data)
                except urllib.error.HTTPError as exc:
                    data = exc.read()
                    locations = exc.headers.get_all("Location") or [] if 300 <= exc.code <= 399 else []
                    scheme, host, port = _origin_tuple(target_url)
                    if len(locations) > 1 or not all(stays_inside(to, host, port, scheme) for to in locations):
                        reason = "redirect out of the scope"
                        proxy_engine.record_blocked_redirect(self.command, target_url, reason)
                        self._refuse(reason, target_url)
                        return
                    self.send_response(int(exc.code))
                    for to in locations:
                        self.send_header("Location", to)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(data)
                except (urllib.error.URLError, TimeoutError, OSError) as exc:
                    body = json.dumps({"error": "upstream_unreachable", "detail": str(exc)}).encode("utf-8")
                    self.send_response(502)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            def do_GET(self) -> None:
                self._handle_any()

            def do_HEAD(self) -> None:
                self._handle_any()

            def do_OPTIONS(self) -> None:
                self._handle_any()

            def do_POST(self) -> None:
                self._handle_any()

            def do_PUT(self) -> None:
                self._handle_any()

            def do_DELETE(self) -> None:
                self._handle_any()

            def do_PATCH(self) -> None:
                self._handle_any()

        return _Handler
