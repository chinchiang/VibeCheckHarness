# SPDX-License-Identifier: Apache-2.0
"""ScopeProxyHttpServer reads the request body before it answers.

It used to answer a refused request with 403 and leave the body unread. On a connection that stays open the unread
bytes were then parsed as the start of the next request, every time. On a connection the client asked to close, the
server closed a socket that still held unread data, which on Windows resets the connection, so the client could lose
the 403 it was about to read (seen in CI as WinError 10053 on the POST of test_phase3a_runtime_wiring)."""
import contextlib
import http.client
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from vibecheck.scope_proxy import B1CrawlRule, ScopeProxy, ScopeProxyHttpServer, http_server



class _Upstream(BaseHTTPRequestHandler):
    hits: list[str] = []

    def log_message(self, format: str, *args: Any) -> None:
        _ = format, args

    def do_GET(self) -> None:
        self.hits.append(f"GET {self.path}")
        body = b"hello-from-target"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextlib.contextmanager
def proxied():
    """(base URL of the target, address of the proxy, the requests that reached the target)."""
    hits: list[str] = []
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), type("Upstream", (_Upstream,), {"hits": hits}))
    thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{upstream.server_address[1]}"
        with ScopeProxyHttpServer(ScopeProxy(B1CrawlRule(target_id="T-1", base_url=base_url))) as server:
            yield base_url, server.address, hits
    finally:
        upstream.shutdown()
        upstream.server_close()
        thread.join(timeout=5.0)


def exchange(connection: http.client.HTTPConnection, method: str, url: str, body: bytes | None = None) -> tuple[int, bytes]:
    try:
        connection.request(method, url, body=body)
        response = connection.getresponse()
        answer = response.status, response.read()
    except (http.client.HTTPException, OSError) as error:  # a broken connection is the defect, not a crash of the test
        pytest.fail(f"{method} on the open connection failed: {error!r}")
    # http.client drops its socket when the server announces or performs a close, and would quietly reconnect
    assert connection.sock is not None, f"the proxy closed the connection after {method}"
    return answer


def raw(address: tuple[str, int], request: bytes) -> bytes:
    """Send bytes and read until the server closes the connection; fail if it keeps the connection open."""
    with socket.create_connection(address, timeout=5.0) as sock:
        sock.sendall(request)
        received = b""
        try:
            while chunk := sock.recv(65536):
                received += chunk
        except TimeoutError:
            pytest.fail(f"the proxy kept the connection open after {received[:60]!r}")
        return received


def test_a_refused_request_with_a_body_does_not_corrupt_the_next_request():
    with proxied() as (base_url, address, hits):
        connection = http.client.HTTPConnection(*address, timeout=5.0)
        try:
            status, _ = exchange(connection, "POST", f"{base_url}/hello", b"x=1")
            assert status == 403
            status, body = exchange(connection, "GET", f"{base_url}/hello")
            assert (status, body) == (200, b"hello-from-target")
        finally:
            connection.close()
        assert hits == ["GET /hello"]


def test_several_refused_bodies_in_a_row_leave_the_connection_usable():
    with proxied() as (base_url, address, hits):
        connection = http.client.HTTPConnection(*address, timeout=5.0)
        try:
            for method, payload in (("POST", b"a" * 10), ("PUT", b"b" * 70000), ("DELETE", b"c"), ("PATCH", b"{}")):
                assert exchange(connection, method, f"{base_url}/hello", payload)[0] == 403
            assert exchange(connection, "GET", f"{base_url}/hello") == (200, b"hello-from-target")
        finally:
            connection.close()
        assert hits == ["GET /hello"]


def test_an_allowed_request_with_a_body_does_not_corrupt_the_next_request():
    with proxied() as (base_url, address, hits):
        connection = http.client.HTTPConnection(*address, timeout=5.0)
        try:
            assert exchange(connection, "GET", f"{base_url}/hello", b"ignored") == (200, b"hello-from-target")
            assert exchange(connection, "GET", f"{base_url}/again") == (200, b"hello-from-target")
        finally:
            connection.close()
        assert hits == ["GET /hello", "GET /again"]


def test_a_body_at_the_limit_is_read_and_one_byte_more_closes_the_connection():
    limit = http_server.MAX_DRAINED_BODY
    with proxied() as (base_url, address, hits):
        connection = http.client.HTTPConnection(*address, timeout=5.0)
        try:
            assert exchange(connection, "POST", f"{base_url}/hello", b"x" * limit)[0] == 403
            assert exchange(connection, "GET", f"{base_url}/hello") == (200, b"hello-from-target")
        finally:
            connection.close()
        head = f"POST {base_url}/hello HTTP/1.1\r\nHost: target\r\nContent-Length: {limit + 1}\r\n\r\n".encode()
        answer = raw(address, head + b"x" * 16 + f"GET {base_url}/smuggled HTTP/1.1\r\nHost: target\r\n\r\n".encode())
        assert answer.startswith(b"HTTP/1.1 403 ") and answer.count(b"HTTP/1.1 ") == 1
        assert hits == ["GET /hello"]


@pytest.mark.parametrize("header", ["Content-Length: abc", "Content-Length: -1", "Content-Length: 1, 2", "Transfer-Encoding: chunked"])
def test_a_body_whose_length_is_unknown_closes_the_connection(header):
    with proxied() as (base_url, address, hits):
        smuggled = f"GET {base_url}/smuggled HTTP/1.1\r\nHost: target\r\n\r\n".encode()
        request = f"POST {base_url}/hello HTTP/1.1\r\nHost: target\r\n{header}\r\n\r\n".encode() + smuggled
        answer = raw(address, request)
        # one answer, then the connection is closed: what followed the headers is never read as a request
        assert answer.startswith(b"HTTP/1.1 403 ") and answer.count(b"HTTP/1.1 ") == 1
        assert b"connection: close" in answer.lower()
        assert hits == []


def test_a_request_without_a_body_keeps_the_connection_open():
    with proxied() as (base_url, address, hits):
        connection = http.client.HTTPConnection(*address, timeout=5.0)
        try:
            for _ in range(3):
                assert exchange(connection, "GET", f"{base_url}/hello") == (200, b"hello-from-target")
            assert exchange(connection, "DELETE", f"{base_url}/hello")[0] == 403
            assert exchange(connection, "GET", f"{base_url}/hello")[0] == 200
        finally:
            connection.close()
        assert len(hits) == 4
