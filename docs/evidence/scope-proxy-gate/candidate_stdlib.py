# SPDX-License-Identifier: Apache-2.0
"""THROWAWAY prototype (BL-32), candidate B: a forward proxy on the standard library with a strict request parser.

It reads the bytes of the request head itself: http.server would accept repeated length headers and forget the
difference. One port serves every job (token), one port belongs to one job (no token). Upstream it uses http.client, which follows no redirect. One request at a time, no CONNECT."""
import http.client
import re
import socketserver
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rules  # noqa: E402

MAX_HEAD, MAX_BODY = 64 * 1024, 1024 * 1024
REQUEST_LINE = re.compile(r"([A-Z]+) (http)://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::([0-9]{1,5}))?(/[!-~]*) HTTP/1\.1")
ORIGIN_FORM = re.compile(r"([A-Z]+) (/[!-~]*) HTTP/1\.1")
HEADER = re.compile(r"([!#$%&'*+\-.^_`|~0-9A-Za-z]+):[ \t]*([\t -~\x80-\xff]*?)[ \t]*")


class Refused(Exception):
    pass


class Handler(socketserver.StreamRequestHandler):
    timeout = 10

    def handle(self) -> None:
        try:
            while self._one():
                pass
        except (OSError, TimeoutError):
            pass

    def _answer(self, status: int, headers: rules.Headers, body: bytes, *, close: bool) -> bool:
        lines = [f"HTTP/1.1 {status} {http.client.responses.get(status, '-')}", *(f"{k}: {v}" for k, v in headers)]
        lines += [f"Content-Length: {len(body)}", *(["Connection: close"] if close else []), "", ""]
        self.wfile.write("\r\n".join(lines).encode("latin-1") + body)
        return not close

    def _head(self) -> list[str] | None:
        head = b""
        while not head.endswith(b"\r\n\r\n"):
            line = self.rfile.readline(MAX_HEAD)
            if not line:
                return None
            head += line
            if len(head) > MAX_HEAD or not line.endswith(b"\r\n"):
                raise Refused("malformed or oversized request head")
        return head.decode("latin-1").split("\r\n")[:-2]

    def _body(self, headers: rules.Headers) -> bytes:
        fields = {k.lower(): v for k, v in headers}
        if "transfer-encoding" not in fields:
            size = int(fields.get("content-length", "0"))
            if size > MAX_BODY:
                raise Refused("body too large")
            return self.rfile.read(size)
        body = b""
        while True:
            size_line = self.rfile.readline(32)
            if not re.fullmatch(rb"[0-9A-Fa-f]{1,6}\r\n", size_line):
                raise Refused("malformed chunk")
            size = int(size_line, 16)
            chunk = self.rfile.read(size + 2)
            if not chunk.endswith(b"\r\n") or len(body) + size > MAX_BODY:
                raise Refused("malformed chunk or body too large")
            if size == 0:
                return body
            body += chunk[:-2]

    def _one(self) -> bool:
        headers: rules.Headers = []
        line = "-"
        try:
            head = self._head()
            if head is None:
                return False
            line = head[0]
            for text in head[1:]:
                field = HEADER.fullmatch(text)
                if field is None:
                    raise Refused("malformed header line")
                headers.append((field[1], field[2]))
            listen = self.server.server_address[1]
            bound: tuple | None = self.server.target                                                # type: ignore[attr-defined]
            if line.startswith("CONNECT "):
                raise Refused("CONNECT is not part of stage one")
            request = (ORIGIN_FORM if bound else REQUEST_LINE).fullmatch(line)
            if request is None:
                raise Refused("malformed request line")
            method, scheme, host, port, target = (request[1], "http", *bound, request[2]) if bound else request.groups()
            job, problem = rules.decide(method, scheme, host, int(port or 80), target, headers, listen)
            if problem:
                return self._answer(403, [], problem.encode(), close=True)
            body = self._body(headers)
        except Refused as error:
            rules.record(False, str(error), rules.job_of(headers), "-", line)
            return self._answer(400, [], str(error).encode(), close=True)
        except (ConnectionError, TimeoutError):                                                     # the client is gone
            raise
        except Exception as error:
            if "closed" in rules.OFF:
                raise
            return self._answer(403, [], rules.crashed(error).encode(), close=True)
        return self._forward(str(job), method, host, int(port or 80), target, headers, body)

    def _forward(self, job: str, method: str, host: str, port: int, target: str, headers: rules.Headers, body: bytes) -> bool:
        upstream = http.client.HTTPConnection(host, port, timeout=10)
        try:
            upstream.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
            for k, v in headers:
                if k.lower() not in rules.HOP_BY_HOP and k.lower() != "content-length":
                    upstream.putheader(k, v)
            if body or method in ("POST", "PUT", "PATCH"):
                upstream.putheader("Content-Length", str(len(body)))
            upstream.endheaders(body or None)
            answer = upstream.getresponse()
            data = answer.read()
        except (OSError, http.client.HTTPException) as error:
            return self._answer(502, [], str(error).encode(), close=True)
        finally:
            upstream.close()
        try:
            problem = rules.redirect_problem(job, answer.status, answer.headers.get_all("Location") or [])
        except Exception as error:
            if "closed" in rules.OFF:
                raise
            problem = rules.crashed(error)
        if problem:
            return self._answer(403, [], problem.encode(), close=True)
        kept = [(k, v) for k, v in answer.getheaders() if k.lower() not in rules.HOP_BY_HOP | {"content-length"}]
        return self._answer(answer.status, kept, data, close=False)


class Server(socketserver.ThreadingTCPServer):
    """`target` is set on the port of one job: requests there are in origin-form and go to that job's target."""
    allow_reuse_address = daemon_threads = True
    target: tuple[str, int] | None = None


if __name__ == "__main__":
    port, job_port, target_port = map(int, sys.argv[1:])
    of_job = Server(("127.0.0.1", job_port), Handler)
    of_job.target = ("localhost", target_port)
    threading.Thread(target=of_job.serve_forever, daemon=True).start()
    Server(("127.0.0.1", port), Handler).serve_forever()
