# SPDX-License-Identifier: Apache-2.0
"""Loopback-only browser entry for the shared MVP-0a scan."""

from __future__ import annotations

import hmac
import html
import json
import os
import secrets
import stat
import tempfile
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Event, Lock, Thread
from typing import Any

from .mvp0a import ExitCode, ScanFailure, ScanOutcome, ScanRequest, check_approval, scan

_ASSETS = Path(__file__).with_name("mvp0a_assets")
_CONTENT_TYPES = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"), "/style.css": ("style.css", "text/css")}


def _regular_file(path: Path | None) -> bool:
    # Same rule as the scan's snapshot reader: a symlink is not a provided snapshot.
    try:
        return path is not None and stat.S_ISREG(path.lstat().st_mode)
    except OSError:
        return False


class Session:
    def __init__(self, request: ScanRequest):
        self.request = request
        self.token = secrets.token_urlsafe(32)
        self.lock = Lock()
        self.worker: Thread | None = None
        self.cancel_signal = Event()
        self.outcome: ScanOutcome | None = None

    def status(self) -> dict[str, Any]:
        with self.lock:
            if self.outcome is not None:
                return self.outcome.status
            if self.worker is not None:
                return {"status": "CANCELLING" if self.cancel_signal.is_set() else "RUNNING", "downloads": []}
        state: dict[str, Any]
        try:
            check_approval(self.request)
        except ScanFailure as failure:
            state = {"status": "READY", "approval": "REJECTED", "reason": failure.reason}
        except Exception:
            state = {"status": "READY", "approval": "REJECTED", "reason": "internal_error"}
        else:
            state = {"status": "READY", "approval": "VERIFIED"}
        state.update(
            project=self.request.repository.name, repo_commit=self.request.commit,
            package_snapshot=_regular_file(self.request.package_snapshot),
            advisory_snapshot=_regular_file(self.request.advisory_snapshot),
            downloads=[],
        )
        return state

    def _execute(self) -> None:
        result = scan(self.request, self.cancel_signal)
        with self.lock:
            self.outcome = result
            self.worker = None

    def start(self) -> bool:
        with self.lock:
            if self.worker is not None:
                return False
            self.outcome = None
            self.cancel_signal = Event()
            self.worker = Thread(target=self._execute)
            self.worker.start()
            return True

    def cancel(self) -> bool:
        with self.lock:
            if self.worker is None:
                return False
            self.cancel_signal.set()
            return True

    def recheck(self) -> bool:
        with self.lock:
            if self.worker is not None:
                return False
            self.outcome = None
            return True

    def download(self, name: str) -> bytes | None:
        with self.lock:
            return self.outcome.downloads.get(name) if self.outcome is not None else None

    def close(self) -> bool:
        """Stop any running scan; return whether one was interrupted."""
        with self.lock:
            worker = self.worker
            self.cancel_signal.set()
        if worker is not None:
            worker.join()
        return worker is not None


class LocalServer(ThreadingHTTPServer):
    def __init__(self, request: ScanRequest):
        self.session = Session(request)
        super().__init__(("127.0.0.1", 0), Handler)
        self.host = f"127.0.0.1:{self.server_port}"
        self.origin = f"http://{self.host}"


class Handler(BaseHTTPRequestHandler):
    def setup(self) -> None:
        super().setup()
        self.request.settimeout(10)

    @property
    def local(self) -> LocalServer:
        assert isinstance(self.server, LocalServer)
        return self.server

    def log_message(self, _format: str, *args: Any) -> None:
        # The browser session token stays out of service logs.
        pass

    def _response(self, code: int, body: bytes, media: str = "application/json", filename: str | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", f"{media}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                         "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if filename is not None:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, data: dict[str, Any]) -> None:
        self._response(code, json.dumps(data, ensure_ascii=True).encode("ascii"))

    def _same_origin(self, *, write: bool = False) -> bool:
        hosts = self.headers.get_all("Host", [])
        origins = self.headers.get_all("Origin", [])
        if hosts != [self.local.host] or (write or origins) and origins != [self.local.origin]:
            self._json(403, {"reason": "origin_denied"})
            return False
        return True

    def _authorized(self) -> bool:
        auth = self.headers.get_all("Authorization", [])
        expected = ("Bearer " + self.local.session.token).encode("ascii")
        if len(auth) != 1 or not hmac.compare_digest(auth[0].encode("latin-1"), expected):
            self._json(403, {"reason": "session_denied"})
            return False
        return True

    def do_GET(self) -> None:
        if not self._same_origin():
            return
        asset = _CONTENT_TYPES.get(self.path)
        if asset is not None:
            filename, media = asset
            self._response(200, (_ASSETS / filename).read_bytes(), media)
            return
        if not self._authorized():
            return
        if self.path == "/api/state":
            self._json(200, self.local.session.status())
            return
        if self.path.startswith("/api/download/"):
            name = self.path.removeprefix("/api/download/")
            data = self.local.session.download(name)
            if data is not None:
                self._response(200, data, "application/sarif+json" if name == "results.sarif" else "application/json", name)
                return
        self._json(404, {"reason": "not_found"})

    def do_POST(self) -> None:
        if not self._same_origin(write=True) or not self._authorized():
            return
        if self.headers.get_all("Content-Length", []) not in ([], ["0"]) or self.headers.get("Transfer-Encoding"):
            self._json(400, {"reason": "body_not_allowed"})
            return
        if self.path == "/api/start":
            accepted = self.local.session.start()
        elif self.path == "/api/cancel":
            accepted = self.local.session.cancel()
        elif self.path == "/api/recheck":
            accepted = self.local.session.recheck()
        else:
            self._json(404, {"reason": "not_found"})
            return
        self._json(202 if accepted else 409, {"accepted": accepted})


def _redirect_page(url: str) -> Path | None:
    """A private file that sends the browser to `url`. The browser is started with this file's name: started with the
    URL itself, the session token would sit in its command line, which other users of the machine can list
    (2026-12-07 review R13). mkstemp creates the file readable by its owner only."""
    try:
        handle, name = tempfile.mkstemp(prefix="vibecheck-mvp0a-", suffix=".html")
    except OSError:
        return None
    target = html.escape(url, quote=True)
    with os.fdopen(handle, "w", encoding="utf-8") as stream:
        stream.write(f'<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url={target}">'
                     f'<title>VibeCheck MVP-0a</title><a href="{target}">VibeCheck MVP-0a</a>\n')
    return Path(name)


def serve(request: ScanRequest, *, open_browser: bool = True) -> int:
    try:
        server = LocalServer(request)
    except OSError:
        print("無法啟動本機網頁")
        return ExitCode.DEPENDENCY
    with server:
        url = f"{server.origin}/#session={server.session.token}"
        print(url, flush=True)
        interrupted = False
        page: Path | None = None
        try:
            if open_browser:
                page = _redirect_page(url)
                if page is not None:          # without the file the printed URL is still there to open by hand
                    webbrowser.open(page.as_uri())
            server.serve_forever()
        except KeyboardInterrupt:
            interrupted = True
        finally:
            scan_stopped = server.session.close()
            if page is not None:
                page.unlink(missing_ok=True)
    # Ctrl-C is the documented way to close the service; only an interrupted scan counts as cancelled.
    return ExitCode.ABORTED if interrupted and scan_stopped else ExitCode.OK
