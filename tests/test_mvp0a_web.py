# SPDX-License-Identifier: Apache-2.0
import ast
import contextlib
import http.client
import json
import os
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import time
from datetime import timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from test_mvp0a_entry import CASES, add_synthetic_redaction_fixture, prepare
from vchlib.sarif import validate_sarif

pytestmark = pytest.mark.skipif(not hasattr(os, "fwalk"), reason="requires POSIX")


@pytest.fixture
def web_socket():
    try:
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
    except PermissionError:
        if os.environ.get("VCH_REQUIRE_LOOPBACK") == "1":
            raise
        pytest.skip("environment denies opening a loopback socket")


@contextlib.contextmanager
def web_process(tmp_path, case_id, *, edit_command=None, **prepare_options):
    command, _, _ = prepare(tmp_path, case_id, **prepare_options)
    if edit_command is not None:
        edit_command(command)
    command[3] = "web"
    command.remove("--json")
    command.append("--no-open")
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as process:
        try:
            assert process.stdout is not None
            assert select.select([process.stdout], [], [], 12)[0]
            url = urlsplit(process.stdout.readline().strip())
            assert (url.scheme, url.hostname) == ("http", "127.0.0.1")
            token = parse_qs(url.fragment)["session"][0]

            def request(path, *, method="GET", session=token, origin=None, host=None):
                headers = {}
                if session is not None:
                    headers["Authorization"] = "Bearer " + session
                if origin is not None or method == "POST":
                    headers["Origin"] = origin or f"http://{url.netloc}"
                if host is not None:
                    headers["Host"] = host
                with contextlib.closing(http.client.HTTPConnection(url.hostname, url.port, timeout=10)) as connection:
                    connection.request(method, path, headers=headers)
                    response = connection.getresponse()
                    return response.status, response.read(), dict(response.headers)

            # The caller reads the exit status after the context closes the service.
            request.process = process
            request.url, request.token = url.geturl(), token
            yield request
        finally:
            process.send_signal(signal.SIGINT)
            try:
                process.wait(15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(5)


def await_result(request):
    for _ in range(120):
        code, payload, _ = request("/api/state")
        assert code == 200
        outcome = json.loads(payload)
        if outcome["status"] not in {"RUNNING", "CANCELLING"}:
            return outcome
        time.sleep(0.05)
    pytest.fail("local scan did not finish")


@pytest.mark.parametrize("case_id", tuple(CASES))
def test_web_publishes_downloads_for_each_signed_case(tmp_path, web_socket, case_id):
    with web_process(tmp_path, case_id, static_only=case_id == "empty") as request:
        page_code, html, headers = request("/", session=None)
        assert page_code == 200 and "開始檢查".encode() in html
        assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
        assert request("/api/state", session=None)[0] == 403
        preview = json.loads(request("/api/state")[1])
        assert preview["approval"] == "VERIFIED"
        assert request("/api/start", method="POST")[0] == 202
        outcome = await_result(request)
        expected = CASES[case_id]["expected"]
        assert outcome["status"] == expected["status"] and outcome["finding_count"] == len(expected["findings"])
        assert {"inventory.json", "tool-results.json", "results.sarif", "status.json"} == set(outcome["downloads"])
        directory = tmp_path / "out" / outcome["run_id"]
        for name in outcome["downloads"]:
            code, body, headers = request("/api/download/" + name)
            assert code == 200 and body == (directory / name).read_bytes()
            assert headers["Content-Disposition"] == f'attachment; filename="{name}"'
        validate_sarif(json.loads(request("/api/download/results.sarif")[1]))


@pytest.mark.parametrize("binding", ["long_value", "short_value", "bundle_w0_short", "ordinary_w0_short"])
def test_web_withholds_the_whole_report_on_inventory_redaction_conflict(tmp_path, web_socket, binding):
    with web_process(
        tmp_path, "fixed", customize_project=lambda repo: add_synthetic_redaction_fixture(
            repo, inventory_overlap=True, binding=binding,
        ),
    ) as request:
        assert request("/api/start", method="POST")[0] == 202
        assert await_result(request) == {"status": "FAILED", "reason": "inventory_redaction_conflict", "downloads": []}
        for name in ("inventory.json", "status.json", "tool-results.json", "results.sarif"):
            assert request("/api/download/" + name)[0] == 404
        assert not (tmp_path / "out").exists()


def test_web_rejects_engagement_issued_before_signing_key_activation(tmp_path, web_socket):
    with web_process(
        tmp_path, "empty", static_only=True, signer_dates={"not_before": timedelta(hours=-12)},
    ) as request:
        preview = json.loads(request("/api/state")[1])
        assert preview["approval"] == "REJECTED" and preview["reason"] == "g0a_signature_invalid"
        assert request("/api/start", method="POST")[0] == 202
        assert await_result(request) == {"status": "FAILED", "reason": "g0a_signature_invalid", "downloads": []}
        assert request("/api/download/results.sarif")[0] == 404
        assert not (tmp_path / "out").exists()


def test_web_rechecks_g0a_and_refuses_unauthorized_requests(tmp_path, web_socket):
    with web_process(tmp_path, "findings") as request:
        assert request("/api/start", method="POST", session=None)[0] == 403
        assert request("/api/start", method="POST", origin="http://other.invalid")[0] == 403
        assert request("/api/state", host="other.invalid")[0] == 403
        assert request("/api/download/../engagement.yaml")[0] == 404
        assert json.loads(request("/api/state")[1])["approval"] == "VERIFIED"
        approval = tmp_path / "approval" / "engagement.yaml"
        original = approval.read_bytes()
        approval.write_bytes(b"signatures: []")
        assert request("/api/start", method="POST")[0] == 202
        failure = await_result(request)
        assert failure["status"] == "FAILED" and failure["reason"].startswith("g0a_")
        assert request("/api/download/results.sarif")[0] == 404
        assert not (tmp_path / "out").exists()
        approval.write_bytes(original)
        assert request("/api/recheck", method="POST")[0] == 202
        assert json.loads(request("/api/state")[1])["approval"] == "VERIFIED"
        assert request("/api/start", method="POST")[0] == 202
        assert await_result(request)["status"] == "COMPLETED"


def test_web_reports_a_symlinked_snapshot_as_missing_like_the_scan(tmp_path, web_socket):
    # The scan refuses a snapshot that is not a regular file; the preview must not claim it was provided.
    def link_package_snapshot(command):
        index = command.index("--package-snapshot") + 1
        link = tmp_path / "packages-link.json"
        link.symlink_to(command[index])
        command[index] = str(link)

    with web_process(tmp_path, "findings", edit_command=link_package_snapshot) as request:
        preview = json.loads(request("/api/state")[1])
        assert (preview["package_snapshot"], preview["advisory_snapshot"]) == (False, True)


def test_web_closed_with_ctrl_c_while_idle_exits_cleanly(tmp_path, web_socket):
    # docs/mvp0a-local.md tells operators to close the service with Ctrl-C; that is a normal shutdown, not 14.
    with web_process(tmp_path, "findings") as request:
        assert request("/api/state")[0] == 200
    assert request.process.returncode == 0


_VCHLIB = Path(__file__).resolve().parents[1] / "tools/vchlib"
# Reasons built with f-strings in w1_dependencies, expanded by hand: snapshots come from _read_document, project files
# add "excluded", and the lock gap adds "unsupported".
_READ_PROBLEMS = {"missing", "unreadable", "too_large", "changed", "invalid"}
_DYNAMIC_REASONS = (
    {f"snapshot_{problem}" for problem in _READ_PROBLEMS}
    | {f"manifest_{problem}" for problem in _READ_PROBLEMS | {"excluded"}}
    | {f"lock_{problem}" for problem in _READ_PROBLEMS | {"excluded", "unsupported"}}
)


def test_page_has_a_message_for_every_reason_the_backend_reports():
    sources = "\n".join(path.read_text(encoding="utf-8") for path in sorted(_VCHLIB.glob("*.py")))
    literal = set(re.findall(r'(?:ScanFailure|CheckGap)\([^,()]+, "([a-z0-9_]+)"', sources))
    # A new f-string reason or read problem must be added to _DYNAMIC_REASONS above.
    assert set(re.findall(r'CheckGap\([^,()]+, f"([a-z_]+)\{', sources)) == {"snapshot_", "lock_", "manifest_"}
    dependencies = (_VCHLIB / "w1_dependencies.py").read_text(encoding="utf-8")
    assert set(re.findall(r'return None, "([a-z_]+)"', dependencies)) <= _READ_PROBLEMS | {"excluded"}

    script = (_VCHLIB / "mvp0a_assets/app.js").read_text(encoding="utf-8")
    (table,) = re.findall(r"const reasons = \{(.*?)\n\};", script, re.S)
    shown = set(re.findall(r"^\s*([a-z0-9_]+):", table, re.M))
    assert sorted((literal | _DYNAMIC_REASONS) - shown) == []


# Runs the real app.js in Node with only the browser objects it touches; no npm packages.
_PAGE_HARNESS = r"""
const vm = require('vm');
const fs = require('fs');
const [script, scenario] = process.argv.slice(1);
const elements = new Map();
const element = () => {
  const node = { hidden: false, disabled: false, textContent: '', children: [], handlers: {} };
  node.replaceChildren = () => { node.children = []; };
  node.append = (child) => node.children.push(child);
  Object.defineProperty(node, 'childElementCount', { get: () => node.children.length });
  node.addEventListener = (type, handler) => { node.handlers[type] = handler; };
  return node;
};
const document = {
  getElementById: (id) => { if (!elements.has(id)) elements.set(id, element()); return elements.get(id); },
  createElement: element,
};
const responses = JSON.parse(scenario);
const fetch = async (path, options) => {
  const [code, body] = responses[`${options.method} ${path}`];
  return { ok: code < 400, status: code, json: async () => body };
};
const context = vm.createContext({
  document, fetch, URLSearchParams, setTimeout, clearTimeout, Object, Error, JSON,
  location: { hash: '#session=synthetic-session' },
  sessionStorage: { getItem: () => null, setItem: () => {} },
  history: { replaceState: () => {} },
});
const flush = () => new Promise((resolve) => setTimeout(resolve, 20));
(async () => {
  vm.runInContext(fs.readFileSync(script, 'utf8'), context);
  await flush();
  const start = document.getElementById('start');
  const before = start.disabled;
  start.handlers.click();
  await flush();
  console.log(JSON.stringify({ before, after: start.disabled, status: document.getElementById('status').textContent }));
})();
"""


def test_page_lets_the_operator_retry_after_a_refused_start():
    if shutil.which("node") is None:
        # CI sets VCH_REQUIRE_NODE so a lost PATH entry fails instead of silently skipping the page test.
        if os.environ.get("VCH_REQUIRE_NODE") == "1":
            pytest.fail("VCH_REQUIRE_NODE=1 but node is not on PATH")
        pytest.skip("page behaviour test needs Node.js")
    ready = {"status": "READY", "approval": "VERIFIED", "project": "project", "repo_commit": "0" * 40,
             "package_snapshot": True, "advisory_snapshot": True, "downloads": []}
    scenario = {"GET /api/state": [200, ready], "POST /api/start": [409, {"accepted": False}]}
    process = subprocess.run(
        ["node", "-e", _PAGE_HARNESS, str(_VCHLIB / "mvp0a_assets/app.js"), json.dumps(scenario)],
        capture_output=True, encoding="utf-8", timeout=30, check=True,
    )
    observed = json.loads(process.stdout)
    assert observed == {"before": False, "after": False, "status": "請確認本機工作階段仍開啟"}


def test_web_closed_with_ctrl_c_during_a_scan_stops_it_and_exits_14(tmp_path, web_socket, monkeypatch):
    # The stand-in scan only returns once it is cancelled, so Ctrl-C always arrives while it runs: no timing window.
    import threading

    from vchlib import mvp0a_web
    from vchlib.mvp0a import ScanOutcome, ScanRequest

    if threading.current_thread() is not threading.main_thread():
        # KeyboardInterrupt from SIGINT is raised only in the main thread, where serve() must run.
        pytest.skip("SIGINT reaches only the main thread")
    started = threading.Event()
    observed = {}

    def scan_until_cancelled(request, cancel):
        started.set()
        observed["cancelled"] = cancel.wait(30)
        return ScanOutcome(14, {"status": "ABORTED", "reason": "scan_cancelled", "downloads": []})

    def operator(page):
        # the browser is given a private file that redirects to the session URL (review R13); follow it as it would
        url = re.search(r'href="([^"]+)"', Path(urlsplit(page).path).read_text(encoding="utf-8"))[1]

        def press_ctrl_c_during_the_scan():
            try:
                parts = urlsplit(url)
                token = parse_qs(parts.fragment)["session"][0]
                with contextlib.closing(http.client.HTTPConnection(parts.hostname, parts.port, timeout=10)) as connection:
                    connection.request("POST", "/api/start", headers={
                        "Authorization": "Bearer " + token, "Origin": f"http://{parts.netloc}",
                    })
                    observed["start"] = connection.getresponse().status
                observed["started"] = started.wait(10)
            finally:
                # Always interrupt, so a failed start ends the service instead of hanging the test.
                signal.raise_signal(signal.SIGINT)

        threading.Thread(target=press_ctrl_c_during_the_scan, daemon=True).start()
        return True

    monkeypatch.setattr(mvp0a_web, "scan", scan_until_cancelled)
    monkeypatch.setattr(mvp0a_web.webbrowser, "open", operator)
    code = mvp0a_web.serve(ScanRequest(tmp_path / "approval", tmp_path / "project", "0" * 40, tmp_path / "out"))
    assert (observed, code) == ({"start": 202, "started": True, "cancelled": True}, 14)


# ================================================================ R13: the token is not on the browser's command line
def test_the_browser_is_started_with_a_private_file_not_with_the_token(tmp_path, web_socket, monkeypatch, capsys):
    """webbrowser.open(url) put the session token in the browser's command line, which every user of the machine can
    list, and the token is all it takes to start, stop and download a scan (2026-12-07 review R13)."""
    from vchlib import mvp0a_web
    from vchlib.mvp0a import ScanRequest

    seen = {}

    def browser(target):
        path = Path(urlsplit(target).path)
        seen.update(target=target, scheme=urlsplit(target).scheme, path=path, exists=path.is_file(),
                    mode=stat.S_IMODE(path.stat().st_mode) if path.is_file() else None,
                    text=path.read_text(encoding="utf-8") if path.is_file() else "")
        raise KeyboardInterrupt                 # the operator closes the service; nothing was scanning

    monkeypatch.setattr(mvp0a_web.webbrowser, "open", browser)
    monkeypatch.setattr(mvp0a_web.tempfile, "tempdir", str(tmp_path))
    code = mvp0a_web.serve(ScanRequest(tmp_path / "approval", tmp_path / "project", "0" * 40, tmp_path / "out"))
    url = capsys.readouterr().out.split()[0]
    token = url.partition("#session=")[2]
    assert code == 0 and len(token) >= 32 and url.startswith("http://127.0.0.1:")
    assert seen, "the browser was not started"
    assert token not in seen["target"] and "session" not in seen["target"], seen["target"]
    assert (seen["scheme"], seen["exists"]) == ("file", True)
    if os.name == "posix":
        assert seen["mode"] == 0o600, oct(seen["mode"])
    assert f'content="0;url={url}"' in seen["text"] and f'href="{url}"' in seen["text"]
    assert not seen["path"].exists(), "the file with the token outlived the service"
    assert list(tmp_path.glob("vibecheck-mvp0a-*")) == []


def test_without_a_place_for_the_file_the_browser_is_not_started_with_the_token(tmp_path, web_socket, monkeypatch, capsys):
    from vchlib import mvp0a_web
    from vchlib.mvp0a import ScanRequest

    opened = []

    def no_room(*args, **kwargs):
        raise OSError("no space left on device")

    def stop(self):
        raise KeyboardInterrupt

    monkeypatch.setattr(mvp0a_web.tempfile, "mkstemp", no_room)
    monkeypatch.setattr(mvp0a_web.webbrowser, "open", opened.append)
    monkeypatch.setattr(mvp0a_web.LocalServer, "serve_forever", stop)
    code = mvp0a_web.serve(ScanRequest(tmp_path / "approval", tmp_path / "project", "0" * 40, tmp_path / "out"))
    assert code == 0 and opened == []
    assert "#session=" in capsys.readouterr().out            # the printed URL is the way in


# ================================================================ the limits that make this page an exception to D14
# docs/07 section 8 does not plan a dashboard or a standing web UI (D14) and names this page as an exception, with
# limits: loopback only, only what `scan` does, no gate sign-off. Until these tests the limits were prose.
_WEB_SOURCE = _VCHLIB / "mvp0a_web.py"
API = {"/api/state", "/api/download/", "/api/start", "/api/cancel", "/api/recheck"}
SCAN_INTERFACE = {"ExitCode", "ScanFailure", "ScanOutcome", "ScanRequest", "check_approval", "scan"}


def _string_constants(tree):
    return {node.value for node in ast.walk(tree) if isinstance(node, ast.Constant) and isinstance(node.value, str)}


def test_the_service_listens_on_loopback_only(tmp_path, web_socket):
    """The printed URL says 127.0.0.1 whatever the socket is bound to, so the URL alone proves nothing."""
    from vchlib import mvp0a_web
    from vchlib.mvp0a import ScanRequest

    with mvp0a_web.LocalServer(ScanRequest(tmp_path / "approval", tmp_path / "project", "0" * 40, tmp_path / "out")) as server:
        assert server.server_address[0] == "127.0.0.1", server.server_address
        assert server.socket.getsockname()[0] == "127.0.0.1"
        assert (server.host, server.origin) == (f"127.0.0.1:{server.server_port}", f"http://127.0.0.1:{server.server_port}")


def test_the_service_has_exactly_the_scan_endpoints():
    """Confirm, start, stop, download: what `scan` does. A new endpoint is a decision for docs/07, not a side effect."""
    from vchlib import mvp0a_web

    tree = ast.parse(_WEB_SOURCE.read_text(encoding="utf-8"))
    assert {value for value in _string_constants(tree) if value.startswith("/api")} == API
    assert sorted(name for name in vars(mvp0a_web.Handler) if name.startswith("do_")) == ["do_GET", "do_POST"]
    assert mvp0a_web._CONTENT_TYPES.keys() == {"/", "/app.js", "/style.css"}


def test_the_service_signs_nothing_and_writes_no_gate():
    """Gate sign-off stays out of the browser: the module reaches the scan interface and nothing else of the project."""
    tree = ast.parse(_WEB_SOURCE.read_text(encoding="utf-8"))
    project = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and (node.level or (node.module or "").split(".")[0] in ("vchlib", "vibecheck")):
            project.setdefault(node.module, set()).update(alias.name for alias in node.names)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in ("vchlib", "vibecheck", "cryptography"), alias.name
    assert project == {"mvp0a": SCAN_INTERFACE}, project


def test_the_page_calls_only_the_scan_endpoints():
    script = (_VCHLIB / "mvp0a_assets/app.js").read_text(encoding="utf-8")
    assert set(re.findall(r"""['"`](/api[^'"`]*)['"`]""", script)) == {"/api/state", "/api/", "/api/download/"}
    assert set(re.findall(r"""\baction\(\s*['"]([^'"]+)['"]""", script)) == {"start", "cancel", "recheck"}
    assert len(re.findall(r"\bfetch\(", script)) == 1                       # every call goes through request()


def test_nothing_outside_the_scan_endpoints_is_served(tmp_path, web_socket):
    with web_process(tmp_path, "findings") as request:
        def send(method, path, body=None):
            parts = urlsplit(request.url)
            headers = {"Authorization": "Bearer " + request.token, "Origin": f"http://{parts.netloc}"}
            with contextlib.closing(http.client.HTTPConnection(parts.hostname, parts.port, timeout=10)) as connection:
                connection.request(method, path, body=body, headers=headers)
                return connection.getresponse().status

        assert request("/api/state")[0] == 200
        for path in ("/api", "/api/", "/api/approve", "/api/gate", "/api/sign", "/api/runs", "/api/history",
                     "/api/upload", "/api/state/", "/index.html", "/favicon.ico", "/api/download/"):
            assert request(path)[0] == 404, path
        for path in ("/api/approve", "/api/gate/g1", "/api/sign", "/api/upload", "/api/state", "/api/download/summary.json"):
            assert send("POST", path) == 404, path
        # no upload surface: a request body is refused before the path is looked at
        for path in ("/api/start", "/api/recheck", "/api/upload"):
            assert send("POST", path, body=b'{"approved": true}') == 400, path
        for method in ("PUT", "PATCH", "DELETE"):
            assert send(method, "/api/state") == 501, method
        # none of the refused requests started a scan or produced anything
        assert json.loads(request("/api/state")[1])["status"] == "READY"
        assert not (tmp_path / "out").exists()


def test_a_second_start_does_not_begin_a_second_scan(tmp_path, monkeypatch):
    """One session, one scan at a time: start is refused while a scan runs, and so is recheck."""
    import threading

    from vchlib import mvp0a_web
    from vchlib.mvp0a import ScanOutcome, ScanRequest

    running, calls = threading.Event(), []

    def scan_until_cancelled(request, cancel):
        calls.append(request)
        running.set()
        cancel.wait(30)
        return ScanOutcome(14, {"status": "ABORTED", "reason": "scan_cancelled", "downloads": []})

    monkeypatch.setattr(mvp0a_web, "scan", scan_until_cancelled)
    session = mvp0a_web.Session(ScanRequest(tmp_path / "approval", tmp_path / "project", "0" * 40, tmp_path / "out"))
    try:
        assert session.start() is True and running.wait(10)
        assert (session.start(), session.recheck()) == (False, False)
        assert session.cancel() is True
    finally:
        assert session.close() is True
    assert len(calls) == 1
