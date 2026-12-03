# SPDX-License-Identifier: Apache-2.0
import contextlib
import http.client
import json
import os
import select
import signal
import socket
import subprocess
import time
from datetime import timedelta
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
def web_process(tmp_path, case_id, **prepare_options):
    command, _, _ = prepare(tmp_path, case_id, **prepare_options)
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
