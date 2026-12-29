# SPDX-License-Identifier: Apache-2.0
"""Phase 3B tests: GitHub Issues REST publisher, bounded SandboxRunner streaming, and G2-G5 CLI gate approve."""

from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from s2chain import TESTCASE, items_of, place, plan
from test_audit_log import z3
from test_g0b_gate_writer import RUN_ID, key, new_bundle
from test_g0b_gate_writer import Run as G0bRun
from test_mvp0a_toolresults import FIXTURES

from vibecheck import __main__ as cli
from vibecheck.gates import Approver, decide_gate, verify_g5_gate_record
from vibecheck.keys import yamlstrict
from vibecheck.reporter import (
    GitHubIssueClient,
    GitHubPublishError,
    execute_publish_actions,
    publish_report,
)
from vibecheck.runs.claim import claim_run
from vibecheck.runs.manifest import write_run
from vibecheck.sandbox import SubprocessContainerBackend

KEYS_DIR = FIXTURES.parent / "TEST_ONLY_private_keys"
AT = "2026-10-21T21:00:00+08:00"   # a Wednesday evening: inside the ROE time window G5 is decided in (E-G5-WINDOW)
G3_AT = "2026-10-21T20:50:00+08:00"   # the G3 that accepts the threat of the testcase G4 approves, before it


def test_github_publisher_executes_create_comment_and_respects_dry_run():
    received: list[tuple[str, str, dict[str, Any]]] = []

    class _MockGitHub(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            _ = format, args

        def do_POST(self) -> None:
            auth = self.headers.get("Authorization", "")
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            received.append((self.path, auth, payload))
            if self.path.endswith("/issues"):
                resp = {"number": 101, "html_url": "https://github.com/org/app/issues/101"}
            else:
                resp = {"id": 9001}
            body = json.dumps(resp).encode("utf-8")
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockGitHub)
    port = int(srv.server_address[1])
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        clusters = [
            {"cluster_id": "K-001", "fingerprint": "sha256:" + "a" * 64, "cwe_bucket": "authz", "severity": "high"},
            {"cluster_id": "K-002", "fingerprint": "sha256:" + "b" * 64, "cwe_bucket": "injection", "severity": "high"},
        ]
        verdicts = [
            {"cluster_id": "K-001", "status": "CONFIRMED_CORROBORATED", "severity": "high"},
            {"cluster_id": "K-002", "status": "LIKELY", "severity": "high"},
        ]
        engagement = {"publishing": {"enabled": True}}
        run_rec = {"run_id": RUN_ID}

        # 1. dry_run=True -> zero HTTP calls
        dry_res = publish_report(
            run_record=run_rec,
            engagement=engagement,
            clusters=clusters,
            verdicts=verdicts,
            dry_run=True,
        )
        client = GitHubIssueClient(token="ghp_testtoken123", api_base=f"http://127.0.0.1:{port}")
        dry_exec = execute_publish_actions(dry_res, repo="org/app", client=client)
        assert dry_exec.executed is False
        assert dry_exec.skipped_dry_run is True
        assert received == []

        # 2. dry_run=False -> real POST create + comment update + comment_absent
        live_res = publish_report(
            run_record=run_rec,
            engagement=engagement,
            clusters=clusters,
            verdicts=verdicts,
            existing_issues_by_fingerprint={"sha256:" + "b" * 64: 42, "sha256:" + "c" * 64: 77},
            absent_fingerprints=["sha256:" + "c" * 64],
            dry_run=False,
        )
        live_exec = execute_publish_actions(live_res, repo="org/app", client=client)
        assert live_exec.executed is True
        assert live_exec.skipped_dry_run is False
        assert len(live_exec.created_issues) == 1
        assert live_exec.created_issues[0]["issue_number"] == 101
        assert len(live_exec.commented_issues) == 2
        paths = [p for p, _, _ in received]
        assert paths == ["/repos/org/app/issues", "/repos/org/app/issues/42/comments", "/repos/org/app/issues/77/comments"]
        assert all(auth == "Bearer ghp_testtoken123" for _, auth, _ in received)

        # 3. Failed publish_result -> fail-closed GitHubPublishError
        disabled = publish_report(run_record=run_rec, engagement={"publishing": {"enabled": False}}, clusters=clusters, verdicts=verdicts)
        with pytest.raises(GitHubPublishError, match="failed publish_result"):
            execute_publish_actions(disabled, repo="org/app", client=client)
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=5.0)


def test_subprocess_container_backend_bounded_streaming_prevents_oom():
    backend = SubprocessContainerBackend()
    code, stdout, stderr, timed_out = backend.execute(
        [sys.executable, "-c", "import sys; sys.stdout.write('A' * 500000); sys.stdout.flush()"],
        timeout_s=5.0,
        max_output_bytes=1024,
    )
    assert timed_out is False
    assert len(stdout) <= 1025
    assert len(stdout) > 0
    assert stderr == b""
    assert isinstance(code, int)


def test_gate_approve_cli_supports_g5_dual_approval_and_rejects_single_approver(tmp_path: Path, capsys):
    # G5 is the ROE's gate: it is decided on a black-box run whose G0b verified the ROE, by security reviewers the ROE
    # names who did not start the run (E-GATE-ROE-APPROVER, E-GATE-ROLES, E-G5-INITIATOR; tests/test_roe_gate_approver_check.py)
    run = G0bRun(new_bundle(tmp_path))
    run.g0b()
    root, audit_path = run.root, run.log
    # the G4 the G5 names (E-G5-G4, #250): erin, who claims the run so that she may approve its G4 (E-G4-INITIATOR);
    # the G5 is then approved by people who did not approve that G4: heidi and frank
    claim_run(run.writer, run.record, person_id="erin", role="security_reviewer", key=key("erin"), at=G3_AT,
              countersigner=z3(root), allow_test_keys=True)             # before the G3: the claim is written (#357)
    place(root)                         # the testcase G4 approves and the S2 job planned on it, which the G5 decides (#295)
    decide_gate(root, run.writer, run.record, gate="G3", items=items_of("G3"),      # its threat, accepted (E-RUN-G3)
                approvers=[Approver("erin", "security_reviewer", key("erin")), Approver("frank", "app_owner", key("frank"))],
                gate_record_id="GR-G3-001", opened_at=G3_AT, at=G3_AT, countersigner=z3(root), allow_test_keys=True)
    decide_gate(root, run.writer, run.record, gate="G4", items=[TESTCASE],
                approvers=[Approver("erin", "security_reviewer", key("erin"))], gate_record_id="GR-G4-001",
                opened_at=AT, at=AT, countersigner=z3(root), allow_test_keys=True)
    plan(run, "job-s2-001")
    run_path = tmp_path / "run.json"
    anchor_state = root.with_name(root.name + ".z3-state.json")
    write_run(run_path, run.record)

    # 1. Single approver on G5 -> rejected (exit 3); heidi alone may approve it in every other respect, so the refusal is
    #    the two-person rule's
    out_single = tmp_path / "g5-single.json"
    rc_single = cli.main([
        "gate", "approve",
        "--gate", "G5",
        "--root", str(root),
        "--run", str(run_path),
        "--audit-log", str(audit_path),
        "--z3-key", str(KEYS_DIR / "z3_executor.TEST_ONLY.pem"),
        "--anchor-state", str(anchor_state),
        "--job-id", "job-s2-001",
        "--g4-gate-record-id", "GR-G4-001",
        "--gate-record-id", "GR-G5-SINGLE",
        "--approver", f"heidi:security_reviewer:{KEYS_DIR / 'heidi.TEST_ONLY.pem'}",
        "--out", str(out_single),
        "--at", AT,
        "--allow-test-keys",
    ])
    assert rc_single == 3
    assert "G5 requires at least 2 distinct approvers" in capsys.readouterr().err

    # 2. Dual distinct approvers (heidi + frank) on G5 -> succeeds and passes cryptographic verify_g5_gate_record!
    out_g5 = tmp_path / "g5-approved.json"
    rc_dual = cli.main([
        "gate", "approve",
        "--gate", "G5",
        "--root", str(root),
        "--run", str(run_path),
        "--audit-log", str(audit_path),
        "--z3-key", str(KEYS_DIR / "z3_executor.TEST_ONLY.pem"),
        "--anchor-state", str(anchor_state),
        "--job-id", "job-s2-001",
        "--g4-gate-record-id", "GR-G4-001",
        "--gate-record-id", "GR-G5-001",
        "--approver", f"heidi:security_reviewer:{KEYS_DIR / 'heidi.TEST_ONLY.pem'}",
        "--approver", f"frank:app_owner:{KEYS_DIR / 'frank.TEST_ONLY.pem'}",
        "--out", str(out_g5),
        "--at", AT,
        "--allow-test-keys",
    ])
    assert rc_dual == 0
    g5_rec = json.loads(out_g5.read_text(encoding="utf-8"))
    assert g5_rec["gate"] == "G5"
    assert g5_rec["outcome"] == "APPROVED"
    assert len(g5_rec["signatures"]) == 2

    reg = yamlstrict.load((root / "docs/examples/key-registry.yaml").read_text(encoding="utf-8"))
    verified_signers = verify_g5_gate_record(
        g5_rec, registry=reg, expected_gate_record_id="GR-G5-001", expected_run_id=RUN_ID, at=AT
    )
    assert set(verified_signers) == {"heidi", "frank"}
