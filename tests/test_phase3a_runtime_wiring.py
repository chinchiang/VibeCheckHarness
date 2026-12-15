# SPDX-License-Identifier: Apache-2.0
"""Phase 3A tests: real HttpModelTransport, real ScopeProxyHttpServer, and M2 graph runner wiring."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from vibecheck.errors import ProviderUnavailable
from vibecheck.gateway import (
    BudgetTracker,
    CompletionRequest,
    HttpModelTransport,
    ModelGateway,
    RecordedTransport,
    TransportResponse,
)
from vibecheck.graph import run_m2_graph
from vibecheck.nodes import AgentBinding
from vibecheck.reporter import export_report_for_run, show_report_for_run
from vibecheck.scope_proxy import B1CrawlRule, ScopeProxy, ScopeProxyHttpServer

REDACTION_REF = "sha256:" + "1" * 64
TEMPLATE_REF = "sha256:" + "2" * 64
COMMIT = "0123456789abcdef0123456789abcdef01234567"
EXAMPLES = Path(__file__).resolve().parents[1] / "docs" / "examples"


class _DenyLedger:
    def check(self, *, job_id: str, action: str) -> bool:
        _ = job_id, action
        return False


def test_http_model_transport_real_http_providers_429_retry_and_job_ledger(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-gemini-key")
    monkeypatch.setenv("OPENAI_API_KEY", "test-openai-key")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-anthropic-key")

    calls: list[str] = []
    gemini_attempts = {"n": 0}

    class _MockLlmHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            _ = format, args

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            calls.append(self.path)
            if ":generateContent" in self.path:
                gemini_attempts["n"] += 1
                if gemini_attempts["n"] == 1:
                    self.send_response(429)
                    self.send_header("Retry-After", "0")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = json.dumps({
                    "candidates": [{"content": {"parts": [{"text": "{\"ok\": true}"}]}}],
                    "usageMetadata": {"promptTokenCount": 12, "candidatesTokenCount": 5},
                }).encode("utf-8")
            elif self.path.endswith("/chat/completions"):
                body = json.dumps({
                    "choices": [{"message": {"content": "```json\n{\"ok\": true}\n```"}}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 4},
                }).encode("utf-8")
            elif self.path.endswith("/v1/messages"):
                body = json.dumps({
                    "content": [{"type": "text", "text": "{\"ok\": true}"}],
                    "usage": {"input_tokens": 9, "output_tokens": 3},
                }).encode("utf-8")
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockLlmHandler)
    port = int(srv.server_address[1])
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        transport = HttpModelTransport(timeout_s=5.0)
        gw = ModelGateway(
            engagement={"allowed_models": {"P": ["g_flash", "o_gpt", "a_claude"]}, "providers": []},
            models={
                "g_flash": {"family": "google", "model_id": "gemini-2.5-flash", "api_base": base, "data_classes": ["P"]},
                "o_gpt": {"family": "openai", "model_id": "gpt-4o-mini", "api_base": f"{base}/v1", "data_classes": ["P"]},
                "a_claude": {"family": "anthropic", "model_id": "claude-sonnet", "api_base": base, "data_classes": ["P"]},
            },
            toolkit={"z4_model_hosts": []},
            transport=transport,
            budget=BudgetTracker(max_cost_usd=5.0),
            sleep=lambda _: None,
        )
        schema = {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"], "additionalProperties": False}
        for mk in ("g_flash", "o_gpt", "a_claude"):
            res = gw.complete(CompletionRequest(
                engagement_id="ENG-HTTP",
                run_id="run-http-1",
                node="W2",
                model_key=mk,
                data_class="P",
                redaction_map_ref=REDACTION_REF,
                prompt_template_sha256=TEMPLATE_REF,
                messages=({"role": "user", "content": "ping"},),
                output_schema=schema,
            ))
            assert res.parsed == {"ok": True}
        assert gemini_attempts["n"] == 2  # 429 retried cleanly to 200
        assert len(calls) == 4

        # BL-31: denied job_ledger blocks dispatch fail-closed
        denied_transport = HttpModelTransport(timeout_s=5.0, job_ledger=_DenyLedger(), job_id="job-1")
        with pytest.raises(ProviderUnavailable, match="job ledger denied"):
            denied_transport.send(
                model_spec={"family": "openai", "api_base": f"{base}/v1"},
                messages=[{"role": "user", "content": "ping"}],
                output_schema=schema,
                params={},
                cache_key="k1",
            )
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=5.0)


def test_scope_proxy_http_server_forwards_s0_and_blocks_out_of_scope_and_non_s0():
    upstream_hits: list[str] = []

    class _UpstreamHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            _ = format, args

        def do_GET(self) -> None:
            upstream_hits.append(f"GET {self.path}")
            body = b"hello-from-target"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            upstream_hits.append(f"POST {self.path}")
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _UpstreamHandler)
    up_port = int(upstream.server_address[1])
    up_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    up_thread.start()

    try:
        base_url = f"http://127.0.0.1:{up_port}"
        engine = ScopeProxy(B1CrawlRule(target_id="T-1", base_url=base_url, excluded_paths=("/admin/*",)))
        with ScopeProxyHttpServer(engine) as proxy_srv:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy_srv.proxy_url}))

            # 1. Allowed S0 GET -> forwarded to upstream
            with opener.open(f"{base_url}/hello", timeout=5.0) as resp:
                assert resp.status == 200
                assert resp.read() == b"hello-from-target"

            # 2. Non-S0 POST -> blocked with 403, never hits upstream
            post_req = urllib.request.Request(f"{base_url}/hello", data=b"x=1", method="POST")
            with pytest.raises(urllib.error.HTTPError) as exc_post:
                opener.open(post_req, timeout=5.0)
            assert exc_post.value.code == 403
            assert json.loads(exc_post.value.read().decode("utf-8"))["blocked"] is True

            # 3. Excluded path /admin -> blocked with 403
            with pytest.raises(urllib.error.HTTPError) as exc_admin:
                opener.open(f"{base_url}/admin/users", timeout=5.0)
            assert exc_admin.value.code == 403

            # 4. Cross-origin host -> blocked with 403
            with pytest.raises(urllib.error.HTTPError) as exc_cross:
                opener.open("http://evil.example.invalid/steal", timeout=5.0)
            assert exc_cross.value.code == 403

        assert upstream_hits == ["GET /hello"]
        assert engine.stats.blocked_requests == 3
    finally:
        upstream.shutdown()
        upstream.server_close()
        up_thread.join(timeout=5.0)


def test_m2_graph_persists_report_bundle_and_reaches_confirmed(tmp_path: Path):
    transport = RecordedTransport()
    transport.enqueue(TransportResponse(
        content=json.dumps({"invariants": [{"invariant_id": "INV-1", "title": "Authz", "cwe_bucket": "authz", "description": "Check owner"}]}),
        cost_usd=0.01,
    ))
    transport.enqueue(TransportResponse(
        content=json.dumps({"findings": [{"file": "app/notes.py", "symbol": "get_note", "line_start": 5, "line_end": 8, "cwe_bucket": "authz", "summary": "IDOR"}]}),
        cost_usd=0.01,
    ))
    transport.enqueue(TransportResponse(
        content=json.dumps({"findings": [{"file": "app/notes.py", "symbol": "get_note", "line_start": 5, "line_end": 8, "cwe_bucket": "authz", "summary": "IDOR"}]}),
        cost_usd=0.01,
    ))
    transport.enqueue(TransportResponse(
        content=json.dumps({"stance": "support", "confidence": 0.95, "rationale": "Confirmed missing owner check"}),
        cost_usd=0.01,
    ))

    gw = ModelGateway(
        engagement={"allowed_models": {"P": ["g_flash", "a_claude", "o_codex"]}, "providers": []},
        models={
            "g_flash": {"family": "google", "data_classes": ["P"], "litellm": "gemini/flash"},
            "a_claude": {"family": "anthropic", "data_classes": ["P"], "litellm": "anthropic/claude"},
            "o_codex": {"family": "openai", "data_classes": ["P"], "litellm": "openai/codex"},
        },
        toolkit={"z4_model_hosts": []},
        transport=transport,
        budget=BudgetTracker(max_cost_usd=5.0),
    )

    # The run record is built from a configuration directory (#214): the example one, for the engagement of this run.
    config = tmp_path / "config"
    config.mkdir()
    for source in EXAMPLES.glob("*.yaml"):
        (config / source.name).write_bytes(source.read_bytes())
    engagement = (config / "engagement.yaml").read_text(encoding="utf-8")
    assert engagement.count("engagement_id: eng-acme-invoices-2026q4\n") == 1 and engagement.count("\ndata_class: C\n") == 1
    (config / "engagement.yaml").write_text(
        engagement.replace("engagement_id: eng-acme-invoices-2026q4\n", "engagement_id: eng-m2\n").replace("\ndata_class: C\n", "\ndata_class: P\n"),
        encoding="utf-8")

    state_dir = tmp_path / "state"
    res = run_m2_graph(
        state_dir=state_dir,
        run_id="run-m2-graph-001",
        root=tmp_path,
        config_dir="config",
        engagement_id="eng-m2",
        repo_commit=COMMIT,
        gateway=gw,
        max_cost_usd=5.0,
        data_class="P",
        redaction_map_ref=REDACTION_REF,
        inventory_summary={"files": ["app/notes.py"]},
        slices=[{"slice_id": "SL-1", "entry_points": [], "facets": ["authz"], "files": [{"path": "app/notes.py", "content": "def get_note(i): return db.get(i)"}]}],
        drafter=AgentBinding("w05", "invariants_drafter", "g_flash", "google", "gemini"),
        reviewers=[
            AgentBinding("w2-g", "reviewer", "g_flash", "google", "gemini", weight=0.5),
            AgentBinding("w2-a", "reviewer", "a_claude", "anthropic", "claude", weight=0.5),
        ],
        verifiers=[AgentBinding("w3-o", "verifier", "o_codex", "openai", "gpt", weight=0.8)],
        calibration={"result": {"thresholds": {"theta_confirm": {"value": 0.6}}}},
    )

    assert res.status == "COMPLETED"
    assert (res.run_dir / "run.json").is_file()
    assert (res.run_dir / "clusters.json").is_file()
    assert (res.run_dir / "verdicts.json").is_file()

    show_res = show_report_for_run(state_dir, "run-m2-graph-001")
    assert show_res.ok is True
    assert show_res.summary is not None
    assert show_res.summary["counts"]["CONFIRMED_CORROBORATED"] == 1

    exp_res = export_report_for_run(
        state_dir=state_dir,
        run_id="run-m2-graph-001",
        fmt="html",
        out_dir=tmp_path / "export",
    )
    assert exp_res.ok is True
    assert Path(exp_res.output_path or "").is_file()
