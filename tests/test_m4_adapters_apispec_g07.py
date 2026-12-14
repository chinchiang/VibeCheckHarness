# SPDX-License-Identifier: Apache-2.0
"""M4 L2 black-box adapters, k6 legal gate, L4 apispec OpenAPI drafter, and G-07 pilot report tests (M4-X6/X9; #175)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from vibecheck.adapters import (
    NucleiSignedAdapter,
    PlaywrightApiAdapter,
    RenderedJob,
    SchemathesisAdapter,
    ZapAfAdapter,
    default_b4_registry,
)
from vibecheck.apispec import draft_openapi_from_inventory
from vibecheck.errors import PolicyDenied
from vibecheck.reporter import G07_REQUIRED_APPS, G07_REQUIRED_TOOLS, build_g07_pilot_report


class _DummyK6Adapter:
    adapter_id = "k6:threshold"

    def render(self, testcase: dict[str, Any], *, base_url: str, proxy_url: str | None = None) -> RenderedJob:
        raise NotImplementedError

    def parse(self, raw_output: str) -> list[Any]:
        return []


def test_default_b4_registry_and_k6_legal_gate_exclusion() -> None:
    reg = default_b4_registry()
    assert reg.registered_ids() == (
        "nuclei:signed_templates",
        "playwright:api",
        "schemathesis:openapi",
        "zap:automation",
    )
    assert reg.get("k6:threshold") is None
    with pytest.raises(PolicyDenied, match="legal gate"):
        reg.register(_DummyK6Adapter())


def test_all_four_blackbox_adapters_render_and_parse() -> None:
    tc = {
        "testcase_id": "TC-012-01",
        "request_allowlist": [{"target_id": "tgt-app", "method": "GET", "path": "/api/invoices/1"}],
        "rate_limit": {"requests_per_second": 2, "max_requests": 50},
        "tool_binding": {
            "kind": "AUTOMATED",
            "adapter": "nuclei:signed_templates",
            "config": {
                "template_path": "templates/idor.yaml",
                "template_sha256": "sha256:" + "a" * 64,
            },
        },
    }
    proxy = "http://127.0.0.1:8888"

    # 1. Schemathesis
    sc = SchemathesisAdapter()
    sc_job = sc.render(tc, base_url="http://localhost:8080", proxy_url=proxy)
    assert sc_job.env["HTTPS_PROXY"] == proxy and "--insecure" not in sc_job.command
    sc_findings = sc.parse(json.dumps({"results": [{"check": "not_a_server_error", "method": "GET", "path": "/api/invoices/1", "failed": True, "cwe_ids": ["CWE-639"], "message": "500"}]}))
    assert len(sc_findings) == 1 and sc_findings[0].status == "FAIL" and sc_findings[0].cwe_ids == ("CWE-639",)

    # 2. ZAP AF
    zap = ZapAfAdapter()
    zap_job = zap.render(tc, base_url="http://localhost:8080", proxy_url=proxy)
    assert zap_job.config_sha256.startswith("sha256:")
    zap_findings = zap.parse(json.dumps({"alerts": [{"pluginid": "10038", "method": "GET", "path": "/api/invoices/1", "cweid": "639", "name": "IDOR"}]}))
    assert len(zap_findings) == 1 and zap_findings[0].cwe_ids == ("CWE-639",)

    # 3. Playwright API
    pw = PlaywrightApiAdapter()
    pw_job = pw.render(tc, base_url="http://localhost:8080", proxy_url=proxy)
    assert pw_job.env["HTTP_PROXY"] == proxy
    pw_findings = pw.parse(json.dumps({"assertions": [{"oracle_id": "O-1", "method": "GET", "path": "/api/invoices/1", "outcome": "FAIL", "cwe_ids": ["CWE-639"], "detail": "cross-tenant leak"}]}))
    assert len(pw_findings) == 1 and pw_findings[0].status == "FAIL"

    # 4. Nuclei signed templates
    nuc = NucleiSignedAdapter()
    nuc_job = nuc.render(tc, base_url="http://localhost:8080", proxy_url=proxy)
    assert "-code" not in nuc_job.command and "-no-interactsh" in nuc_job.command
    nuc_findings = nuc.parse(json.dumps({"template-id": "vch-idor", "method": "GET", "matched-at": "/api/invoices/1", "info": {"name": "IDOR", "classification": {"cwe-id": ["CWE-639"]}}}) + "\n")
    assert len(nuc_findings) == 1 and nuc_findings[0].cwe_ids == ("CWE-639",)

    # Nuclei without signed sha256 -> PolicyDenied
    bad_tc = dict(tc, tool_binding={"kind": "AUTOMATED", "adapter": "nuclei:signed_templates", "config": {"template_path": "t.yaml", "template_sha256": "invalid"}})
    with pytest.raises(PolicyDenied, match="template_sha256"):
        nuc.render(bad_tc, base_url="http://localhost:8080")


def test_apispec_draft_openapi_includes_security_definitions() -> None:
    inv = {
        "endpoints": [
            {"method": "GET", "path": "/api/invoices/{id}", "auth_required": True},
            {"method": "GET", "path": "/health", "auth_required": False},
        ]
    }
    spec = draft_openapi_from_inventory(inv, g1_declarations={"auth_scheme": "bearerAuth"}, title="Invoices")
    assert spec["openapi"] == "3.1.0"
    assert "bearerAuth" in spec["components"]["securitySchemes"]
    assert spec["paths"]["/api/invoices/{id}"]["get"]["security"] == [{"bearerAuth": []}]
    # #213: no endpoint can be matched to the access matrix, so none is drafted as anonymous (08 section 11.10 rule 5)
    assert spec["paths"]["/health"]["get"]["security"] == [{"bearerAuth": []}]
    assert spec["paths"]["/health"]["get"]["x-vibecheck-inventory-auth-required"] is False


def test_g07_pilot_report_requires_all_3_apps_and_3_tools() -> None:
    runs: list[dict[str, Any]] = []
    for app in G07_REQUIRED_APPS:
        for tool in G07_REQUIRED_TOOLS:
            runs.append({
                "app_id": app,
                "tool": tool,
                "seeded_vulns": 10,
                "detected_vulns": 7 if tool == "zap" else 6,
                "false_positives": 2,
            })
    rep = build_g07_pilot_report(runs)
    assert len(rep.cells) == 9
    assert rep.per_tool_detection_rate["zap"] == 0.7
    assert rep.per_tool_false_positives["nuclei"] == 6
    assert len(rep.raw_data) == 9
    md = rep.to_markdown()
    assert "invoices-app" in md and "support-agent-app" in md and "notes-rls-app" in md

    # Missing one required app:tool pair -> ValueError (M4-X6)
    with pytest.raises(ValueError, match="missing required app:tool coverage"):
        build_g07_pilot_report(runs[:-1])
