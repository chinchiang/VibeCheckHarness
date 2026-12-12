# SPDX-License-Identifier: Apache-2.0
"""M3 B1 crawl, ScopeProxy S0 rules, DFD provenance, and deterministic b1_diff tests (M3-X1/M3-X5, §11.5, §11.7; #166)."""

from __future__ import annotations

import pytest

from vibecheck.errors import ScopeViolation
from vibecheck.models import validate_record
from vibecheck.nodes import (
    build_dfd_models,
    high_risk_boundary_crossings,
    run_b1_crawl,
)
from vibecheck.scope_proxy import B1CrawlRule, ScopeProxy


def test_scope_proxy_b1_s0_methods_and_form_blocking() -> None:
    proxy = ScopeProxy(B1CrawlRule(target_id="tgt-app", base_url="http://localhost:8080"))
    for meth in ("GET", "HEAD", "OPTIONS"):
        dec = proxy.check_b1_request(meth, "http://localhost:8080/api/invoices")
        assert dec.allowed is True
        assert dec.safety_class == "S0"

    for bad_meth in ("POST", "PUT", "DELETE", "PATCH"):
        dec = proxy.check_b1_request(bad_meth, "http://localhost:8080/api/invoices")
        assert dec.allowed is False
        assert dec.safety_class == "S3"

    with pytest.raises(ScopeViolation):
        proxy.enforce_b1_request("POST", "http://localhost:8080/api/invoices")

    form_dec = proxy.check_b1_request("GET", "http://localhost:8080/search", is_form_submission=True)
    assert form_dec.allowed is False
    assert proxy.stats.non_s0_blocked == 6


def test_scope_proxy_b1_skip_keywords_and_state_changing_reads() -> None:
    # Even if caller passes empty skip_keywords, mandatory defaults still apply (§11.7).
    proxy = ScopeProxy(
        B1CrawlRule(
            target_id="tgt-app",
            base_url="http://localhost:8080",
            skip_keywords=(),
            state_changing_reads=("/api/trigger-sync",),
        )
    )
    blocked_cases = [
        ("http://localhost:8080/logout", ""),
        ("http://localhost:8080/api/users/delete?id=42", ""),
        ("http://localhost:8080/workflow?action=approve", ""),
        ("http://localhost:8080/account", "登出系統"),
        ("http://localhost:8080/api/trigger-sync", ""),
    ]
    for url, text in blocked_cases:
        dec = proxy.check_b1_request("GET", url, link_text=text)
        assert dec.allowed is False
    assert proxy.stats.skip_keyword_blocked == len(blocked_cases)
    assert proxy.stats.allowed_requests == 0


def test_scope_proxy_b1_origin_exclusions_double_encoding_and_caps() -> None:
    proxy = ScopeProxy(
        B1CrawlRule(
            target_id="tgt-app",
            base_url="http://localhost:8080",
            excluded_paths=("/admin/billing/*",),
            excluded_hosts=("*.forbidden.example",),
            max_requests=2,
            max_depth=2,
        )
    )
    # Cross-origin blocked
    assert proxy.check_b1_request("GET", "https://attacker.example/api").allowed is False
    # Excluded path variants + double-encoding (N-32) blocked
    assert proxy.check_b1_request("GET", "http://localhost:8080/Admin/billing/x").allowed is False
    assert proxy.check_b1_request("GET", "http://localhost:8080/admin;jsessionid=1/billing/x").allowed is False
    assert proxy.check_b1_request("GET", "http://localhost:8080/admin/%2562illing/x").allowed is False
    assert proxy.stats.out_of_scope_blocked == 4

    # Depth cap
    assert proxy.check_b1_request("GET", "http://localhost:8080/deep", depth=3).allowed is False
    # Request cap (2 allowed, 3rd blocked)
    assert proxy.check_b1_request("GET", "http://localhost:8080/p1", depth=1).allowed is True
    assert proxy.check_b1_request("GET", "http://localhost:8080/p2", depth=1).allowed is True
    assert proxy.check_b1_request("GET", "http://localhost:8080/p3", depth=1).allowed is False
    assert proxy.stats.budget_blocked == 2


def test_b1_crawl_never_invokes_fetcher_for_blocked_requests() -> None:
    proxy = ScopeProxy(B1CrawlRule(target_id="tgt-app", base_url="http://localhost:8080"))
    fetched: list[tuple[str, str]] = []

    def _fetcher(method: str, url: str) -> dict[str, object]:
        fetched.append((method, url))
        return {"status_code": 401 if "/private" in url else 200}

    candidates = [
        {"method": "GET", "url": "http://localhost:8080/health", "depth": 0},
        {"method": "GET", "url": "http://localhost:8080/api/private", "depth": 1},
        {"method": "POST", "url": "http://localhost:8080/api/invoices", "depth": 1},
        {"method": "GET", "url": "http://localhost:8080/logout", "depth": 1, "link_text": "Sign Out"},
        {"method": "GET", "url": "https://other-host.example/leak", "depth": 1},
    ]
    res = run_b1_crawl(proxy, candidates, fetcher=_fetcher)
    assert res.allowlist_sha256.startswith("sha256:")
    assert fetched == [
        ("GET", "http://localhost:8080/health"),
        ("GET", "http://localhost:8080/api/private"),
    ]
    assert len(res.observed_endpoints) == 2
    assert len(res.blocked_decisions) == 3
    assert res.stats.non_s0_blocked == 1
    assert res.stats.skip_keyword_blocked == 1
    assert res.stats.out_of_scope_blocked == 1


def test_b1_model_builds_schema_valid_dfds_and_deterministic_b1_diff() -> None:
    proxy = ScopeProxy(B1CrawlRule(target_id="tgt-invoices", base_url="http://localhost:8080"))
    crawl = run_b1_crawl(
        proxy,
        [
            {"method": "GET", "url": "http://localhost:8080/api/invoices", "status_code": 200},  # auth mismatch vs W0
            {"method": "GET", "url": "http://localhost:8080/legacy-debug", "status_code": 200},  # only_external
        ],
    )
    w0_inventory = {
        "endpoints": [
            {"method": "GET", "path": "/api/invoices", "auth_required": True, "tenant_scoped": True},
            {"method": "GET", "path": "/api/internal-metrics", "auth_required": True},  # only_merged
            {"method": "GET", "path": "/storage/uploads", "baas_direct": True, "table": "support_uploads"},
        ],
        "db": {"tables": [{"name": "invoices"}, {"name": "support_uploads"}]},
        "external_calls": [{"name": "stripe-api"}],
    }
    model = build_dfd_models(
        run_id="run-20261212-001",
        dfd_id_prefix="invoices",
        w0_inventory=w0_inventory,
        crawl_result=crawl,
        g1_declarations={"ownership": "tenant_field"},
    )
    validate_record("dfd", model.external_dfd)
    validate_record("dfd", model.merged_dfd)

    assert model.external_dfd["viewpoint"] == "external"
    assert model.external_dfd["b1_diff"] is None
    assert model.merged_dfd["viewpoint"] == "merged"

    diffs = model.merged_dfd["b1_diff"]
    kinds = {d["kind"] for d in diffs}
    assert {"only_external", "only_merged", "attribute_mismatch"} <= kinds
    assert all(d["disposition"] == "pending" for d in diffs)
    assert len(model.pending_diffs()) == len(diffs)

    # browser -> BaaS direct flow crosses third_party boundary (§11.5)
    baas_flows = [e for e in model.merged_dfd["elements"] if e["element_id"].startswith("flow-baas-")]
    assert len(baas_flows) == 1
    assert baas_flows[0]["from"] == "ee-browser"
    assert baas_flows[0]["to"] == "ds-support-uploads"
    assert "tb-third-party" in baas_flows[0]["crosses"]


def test_llm_proposed_dfd_elements_excluded_from_high_risk_before_g3() -> None:
    proxy = ScopeProxy(B1CrawlRule(target_id="tgt-invoices", base_url="http://localhost:8080"))
    crawl = run_b1_crawl(
        proxy,
        [{"method": "GET", "url": "http://localhost:8080/api/invoices", "status_code": 401}],
    )
    w0_inventory = {
        "endpoints": [
            {"method": "GET", "path": "/api/invoices", "auth_required": True, "tenant_scoped": True},
        ],
        "db": {"tables": [{"name": "invoices"}]},
    }
    llm_proposals = [
        {
            "element_id": "tb-llm-shadow-tenant",
            "type": "trust_boundary",
            "kind": "tenant",
            "name": "LLM Proposed Shadow Tenant",
            "from": None,
            "to": None,
            "crosses": [],
            "provenance": "llm_proposed",
            "evidence_refs": ["endpoint:GET /api/invoices"],
        },
        {
            "element_id": "flow-llm-extra",
            "type": "data_flow",
            "kind": None,
            "name": "LLM Proposed Auth Flow",
            "from": "ee-browser",
            "to": "proc-w0-get-api-invoices",
            "crosses": ["tb-auth"],
            "provenance": "llm_proposed",
            "evidence_refs": ["endpoint:GET /api/invoices"],
        },
    ]
    model = build_dfd_models(
        run_id="run-20261212-001",
        dfd_id_prefix="invoices-llm",
        w0_inventory=w0_inventory,
        crawl_result=crawl,
        g1_declarations={"ownership": "tenant_field"},
        llm_proposals=llm_proposals,
    )
    before_g3 = high_risk_boundary_crossings(model.merged_dfd)
    before_ids = {f["element_id"] for f in before_g3}
    assert "flow-w0-get-api-invoices" in before_ids
    assert "flow-llm-extra" not in before_ids

    after_g3 = high_risk_boundary_crossings(model.merged_dfd, g3_accepted_element_ids={"flow-llm-extra"})
    after_ids = {f["element_id"] for f in after_g3}
    assert "flow-llm-extra" in after_ids
    # Provenance remains "llm_proposed" even after G3 acceptance (§11.5)
    accepted_flow = next(f for f in after_g3 if f["element_id"] == "flow-llm-extra")
    assert accepted_flow["provenance"] == "llm_proposed"
