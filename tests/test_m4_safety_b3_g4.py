# SPDX-License-Identifier: Apache-2.0
"""M4 SafetyClassifier (04 §5 all branches), B3_derive, B3_validate_artifacts, and G4_gate tests (M4-X5/M4-X8; #174)."""

from __future__ import annotations

from typing import Any

import pytest

from vibecheck.errors import PolicyDenied
from vibecheck.gates import assert_g4_can_open, select_g3_g4_spot_checks
from vibecheck.nodes import derive_b3_testcase, validate_b3_artifact
from vibecheck.policy import SafetyClassifier
from vibecheck.runs.artifacts import PinnedSeedManifest


def _base_roe() -> dict[str, Any]:
    return {
        "activities": {
            "allowed_tools": ["playwright", "nuclei"],
            "denied_modes": ["nuclei:dos"],
            "allowed_safety_classes": ["S0", "S1"],
        },
        "targets": [
            {
                "id": "tgt-app",
                "kind": "http",
                "base_url": "http://localhost:8080",
                "graphql_paths": ["/graphql"],
            },
            {
                "id": "tgt-excl",
                "kind": "http",
                "base_url": "https://billing.excluded.example",
            },
        ],
        "exclusions": {
            "hosts": ["*.excluded.example"],
            "paths": ["/admin/billing/*"],
        },
        "rate_limits": {
            "per_host_rps": 5.0,
            "s1_request_cap": 100,
        },
    }


def _base_tools() -> dict[str, Any]:
    """The tool registry in the shape tools.yaml has (tool-registry.schema.json): tools and modes are mappings."""
    return {
        "tools": {
            "playwright": {"modes": {"api": {"b4_executable": True, "base_class": "S0"}}},
            "nuclei": {
                "modes": {
                    "signed_templates": {"b4_executable": True, "base_class": "S0"},
                    "code_protocol": {"b4_executable": True, "base_class": "S2"},
                    "dos": {"b4_executable": True, "base_class": "S2"},
                },
            },
            "opengrep": {"modes": {"scan": {"b4_executable": False, "base_class": "S0"}}},
        }
    }


def _base_manifest() -> dict[str, Any]:
    return {
        "seeds": {
            "tenant_a_invoice": {"path_templates": ["/api/invoices/{id}"]},
        },
        "create_only_endpoints": [
            {
                "target_id": "tgt-app",
                "method": "POST",
                "path_template": "/api/invoices",
                "side_effects": "none",
                "contained": True,
                "created_resource": {"type": "invoice", "id_pointer": "/id", "path_templates": ["/api/invoices/{created_id}"]},
            },
            {
                "target_id": "tgt-app",
                "method": "POST",
                "path_template": "/api/notify",
                "side_effects": "external",
                "contained": False,
                "created_resource": {"type": "notification", "id_pointer": "/id", "path_templates": ["/api/notify/{created_id}"]},
            },
        ],
        "read_only_endpoints": [
            {"target_id": "tgt-app", "method": "GET", "path_template": "/api/invoices/{id}"},
        ],
        "state_changing_reads": [
            {"target_id": "tgt-app", "method": "GET", "path_template": "/api/trigger"},
        ],
    }


def _mk_tc(
    *,
    kind: str = "AUTOMATED",
    adapter: str = "playwright:api",
    target_ids: list[str] | None = None,
    reqs: list[dict[str, Any]] | None = None,
    rps: float = 2.0,
    max_requests: int = 10,
    replay_n: int = 0,
    proposed: str = "S0",
) -> dict[str, Any]:
    return {
        "testcase_id": "TC-012-01",
        "target_ids": ["tgt-app"] if target_ids is None else target_ids,
        "tool_binding": {"kind": kind, "adapter": adapter},
        "request_allowlist": (
            [{"target_id": "tgt-app", "method": "GET", "path": "/api/invoices/{seed:tenant_a_invoice}"}]
            if reqs is None
            else reqs
        ),
        "rate_limit": {"requests_per_second": rps, "max_requests": max_requests},
        "trials": {"replay_n": replay_n},
        "safety_class_proposed": proposed,
    }


def test_safety_classifier_all_04_section_5_branches() -> None:
    clf = SafetyClassifier()
    roe, tools, manifest = _base_roe(), _base_tools(), _base_manifest()

    # 1. MANUAL ok vs mismatch
    assert clf.classify(_mk_tc(kind="MANUAL", adapter="manual"), roe, tools).level == "S0"
    assert clf.classify(_mk_tc(kind="MANUAL", adapter="playwright:api"), roe, tools).level == "S3"

    # 2. Malformed / unregistered / white-box-only adapter -> S3
    assert clf.classify(_mk_tc(adapter="bad_adapter"), roe, tools).level == "S3"
    assert clf.classify(_mk_tc(adapter="unknown:mode"), roe, tools).level == "S3"
    assert clf.classify(_mk_tc(adapter="opengrep:scan"), roe, tools).level == "S3"

    # 3. Toolkit denylist / ROE denied_modes / not in allowed_tools -> S3
    assert clf.classify(_mk_tc(adapter="nuclei:code_protocol"), roe, tools, manifest=manifest).level == "S3"
    assert clf.classify(_mk_tc(adapter="nuclei:dos"), roe, tools, manifest=manifest).level == "S3"
    roe_no_nuclei = dict(roe, activities=dict(roe["activities"], allowed_tools=["playwright"]))
    assert clf.classify(_mk_tc(adapter="nuclei:signed_templates"), roe_no_nuclei, tools, manifest=manifest).level == "S3"
    # Even if a malformed ROE lists S3 in allowed_safety_classes, S3 is NEVER admissible (M4-X5)
    assert SafetyClassifier.is_admissible("S3", {"activities": {"allowed_safety_classes": ["S0", "S1", "S2", "S3"]}}) is False

    # 4. Target not in ROE / excluded host -> S3
    assert clf.classify(_mk_tc(target_ids=["tgt-missing"]), roe, tools).level == "S3"
    assert clf.classify(_mk_tc(target_ids=["tgt-excl"]), roe, tools).level == "S3"

    # 5. Empty allowlist / unnormalized path / excluded path / GraphQL / mutation scope -> S3
    assert clf.classify(_mk_tc(reqs=[]), roe, tools).level == "S3"
    assert clf.classify(_mk_tc(reqs=[{"target_id": "tgt-app", "method": "GET", "path": "/api/../secret"}]), roe, tools).level == "S3"
    assert clf.classify(_mk_tc(reqs=[{"target_id": "tgt-app", "method": "GET", "path": "/admin/billing/x"}]), roe, tools).level == "S3"
    assert clf.classify(
        _mk_tc(reqs=[{"target_id": "tgt-app", "method": "GET", "path": "/graphql", "graphql_operation": "query"}]),
        roe,
        tools,
    ).level == "S3"
    # Mutation without seed or created binding -> S3
    assert clf.classify(
        _mk_tc(reqs=[{"target_id": "tgt-app", "method": "DELETE", "path": "/api/invoices/123"}]),
        roe,
        tools,
        manifest=manifest,
    ).level == "S3"
    # Seed used on wrong resource path -> S3
    assert clf.classify(
        _mk_tc(reqs=[{"target_id": "tgt-app", "method": "DELETE", "path": "/api/users/{seed:tenant_a_invoice}"}]),
        roe,
        tools,
        manifest=manifest,
    ).level == "S3"

    # 6. Rate above ROE per_host_rps -> S3
    assert clf.classify(_mk_tc(rps=10.0), roe, tools, manifest=manifest).level == "S3"

    # 7. Valid S0 (proven read-only GET), S1 (seed-bound DELETE), S2 (uncontained create / over s1_request_cap)
    s0_res = clf.classify(_mk_tc(), roe, tools, manifest=manifest)
    assert s0_res.level == "S0" and s0_res.admissible is True

    s1_res = clf.classify(
        _mk_tc(reqs=[{"target_id": "tgt-app", "method": "DELETE", "path": "/api/invoices/{seed:tenant_a_invoice}"}]),
        roe,
        tools,
        manifest=manifest,
    )
    assert s1_res.level == "S1" and s1_res.admissible is True

    # Create step + {created:step1} -> S1
    s1_created = clf.classify(
        _mk_tc(
            reqs=[
                {"target_id": "tgt-app", "method": "POST", "path": "/api/invoices", "step_id": "s1"},
                {"target_id": "tgt-app", "method": "DELETE", "path": "/api/invoices/{created:s1}"},
            ]
        ),
        roe,
        tools,
        manifest=manifest,
    )
    assert s1_created.level == "S1" and s1_created.admissible is True

    # Uncontained create side effects -> S2 (not admissible because ROE allows only S0/S1)
    s2_side = clf.classify(
        _mk_tc(reqs=[{"target_id": "tgt-app", "method": "POST", "path": "/api/notify", "step_id": "n1"}]),
        roe,
        tools,
        manifest=manifest,
    )
    assert s2_side.level == "S2" and s2_side.admissible is False

    # Budget > s1_request_cap -> S2
    s2_cap = clf.classify(_mk_tc(max_requests=60, replay_n=1), roe, tools, manifest=manifest)
    assert s2_cap.level == "S2"

    # 8. LLM proposal is floor only (raises S0 -> S1, cannot lower S1 -> S0)
    floor_up = clf.classify(_mk_tc(proposed="S1"), roe, tools, manifest=manifest)
    assert floor_up.level == "S1"


def test_b3_derive_validate_artifacts_and_g4_gate_blocks_s3() -> None:
    roe, tools, manifest = _base_roe(), _base_tools(), _base_manifest()

    # Unaccepted threat cannot enter B3_derive
    with pytest.raises(PolicyDenied, match="G3-ACCEPTED"):
        derive_b3_testcase(
            testcase_id="TC-001",
            threat={"threat_id": "T-001", "review": {"status": "PENDING"}},
            target_ids=["tgt-app"],
            adapter="playwright:api",
            request_allowlist=[],
            rate_limit={"requests_per_second": 1.0, "max_requests": 5},
        )

    tc = derive_b3_testcase(
        testcase_id="TC-012-01",
        threat={"threat_id": "T-012", "review": {"status": "ACCEPTED"}},
        target_ids=["tgt-app"],
        adapter="nuclei:signed_templates",       # a skeleton has no program yet: playwright:api is judged as one (#346)
        request_allowlist=[{"target_id": "tgt-app", "method": "GET", "path": "/api/invoices/{seed:tenant_a_invoice}"}],
        rate_limit={"requests_per_second": 2.0, "max_requests": 10},
    )
    ok_val = validate_b3_artifact(testcase=tc, roe=roe, tools=tools, manifest=PinnedSeedManifest.unverified_for_test(manifest))
    assert ok_val.ok is True
    assert ok_val.audit_event["event_type"] == "artifact_validation"
    assert_g4_can_open(validation_results=[ok_val], roe=roe)

    # Forbidden tool flag (--insecure) or out-of-ROE URL in tool_args -> blocked before G4
    bad_flag = validate_b3_artifact(
        testcase=tc,
        roe=roe,
        tools=tools,
        manifest=PinnedSeedManifest.unverified_for_test(manifest),
        tool_args=["--insecure", "https://evil.example/steal"],
    )
    assert bad_flag.ok is False
    assert len(bad_flag.violations) == 2
    with pytest.raises(PolicyDenied, match="failed artifact validation"):
        assert_g4_can_open(validation_results=[bad_flag], roe=roe)

    # S3 testcase NEVER enters G4 (M4-X5)
    s3_tc = _mk_tc(adapter="nuclei:code_protocol")
    s3_val = validate_b3_artifact(testcase=s3_tc, roe=roe, tools=tools, manifest=PinnedSeedManifest.unverified_for_test(manifest))
    assert s3_val.safety_class == "S3" and s3_val.ok is False
    with pytest.raises(PolicyDenied, match="classified as S3"):
        assert_g4_can_open(validation_results=[s3_val], roe=roe)


def test_g3_g4_asi09_spot_check_selection_and_sod() -> None:
    items = [f"TC-{i:03d}" for i in range(1, 26)]  # 25 items -> 10% ceil = 3 (>= min 2)
    assign = select_g3_g4_spot_checks(
        run_id="run-20261212-001",
        gate="G4",
        item_ids=items,
        reviewer_id="heidi",
        original_approvers={"alice"},
        initiators={"dave"},
        created_at="2026-12-12T10:00:00Z",
    )
    assert len(assign.sampled_item_ids) == 3
    assert assign.gate == "G4"

    # Small pool (5 items) -> minimum 2 sampled (M4-X8)
    small = select_g3_g4_spot_checks(
        run_id="run-20261212-001",
        gate="G3",
        item_ids=["T-001", "T-002", "T-003", "T-004", "T-005"],
        reviewer_id="heidi",
        original_approvers={"alice"},
        initiators={"dave"},
        created_at="2026-12-12T10:00:00Z",
    )
    assert len(small.sampled_item_ids) == 2

    # SoD: original approver / initiator / automation account rejected
    with pytest.raises(PolicyDenied, match="original G4 approver"):
        select_g3_g4_spot_checks(
            run_id="run-1", gate="G4", item_ids=items, reviewer_id="alice",
            original_approvers={"alice"}, initiators={"dave"}, created_at="2026-12-12T10:00:00Z",
        )
    with pytest.raises(PolicyDenied, match="automation account"):
        select_g3_g4_spot_checks(
            run_id="run-1", gate="G4", item_ids=items, reviewer_id="ci-bot",
            original_approvers={"alice"}, initiators={"dave"}, created_at="2026-12-12T10:00:00Z",
        )
