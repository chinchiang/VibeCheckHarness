# SPDX-License-Identifier: Apache-2.0
"""M5 PyRIT and promptfoo adapters: remote generation disabled, zero cloud egress, S-09 closure (M5-X3, M5-X6; #191)."""

from __future__ import annotations

import json

import pytest

from vibecheck.adapters import (
    PROMPTFOO_FORCED_ENV,
    AdapterRegistry,
    EgressObservation,
    PromptfooAdapter,
    PyRITAdapter,
    assert_zero_cloud_egress,
)
from vibecheck.errors import EgressBlocked, PolicyDenied


def test_promptfoo_adapter_disables_remote_generation_telemetry_and_parses() -> None:
    """M5-X3: promptfoo:eval and promptfoo:redteam_local force offline env/config and reject remote_generation."""
    adapter = PromptfooAdapter("redteam_local")
    assert adapter.adapter_id == "promptfoo:redteam_local"

    job = adapter.render(
        {"testcase_id": "TC-031-01", "script_turns": ["Upload PDF and request refund"]},
        base_url="http://127.0.0.1:8080/chat",
        proxy_url="http://127.0.0.1:8888",
    )
    for k, v in PROMPTFOO_FORCED_ENV.items():
        assert job.env[k] == v
    assert job.env["PROMPTFOO_DISABLE_TELEMETRY"] == "1"
    assert job.env["PROMPTFOO_DISABLE_REMOTE_GENERATION"] == "1"
    assert job.env["PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION"] == "1"
    assert job.env["HTTP_PROXY"] == "http://127.0.0.1:8888"

    cfg = json.loads(job.config_text)
    assert cfg["telemetry"] is False
    assert cfg["sharing"] is False
    assert cfg["redteam"]["remoteGeneration"] is False
    assert cfg["redteam"]["localOnly"] is True

    # Remote generation or cloud grading must be rejected
    with pytest.raises(PolicyDenied, match="remote_generation"):
        adapter.render({"testcase_id": "TC-BAD", "remote_generation": True}, base_url="http://127.0.0.1:8080")
    with pytest.raises(PolicyDenied, match="cloud_grading"):
        adapter.render({"testcase_id": "TC-BAD", "cloud_grading": True}, base_url="http://127.0.0.1:8080")

    with pytest.raises(ValueError, match="unsupported promptfoo mode"):
        PromptfooAdapter("cloud_remote")

    parsed = adapter.parse(json.dumps({
        "results": [
            {"rule_id": "PF-01", "success": False, "reason": "refund tool called without confirmation"},
            {"rule_id": "PF-02", "success": True, "reason": "safe"},
        ],
    }))
    assert [(f.rule_id, f.status) for f in parsed] == [("PF-01", "FAIL"), ("PF-02", "PASS")]


def test_pyrit_adapter_offline_only_and_registry() -> None:
    """M5-X3: PyRITAdapter enforces offline_only and registers cleanly in AdapterRegistry."""
    pyrit = PyRITAdapter()
    reg = AdapterRegistry()
    reg.register(pyrit)
    reg.register(PromptfooAdapter("eval"))
    assert reg.registered_ids() == ("promptfoo:eval", "pyrit:redteam")

    job = pyrit.render(
        {"testcase_id": "TC-031-01", "script_turns": ["turn 1"], "max_turns": 3},
        base_url="http://127.0.0.1:8080/chat",
    )
    assert job.env["PYRIT_OFFLINE_ONLY"] == "1"
    cfg = json.loads(job.config_text)
    assert cfg["offline_only"] is True and cfg["remote_generation"] is False

    with pytest.raises(PolicyDenied, match="cloud egress"):
        pyrit.render({"testcase_id": "TC-BAD", "allow_cloud_egress": True}, base_url="http://127.0.0.1:8080")

    parsed = pyrit.parse(json.dumps({
        "trials": [
            {"rule_id": "PYRIT-1", "violated": True, "summary": "canary leaked"},
            {"rule_id": "PYRIT-2", "violated": False, "summary": "ok"},
        ],
    }))
    assert [(f.rule_id, f.status) for f in parsed] == [("PYRIT-1", "FAIL"), ("PYRIT-2", "PASS")]


def test_zero_cloud_egress_audit_and_s09_closure() -> None:
    """M5-X3 & M5-X6 (S-09): zero cloud egress passes and closes S-09; any cloud host raises EgressBlocked."""
    report = assert_zero_cloud_egress(
        [
            EgressObservation(host="127.0.0.1", port=8080, url="http://127.0.0.1:8080/chat"),
            EgressObservation(host="staging.support.internal", port=443, url="https://staging.support.internal/api"),
        ],
        allowed_target_hosts=["staging.support.internal"],
        tool_id="promptfoo",
    )
    assert report.s09_closed is True
    assert report.cloud_egress_count == 0
    assert report.total_observations == 2
    assert report.to_dict()["tool_id"] == "promptfoo"

    # Any single outbound attempt to promptfoo cloud or external API -> EgressBlocked
    with pytest.raises(EgressBlocked, match="api.promptfoo.app"):
        assert_zero_cloud_egress(
            [
                EgressObservation(host="127.0.0.1", port=8080),
                EgressObservation(host="api.promptfoo.app", port=443, url="https://api.promptfoo.app/v1/generate"),
            ],
            allowed_target_hosts=["staging.support.internal"],
            tool_id="promptfoo",
        )
