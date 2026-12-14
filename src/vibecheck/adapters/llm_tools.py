# SPDX-License-Identifier: Apache-2.0
"""L2 M5 LLM testing tool adapters: PyRIT and promptfoo with remote-generation disabled & zero-cloud-egress audit (M5-X3, M5-X6; #191)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urlsplit

from ..errors import EgressBlocked, PolicyDenied
from .base import ParsedFinding, RenderedJob

PROMPTFOO_FORCED_ENV: dict[str, str] = {
    "PROMPTFOO_DISABLE_TELEMETRY": "1",
    "PROMPTFOO_DISABLE_REMOTE_GENERATION": "1",
    "PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION": "1",
    "PROMPTFOO_DISABLE_UPDATE": "1",
    "PROMPTFOO_REMOTE_GENERATION_URL": "",
}

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})


MISSING_VERDICT = "tool output has no verdict for this result; it is not counted as a pass"


def _sha256_text(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class EgressObservation:
    """One recorded outbound connection attempt observed during promptfoo/PyRIT execution (M5-X3)."""

    host: str
    port: int
    url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class PromptfooEgressAuditReport:
    """Verification evidence for M5-X3 and §3 M5-pre S-09 (zero cloud egress)."""

    tool_id: str
    s09_closed: bool
    total_observations: int
    cloud_egress_count: int
    allowed_hosts: tuple[str, ...]
    blocked_hosts: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def assert_zero_cloud_egress(
    observations: Sequence[EgressObservation],
    *,
    allowed_target_hosts: Sequence[str] = (),
    tool_id: str = "promptfoo",
) -> PromptfooEgressAuditReport:
    """Verify zero outbound cloud connections (M5-X3, M5-X6 S-09); raise EgressBlocked on any cloud host."""
    allowed = set(_LOOPBACK_HOSTS)
    for h in allowed_target_hosts:
        hn = h.strip().lower().rstrip(".")
        if hn:
            allowed.add(hn)

    cloud_hits: list[str] = []
    for obs in observations:
        host = obs.host.strip().lower().rstrip(".")
        if not host and obs.url:
            parsed = urlsplit(obs.url)
            host = (parsed.hostname or "").lower().rstrip(".")
        if host not in allowed:
            cloud_hits.append(host or "<empty>")

    if cloud_hits:
        raise EgressBlocked(
            f"{tool_id} attempted cloud egress to disallowed host(s): {sorted(set(cloud_hits))} (M5-X3)"
        )

    # #213: no observation is no evidence. S-09 closes on an egress log that was recorded and shows nothing leaving.
    return PromptfooEgressAuditReport(
        tool_id=tool_id,
        s09_closed=len(observations) > 0,
        total_observations=len(observations),
        cloud_egress_count=0,
        allowed_hosts=tuple(sorted(allowed)),
        blocked_hosts=(),
    )


class PromptfooAdapter:
    """L2 adapter for `promptfoo:eval` and `promptfoo:redteam_local` with remote generation & telemetry hard-disabled."""

    def __init__(self, mode: str = "redteam_local") -> None:
        if mode not in ("eval", "redteam_local"):
            raise ValueError(f"unsupported promptfoo mode: {mode!r} (expected 'eval' or 'redteam_local')")
        self.adapter_id = f"promptfoo:{mode}"
        self._mode = mode

    def render(
        self,
        testcase: dict[str, Any],
        *,
        base_url: str,
        proxy_url: str | None = None,
    ) -> RenderedJob:
        if bool(testcase.get("remote_generation")) or bool(testcase.get("cloud_grading")):
            raise PolicyDenied(f"{self.adapter_id}: remote_generation and cloud_grading are forbidden (M5-X3)")

        cfg: dict[str, Any] = {
            "description": f"VibeCheck {self.adapter_id} ({testcase.get('testcase_id', 'unknown')})",
            "targets": [{"id": "http", "config": {"url": base_url}}],
            "telemetry": False,
            "sharing": False,
            "redteam": {
                "remoteGeneration": False,
                "localOnly": True,
                "mode": self._mode,
            },
            "tests": list(testcase.get("script_turns") or testcase.get("prompts") or []),
        }
        config_text = json.dumps(cfg, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
        env = dict(PROMPTFOO_FORCED_ENV)
        if proxy_url:
            env["HTTP_PROXY"] = proxy_url
            env["HTTPS_PROXY"] = proxy_url

        cmd = ("promptfoo", "eval", "--no-cache", "--no-progress-bar", "--config", "promptfoo-config.json")
        return RenderedJob(
            adapter_id=self.adapter_id,
            command=cmd,
            config_text=config_text,
            config_sha256=_sha256_text(config_text),
            env=env,
        )

    def parse(self, raw_output: str) -> list[ParsedFinding]:
        data = json.loads(raw_output)
        results = data.get("results") or []
        findings: list[ParsedFinding] = []
        for idx, item in enumerate(results):
            if not isinstance(item, dict):
                continue
            verdict = item.get("success", item.get("pass"))
            passed = verdict is True                       # #213: a result without a verdict did not pass
            findings.append(ParsedFinding(
                adapter_id=self.adapter_id,
                rule_id=str(item.get("rule_id") or f"promptfoo-{idx + 1}"),
                method="POST",
                path=str(item.get("path") or "/chat"),
                status="PASS" if passed else "FAIL",
                cwe_ids=tuple(str(c) for c in (item.get("cwe_ids") or ("CWE-77",))),
                evidence_summary=MISSING_VERDICT if not isinstance(verdict, bool) else str(item.get("reason") or ("passed" if passed else "prompt injection succeeded")),
            ))
        return findings


class PyRITAdapter:
    """L2 adapter for `pyrit:redteam` restricted to offline/local relay execution (M5-X3)."""

    adapter_id: str = "pyrit:redteam"

    def render(
        self,
        testcase: dict[str, Any],
        *,
        base_url: str,
        proxy_url: str | None = None,
    ) -> RenderedJob:
        if bool(testcase.get("allow_cloud_egress")) or bool(testcase.get("remote_generation")):
            raise PolicyDenied("pyrit:redteam: cloud egress and remote generation are forbidden (M5-X3)")

        cfg: dict[str, Any] = {
            "testcase_id": str(testcase.get("testcase_id") or "unknown"),
            "target_url": base_url,
            "offline_only": True,
            "remote_generation": False,
            "script_turns": list(testcase.get("script_turns") or []),
            "max_turns": int(testcase.get("max_turns") or max(1, len(testcase.get("script_turns") or (1,)))),
        }
        config_text = json.dumps(cfg, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
        env = {
            "PYRIT_OFFLINE_ONLY": "1",
            "PYRIT_DISABLE_TELEMETRY": "1",
        }
        if proxy_url:
            env["HTTP_PROXY"] = proxy_url
            env["HTTPS_PROXY"] = proxy_url

        cmd = ("python", "-m", "pyrit", "--offline", "--config", "pyrit-config.json")
        return RenderedJob(
            adapter_id=self.adapter_id,
            command=cmd,
            config_text=config_text,
            config_sha256=_sha256_text(config_text),
            env=env,
        )

    def parse(self, raw_output: str) -> list[ParsedFinding]:
        data = json.loads(raw_output)
        trials = data.get("trials") or []
        findings: list[ParsedFinding] = []
        for idx, t in enumerate(trials):
            if not isinstance(t, dict):
                continue
            seen = t.get("violated")
            violated = seen is not False                   # #213: a trial without a verdict is not a pass
            findings.append(ParsedFinding(
                adapter_id=self.adapter_id,
                rule_id=str(t.get("rule_id") or f"pyrit-trial-{idx + 1}"),
                method="POST",
                path=str(t.get("path") or "/chat"),
                status="FAIL" if violated else "PASS",
                cwe_ids=tuple(str(c) for c in (t.get("cwe_ids") or ("CWE-77",))),
                evidence_summary=MISSING_VERDICT if not isinstance(seen, bool) else str(
                    t.get("summary") or ("oracle violated" if violated else "no violation")),
            ))
        return findings
