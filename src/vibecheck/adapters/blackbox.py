# SPDX-License-Identifier: Apache-2.0
"""M4 L2 black-box tool adapters: Schemathesis, ZAP AF, Playwright API, Nuclei signed templates (docs/04 §4.3; #175)."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from ..errors import PolicyDenied
from .base import AdapterRegistry, ParsedFinding, RenderedJob

_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
ZAP_RATE_PARAMS: tuple[str, ...] = ("delayInMs", "threadPerHost", "maxScanDurationInMins")     # docs/04 section 4.2


def job_rate_limit(testcase: dict[str, Any]) -> dict[str, Any]:
    """The testcase's `rate_limit` as the rendered job carries it (#213). A testcase without a positive
    `requests_per_second` and `max_requests` is refused: a job is never rendered without a ceiling."""
    raw = testcase.get("rate_limit")
    rps = raw.get("requests_per_second") if isinstance(raw, dict) else None
    cap = raw.get("max_requests") if isinstance(raw, dict) else None
    rps_ok = isinstance(rps, (int, float)) and not isinstance(rps, bool) and rps > 0
    cap_ok = isinstance(cap, int) and not isinstance(cap, bool) and cap > 0
    if not (rps_ok and cap_ok):
        raise PolicyDenied(
            f"testcase {testcase.get('testcase_id')!r} has no usable rate_limit "
            "(requests_per_second > 0 and max_requests > 0 are required to render a job)"
        )
    return {"requests_per_second": rps, "max_requests": cap}


def _per_second(rps: float) -> str:
    """`2` -> `2/s`; a rate below one request per second is written per minute or per hour (never rounded up)."""
    for unit, seconds in (("s", 1), ("m", 60), ("h", 3600)):
        if rps * seconds >= 1:
            return f"{int(rps * seconds)}/{unit}"
    return "1/h"


def _sha256_text(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


class SchemathesisAdapter:
    """Offline render/parse adapter for `schemathesis:openapi`."""

    adapter_id = "schemathesis:openapi"

    def render(
        self,
        testcase: dict[str, Any],
        *,
        base_url: str,
        proxy_url: str | None = None,
    ) -> RenderedJob:
        reqs = list(testcase.get("request_allowlist") or [])
        paths = sorted({str(r.get("path", "/")) for r in reqs})
        rate = job_rate_limit(testcase)
        cfg = json.dumps({"base_url": base_url, "include_paths": paths, "rate_limit": rate}, sort_keys=True, indent=2)
        cmd = ["schemathesis", "run", "--base-url", base_url, "--checks", "not_a_server_error",
               "--rate-limit", _per_second(rate["requests_per_second"])]
        for p in paths:
            cmd.extend(["--include-path", p])
        env = {"HTTPS_PROXY": proxy_url, "HTTP_PROXY": proxy_url} if proxy_url else {}
        return RenderedJob(
            adapter_id=self.adapter_id,
            command=tuple(cmd),
            config_text=cfg,
            config_sha256=_sha256_text(cfg),
            env=env,
        )

    def parse(self, raw_output: str) -> list[ParsedFinding]:
        doc = json.loads(raw_output)
        out: list[ParsedFinding] = []
        for item in doc.get("results") or []:
            out.append(
                ParsedFinding(
                    adapter_id=self.adapter_id,
                    rule_id=str(item.get("check", "schemathesis.check")),
                    method=str(item.get("method", "GET")).upper(),
                    path=str(item.get("path", "/")),
                    status="FAIL" if item.get("failed") else "PASS",
                    cwe_ids=tuple(str(c).upper() for c in (item.get("cwe_ids") or [])),
                    evidence_summary=str(item.get("message", "")),
                )
            )
        return out


class ZapAfAdapter:
    """Offline render/parse adapter for `zap:automation` (ZAP Automation Framework)."""

    adapter_id = "zap:automation"

    def render(
        self,
        testcase: dict[str, Any],
        *,
        base_url: str,
        proxy_url: str | None = None,
    ) -> RenderedJob:
        reqs = list(testcase.get("request_allowlist") or [])
        paths = sorted({str(r.get("path", "/")) for r in reqs})
        rate = job_rate_limit(testcase)
        params = (testcase.get("tool_binding") or {}).get("params") or {}
        plan = {
            "env": {
                "vars": {
                    "vibecheck_requests_per_second": str(rate["requests_per_second"]),
                    "vibecheck_max_requests": str(rate["max_requests"]),
                },
                "parameters": {k: params[k] for k in ZAP_RATE_PARAMS if k in params},
                "contexts": [
                    {
                        "name": str(testcase.get("testcase_id", "tc")),
                        "urls": [base_url.rstrip("/") + p for p in paths],
                    }
                ]
            },
            "jobs": [{"type": "passiveScan-wait"}, {"type": "report", "parameters": {"template": "traditional-json"}}],
        }
        cfg = json.dumps(plan, sort_keys=True, indent=2)
        cmd = ("zap.sh", "-cmd", "-autorun", "zap-af-plan.json")
        env = {"HTTPS_PROXY": proxy_url, "HTTP_PROXY": proxy_url} if proxy_url else {}
        return RenderedJob(
            adapter_id=self.adapter_id,
            command=cmd,
            config_text=cfg,
            config_sha256=_sha256_text(cfg),
            env=env,
        )

    def parse(self, raw_output: str) -> list[ParsedFinding]:
        doc = json.loads(raw_output)
        out: list[ParsedFinding] = []
        for alert in doc.get("alerts") or []:
            cwe_raw = alert.get("cweid")
            cwes = (f"CWE-{cwe_raw}",) if cwe_raw and str(cwe_raw).isdigit() else ()
            out.append(
                ParsedFinding(
                    adapter_id=self.adapter_id,
                    rule_id=str(alert.get("pluginid", "zap.alert")),
                    method=str(alert.get("method", "GET")).upper(),
                    path=str(alert.get("path", "/")),
                    status="FAIL",
                    cwe_ids=cwes,
                    evidence_summary=str(alert.get("name", "")),
                )
            )
        return out


class PlaywrightApiAdapter:
    """Offline render/parse adapter for `playwright:api`."""

    adapter_id = "playwright:api"

    def render(
        self,
        testcase: dict[str, Any],
        *,
        base_url: str,
        proxy_url: str | None = None,
    ) -> RenderedJob:
        script_spec = {
            "testcase_id": str(testcase.get("testcase_id", "tc")),
            "base_url": base_url,
            "proxy_url": proxy_url,
            "requests": list(testcase.get("request_allowlist") or []),
            "rate_limit": job_rate_limit(testcase),
        }
        cfg = json.dumps(script_spec, sort_keys=True, indent=2)
        cmd = ("npx", "playwright", "test", "--reporter=json", "pw-api-spec.json")
        env = {"HTTPS_PROXY": proxy_url, "HTTP_PROXY": proxy_url} if proxy_url else {}
        return RenderedJob(
            adapter_id=self.adapter_id,
            command=cmd,
            config_text=cfg,
            config_sha256=_sha256_text(cfg),
            env=env,
        )

    def parse(self, raw_output: str) -> list[ParsedFinding]:
        doc = json.loads(raw_output)
        out: list[ParsedFinding] = []
        for spec in doc.get("assertions") or []:
            out.append(
                ParsedFinding(
                    adapter_id=self.adapter_id,
                    rule_id=str(spec.get("oracle_id", "playwright.oracle")),
                    method=str(spec.get("method", "GET")).upper(),
                    path=str(spec.get("path", "/")),
                    status="FAIL" if spec.get("outcome") == "FAIL" else "PASS",
                    cwe_ids=tuple(str(c).upper() for c in (spec.get("cwe_ids") or [])),
                    evidence_summary=str(spec.get("detail", "")),
                )
            )
        return out


class NucleiSignedAdapter:
    """Offline render/parse adapter for `nuclei:signed_templates` (requires pinned sha256 template, never `-code`)."""

    adapter_id = "nuclei:signed_templates"

    def render(
        self,
        testcase: dict[str, Any],
        *,
        base_url: str,
        proxy_url: str | None = None,
    ) -> RenderedJob:
        tb_cfg = (testcase.get("tool_binding") or {}).get("config") or {}
        tpl_path = str(tb_cfg.get("template_path", "")).strip()
        tpl_sha = str(tb_cfg.get("template_sha256", "")).strip()
        if not tpl_path or not _SHA256_RE.match(tpl_sha):
            raise PolicyDenied(
                "nuclei:signed_templates requires signed template_path and sha256 template_sha256"
            )
        rate = job_rate_limit(testcase)
        cfg = json.dumps(
            {"base_url": base_url, "template_path": tpl_path, "template_sha256": tpl_sha, "rate_limit": rate},
            sort_keys=True,
            indent=2,
        )
        # Never passes -code or -insecure
        cmd = ("nuclei", "-u", base_url, "-t", tpl_path, "-jsonl", "-no-interactsh",
               "-rate-limit", str(max(1, int(rate["requests_per_second"]))))
        env = {"HTTPS_PROXY": proxy_url, "HTTP_PROXY": proxy_url} if proxy_url else {}
        return RenderedJob(
            adapter_id=self.adapter_id,
            command=cmd,
            config_text=cfg,
            config_sha256=_sha256_text(cfg),
            env=env,
        )

    def parse(self, raw_output: str) -> list[ParsedFinding]:
        out: list[ParsedFinding] = []
        for line in raw_output.splitlines():
            line = line.strip()
            if not line:
                continue
            item = json.loads(line)
            info = item.get("info") or {}
            cls = info.get("classification") or {}
            cwe_list = cls.get("cwe-id") or []
            out.append(
                ParsedFinding(
                    adapter_id=self.adapter_id,
                    rule_id=str(item.get("template-id", "nuclei.tpl")),
                    method=str(item.get("method", "GET")).upper(),
                    path=str(item.get("matched-at", "/")),
                    status="FAIL",
                    cwe_ids=tuple(str(c).upper() for c in cwe_list),
                    evidence_summary=str(info.get("name", "")),
                )
            )
        return out


def default_b4_registry() -> AdapterRegistry:
    """Build the default M4 B4 adapter registry (explicitly excludes AGPL legal-gated `k6:threshold`)."""
    reg = AdapterRegistry()
    reg.register(SchemathesisAdapter())
    reg.register(ZapAfAdapter())
    reg.register(PlaywrightApiAdapter())
    reg.register(NucleiSignedAdapter())
    return reg
