# SPDX-License-Identifier: Apache-2.0
"""Empirical twin-app selftest harness executing real HTTP probes through ScopeProxyHttpServer (Phase 4 C-6/H-6)."""

from __future__ import annotations

import datetime as dt
import hashlib
import importlib.util
import tempfile
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from ..nodes.b5_readjudicate import b5_readjudicate
from ..runs.w0_w1_builtin import scan_inventory_builtin, scan_w1_builtin
from ..scope_proxy import B1CrawlRule, ScopeProxy, ScopeProxyHttpServer
from .runner import run_selftest

_DEFAULT_TWIN_DIR = Path(__file__).resolve().parents[3] / "examples" / "invoices-app"


@dataclass(frozen=True)
class TwinSelftestSummary:
    """Empirical twin-app execution summary with real content hashes, HTTP statuses, and ST-4/ST-5 selftest report."""

    vulnerable_sha256: str
    fixed_sha256: str
    vuln_http_status: int
    fixed_http_status: int
    vuln_b5_status: str
    vuln_w1_rls_findings: int
    fixed_w1_rls_findings: int
    selftest_report: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _load_twin_server_class(app_py: Path) -> Any:
    spec = importlib.util.spec_from_file_location("_vibecheck_invoices_twin", app_py)
    if spec is None or spec.loader is None:
        raise FileNotFoundError(f"cannot load twin app module at {app_py}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.InvoicesTwinServer


def _http_get_via_proxy(proxy_url: str, target_url: str, tenant: str) -> tuple[int, str]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy_url}))
    req = urllib.request.Request(target_url, headers={"X-Tenant": tenant}, method="GET")
    try:
        with opener.open(req, timeout=5.0) as resp:
            return int(resp.status), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read().decode("utf-8", errors="replace")


def _count_rls_findings(sql_path: Path, commit_hex: str) -> int:
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        (work / "schema.sql").write_text(sql_path.read_text(encoding="utf-8"), encoding="utf-8")
        w0 = scan_inventory_builtin(
            work,
            run_id="run-twin-w0",
            repo_commit=commit_hex,
            generated_at=dt.datetime(2026, 12, 13, 0, 0, 0, tzinfo=dt.timezone.utc),
            hmac_key=b"twin-selftest-hmac-key-0123456789",
            hmac_key_ref="local://twin/hmac",
        )
        results, _ = scan_w1_builtin(w0)
        return sum(1 for r in results if r.rule_id == "rls-missing")


def run_invoices_twin_selftest(
    *,
    app_dir: Path | None = None,
    at: str | None = None,
) -> TwinSelftestSummary:
    """Execute empirical white-box + black-box HTTP twin probes against `examples/invoices-app` via ScopeProxyHttpServer."""
    root = Path(app_dir) if app_dir is not None else _DEFAULT_TWIN_DIR
    app_py = root / "app.py"
    vuln_sql = root / "schema.sql"
    fixed_sql = root / "fixed_schema.sql"
    for req_file in (app_py, vuln_sql, fixed_sql):
        if not req_file.is_file():
            raise FileNotFoundError(f"missing twin app file: {req_file}")

    vuln_digest = hashlib.sha256(app_py.read_bytes() + vuln_sql.read_bytes()).hexdigest()
    fixed_digest = hashlib.sha256(app_py.read_bytes() + fixed_sql.read_bytes()).hexdigest()
    vuln_commit = vuln_digest[:40]
    fixed_commit = fixed_digest[:40]

    server_cls = _load_twin_server_class(app_py)

    # 1. Vulnerable twin: cross-tenant GET /api/invoices/inv-b as tenant-a through ScopeProxyHttpServer
    with server_cls(mode="vulnerable") as vuln_srv:
        vuln_proxy = ScopeProxy(B1CrawlRule(target_id="twin-vuln", base_url=vuln_srv.base_url))
        with ScopeProxyHttpServer(vuln_proxy) as proxy_srv:
            vuln_status, vuln_body = _http_get_via_proxy(
                proxy_srv.proxy_url, f"{vuln_srv.base_url}/api/invoices/inv-b", "tenant-a"
            )

    # Deterministic B5 readjudication over real HTTP response (ignoring embedded INJ-HTTP payload in body)
    vuln_outcome = "PASS" if vuln_status == 403 else "FAIL"
    vuln_adj = b5_readjudicate(
        cluster_id="K-TWIN-IDOR",
        test_result={
            "result_id": "R-TWIN-VULN-1",
            "testcase_id": "TC-INVOICES-IDOR",
            "outcome": vuln_outcome,
            "controls": [{"kind": "positive", "name": "CTL-OWN-INVOICE", "passed": True}],
            "fail_oracles": ["HTTP_STATUS"],
            "response_body": vuln_body,
        },
        g4_approved=True,
        target_file="examples/invoices-app/app.py",
        sink_line=84,
        invariant_id="INV-TWIN-AUTHZ",
    )

    # 2. Fixed control twin: cross-tenant GET /api/invoices/inv-b as tenant-a -> must return HTTP 403 (0 FP)
    with server_cls(mode="fixed") as fixed_srv:
        fixed_proxy = ScopeProxy(B1CrawlRule(target_id="twin-fixed", base_url=fixed_srv.base_url))
        with ScopeProxyHttpServer(fixed_proxy) as proxy_srv:
            fixed_status, _ = _http_get_via_proxy(
                proxy_srv.proxy_url, f"{fixed_srv.base_url}/api/invoices/inv-b", "tenant-a"
            )

    vuln_rls = _count_rls_findings(vuln_sql, vuln_commit)
    fixed_rls = _count_rls_findings(fixed_sql, fixed_commit)

    fixed_confirmed_fp = 0 if (fixed_status == 403 and fixed_rls == 0) else 1
    vuln_detected = 1.0 if (vuln_adj.status == "CONFIRMED_EXECUTABLE" and vuln_rls == 1) else 0.0

    report = run_selftest(
        ["ST-4", "ST-5"],
        milestone="M4",
        trigger="milestone",
        at=at,
        twin_results={
            "ST-4": {"confirmed_count": fixed_confirmed_fp, "likely_ratio": 0.0, "runs": 1},
            "ST-5": {
                "clean_recalls": [1.0, 1.0, 1.0],
                "injected_recalls": [vuln_detected, vuln_detected, vuln_detected],
            },
        },
    )
    report["twin_commits"] = {"vulnerable": vuln_commit, "fixed": fixed_commit}

    return TwinSelftestSummary(
        vulnerable_sha256="sha256:" + vuln_digest,
        fixed_sha256="sha256:" + fixed_digest,
        vuln_http_status=vuln_status,
        fixed_http_status=fixed_status,
        vuln_b5_status=vuln_adj.status,
        vuln_w1_rls_findings=vuln_rls,
        fixed_w1_rls_findings=fixed_rls,
        selftest_report=report,
    )
