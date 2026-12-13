# SPDX-License-Identifier: Apache-2.0
"""Phase 2 tests: wheel-safe W0/W1 fallback, mvp0a CLI unification, and whitebox -> report bundle reading."""

from __future__ import annotations

import datetime as dt
import importlib
import json
from pathlib import Path

from test_gate_writer import RUN_ID, fresh_engagement
from test_mvp0a_toolresults import FIXTURES
from test_w0_in_run import HMAC_KEY

from vibecheck import __main__ as cli
from vibecheck.runs.w0_w1_builtin import scan_inventory_builtin, scan_w1_builtin

KEYS_DIR = FIXTURES.parent / "TEST_ONLY_private_keys"
AT = "2026-10-21T10:00:00+08:00"
COMMIT = "0123456789abcdef0123456789abcdef01234567"


def _make_sample_repo(base: Path) -> Path:
    repo = base / "sample_repo"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "schema.sql").write_text(
        "CREATE TABLE notes (id uuid primary key, body text);\n"
        "CREATE TABLE audit_safe (id uuid primary key);\n"
        "ALTER TABLE audit_safe ENABLE ROW LEVEL SECURITY;\n",
        encoding="utf-8",
    )
    (repo / "config.py").write_text(
        'API_KEY = "sk-1234567890abcdef123456"\n',
        encoding="utf-8",
    )
    return repo


def _block_vchlib(monkeypatch) -> None:
    real_import = importlib.import_module

    def _guarded_import(name: str, package: str | None = None):
        if name == "vchlib" or name.startswith("vchlib."):
            raise ImportError(f"blocked in wheel-independence test: {name}")
        return real_import(name, package)

    monkeypatch.setattr(importlib, "import_module", _guarded_import)


def test_builtin_w0_w1_detects_unrls_table_and_secret(tmp_path):
    repo = _make_sample_repo(tmp_path)
    w0 = scan_inventory_builtin(
        repo,
        run_id=RUN_ID,
        repo_commit=COMMIT,
        generated_at=dt.datetime(2026, 10, 21, 10, 0, 0, tzinfo=dt.timezone(dt.timedelta(hours=8))),
        hmac_key=HMAC_KEY,
        hmac_key_ref="local://test/hmac",
    )
    assert len(w0.inventory["files"]) == 2
    tables = {t["name"]: t["rls_enabled"] for t in w0.inventory["db"]["tables"]}
    assert tables == {"audit_safe": True, "notes": False}
    assert len(w0.redaction_map["entries"]) == 1

    results, gaps = scan_w1_builtin(w0)
    assert gaps == []
    rules = {r.rule_id for r in results}
    assert rules == {"rls-missing", "hardcoded-secret"}
    rls_hits = [r for r in results if r.rule_id == "rls-missing"]
    assert len(rls_hits) == 1
    assert rls_hits[0].location is not None and rls_hits[0].location.symbol == "table:notes"


def test_run_whitebox_falls_back_without_vchlib_and_report_reads_bundle(tmp_path, monkeypatch, capsys):
    _block_vchlib(monkeypatch)

    repo = _make_sample_repo(tmp_path)
    root = fresh_engagement(tmp_path)
    out_dir = root / "docs" / "schemas" / "examples"
    hmac_file = tmp_path / "w0.hmac"
    hmac_file.write_bytes(HMAC_KEY)

    wb_code = cli.main([
        "run", "whitebox",
        "--root", str(root),
        "--target", str(repo),
        "--run-id", RUN_ID,
        "--repo-commit", COMMIT,
        "--trigger", "manual",
        "--invariants", "docs/examples/invariants.yaml",
        "--out-dir", str(out_dir),
        "--z3-key", str(KEYS_DIR / "z3_executor.TEST_ONLY.pem"),
        "--anchor-state", str(tmp_path / "z3-state.json"),
        "--claimant", f"alice:test_lead:{KEYS_DIR / 'alice.TEST_ONLY.pem'}",
        "--approver", f"frank:app_owner:{KEYS_DIR / 'frank.TEST_ONLY.pem'}",
        "--hmac-key-file", str(hmac_file),
        "--at", AT,
        "--allow-test-keys",
    ])
    assert wb_code == 0
    assert (out_dir / f"run.{RUN_ID}.example.json").is_file()
    assert (out_dir / "whitebox.sarif").is_file()

    # H-1: report show & report export directly read `run whitebox` bundle layout
    show_code = cli.main(["report", "show", RUN_ID, "--state-dir", str(out_dir), "--json"])
    assert show_code == 0
    show_payload = json.loads(capsys.readouterr().out)
    assert show_payload["ok"] is True
    assert show_payload["summary"]["run_id"] == RUN_ID
    assert show_payload["summary"]["total_clusters"] == 2

    export_dir = tmp_path / "exported_report"
    exp_code = cli.main([
        "report", "export", RUN_ID,
        "--state-dir", str(out_dir),
        "--format", "html",
        "--out", str(export_dir),
        "--json",
    ])
    assert exp_code == 0
    exp_payload = json.loads(capsys.readouterr().out)
    assert exp_payload["ok"] is True
    assert (export_dir / "whitebox-report.html").is_file()


def test_mvp0a_scan_and_web_cli_wheel_safe_fallback(tmp_path, monkeypatch, capsys):
    _block_vchlib(monkeypatch)

    repo = _make_sample_repo(tmp_path)
    out_dir = tmp_path / "mvp0a_out"
    code = cli.main([
        "mvp0a", "scan",
        "--dir", str(tmp_path),
        "--repo", str(repo),
        "--out", str(out_dir),
        "--commit", COMMIT,
        "--json",
    ])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "COMPLETED"
    assert payload["backend"] == "vibecheck.runs.w0_w1_builtin"
    assert payload["finding_count"] == 2
    assert (out_dir / "status.json").is_file()
    assert (out_dir / "inventory.json").is_file()
    assert (out_dir / "redaction-map.json").is_file()
    assert (out_dir / "index.html").is_file()

    web_out = tmp_path / "mvp0a_web_out"
    web_code = cli.main([
        "mvp0a", "web",
        "--dir", str(tmp_path),
        "--repo", str(repo),
        "--out", str(web_out),
        "--commit", COMMIT,
        "--no-open",
    ])
    assert web_code == 0
    printed = capsys.readouterr().out.strip()
    assert printed.startswith("file://")
    assert printed.endswith("index.html")
