# SPDX-License-Identifier: Apache-2.0
"""Regression tests for M1 config & policy modules and CLIs (T-07/T-08; #150)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml

from vibecheck import __main__ as cli
from vibecheck.config import pubkey_fingerprint, show_keys, validate_config_dir, verify_key_registry
from vibecheck.errors import PolicyDenied, ScopeViolation
from vibecheck.keys import crypto
from vibecheck.policy import resolve_target, sign_document_file, verify_engagement, verify_roe

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "docs" / "examples"
KEYS = ROOT / "tests" / "fixtures" / "TEST_ONLY_private_keys"
ALICE_FP = "ed25519:SHA256:Ky18wBOUaXHcEHxhUsM/vuhUCjGa9bY7wyIGXDDoK1o"


def _copy_examples(tmp_path: Path) -> Path:
    dest = tmp_path / "cfg"
    shutil.copytree(EXAMPLES, dest, ignore=shutil.ignore_patterns("variants"))
    return dest


# ================================================================ T-07: config & keys
def test_config_validate_passes_examples_and_catches_cross_file_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # Repo examples pass with --allow-test-keys and fail without it (TEST ONLY keys)
    assert validate_config_dir(EXAMPLES, allow_test_keys=True).exit_code == 0
    assert validate_config_dir(EXAMPLES, allow_test_keys=False).exit_code == 4

    rc = cli.main(["config", "validate", "--dir", str(EXAMPLES), "--allow-test-keys", "--json"])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True

    # Cross-family fallback in models.yaml -> exit code 3
    cfg = _copy_examples(tmp_path)
    models_p = cfg / "models.yaml"
    orig_models = models_p.read_text(encoding="utf-8")
    models = yaml.safe_load(orig_models)
    models["claude_sonnet"]["fallback"] = ["gpt_flagship"]
    models_p.write_text(yaml.safe_dump(models, allow_unicode=True), encoding="utf-8")
    r_fb = validate_config_dir(cfg, allow_test_keys=True)
    assert not r_fb.ok and any("cross-family" in p for p in r_fb.problems)
    models_p.write_text(orig_models, encoding="utf-8")

    # Reviewer with disallowed tool -> exit code 3
    agents_p = cfg / "agents.yaml"
    orig_agents = agents_p.read_text(encoding="utf-8")
    agents = yaml.safe_load(orig_agents)
    agents["rev_a"]["tools"] = ["read_slice", "write_blackboard"]
    agents_p.write_text(yaml.safe_dump(agents, allow_unicode=True), encoding="utf-8")
    r_ag = validate_config_dir(cfg, allow_test_keys=True)
    assert not r_ag.ok and any("may only use read_slice" in p for p in r_ag.problems)
    agents_p.write_text(orig_agents, encoding="utf-8")

    # TOOLKIT_DENYLIST mode with toolkit_denied: false -> flagged
    tools_p = cfg / "tools.yaml"
    tools = yaml.safe_load(tools_p.read_text(encoding="utf-8"))
    tools["tools"]["nuclei"]["modes"]["code_protocol"]["toolkit_denied"] = False
    tools_p.write_text(yaml.safe_dump(tools, allow_unicode=True), encoding="utf-8")
    r_tl = validate_config_dir(cfg, allow_test_keys=True)
    assert not r_tl.ok and any("TOOLKIT_DENYLIST" in p for p in r_tl.problems)


def test_keys_verify_show_and_fingerprint_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    reg_p = EXAMPLES / "key-registry.yaml"
    tk_p = EXAMPLES / "toolkit.yaml"

    assert verify_key_registry(reg_p, tk_p, allow_test_keys=True).exit_code == 0
    assert verify_key_registry(reg_p, tk_p, allow_test_keys=False).exit_code == 4
    assert cli.main(["keys", "verify", str(reg_p), "--toolkit", str(tk_p), "--allow-test-keys", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True

    # Rollback version -> exit code 4
    tk_copy = tmp_path / "toolkit.yaml"
    tk = yaml.safe_load(tk_p.read_text(encoding="utf-8"))
    tk["key_registry"]["min_version"] = 99
    tk_copy.write_text(yaml.safe_dump(tk, allow_unicode=True), encoding="utf-8")
    assert verify_key_registry(reg_p, tk_copy, allow_test_keys=True).exit_code == 4

    # keys show
    entries = show_keys(reg_p, person_id="alice")
    assert len(entries) == 1 and entries[0]["fingerprint"] == ALICE_FP
    assert cli.main(["keys", "show", str(reg_p), "--person", "alice", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["person_id"] == "alice"
    assert cli.main(["keys", "show", str(reg_p), "--person", "nobody"]) == 6

    # keys fingerprint (private PEM & raw base64)
    assert pubkey_fingerprint(KEYS / "alice.TEST_ONLY.pem") == ALICE_FP
    raw_b64 = tmp_path / "alice.pub"
    raw_b64.write_text(entries[0]["public_key"], encoding="utf-8")
    assert cli.main(["keys", "fingerprint", str(raw_b64), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["fingerprint"] == ALICE_FP


# ================================================================ T-08: sign, engagement verify, roe verify, resolve_target
def test_sign_and_engagement_verify_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    eng_p = EXAMPLES / "engagement.yaml"
    reg_p = EXAMPLES / "key-registry.yaml"
    tk_p = EXAMPLES / "toolkit.yaml"

    # sign refuses TEST ONLY key without --allow-test-keys
    alice_key = crypto.load_private_pem(KEYS / "alice.TEST_ONLY.pem")
    with pytest.raises(ValueError, match="TEST ONLY"):
        sign_document_file(eng_p, signer="alice", key=alice_key, allow_test_keys=False)

    sig_out = tmp_path / "eng.sig.json"
    rc = cli.main(["sign", str(eng_p), "--signer", "alice", "--key", str(KEYS / "alice.TEST_ONLY.pem"), "--out", str(sig_out), "--allow-test-keys", "--json"])
    assert rc == 0
    sig = json.loads(capsys.readouterr().out)
    assert sig["signer"] == "alice" and sig["key_fingerprint"] == ALICE_FP and sig_out.is_file()

    # engagement verify passes inside validity, fails outside validity
    assert verify_engagement(eng_p, registry_path=reg_p, toolkit_path=tk_p, at="2026-10-05T10:00:00+08:00", allow_test_keys=True).exit_code == 0
    assert verify_engagement(eng_p, registry_path=reg_p, toolkit_path=tk_p, at="2026-12-01T00:00:00+08:00", allow_test_keys=True).exit_code == 4
    assert cli.main(["engagement", "verify", str(eng_p), "--key-registry", str(reg_p), "--toolkit", str(tk_p), "--at", "2026-10-05T10:00:00+08:00", "--allow-test-keys", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True


def test_roe_verify_windows_legal_checks_and_denylist(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    roe_p = EXAMPLES / "roe.yaml"
    eng_p = EXAMPLES / "engagement.yaml"
    reg_p = EXAMPLES / "key-registry.yaml"
    tk_p = EXAMPLES / "toolkit.yaml"
    tools_p = EXAMPLES / "tools.yaml"
    lic_p = EXAMPLES / "licenses.yaml"

    # Monday 21:00 Asia/Taipei -> inside [mon..fri] 20:00-23:00 window
    r_ok = verify_roe(roe_p, engagement_path=eng_p, registry_path=reg_p, toolkit_path=tk_p,
                      tools_path=tools_p, licenses_path=lic_p, at="2026-10-05T21:00:00+08:00", allow_test_keys=True)
    assert r_ok.ok and r_ok.exit_code == 0, r_ok.problems

    # Sunday 01:00 Asia/Taipei -> inside overnight Saturday 22:00-02:00 window
    r_ov = verify_roe(roe_p, engagement_path=eng_p, registry_path=reg_p, toolkit_path=tk_p,
                      at="2026-10-04T01:00:00+08:00", allow_test_keys=True)
    assert r_ov.ok and r_ov.exit_code == 0, r_ov.problems

    # Monday 14:00 Asia/Taipei -> outside testing window -> exit code 5 (OutsideWindow)
    r_out = verify_roe(roe_p, engagement_path=eng_p, registry_path=reg_p, toolkit_path=tk_p,
                       at="2026-10-05T14:00:00+08:00", allow_test_keys=True)
    assert not r_out.ok and r_out.exit_code == 5 and any("OutsideWindow" in p for p in r_out.problems)

    # CLI roundtrip
    rc = cli.main([
        "roe", "verify", str(roe_p),
        "--engagement", str(eng_p),
        "--key-registry", str(reg_p),
        "--toolkit", str(tk_p),
        "--tools", str(tools_p),
        "--licenses", str(lic_p),
        "--at", "2026-10-05T21:00:00+08:00",
        "--allow-test-keys", "--json",
    ])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True

    # Re-signed ROE missing TOOLKIT_DENYLIST & failing L-6 -> exit code 5
    roe_doc = yaml.safe_load(roe_p.read_text(encoding="utf-8"))
    roe_doc["activities"]["denied_modes"] = []
    roe_doc["legal_review"]["scope"]["component_licenses"] = {"value": False, "not_applicable_reason": "no gated tools"}
    signers_keys = [
        ("alice", crypto.load_private_pem(KEYS / "alice.TEST_ONLY.pem")),
        ("carol", crypto.load_private_pem(KEYS / "carol.TEST_ONLY.pem")),
        ("dave", crypto.load_private_pem(KEYS / "dave.TEST_ONLY.pem")),
        ("grace", crypto.load_private_pem(KEYS / "grace.TEST_ONLY.pem")),
    ]
    roe_doc["signatures"] = [crypto.sign_document(roe_doc, pid, k) for pid, k in signers_keys]
    bad_roe = tmp_path / "bad_roe.yaml"
    bad_roe.write_text(yaml.safe_dump(roe_doc, allow_unicode=True), encoding="utf-8")
    r_bad = verify_roe(bad_roe, engagement_path=eng_p, registry_path=reg_p, toolkit_path=tk_p,
                       tools_path=tools_p, licenses_path=lic_p, at="2026-10-05T21:00:00+08:00", allow_test_keys=True)
    assert not r_bad.ok and r_bad.exit_code == 5
    assert any("TOOLKIT_DENYLIST" in p for p in r_bad.problems)
    assert any("L-6" in p for p in r_bad.problems)


def test_resolve_target_enforces_scope_and_path_exclusions() -> None:
    roe = yaml.safe_load((EXAMPLES / "roe.yaml").read_text(encoding="utf-8"))

    tgt = resolve_target(roe, "https://api.staging.example.com/api/invoices/123")
    assert tgt["id"] == "tgt-staging-api"

    with pytest.raises(PolicyDenied):
        resolve_target(roe, "https://api.staging.example.com/admin/billing/42")

    # Path traversal normalization catches /api/../admin/billing/42
    with pytest.raises(PolicyDenied):
        resolve_target(roe, "https://api.staging.example.com/api/../admin/billing/42")

    with pytest.raises(ScopeViolation):
        resolve_target(roe, "https://evil.attacker.example/api/invoices")
