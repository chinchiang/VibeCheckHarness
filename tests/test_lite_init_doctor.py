# SPDX-License-Identifier: Apache-2.0
"""Regression tests for `vibecheck init` and `vibecheck doctor` (docs/08 section 11.20; BL-70; #144)."""

from __future__ import annotations

import json
import os
import shutil
import stat
from pathlib import Path

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vchlib.bundle import load_bundle
from vchlib.checks import run_all
from vchlib.mvp0a import ScanRequest, check_approval
from vibecheck import __main__ as cli
from vibecheck.keys import crypto, registry as key_registry
from vibecheck.lite import (
    ConfirmationRequiredError,
    DirectoryExistsError,
    KeyLocationError,
    LiteInitError,
    ModeRequiredError,
    PassphraseRequiredError,
    doctor_check,
    init_single_host,
)

ROOT = Path(__file__).resolve().parents[1]
PASS = b"correct-horse-battery-staple"
AT = "2026-10-01T10:00:00+00:00"
FAKE_COMMIT = "0123456789abcdef0123456789abcdef01234567"


def _make_validator_root(tmp_path: Path, mode: str) -> tuple[Path, Path, Path]:
    """Create a standalone repo-shaped directory with docs/schemas + requirements.txt and run init_single_host into docs/examples."""
    bundle_root = tmp_path / f"bundle_{mode}"
    shutil.copytree(ROOT / "docs" / "schemas", bundle_root / "docs" / "schemas", ignore=shutil.ignore_patterns("examples"))
    (bundle_root / "docs" / "schemas" / "examples").mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "requirements.txt", bundle_root / "requirements.txt")
    cfg_dir = bundle_root / "docs" / "examples"
    key_dir = tmp_path / f"keys_{mode}"
    init_single_host(
        cfg_dir,
        key_dir=key_dir,
        person_id="alice",
        repo_url="https://git.example.local/acme/app",
        repo_owner="ACME",
        engagement_id="eng-lite-test-001",
        mode=mode,
        passphrase=PASS,
        confirm=True,
        registry_location="docs/examples/key-registry.yaml",
        tools_location="docs/examples/tools.yaml",
        at=AT,
    )
    return bundle_root, cfg_dir, key_dir


@pytest.mark.parametrize("mode", ["self-hosted", "public"])
def test_init_generates_three_encrypted_keys_and_valid_single_host_bundle(tmp_path: Path, mode: str) -> None:
    bundle_root, cfg_dir, key_dir = _make_validator_root(tmp_path, mode)

    for fname in ("org_root.pem", "alice.pem", "z3-executor.pem"):
        kpath = key_dir / fname
        assert kpath.is_file()
        raw = kpath.read_bytes()
        assert crypto.is_encrypted_pem(raw)
        if os.name == "posix":
            assert stat.S_IMODE(kpath.stat().st_mode) == 0o600
        loaded = crypto.load_private_pem(kpath, PASS)
        assert isinstance(loaded, Ed25519PrivateKey)
        assert key_registry.test_only_private_name(loaded) is None

    eng = yaml.safe_load((cfg_dir / "engagement.yaml").read_text(encoding="utf-8"))
    assert eng["assurance_profile"] == "lite"
    assert eng["deployment_profile"] == "single_host"
    assert eng["role_consolidation"]["acknowledged"] is True
    assert eng["data_class"] == ("P" if mode == "public" else "C")

    report = run_all(load_bundle(bundle_root), real_run=True)
    # A freshly initialized config bundle has no example run records yet; only E-SCHEMA-NO-EXAMPLE is expected.
    non_example_errors = [e for e in report.errors if e.code != "E-SCHEMA-NO-EXAMPLE"]
    assert non_example_errors == [], non_example_errors


def test_init_static_mode_passes_mvp0a_approval(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    cfg_dir = tmp_path / "cfg"
    key_dir = tmp_path / "keys"
    init_single_host(
        cfg_dir,
        key_dir=key_dir,
        person_id="alice",
        repo_url=repo.as_uri(),
        repo_owner="Alice",
        engagement_id="eng-lite-static-001",
        mode="static",
        passphrase=PASS,
        confirm=True,
        mvp0a_scope={"repo_uri": repo.as_uri(), "commit": FAKE_COMMIT},
    )
    eng = yaml.safe_load((cfg_dir / "engagement.yaml").read_text(encoding="utf-8"))
    assert eng["data_class"] == "C"
    assert eng["allowed_models"]["C"] == []
    assert eng["lane_a_model"] is None

    approval = check_approval(ScanRequest(config=cfg_dir, repository=repo, commit=FAKE_COMMIT, output=tmp_path / "out"))
    assert approval.repository == repo.resolve()


def test_init_without_mode_fails_closed_with_c_guidance(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cfg_dir = tmp_path / "cfg"
    key_dir = tmp_path / "keys"
    with pytest.raises(ModeRequiredError) as exc:
        init_single_host(
            cfg_dir,
            key_dir=key_dir,
            person_id="alice",
            repo_url="https://git.example.local/app",
            repo_owner="Alice",
            engagement_id="eng-lite-001",
            mode=None,
            passphrase=PASS,
            confirm=True,
        )
    assert exc.value.exit_code == 5
    msg = str(exc.value)
    assert "C 級" in msg and "public" in msg and "self-hosted" in msg and "static" in msg
    assert not cfg_dir.exists()

    rc = cli.main(["init", "--dir", str(cfg_dir), "--key-dir", str(key_dir)])
    assert rc == 5
    err = capsys.readouterr().err
    assert "fail-closed" in err and "--mode public" in err and "--mode self-hosted" in err and "--mode static" in err


def test_init_refuses_overwrite_existing_dir(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "cfg"
    key_dir = tmp_path / "keys"
    init_single_host(
        cfg_dir,
        key_dir=key_dir,
        person_id="alice",
        repo_url="https://git.example.local/app",
        repo_owner="Alice",
        engagement_id="eng-lite-001",
        mode="static",
        passphrase=PASS,
        confirm=True,
        at=AT,
    )
    before = (cfg_dir / "engagement.yaml").read_text(encoding="utf-8")
    with pytest.raises(DirectoryExistsError) as exc:
        init_single_host(
            cfg_dir,
            key_dir=tmp_path / "keys2",
            person_id="alice",
            repo_url="https://git.example.local/app",
            repo_owner="Alice",
            engagement_id="eng-lite-002",
            mode="static",
            passphrase=PASS,
            confirm=True,
            at=AT,
        )
    assert exc.value.exit_code == 7
    assert (cfg_dir / "engagement.yaml").read_text(encoding="utf-8") == before


def test_init_refuses_key_dir_inside_config_dir(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "cfg"
    with pytest.raises(KeyLocationError) as exc:
        init_single_host(
            cfg_dir,
            key_dir=cfg_dir / "keys",
            person_id="alice",
            repo_url="https://git.example.local/app",
            repo_owner="Alice",
            engagement_id="eng-lite-001",
            mode="static",
            passphrase=PASS,
            confirm=True,
            at=AT,
        )
    assert exc.value.exit_code == 5


def test_init_refuses_empty_passphrase_and_unconfirmed_draft(tmp_path: Path) -> None:
    with pytest.raises(PassphraseRequiredError) as exc_p:
        init_single_host(
            tmp_path / "cfg1",
            key_dir=tmp_path / "keys1",
            person_id="alice",
            repo_url="https://git.example.local/app",
            repo_owner="Alice",
            engagement_id="eng-lite-001",
            mode="static",
            passphrase=b"   ",
            confirm=True,
            at=AT,
        )
    assert exc_p.value.exit_code == 2

    cfg2 = tmp_path / "cfg2"
    with pytest.raises(ConfirmationRequiredError) as exc_c:
        init_single_host(
            cfg2,
            key_dir=tmp_path / "keys2",
            person_id="alice",
            repo_url="https://git.example.local/app",
            repo_owner="Alice",
            engagement_id="eng-lite-001",
            mode="static",
            passphrase=PASS,
            confirm=False,
            at=AT,
        )
    assert exc_c.value.exit_code == 5
    assert not (cfg2 / "engagement.yaml").exists()


def test_init_public_package_registry_requires_https(tmp_path: Path) -> None:
    with pytest.raises(LiteInitError) as exc:
        init_single_host(
            tmp_path / "cfg_http",
            key_dir=tmp_path / "keys_http",
            person_id="alice",
            repo_url="https://git.example.local/app",
            repo_owner="Alice",
            engagement_id="eng-lite-001",
            mode="static",
            passphrase=PASS,
            confirm=True,
            public_package_registry="http://registry.npmjs.org",
            at=AT,
        )
    assert exc.value.exit_code == 2

    cfg_https = tmp_path / "cfg_https"
    init_single_host(
        cfg_https,
        key_dir=tmp_path / "keys_https",
        person_id="alice",
        repo_url="https://git.example.local/app",
        repo_owner="Alice",
        engagement_id="eng-lite-001",
        mode="static",
        passphrase=PASS,
        confirm=True,
        public_package_registry="https://registry.npmjs.org",
        at=AT,
    )
    eng = yaml.safe_load((cfg_https / "engagement.yaml").read_text(encoding="utf-8"))
    assert eng["public_package_registry"] == "https://registry.npmjs.org"


def test_doctor_healthy_bundle_and_container_checks(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "cfg"
    key_dir = tmp_path / "keys"
    init_single_host(
        cfg_dir,
        key_dir=key_dir,
        person_id="alice",
        repo_url="https://git.example.local/app",
        repo_owner="Alice",
        engagement_id="eng-lite-001",
        mode="self-hosted",
        passphrase=PASS,
        confirm=True,
        at=AT,
    )
    ok_rep = doctor_check(cfg_dir, key_dir=key_dir, require_container=True, at=AT, which=lambda name: "/usr/bin/docker" if name == "docker" else None)
    assert ok_rep.exit_code == 0, ok_rep.checks
    assert all(c.status == "ok" for c in ok_rep.checks)

    no_rt = doctor_check(cfg_dir, key_dir=key_dir, require_container=True, at=AT, which=lambda _: None)
    assert no_rt.exit_code == 9
    assert any(c.name == "container_runtime" and c.status == "fail" for c in no_rt.checks)

    warn_rt = doctor_check(cfg_dir, key_dir=key_dir, require_container=False, at=AT, which=lambda _: None)
    assert warn_rt.exit_code == 0
    assert any(c.name == "container_runtime" and c.status == "warn" for c in warn_rt.checks)


def test_doctor_catches_unencrypted_key_and_open_permissions(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "cfg"
    key_dir = tmp_path / "keys"
    init_single_host(
        cfg_dir,
        key_dir=key_dir,
        person_id="alice",
        repo_url="https://git.example.local/app",
        repo_owner="Alice",
        engagement_id="eng-lite-001",
        mode="static",
        passphrase=PASS,
        confirm=True,
        at=AT,
    )

    if os.name == "posix":
        os.chmod(key_dir / "alice.pem", 0o644)
        rep_perm = doctor_check(cfg_dir, key_dir=key_dir, require_container=False, at=AT)
        assert rep_perm.exit_code == 5
        assert any(c.name == "key:alice" and "permissions" in c.detail for c in rep_perm.checks)
        os.chmod(key_dir / "alice.pem", 0o600)

    (key_dir / "z3-executor.pem").write_bytes(crypto.new_private_pem())
    if os.name == "posix":
        os.chmod(key_dir / "z3-executor.pem", 0o600)
    rep_plain = doctor_check(cfg_dir, key_dir=key_dir, require_container=False, at=AT)
    assert rep_plain.exit_code == 5
    assert any(c.name == "key:z3-executor" and "NOT encrypted" in c.detail for c in rep_plain.checks)


def test_doctor_catches_tampered_config_pin_and_broken_signature(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "cfg"
    key_dir = tmp_path / "keys"
    init_single_host(
        cfg_dir,
        key_dir=key_dir,
        person_id="alice",
        repo_url="https://git.example.local/app",
        repo_owner="Alice",
        engagement_id="eng-lite-001",
        mode="self-hosted",
        passphrase=PASS,
        confirm=True,
        at=AT,
    )

    # Tamper with unsigned config -> config_pins mismatch (exit code 8)
    models_path = cfg_dir / "models.yaml"
    orig_models = models_path.read_text(encoding="utf-8")
    models = yaml.safe_load(orig_models)
    models["gpt_oss_self"]["usable_ctx"] = 64_000
    models_path.write_text(yaml.safe_dump(models, allow_unicode=True), encoding="utf-8")
    rep_pin = doctor_check(cfg_dir, key_dir=key_dir, require_container=False, at=AT)
    assert rep_pin.exit_code == 8
    assert any(c.name == "config_pins" and c.status == "fail" for c in rep_pin.checks)
    models_path.write_text(orig_models, encoding="utf-8")

    # Tamper with signed engagement -> signature failure (exit code 4)
    eng_path = cfg_dir / "engagement.yaml"
    orig_eng = eng_path.read_text(encoding="utf-8")
    eng = yaml.safe_load(orig_eng)
    eng["purpose"] = "tampered purpose"
    eng_path.write_text(yaml.safe_dump(eng, allow_unicode=True), encoding="utf-8")
    rep_sig = doctor_check(cfg_dir, key_dir=key_dir, require_container=False, at=AT)
    assert rep_sig.exit_code == 4
    assert any(c.name == "engagement_signature" and c.status == "fail" for c in rep_sig.checks)
    eng_path.write_text(orig_eng, encoding="utf-8")

    # Invalid YAML in unsigned config -> exit code 3
    models_path.write_text("gpt_oss_self: [unclosed", encoding="utf-8")
    rep_cfg = doctor_check(cfg_dir, key_dir=key_dir, require_container=False, at=AT)
    assert rep_cfg.exit_code == 3


def test_cli_init_and_doctor_roundtrip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    cfg_dir = tmp_path / "lite_cfg"
    key_dir = tmp_path / "lite_keys"
    monkeypatch.setenv(cli.PASSPHRASE_ENV, PASS.decode("utf-8"))

    rc_init = cli.main([
        "init",
        "--dir", str(cfg_dir),
        "--key-dir", str(key_dir),
        "--person", "alice",
        "--mode", "self-hosted",
        "--at", AT,
        "--confirm",
        "--json",
    ])
    assert rc_init == 0
    init_out = json.loads(capsys.readouterr().out)
    assert init_out["mode"] == "self-hosted"
    assert init_out["data_class"] == "C"
    assert set(init_out["keys"]) == {"org_root", "alice", "z3-executor"}

    rc_doc = cli.main([
        "doctor",
        "--dir", str(cfg_dir),
        "--key-dir", str(key_dir),
        "--allow-no-container",
        "--at", AT,
        "--json",
    ])
    assert rc_doc == 0
    doc_out = json.loads(capsys.readouterr().out)
    assert doc_out["exit_code"] == 0


def _cli_default_bundle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> tuple[Path, Path]:
    """A repo-shaped directory whose docs/examples comes from `vibecheck init` with its default --registry-location / --tools-location."""
    bundle_root = tmp_path / "bundle_cli"
    shutil.copytree(ROOT / "docs" / "schemas", bundle_root / "docs" / "schemas", ignore=shutil.ignore_patterns("examples"))
    (bundle_root / "docs" / "schemas" / "examples").mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "requirements.txt", bundle_root / "requirements.txt")
    cfg_dir = bundle_root / "docs" / "examples"
    monkeypatch.setenv(cli.PASSPHRASE_ENV, PASS.decode("utf-8"))
    rc = cli.main([
        "init", "--dir", str(cfg_dir), "--key-dir", str(tmp_path / "keys_cli"), "--person", "alice",
        "--mode", "self-hosted", "--at", AT, "--confirm", "--json",
    ])
    capsys.readouterr()
    assert rc == 0
    return bundle_root, cfg_dir


def _codes_and_msgs(bundle_root: Path) -> list[tuple[str, str]]:
    try:
        report = run_all(load_bundle(bundle_root), real_run=True)
    except Exception as exc:                                   # a crash must read as a failed assertion, not as an error
        pytest.fail(f"validator crashed: {exc!r}")
    return [(e.code, e.msg) for e in report.errors if e.code != "E-SCHEMA-NO-EXAMPLE"]


def test_cli_init_defaults_pass_the_validator(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """Issue #144-4: the default init output names its registries relative to the configuration directory; the validator must find them there."""
    bundle_root, cfg_dir = _cli_default_bundle(tmp_path, monkeypatch, capsys)
    toolkit = yaml.safe_load((cfg_dir / "toolkit.yaml").read_text(encoding="utf-8"))
    assert toolkit["key_registry"]["location"] == "key-registry.yaml"
    assert toolkit["tool_registry_ref"] == "tools.yaml"
    assert _codes_and_msgs(bundle_root) == []


def test_validator_still_reports_a_registry_reference_that_resolves_nowhere(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """The directory-relative lookup must not accept a reference that exists neither under the root nor beside toolkit.yaml."""
    bundle_root, cfg_dir = _cli_default_bundle(tmp_path, monkeypatch, capsys)
    (cfg_dir / "tools.yaml").rename(cfg_dir / "tools-moved.yaml")
    found = _codes_and_msgs(bundle_root)
    assert ("E-TOOLKIT", "tool_registry_ref tools.yaml does not exist") in found, found

    bundle_root2, cfg_dir2 = _cli_default_bundle(tmp_path / "second", monkeypatch, capsys)
    text = (cfg_dir2 / "toolkit.yaml").read_text(encoding="utf-8")
    assert "location: key-registry.yaml" in text
    (cfg_dir2 / "toolkit.yaml").write_text(text.replace("location: key-registry.yaml", "location: ../key-registry.yaml"), encoding="utf-8")
    found2 = _codes_and_msgs(bundle_root2)
    assert ("E-KR-LOCATION", "key registry ../key-registry.yaml does not exist") in found2, found2
    # a reference may not climb out of the bundle either
    outside = bundle_root2.parent / "outside.yaml"
    outside.write_text("x: 1\n", encoding="utf-8")
    (cfg_dir2 / "toolkit.yaml").write_text(text.replace("location: key-registry.yaml", "location: ../../../outside.yaml"), encoding="utf-8")
    found3 = _codes_and_msgs(bundle_root2)
    assert ("E-KR-LOCATION", "key registry ../../../outside.yaml does not exist") in found3, found3
