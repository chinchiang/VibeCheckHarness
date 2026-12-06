# SPDX-License-Identifier: Apache-2.0
"""#100: `vibecheck run init` writes the run manifest of docs/08 section 11.13 (BL-22/23, the writing side).

The oracle is the existing validator: the new run record goes into a copy of the example bundle, and the whole bundle
must still validate with no errors. The runtime computes the record on its own (vibecheck.keys), so a wrong derivation
shows up there.
"""

import json
import os
import pathlib
import shutil
import subprocess
import sys

import pytest
from vchlib.bundle import load_bundle
from vchlib.checks import run_all

ROOT = pathlib.Path(__file__).resolve().parents[1]


def bundle_copy(tmp_path):
    root = tmp_path / "bundle"
    shutil.copytree(ROOT / "docs", root / "docs")
    shutil.copyfile(ROOT / "requirements.txt", root / "requirements.txt")     # the validator checks it against licenses.yaml
    return root


def run_init(root, *extra):
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    out = root / "docs" / "schemas" / "examples" / "run.init.example.json"
    result = subprocess.run(
        [sys.executable, "-m", "vibecheck", "run", "init", "--root", str(root), "--run-id", "run-2026-12-06-init",
         "--repo-commit", "0123456789abcdef0123456789abcdef01234567", "--trigger", "manual", "--initiator", "alice",
         "--out", str(out), *extra],
        cwd=root, env=env, capture_output=True, text=True, timeout=120)
    assert (result.returncode, result.stderr) == (0, ""), result.stdout + result.stderr
    return json.loads(out.read_text(encoding="utf-8"))


def errors_of(root):
    return [(issue.code, issue.where, issue.msg) for issue in run_all(load_bundle(root)).issues if issue.level == "error"]


def test_a_white_box_run_starts_with_a_manifest_the_validator_accepts(tmp_path):
    root = bundle_copy(tmp_path)
    run = run_init(root)

    assert run["config_refs"]["invariants"] == {"state": "pending", "expected_node": "G1"}
    assert run["config_refs"]["seed_manifest"]["state"] == "not_applicable"
    assert run["config_refs"]["models"]["path"] == "docs/examples/models.yaml"
    assert (run["rule_version"], run["status"], run["current_node"]) == ("05-v0.17", "RUNNING", "run_init")
    assert errors_of(root) == []


def test_a_run_with_planned_b_stages_waits_for_its_seed_manifest(tmp_path):
    root = bundle_copy(tmp_path)
    run = run_init(root, "--plan", "black_box")

    assert run["config_refs"]["seed_manifest"] == {"state": "pending", "expected_node": "G0b"}
    assert run["config_refs"]["invariants"] == {"state": "pending", "expected_node": "G1"}
    assert errors_of(root) == []


@pytest.mark.parametrize("tamper, code", [
    (lambda run: run["config_refs"]["models"].update(sha256="sha256:" + "0" * 64), "E-DERIVED"),
    (lambda run: run["config_refs"].update(invariants=None), "E-SCHEMA"),           # a bare null: the schema refuses it first
    (lambda run: run["config_refs"].update(invariants={"state": "pending", "expected_node": "G0b"}), "E-RUN-CONFIG"),
])
def test_the_validator_rejects_a_manifest_with_a_wrong_config_ref(tmp_path, tamper, code):
    # the oracle must be able to fail: a stale hash or a reference that does not say what state it is in is reported
    root = bundle_copy(tmp_path)
    run = run_init(root)
    tamper(run)
    (root / "docs" / "schemas" / "examples" / "run.init.example.json").write_text(json.dumps(run), encoding="utf-8")
    assert code in {c for c, where, _ in errors_of(root) if "run.init.example.json" in where}
