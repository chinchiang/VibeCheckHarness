# SPDX-License-Identifier: Apache-2.0
"""#109: the runtime writes a run's audit log -- the hash chain, run_created and Z3-countersigned anchors.

As in #100 the oracle is the existing validator, on a copy of the example bundle. The Z3 executor key is injected; the
tests use the TEST ONLY fixture key, and the anchor counter (Z3 state across the engagement's runs) is passed in.
"""

import json
import os
import pathlib
import shutil
import subprocess
import sys

from vchlib.bundle import load_bundle
from vchlib.checks import run_all

ROOT = pathlib.Path(__file__).resolve().parents[1]
RUN_ID = "run-2026-12-06-init"
Z3_KEY = ROOT / "tests" / "fixtures" / "TEST_ONLY_private_keys" / "z3_executor.TEST_ONLY.pem"


def bundle_copy(tmp_path):
    root = tmp_path / "bundle"
    shutil.copytree(ROOT / "docs", root / "docs")
    shutil.copyfile(ROOT / "requirements.txt", root / "requirements.txt")
    return root


def next_anchor_counter(root):
    # the Z3 executor numbers every anchor of the engagement, across all runs (E-AUDIT-ANCHOR-GAP)
    counters = [(e.get("payload") or {}).get("anchor_counter") for d in load_bundle(root).docs if d.kind == "audit-event"
                for e in (d.data or []) if e.get("event_type") == "audit_anchor"]
    return max(c for c in counters if isinstance(c, int)) + 1


def paths(root):
    examples = root / "docs" / "schemas" / "examples"
    return examples / "run.init.example.json", examples / f"audit-event.{RUN_ID}.example.jsonl"


def run_init(root, *extra):
    run_path, log_path = paths(root)
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    result = subprocess.run(
        [sys.executable, "-m", "vibecheck", "run", "init", "--root", str(root), "--run-id", RUN_ID,
         "--repo-commit", "0123456789abcdef0123456789abcdef01234567", "--trigger", "manual", "--out", str(run_path),
         "--audit-log", str(log_path), "--z3-key", str(Z3_KEY), "--anchor-counter", str(next_anchor_counter(root)),
         "--at", "2026-12-06T10:00:00+08:00", "--allow-test-keys", *extra],
        cwd=root, env=env, capture_output=True, text=True, timeout=120)
    assert (result.returncode, result.stderr) == (0, ""), result.stdout + result.stderr
    return json.loads(run_path.read_text(encoding="utf-8")), [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]


def errors_of(root):
    return [(issue.code, issue.where, issue.msg) for issue in run_all(load_bundle(root)).issues if issue.level == "error"]


def test_a_new_run_has_an_anchored_run_created_event(tmp_path):
    root = bundle_copy(tmp_path)
    run, events = run_init(root)

    assert [e["event_type"] for e in events] == ["run_created", "audit_anchor"]
    assert events[0]["payload"]["repo_commit"] == run["repo_commit"]
    assert [a["seq"] for a in run["audit_anchors"]] == [2]
    assert run["initiators"] == []                 # claims come later (claim_run), each signed by its person
    assert errors_of(root) == []


def codes_on_the_new_log(root):
    return {code for code, where, _ in errors_of(root) if RUN_ID in where or "run.init" in where}


def rewrite_log(root, edit):
    _, log_path = paths(root)
    lines = log_path.read_text(encoding="utf-8").splitlines()
    log_path.write_text("".join(line + "\n" for line in edit(lines)), encoding="utf-8")


def test_a_rewritten_line_breaks_the_chain(tmp_path):
    root = bundle_copy(tmp_path)
    run_init(root)
    rewrite_log(root, lambda lines: [lines[0].replace("0123456789abcdef", "fedcba9876543210")] + lines[1:])
    assert "E-AUDIT-CHAIN" in codes_on_the_new_log(root)


def test_a_dropped_line_breaks_the_numbering(tmp_path):
    root = bundle_copy(tmp_path)
    run_init(root)
    rewrite_log(root, lambda lines: lines[1:])
    assert "E-AUDIT-SEQ" in codes_on_the_new_log(root)


def test_an_anchor_signed_with_another_key_is_refused(tmp_path):
    root = bundle_copy(tmp_path)
    run_init(root, "--z3-key", str(Z3_KEY.with_name("alice.TEST_ONLY.pem")))
    assert "E-AUDIT-ANCHOR-SIG" in codes_on_the_new_log(root)


def test_a_skipped_anchor_number_is_a_gap(tmp_path):
    root = bundle_copy(tmp_path)
    run_init(root, "--anchor-counter", str(next_anchor_counter(root) + 1))
    assert "E-AUDIT-ANCHOR-GAP" in {code for code, _, _ in errors_of(root)}


def test_a_reopened_log_continues_its_chain_and_numbering(tmp_path):
    # the next node opens the same log: seq and prev_hash continue from its last line, and a second anchor follows
    sys.path.insert(0, str(ROOT / "src"))
    from vibecheck.audit import AuditWriter
    from vibecheck.keys.crypto import load_private_pem

    root = bundle_copy(tmp_path)
    run_path, log_path = paths(root)
    counter = next_anchor_counter(root)
    run, _ = run_init(root)
    writer = AuditWriter(log_path, run_id=RUN_ID, engagement_id=run["engagement_id"], data_class=run["data_class"])
    writer.append("config_loaded", ts="2026-12-06T10:01:00+08:00", actor={"kind": "system", "id": "run-controller"},
                  node="G0a", zone="Z1", idempotency_key=f"{RUN_ID}:G0a:config_loaded:1", payload={"file": "toolkit.yaml"})
    run["audit_anchors"].append(writer.anchor(ts="2026-12-06T10:01:00+08:00", node="G0a", zone="Z1", reason="config_loaded",
                                              anchor_counter=counter + 1, key=load_private_pem(Z3_KEY)))
    run_path.write_text(json.dumps(run, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    events = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert [(e["seq"], e["event_type"]) for e in events] == [(1, "run_created"), (2, "audit_anchor"), (3, "config_loaded"), (4, "audit_anchor")]
    assert errors_of(root) == []
