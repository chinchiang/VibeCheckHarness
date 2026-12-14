# SPDX-License-Identifier: Apache-2.0
"""Issue #214, item 1: `report publish` said `published` and exited 0 without sending anything, and it took
`publishing.enabled` from an engagement file nobody verified.

Now: the engagement's signatures are verified first; `publishing` is read from that verified document; a run of the
command that sent nothing says so and does not exit 0 (no publishing client is connected to the command yet)."""

from __future__ import annotations

import copy
import json
import pathlib

import pytest
import yaml
from vchlib import crypto

from vibecheck.__main__ import main as cli_main
from vibecheck.reporter import execute_publish_actions, publish_report

EXAMPLES = pathlib.Path(__file__).resolve().parents[1] / "docs" / "examples"
AT = "2026-10-15T12:00:00Z"
FP = "sha256:" + "a" * 64


@pytest.fixture
def workspace(tmp_path, keys):
    """A run with one publishable cluster, and a way to write an engagement: signed (by the example's signers, with the
    TEST ONLY keys) or left with the signatures of the original."""
    run_dir = tmp_path / "state" / "runs" / "run-pub-1"
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text(json.dumps({"run_id": "run-pub-1"}), encoding="utf-8")
    (run_dir / "clusters.json").write_text(json.dumps([{
        "cluster_id": "K-001", "fingerprint": FP, "cwe_bucket": "authz", "severity": "high",
        "canonical_location": {"file": "a.ts", "symbol": "fnA", "sink": {"line": 10}}}]), encoding="utf-8")
    (run_dir / "verdicts.json").write_text(json.dumps([
        {"cluster_id": "K-001", "status": "CONFIRMED_EXECUTABLE", "severity": "high"}]), encoding="utf-8")
    original = yaml.safe_load((EXAMPLES / "engagement.yaml").read_text(encoding="utf-8"))

    def engagement(name: str, *, enabled: bool, sign: bool) -> pathlib.Path:
        doc = copy.deepcopy(original)
        doc["publishing"] = {"enabled": enabled, "platform": "github" if enabled else None,
                             "token_scopes": ["issues:write"] if enabled else []}
        if sign:
            doc["signatures"] = [crypto.sign_document(doc, s["signer"], keys[s["signer"]]) for s in doc["signatures"]]
        path = tmp_path / name
        path.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")       # JSON is YAML
        return path

    def publish(engagement_path: pathlib.Path, *extra: str) -> list[str]:
        return ["report", "publish", "run-pub-1", "--state-dir", str(tmp_path / "state"),
                "--engagement", str(engagement_path), "--key-registry", str(EXAMPLES / "key-registry.yaml"),
                "--toolkit", str(EXAMPLES / "toolkit.yaml"), "--allow-test-keys", "--at", AT, "--json", *extra]

    return engagement, publish


def test_an_unsigned_change_cannot_turn_publishing_on(workspace, capsys):
    """The issue: `publishing.enabled: true` in a file with no valid signature was enough."""
    engagement, publish = workspace
    edited = engagement("edited.yaml", enabled=True, sign=False)          # the original's signatures, another content
    assert cli_main(publish(edited, "--dry-run")) == 4
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False and out["message"] == "engagement verification failed" and out["problems"]
    assert "actions" not in out

    bare = edited.with_name("bare.yaml")
    bare.write_text("engagement_id: eng-1\npublishing:\n  enabled: true\n  platform: github\n", encoding="utf-8")
    assert cli_main(publish(bare, "--dry-run")) == 4
    assert json.loads(capsys.readouterr().out)["ok"] is False


def test_the_keys_of_the_examples_are_refused_unless_asked_for(workspace, capsys):
    engagement, publish = workspace
    signed = engagement("on.yaml", enabled=True, sign=True)
    argv = [a for a in publish(signed, "--dry-run") if a != "--allow-test-keys"]
    assert cli_main(argv) == 4
    assert any("test_only_key" in p for p in json.loads(capsys.readouterr().out)["problems"])


def test_a_verified_engagement_decides_whether_publishing_is_on(workspace, capsys):
    engagement, publish = workspace
    assert cli_main(publish(engagement("off.yaml", enabled=False, sign=True), "--dry-run")) == 5
    off = json.loads(capsys.readouterr().out)
    assert off["ok"] is False and "disabled" in off["message"]

    assert cli_main(publish(engagement("on.yaml", enabled=True, sign=True), "--dry-run")) == 0
    on = json.loads(capsys.readouterr().out)
    assert on["ok"] is True and on["dry_run"] is True and on["message"].startswith("dry-run: 1 action(s)")
    assert [a["action"] for a in on["actions"]] == ["create"]


def test_a_run_of_the_command_that_sent_nothing_does_not_say_published(workspace, capsys):
    """The issue: without --dry-run the answer was ok, exit 0, `published: 1 action(s)`, and no HTTP call at all."""
    engagement, publish = workspace
    signed = engagement("on.yaml", enabled=True, sign=True)
    assert cli_main(publish(signed)) == 9
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False and out["exit_code"] == 9 and out["dry_run"] is False
    assert out["message"].startswith("not published: 1 action(s) planned") and not out["message"].startswith("published")
    assert [a["action"] for a in out["actions"]] == ["create"]             # what would be sent is still listed

    argv = [a for a in publish(signed) if a != "--json"]
    assert cli_main(argv) == 9
    captured = capsys.readouterr()
    assert captured.out == "" and "not published" in captured.err


def test_the_planner_does_not_use_the_word_either_and_the_executor_still_takes_its_plan():
    plan = publish_report(
        run_record={"run_id": "run-pub-1"}, engagement={"publishing": {"enabled": True, "platform": "github"}},
        clusters=[{"cluster_id": "K-001", "fingerprint": FP, "cwe_bucket": "authz", "severity": "high"}],
        verdicts=[{"cluster_id": "K-001", "status": "CONFIRMED_EXECUTABLE", "severity": "high"}])
    assert plan.ok and plan.exit_code == 0 and plan.message == "planned: 1 action(s), 0 blocked"

    class Client:
        def __init__(self):
            self.calls = []

        def create_issue(self, repo, *, title, body, labels=()):
            self.calls.append((repo, title))
            return {"number": 1, "html_url": "https://example.test/1"}

    client = Client()
    report = execute_publish_actions(plan, repo="org/app", client=client)
    assert report.executed and len(report.created_issues) == 1 and len(client.calls) == 1
