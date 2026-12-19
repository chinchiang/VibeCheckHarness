# SPDX-License-Identifier: Apache-2.0
"""Issue #258 (PR A): every run of the graph is started, and goes on, with the anchor countersigner, and every status
change of its log names the status it leaves.

Before: a white-box run started without a countersigner (`run start` with no --z3-key) COMPLETED with no run_end anchor
(E-AUDIT-TAIL; an anchor needs Z3's countersignature, E-AUDIT-ANCHOR-SIG), and the last node wrote its status change
with no `from` (E-RUN-STATUS). The M2 graph wrote `to: COMPLETED` even for a run it left WAITING_GATE. A run whose
nodes had all run, with only its run_end anchor pending, could be aborted, and the abort rewrote the end it had.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from test_graph_g1_g0b import Graph, outcome
from test_issue_214_run_end_order import (LANE_A, RUN, AtRunEnd, Unavailable, abort, events, log_path, resume, start,
                                         state_of, z3)

from vibecheck import __main__ as cli
from vibecheck.gateway import BudgetTracker, ModelGateway, RecordedTransport, TransportResponse
from vibecheck.graph import build_m1_graph, default_sqlite_checkpointer, new_run_state, run_m2_graph
from vibecheck.nodes import AgentBinding
from vibecheck.runs.manifest import init_run

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "docs" / "examples"
KEYS = ROOT / "tests" / "fixtures" / "TEST_ONLY_private_keys"
AT = "2026-10-15T12:00:00Z"
COMMIT = "a" * 40
# what a run without the countersigner could never pass, and what the change of this issue is about
ANCHORED = {"E-AUDIT-TAIL", "E-AUDIT-ANCHOR-SIG", "E-RUN-STATUS"}


def status_changes(log: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [event["payload"] for event in log if event["event_type"] == "run_status_changed"]


# ------------------------------------------------------------------ no countersigner, no run

@pytest.mark.parametrize("plan", ["white_box", "black_box"])
def test_a_run_without_the_countersigner_is_not_started(tmp_path, plan):
    graph = Graph(tmp_path)
    result = graph.start(plan=plan, countersigner=None)
    assert outcome(result) == (False, None, 3)
    assert "countersigner" in result.message and "run_end anchor" in result.message
    assert not (graph.state_dir / "runs").exists()


def test_the_command_without_the_countersigner_starts_nothing(tmp_path, capsys):
    arguments = ["run", "start", "--state-dir", str(tmp_path), "--run-id", RUN, "--root", str(ROOT),
                 "--engagement", str(EXAMPLES / "engagement.yaml"), "--key-registry", str(EXAMPLES / "key-registry.yaml"),
                 "--toolkit", str(EXAMPLES / "toolkit.yaml"), "--repo", str(tmp_path), "--commit", COMMIT,
                 "--sign", "--signer", "alice", "--key", str(KEYS / "alice.TEST_ONLY.pem"), "--at", AT,
                 "--allow-test-keys", "--json"]
    assert cli.main(arguments) == 3
    printed = json.loads(capsys.readouterr().out)
    assert (printed["ok"], printed["status"]) == (False, None) and "countersigner" in printed["message"]
    assert not (tmp_path / "runs").exists()


def test_a_run_is_not_resumed_without_the_countersigner(tmp_path):
    """The resume would run m1_finish and end the run with no anchor: it is refused before any node runs."""
    finished: list[str] = []
    assert start(tmp_path, **LANE_A, stop_after_node="run_init").status == "RUNNING"
    lines = events(tmp_path)
    checkpoints = len(default_sqlite_checkpointer(tmp_path).list_checkpoints(RUN))
    try:
        result = resume(tmp_path, on_m1_finish=lambda state: finished.append(state.run_id))
    except ValueError as exc:       # build_m1_graph refuses a graph without the countersigner; resume_run must say so
        pytest.fail(f"resume_run raised {exc!r}")
    assert (result.ok, result.status, result.exit_code) == (False, "RUNNING", 3)
    assert "countersigner" in result.message
    assert (events(tmp_path), finished) == (lines, [])
    assert len(default_sqlite_checkpointer(tmp_path).list_checkpoints(RUN)) == checkpoints
    # the control: with it, the run goes on and is closed with its anchor
    done = resume(tmp_path, countersigner=z3(tmp_path))
    assert (done.ok, done.status, finished) == (True, "COMPLETED", [])
    assert events(tmp_path)[-1]["payload"].get("reason") == "run_end"


# ------------------------------------------------------------------ a run whose end is decided is not aborted

def test_a_run_that_waits_for_its_run_end_anchor_is_not_aborted(tmp_path):
    """Every node ran; Z3 could not be reached, so the run is SUSPENDED with COMPLETED pending. An abort would rewrite
    that end: it is refused, nothing is written, and the resume ends the run COMPLETED."""
    assert start(tmp_path, **LANE_A, countersigner=AtRunEnd(Unavailable(), z3(tmp_path))).status == "SUSPENDED"
    lines = events(tmp_path)
    refused = abort(tmp_path, countersigner=z3(tmp_path))
    assert (refused.ok, refused.status, refused.exit_code) == (False, "SUSPENDED", 7)
    assert "ends COMPLETED" in refused.message and "run_end anchor" in refused.message
    assert events(tmp_path) == lines
    assert not (tmp_path / "runs" / RUN / "kill_switch.json").exists()
    assert (state_of(tmp_path).get("pending_close") or {}).get("status") == "COMPLETED"
    done = resume(tmp_path, countersigner=z3(tmp_path), signer_id="alice", signer_key_path=KEYS / "alice.TEST_ONLY.pem")
    assert (done.ok, done.status) == (True, "COMPLETED")


# ------------------------------------------------------------------ what the validator says

def test_a_white_box_run_has_its_anchor_and_every_change_names_where_it_comes_from(tmp_path):
    """What a run without the countersigner could never pass is gone; and since #258's second part (its G0a decision,
    its anchored claim, its invariants pinned at G1) the validator reports nothing at all on a white-box run."""
    graph = Graph(tmp_path)
    assert outcome(graph.start(plan="white_box")) == (True, "WAITING_GATE", 0)
    assert outcome(graph.approve()) == (True, "COMPLETED", 0)
    changes = status_changes(graph.events())
    assert [(change.get("from"), change.get("to")) for change in changes] == [("RUNNING", "COMPLETED")]
    assert [(code, where, message) for code, where, message in graph.errors() if code in ANCHORED] == []
    assert graph.errors() == []


# ------------------------------------------------------------------ the graph called directly

def test_the_last_node_without_a_deferred_close_writes_where_the_run_comes_from(tmp_path):
    """build_m1_graph can still be called without `defer_close`: the status change its last node writes names the
    status it leaves. #258, second part: it needs the root and the countersigner (its gates are anchored); a Lane A run
    gets to its last node without a gate to approve."""
    record = init_run(ROOT, run_id=RUN, repo_commit=COMMIT, trigger="pull_request", plan="white_box", run_kind="lane_a",
                      pr_origin="same_repo")
    arguments: dict[str, Any] = {
        "state_dir": tmp_path, "engagement_path": EXAMPLES / "engagement.yaml",
        "key_registry_path": EXAMPLES / "key-registry.yaml", "toolkit_path": EXAMPLES / "toolkit.yaml",
        "checkpointer": default_sqlite_checkpointer(tmp_path), "allow_test_keys": True, "at": AT}
    for missing in ({"root": ROOT}, {"countersigner": z3(tmp_path)}):
        with pytest.raises(ValueError, match="root and the countersigner"):
            build_m1_graph(**arguments, lane_a=True, **missing)
    graph = build_m1_graph(**arguments, lane_a=True, root=ROOT, countersigner=z3(tmp_path))
    state = new_run_state(record, repo_path=str(tmp_path), at=AT)
    final = graph.invoke(state, thread_id=RUN, durability="sync")
    assert final.status == "COMPLETED"
    log = [json.loads(line) for line in log_path(tmp_path).read_text(encoding="utf-8").splitlines() if line.strip()]
    assert [(change.get("from"), change.get("to")) for change in status_changes(log)] == [("RUNNING", "COMPLETED")]


# ------------------------------------------------------------------ the M2 graph

def m2_run(tmp_path: Path, responses: list[TransportResponse], budget: float = 5.0) -> tuple[Any, list[dict[str, Any]]]:
    """An M2 white-box run of the example configuration (tests/test_phase3a_runtime_wiring.py), with these answers and
    this budget (USD)."""
    transport = RecordedTransport()
    for response in responses:
        transport.enqueue(response)
    gateway = ModelGateway(
        engagement={"allowed_models": {"P": ["g_flash", "a_claude", "o_codex"]}, "providers": []},
        models={"g_flash": {"family": "google", "data_classes": ["P"], "litellm": "gemini/flash"},
                "a_claude": {"family": "anthropic", "data_classes": ["P"], "litellm": "anthropic/claude"},
                "o_codex": {"family": "openai", "data_classes": ["P"], "litellm": "openai/codex"}},
        toolkit={"z4_model_hosts": []}, transport=transport, budget=BudgetTracker(max_cost_usd=5.0))
    config = tmp_path / "config"
    config.mkdir()
    for source in EXAMPLES.glob("*.yaml"):
        (config / source.name).write_bytes(source.read_bytes())
    engagement = (config / "engagement.yaml").read_text(encoding="utf-8")
    (config / "engagement.yaml").write_text(
        engagement.replace("engagement_id: eng-acme-invoices-2026q4\n", "engagement_id: eng-m2\n")
        .replace("\ndata_class: C\n", "\ndata_class: P\n"), encoding="utf-8")
    state_dir = tmp_path / "state"
    result = run_m2_graph(
        state_dir=state_dir, run_id="run-m2-258", root=tmp_path, config_dir="config", engagement_id="eng-m2",
        repo_commit=COMMIT, gateway=gateway, max_cost_usd=budget, data_class="P", redaction_map_ref="sha256:" + "1" * 64,
        inventory_summary={"files": ["app/notes.py"]},
        slices=[{"slice_id": "SL-1", "entry_points": [], "facets": ["authz"],
                 "files": [{"path": "app/notes.py", "content": "def get_note(i): return db.get(i)"}]}],
        drafter=AgentBinding("w05", "invariants_drafter", "g_flash", "google", "gemini"),
        reviewers=[AgentBinding("w2-g", "reviewer", "g_flash", "google", "gemini", weight=0.5),
                   AgentBinding("w2-a", "reviewer", "a_claude", "anthropic", "claude", weight=0.5)],
        verifiers=[AgentBinding("w3-o", "verifier", "o_codex", "openai", "gpt", weight=0.8)],
        calibration={"result": {"thresholds": {"theta_confirm": {"value": 0.6}}}})
    path = state_dir / "runs" / "run-m2-258" / "audit.jsonl"
    return result, [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def finding() -> TransportResponse:
    return TransportResponse(content=json.dumps({"findings": [{"file": "app/notes.py", "symbol": "get_note", "line_start": 5,
                                                               "line_end": 8, "cwe_bucket": "authz", "summary": "IDOR"}]}),
                             cost_usd=0.01)


def test_an_m2_run_that_completes_says_where_it_comes_from(tmp_path):
    invariants = TransportResponse(content=json.dumps({"invariants": [
        {"invariant_id": "INV-1", "title": "Authz", "cwe_bucket": "authz", "description": "Check owner"}]}), cost_usd=0.01)
    vote = TransportResponse(content=json.dumps({"stance": "support", "confidence": 0.95, "rationale": "Confirmed"}),
                             cost_usd=0.01)
    result, log = m2_run(tmp_path, [invariants, finding(), finding(), vote])
    assert result.status == "COMPLETED"
    assert [(change.get("from"), change.get("to")) for change in status_changes(log)] == [("RUNNING", "COMPLETED")]


def test_an_m2_run_left_waiting_at_a_gate_is_not_written_completed(tmp_path):
    """No budget for the first call: the run waits at GB. The log said COMPLETED, with no `from`."""
    result, log = m2_run(tmp_path, [], budget=0.000001)
    assert result.status == "WAITING_GATE"
    assert [(change.get("from"), change.get("to")) for change in status_changes(log)] == [("RUNNING", "WAITING_GATE")]
