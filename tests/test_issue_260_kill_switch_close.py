# SPDX-License-Identifier: Apache-2.0
"""A run the kill switch stopped inside the graph is ended by `run resume`, also when the process died first (#260).

Before: the graph that saw the kill switch at a node boundary (graph.lgapi) checkpointed the run as ABORTED, with no
pending_close, and runner._close_run wrote the status change and the run_end anchor after it. A process that died in
between left a checkpoint in a terminal status and a log still RUNNING, with no kill_switch line: `run resume` and
`run abort` refused it (exit 7), and nothing ever ended it (E-AUDIT-TAIL, E-RUN-STATUS). The time of its end was taken
again at every try, so a request Z3 had signed was not the same request when sent again.

Now the kill switch is a pending_close, as G0a, G1 and COMPLETED are: the run keeps its status, the end (ABORTED, the
reason and its time) is in the checkpoint before Z3 is asked, and the kill_switch line is written once, with the key
`run abort` writes it with. A run left terminal with no pending_close by the graph before this is ended by `run resume`
too: its end is checkpointed first, and no node runs again.
"""

from __future__ import annotations

from typing import Any

import pytest
from test_issue_214_run_end_order import (
    LANE_A,
    RUN,
    AtRunEnd,
    DiesAfterTheSignature,
    DiesBeforeAsking,
    Killed,
    abort,
    changes,
    events,
    every_change_is_a_legal_transition,
    resume,
    start,
    state_of,
    the_log_verifies,
    the_record_is_the_one_the_last_checkpoint_hashed,
    z3,
)

from vibecheck.graph import RunState, default_sqlite_checkpointer
from vibecheck.graph.lgapi import END
from vibecheck.graph.runner import open_run_ledger


def kill_switches(state_dir) -> int:
    return sum(1 for event in events(state_dir) if event["event_type"] == "kill_switch")


def killed_at_run_init(state_dir) -> None:
    """A Lane A run stopped after run_init, and its kill switch: the graph sees it at the next node."""
    assert start(state_dir, **LANE_A, stop_after_node="run_init").status == "RUNNING"
    open_run_ledger(state_dir, RUN).write_kill_switch("operator stop", "alice")


def test_a_run_the_kill_switch_stopped_is_ended_by_a_resume_after_the_process_died(tmp_path):
    killed_at_run_init(tmp_path)
    with pytest.raises(Killed):
        resume(tmp_path, countersigner=DiesBeforeAsking())
    state = state_of(tmp_path)
    pending = state.get("pending_close") or {}
    assert (state["status"], pending.get("status"), pending.get("reason")) == ("RUNNING", "ABORTED", "operator stop")
    assert changes(tmp_path) == [] and kill_switches(tmp_path) == 1
    # the key `run abort` writes the line with (08 section 3): one line for the abort, whoever writes it
    assert [e["idempotency_key"] for e in events(tmp_path) if e["event_type"] == "kill_switch"] == [
        f"{RUN}:abort_handler:aborted"]

    resumed = resume(tmp_path, countersigner=z3(tmp_path))
    assert (resumed.ok, resumed.status, resumed.exit_code) == (True, "ABORTED", 0)
    assert changes(tmp_path) == [("RUNNING", "ABORTED")] and kill_switches(tmp_path) == 1
    record = the_record_is_the_one_the_last_checkpoint_hashed(tmp_path)
    assert (record["status"], record["status_reason"]) == ("ABORTED", "operator stop")
    the_log_verifies(tmp_path)
    every_change_is_a_legal_transition(tmp_path)


class KillSwitchAfterTheFirstAnchor:
    """Z3, and `run abort` writing the kill switch while the run starts, once its first anchor is signed."""

    def __init__(self, state_dir: Any) -> None:
        self._state_dir, self._real, self._done = state_dir, z3(state_dir), False

    def countersign(self, request: Any, timeout_s: float = 10.0) -> Any:
        answer = self._real.countersign(request, timeout_s)
        if not self._done:
            open_run_ledger(self._state_dir, RUN).write_kill_switch("operator stop", "alice")
            self._done = True
        return answer


def test_run_start_checkpoints_the_kill_switch_as_an_end_pending(tmp_path):
    """`run start` that sees the kill switch at a node boundary: the same end pending, ended by a resume."""
    with pytest.raises(Killed):
        start(tmp_path, **LANE_A, countersigner=AtRunEnd(DiesBeforeAsking(), KillSwitchAfterTheFirstAnchor(tmp_path)))
    state = state_of(tmp_path)
    assert (state["status"], (state.get("pending_close") or {}).get("status")) == ("RUNNING", "ABORTED")
    assert changes(tmp_path) == [] and kill_switches(tmp_path) == 1
    resumed = resume(tmp_path, countersigner=z3(tmp_path))
    assert (resumed.ok, resumed.status, resumed.exit_code) == (True, "ABORTED", 0)
    the_log_verifies(tmp_path)


def test_a_request_z3_signed_before_the_process_died_is_sent_again_as_the_same_request(tmp_path, monkeypatch):
    """The end's time is in the checkpoint before Z3 is asked: sent again, the request is the one Z3 signed (docs/08
    section 11.19; another request at that seq is a counter_regression)."""
    killed_at_run_init(tmp_path)
    ticks = iter(range(10_000))
    monkeypatch.setattr("vibecheck.graph.runner._now_iso", lambda: f"2026-10-15T13:{next(ticks) // 60:02d}:{next(ticks) % 60:02d}Z")
    with pytest.raises(Killed):
        resume(tmp_path, countersigner=DiesAfterTheSignature(z3(tmp_path)))
    assert changes(tmp_path) == []
    resumed = resume(tmp_path, countersigner=z3(tmp_path))
    assert (resumed.ok, resumed.status, resumed.exit_code) == (True, "ABORTED", 0)
    assert changes(tmp_path) == [("RUNNING", "ABORTED")]
    the_log_verifies(tmp_path)


def test_the_kill_switch_line_run_abort_wrote_is_not_written_twice(tmp_path):
    """`run abort` writes the kill switch and its line, then dies before the run's checkpoint: the graph that sees the
    kill switch writes no second line."""
    killed_at_run_init(tmp_path)
    open_run_ledger(tmp_path, RUN).append_audit("run_aborted", f"{RUN}:aborted",
                                                {"reason": "operator stop", "signer": "alice"})
    resumed = resume(tmp_path, countersigner=z3(tmp_path))
    # ended by the graph, the run is ABORTED as a gate ends it (exit 4, runner._b_stage_result)
    assert (resumed.ok, resumed.status, resumed.exit_code) == (False, "ABORTED", 4)
    assert kill_switches(tmp_path) == 1 and changes(tmp_path) == [("RUNNING", "ABORTED")]
    the_log_verifies(tmp_path)


def left_terminal(state_dir) -> None:
    """The state the graph left before #260: the checkpoint ABORTED, no pending_close, the log RUNNING."""
    store = default_sqlite_checkpointer(state_dir)
    latest = store.get_latest(RUN)
    state = RunState.model_validate(latest.state).model_copy(update={
        "status": "ABORTED", "abort_reason": "operator stop", "current_node": None, "pending_close": None})
    store.put(thread_id=RUN, node=latest.node, next_node=END, state=state, parent_checkpoint_id=latest.checkpoint_id)


def test_a_run_left_aborted_with_its_log_running_is_ended_by_a_resume(tmp_path):
    killed_at_run_init(tmp_path)
    left_terminal(tmp_path)
    lines = events(tmp_path)

    refused = abort(tmp_path, countersigner=z3(tmp_path))
    assert (refused.ok, refused.exit_code) == (False, 7) and "run resume" in refused.message
    without = resume(tmp_path)                  # no countersigner: the run has ended as its nodes left it (exit 7)
    assert (without.ok, without.exit_code) == (False, 7) and "with the countersigner" in without.message
    assert events(tmp_path) == lines

    resumed = resume(tmp_path, countersigner=z3(tmp_path))
    assert (resumed.ok, resumed.status, resumed.exit_code) == (True, "ABORTED", 0)
    assert changes(tmp_path) == [("RUNNING", "ABORTED")]
    assert [event["event_type"] for event in events(tmp_path)[len(lines):]] == ["run_status_changed", "audit_anchor"]
    the_log_verifies(tmp_path)
    every_change_is_a_legal_transition(tmp_path)


def test_its_end_is_checkpointed_before_z3_is_asked(tmp_path):
    """The end a resume of such a run derives is in the checkpoint before the countersigner is asked."""
    killed_at_run_init(tmp_path)
    left_terminal(tmp_path)
    with pytest.raises(Killed):
        resume(tmp_path, countersigner=DiesBeforeAsking())
    pending = state_of(tmp_path).get("pending_close") or {}
    assert (pending.get("status"), pending.get("reason")) == ("ABORTED", "operator stop")
    assert changes(tmp_path) == []
    assert resume(tmp_path, countersigner=z3(tmp_path)).status == "ABORTED"
    the_log_verifies(tmp_path)


def test_a_run_whose_log_has_ended_is_not_resumed_or_aborted(tmp_path):
    """The control: a run whose end is in its log is terminal for both commands (exit 7), and nothing is written."""
    killed_at_run_init(tmp_path)
    assert resume(tmp_path, countersigner=z3(tmp_path)).status == "ABORTED"
    lines = events(tmp_path)
    again: Any = resume(tmp_path, countersigner=z3(tmp_path))
    assert (again.ok, again.status, again.exit_code) == (False, "ABORTED", 7)
    aborted = abort(tmp_path, countersigner=z3(tmp_path))
    assert (aborted.ok, aborted.exit_code) == (False, 7)
    assert events(tmp_path) == lines


def test_a_run_left_terminal_whose_run_end_z3_signed_is_ended_with_that_request(tmp_path, monkeypatch):
    """Before #260, _close_run took the end's time when it asked Z3: a run_end Z3 signed before the process died is in
    flight at that time (#266). The resume that ends such a run sends that request again, not one at another time,
    which the writer refuses (AnchorInFlight) and which would then be fixed in the checkpoint for good."""
    from test_issue_214_run_end_order import EXAMPLES

    from vibecheck.graph.runner import _close_run, _LogTrust

    killed_at_run_init(tmp_path)
    left_terminal(tmp_path)
    ticks = iter(range(10_000))
    monkeypatch.setattr("vibecheck.graph.runner._now_iso", lambda: f"2026-10-15T13:{next(ticks) // 60:02d}:{next(ticks) % 60:02d}Z")
    store = default_sqlite_checkpointer(tmp_path)
    state = RunState.model_validate(store.get_latest(RUN).state)
    with pytest.raises(Killed):
        _close_run(open_run_ledger(tmp_path, RUN), store, state, DiesAfterTheSignature(z3(tmp_path)),
                   trust=_LogTrust(EXAMPLES / "key-registry.yaml", EXAMPLES / "toolkit.yaml", True))
    assert changes(tmp_path) == [] and open_run_ledger(tmp_path, RUN).writer.in_flight() is not None

    resumed = resume(tmp_path, countersigner=z3(tmp_path))
    assert (resumed.ok, resumed.status, resumed.exit_code) == (True, "ABORTED", 0), resumed.message
    assert changes(tmp_path) == [("RUNNING", "ABORTED")]
    the_log_verifies(tmp_path)


def test_a_kill_switch_line_with_another_reason_is_not_written_again(tmp_path):
    """The log has the kill_switch line already, with another reason than kill_switch.json has now (two `run abort`
    with different reasons, one after the other): the graph that sees the kill switch writes no second line and does
    not fail on the first (AuditConflict); the run ends with the kill switch's reason."""
    killed_at_run_init(tmp_path)
    open_run_ledger(tmp_path, RUN).append_audit("run_aborted", f"{RUN}:aborted",
                                                {"reason": "earlier stop", "signer": "alice"})
    resumed = resume(tmp_path, countersigner=z3(tmp_path))
    assert (resumed.ok, resumed.status, resumed.exit_code) == (False, "ABORTED", 4)
    assert kill_switches(tmp_path) == 1 and changes(tmp_path) == [("RUNNING", "ABORTED")]
    the_log_verifies(tmp_path)
