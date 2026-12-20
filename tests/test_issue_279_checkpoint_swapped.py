# SPDX-License-Identifier: Apache-2.0
"""A checkpoint read again after Z3 refused, or the log could not be written, may be another run's (#279).

Since #262, _state_of_run raises IntegrityError when the run's last checkpoint names another run. Three places read it
again without catching it: _log_not_written (the log could not be written) and the AnchorRejected / Z3Unavailable
handlers of run start and run resume. A checkpoint swapped for another run's between the first read and that failure
came out of the command as a traceback, not exit 8.

Now each answers exit 8 (FAILED) and writes nothing: a SUSPENDED state is not checkpointed over the other run's, and
no run_suspended line is written.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

from test_issue_214_run_end_order import LANE_A, RUN, events, resume, start, z3

from vibecheck.audit.countersign import AnchorRejected
from vibecheck.audit.writer import AuditUnavailable
from vibecheck.graph import default_sqlite_checkpointer

OTHER = "run-279-other"


class Swapped:
    """The run's checkpointer, whose last checkpoint names another run once `swapped` is set."""

    def __init__(self, state_dir: Path) -> None:
        self._real, self.swapped = default_sqlite_checkpointer(state_dir), False

    def get_latest(self, thread_id: str, **more: Any) -> Any:
        latest = self._real.get_latest(thread_id, **more)
        if latest is None or not self.swapped:
            return latest
        return dataclasses.replace(latest, state={**latest.state, "run_id": OTHER})

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


class SwapsAtGate:
    """Z3, which signs every anchor but the one over G0a's decision: when asked for it, the checkpoint is swapped (if
    `store` is given) and `error` is raised."""

    def __init__(self, real: Any, store: Swapped | None, error: Exception) -> None:
        self._real, self._store, self._error = real, store, error

    def countersign(self, request: Any, timeout_s: float = 10.0) -> Any:
        if (request.draft_anchor_event.get("payload") or {}).get("reason") == "gate_decision":
            if self._store is not None:
                self._store.swapped = True
            raise self._error
        return self._real.countersign(request, timeout_s)


def refused() -> AnchorRejected:
    return AnchorRejected("chain_mismatch", "refused by the test")


def unwritten() -> AuditUnavailable:
    return AuditUnavailable("the log cannot be written (test)")


def nothing_written(state_dir: Path, lines: list[dict[str, Any]]) -> None:
    assert events(state_dir) == lines
    assert not any(event["event_type"] == "run_suspended" for event in events(state_dir))


def test_run_start_refused_by_z3_with_another_runs_checkpoint_is_exit_8(tmp_path):
    store = Swapped(tmp_path)
    started = start(tmp_path, **LANE_A, checkpointer=store, countersigner=SwapsAtGate(z3(tmp_path), store, refused()))
    assert (started.ok, started.exit_code, started.status) == (False, 8, "FAILED") and OTHER in started.message
    assert not any(event["event_type"] in ("run_suspended", "anchor_rejected") for event in events(tmp_path))
    store.swapped = False
    assert store.get_latest(RUN).state["status"] != "SUSPENDED"       # nothing was checkpointed over it


def test_run_resume_refused_by_z3_with_another_runs_checkpoint_is_exit_8(tmp_path):
    assert start(tmp_path, **LANE_A, stop_after_node="run_init").status == "RUNNING"
    lines = events(tmp_path)
    store = Swapped(tmp_path)
    resumed = resume(tmp_path, checkpointer=store, countersigner=SwapsAtGate(z3(tmp_path), store, refused()))
    assert (resumed.ok, resumed.exit_code, resumed.status) == (False, 8, "FAILED") and OTHER in resumed.message
    nothing_written(tmp_path, lines)
    store.swapped = False
    assert store.get_latest(RUN).state["status"] == "RUNNING"


def test_a_log_not_written_with_another_runs_checkpoint_is_exit_8(tmp_path):
    store = Swapped(tmp_path / "started")
    started = start(tmp_path / "started", **LANE_A, checkpointer=store,
                    countersigner=SwapsAtGate(z3(tmp_path / "started"), store, unwritten()))
    assert (started.ok, started.exit_code, started.status) == (False, 8, "FAILED") and OTHER in started.message
    assert "was not written" in started.message                       # and why the command stopped

    assert start(tmp_path / "resumed", **LANE_A, stop_after_node="run_init").status == "RUNNING"
    lines = events(tmp_path / "resumed")
    store = Swapped(tmp_path / "resumed")
    resumed = resume(tmp_path / "resumed", checkpointer=store,
                     countersigner=SwapsAtGate(z3(tmp_path / "resumed"), store, unwritten()))
    assert (resumed.ok, resumed.exit_code, resumed.status) == (False, 8, "FAILED") and OTHER in resumed.message
    nothing_written(tmp_path / "resumed", lines)


def test_the_same_failures_with_the_runs_own_checkpoint_are_as_before(tmp_path):
    """The control: Z3 refuses (exit 9, SUSPENDED), and the log cannot be written (exit 9), as before #279."""
    started = start(tmp_path / "refused", **LANE_A, countersigner=SwapsAtGate(z3(tmp_path / "refused"), None, refused()))
    assert (started.exit_code, started.status) == (9, "SUSPENDED")

    assert start(tmp_path / "resumed", **LANE_A, stop_after_node="run_init").status == "RUNNING"
    resumed = resume(tmp_path / "resumed", countersigner=SwapsAtGate(z3(tmp_path / "resumed"), None, refused()))
    assert (resumed.exit_code, resumed.status) == (9, "SUSPENDED")

    unwritten_start = start(tmp_path / "unwritten", **LANE_A,
                            countersigner=SwapsAtGate(z3(tmp_path / "unwritten"), None, unwritten()))
    assert (unwritten_start.exit_code, unwritten_start.status) == (9, "RUNNING")
