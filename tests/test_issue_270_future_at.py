# SPDX-License-Identifier: Apache-2.0
"""`run start`, `run resume` and `run abort` refuse an `--at` later than the machine's clock (#270).

Before: the gates of a run were decided at `--at` (build_m1_graph's `when()`), and the lines written at the machine's
clock (the end of the run, `pending_close`; `run_aborted`; the anchors, the resume) came after them. With an `--at`
later than the clock, the end of a run G0a failed was earlier than the decision before it: E-AUDIT-TS and
E-AUDIT-ANCHOR-GAP. `--at` is for offline verification (docs/08 section 4.1): these commands refuse a time later than
the clock, or one that is not an RFC 3339 time with an offset, with exit 3, and write nothing.
"""

import pytest

from test_audit_log import z3
from test_graph_ended_run import abort
from test_graph_g1_g0b import AFTER_ENGAGEMENT, EVENING, EVENING_G1, Graph, outcome

from vibecheck.graph import default_sqlite_checkpointer, runner

from test_g0b_gate_writer import RUN_ID

CLOCK = "2026-10-12T20:00:00+08:00"         # the machine's clock in these tests: EVENING (20:50) is later than it


def a_clock_at(monkeypatch, now: str = CLOCK) -> None:
    monkeypatch.setattr(runner, "_now_iso", lambda: now)


def what_is_written(graph):
    """The run's log, its record, its last checkpoint and whether it has a kill switch."""
    latest = default_sqlite_checkpointer(graph.state_dir).get_latest(RUN_ID)
    return (graph.events(), graph.record(), latest.checkpoint_id if latest else None,
            (graph.run_dir / "kill_switch.json").exists())


# ------------------------------------------------------------------ run start

def test_a_run_started_at_a_time_later_than_the_clock_is_not_started(tmp_path, monkeypatch):
    graph = Graph(tmp_path)
    a_clock_at(monkeypatch)
    result = graph.start(at=EVENING)
    assert outcome(result) == (False, None, 3) and "--at" in result.message and "later than" in result.message
    assert not graph.run_dir.exists()


def test_a_run_started_at_the_time_of_the_clock_is_started(tmp_path, monkeypatch):
    """The control of the test above: a time that is not later than the clock is the time of the run."""
    graph = Graph(tmp_path)
    a_clock_at(monkeypatch, EVENING)
    assert outcome(graph.start(at=EVENING)) == (True, "WAITING_GATE", 0)


@pytest.mark.parametrize("at", ["yesterday", "2026-10-12T20:00:00"])     # not a time; a time with no offset
def test_a_run_started_at_what_is_not_a_time_is_not_started(tmp_path, at):
    graph = Graph(tmp_path)
    result = graph.start(at=at)
    assert outcome(result) == (False, None, 3) and "--at" in result.message
    assert not graph.run_dir.exists()


def test_a_g0a_that_fails_at_a_time_later_than_the_clock_does_not_write_its_end_before_the_decision(tmp_path, monkeypatch):
    """#270 as reported: G0a VERIFY_FAILED (the engagement ended) at an --at later than the clock; the end of the run,
    at the clock, went back in time. Now the run is not started."""
    graph = Graph(tmp_path)
    a_clock_at(monkeypatch, "2026-10-01T00:00:00+08:00")
    assert outcome(graph.start(at=AFTER_ENGAGEMENT)) == (False, None, 3)
    assert graph.events() == []


# ------------------------------------------------------------------ run resume and run abort

def test_a_run_resumed_at_a_time_later_than_the_clock_is_left_as_it_was(tmp_path, monkeypatch):
    graph = Graph(tmp_path)
    assert outcome(graph.start()) == (True, "WAITING_GATE", 0)
    before = what_is_written(graph)
    a_clock_at(monkeypatch, EVENING)
    result = graph.approve(at=EVENING_G1)
    assert outcome(result) == (False, None, 3) and "--at" in result.message
    assert what_is_written(graph) == before


def test_a_run_aborted_at_a_time_later_than_the_clock_is_left_as_it_was(tmp_path, monkeypatch):
    graph = Graph(tmp_path)
    assert outcome(graph.start()) == (True, "WAITING_GATE", 0)
    before = what_is_written(graph)
    a_clock_at(monkeypatch, EVENING)
    result = abort(graph, countersigner=z3(graph.root))                     # at EVENING_G1
    assert outcome(result) == (False, None, 3) and "--at" in result.message
    assert what_is_written(graph) == before
