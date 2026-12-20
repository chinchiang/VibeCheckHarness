# SPDX-License-Identifier: Apache-2.0
"""The end of a run is not earlier than the last line of its log (#273).

Before: G0b is recorded one second after G1 when both fall within the same second (E-GATE-ORDER), and the end of a run
that G0b VERIFIED took the machine's clock: run_status_changed COMPLETED and its run_end anchor were a second earlier
than the decision before them (E-AUDIT-TS, E-AUDIT-ANCHOR-GAP). Only G0b ABORTED took the later time (#267).

Now every end of a run (`_pending_close`: COMPLETED, ABORTED by a gate, the kill switch or `run abort`) and the
run_aborted line of `run abort` are not earlier than the last line of the log.
"""

from __future__ import annotations

import pytest
from test_atomic_anchor import a_frozen_clock, in_time
from test_audit_log import z3
from test_g0b_gate_writer import KEYS, MORNING, RUN_ID
from test_graph_g1_g0b import EVENING, EVENING_G1, MORNING_G1, Graph, outcome

from vibecheck.graph.runner import abort_run

LATER_STILL = "2026-10-12T21:30:00+08:00"


def one_second_after(ts: str) -> str:
    return ts.replace(":00+08:00", ":01+08:00")


def ends(graph) -> list[tuple[str, str]]:
    return [(e["event_type"], e["ts"]) for e in graph.events()][-2:]


def test_a_run_g0b_verified_in_the_second_of_g1_ends_after_g0b(tmp_path, monkeypatch):
    graph = Graph(tmp_path)
    clock = a_frozen_clock(monkeypatch, EVENING)
    assert outcome(graph.start(at=None)) == (True, "WAITING_GATE", 0)
    clock[0] = LATER_STILL                              # G1 and G0b within this second: G0b a second later
    assert outcome(graph.approve(at=None)) == (True, "COMPLETED", 0)

    g0b = [e["ts"] for e in graph.events() if e["event_type"] == "gate_decision" and e["payload"]["gate"] == "G0b"]
    assert g0b == [one_second_after(LATER_STILL)]
    assert ends(graph) == [("run_status_changed", g0b[0]), ("audit_anchor", g0b[0])]
    in_time(graph)
    assert graph.errors() == []


def test_a_run_ended_after_its_last_line_ends_at_the_clock(tmp_path, monkeypatch):
    graph = Graph(tmp_path)
    clock = a_frozen_clock(monkeypatch, LATER_STILL)
    assert outcome(graph.start(at=EVENING)) == (True, "WAITING_GATE", 0)
    assert outcome(graph.approve(at=EVENING_G1)) == (True, "COMPLETED", 0)
    assert ends(graph) == [("run_status_changed", clock[0]), ("audit_anchor", clock[0])]      # not taken back
    assert graph.errors() == []


def test_a_run_aborted_in_the_second_of_a_suspending_g0b_is_aborted_after_it(tmp_path, monkeypatch):
    graph = Graph(tmp_path)
    clock = a_frozen_clock(monkeypatch, MORNING)
    assert outcome(graph.start(at=None)) == (True, "WAITING_GATE", 0)
    clock[0] = MORNING_G1                               # outside the window: G0b SUSPENDED, a second after G1
    assert outcome(graph.approve(at=None)) == (False, "SUSPENDED", 5)
    last = graph.events()[-1]["ts"]
    assert last == one_second_after(MORNING_G1)

    try:
        result = abort_run(state_dir=graph.state_dir, run_id=RUN_ID, reason="operator stop", signer_id="alice",
                           signer_key_path=KEYS / "alice.TEST_ONLY.pem",
                           key_registry_path=graph.common["key_registry_path"], allow_test_keys=True,
                           countersigner=z3(graph.root), toolkit_path=graph.common["toolkit_path"])
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"abort_run raised {error!r}")
    assert outcome(result) == (True, "ABORTED", 0)
    assert [(e["event_type"], e["ts"]) for e in graph.events()][-3:][0][1] >= last
    in_time(graph)
    assert graph.errors() == []
