# SPDX-License-Identifier: Apache-2.0
"""A gate is not opened where its gate_opened would break the run's audit log, which cannot be corrected (#249 review).

Before: open_gate (and `vibecheck gate open`) wrote a gate_opened at any `--at`, on a run in any state, while another
round of the same gate was open: before the last event of the log (E-AUDIT-TS) or before or within the second of the
G0a decision (E-GATE-ORDER); after the run ended (E-AUDIT-TAIL); or so that the validator measured the decision of the
first round from the second's gate_opened, the last of its gate before the decision (E-GATE-OPENED). Now open_gate,
and decide_g1 and decide_gate when the decision opens the gate itself, refuse these before anything is written.
"""

import json

from test_gate_approver_check import FRANK, Gates
from test_gate_opening_time import OPENING_CODES, g1, g4, open_at, openings
from test_gate_timing_check import MON, t
from test_graph_g1_g0b import Graph, outcome
from test_roe_gate_approver_check import verified, written

from vibecheck import __main__ as cli
from vibecheck.audit import AuditWriter
from vibecheck.runs.manifest import write_run

G0A = "2026-10-20T10:01:00+08:00"       # the G0a decision of a Gates run, its last event


def refused(result, *parts):
    assert isinstance(result, ValueError), f"not refused: {result}"
    for part in parts:
        assert part in str(result), str(result)


# ------------------------------------------------------------------ F1: the time of the opening

def test_an_opening_before_the_last_event_is_refused(tmp_path):
    run = verified(tmp_path)
    before = written(run)
    refused(open_at(run, "G4", "GR-G4-back", t("2026-10-12", "20:00:00")), "before the last event of the log", "E-AUDIT-TS")
    assert written(run) == before


def test_an_opening_within_the_second_of_g0a_is_refused(tmp_path):
    run = Gates(tmp_path)
    before = run.written()
    refused(open_at(run, "G1", "GR-G1-early", G0A), "after a VERIFIED G0a decision", "E-GATE-ORDER")
    assert run.written() == before
    assert open_at(run, "G1", "GR-G1-early", "2026-10-20T10:01:01+08:00") == "2026-10-20T10:01:01+08:00"


def test_a_decision_that_opens_its_gate_before_the_last_event_writes_nothing(tmp_path):
    run = Gates(tmp_path)
    before = run.written()
    result = run.decide("G1", FRANK, opened_at="2026-10-20T09:00:00+08:00")
    refused(result, "G1 cannot be opened at 2026-10-20T09:00:00+08:00, before the last event", "E-AUDIT-TS")
    assert run.written() == before


# ------------------------------------------------------------------ F2: the run is running

def test_a_finished_run_is_not_opened(tmp_path):
    graph = Graph(tmp_path)
    graph.start()
    assert outcome(graph.approve()) == (True, "COMPLETED", 0)
    record = graph.record()
    writer = AuditWriter(graph.run_dir / "audit.jsonl", run_id=record["run_id"], engagement_id=record["engagement_id"],
                         data_class=record["data_class"])

    class Finished:
        pass

    run = Finished()
    run.writer, run.record = writer, record
    before = (graph.run_dir / "audit.jsonl").read_bytes()
    refused(open_at(run, "G3", "GR-G3-late", "2026-10-30T21:00:00+08:00"), "is COMPLETED", "E-AUDIT-TAIL")
    assert (graph.run_dir / "audit.jsonl").read_bytes() == before


def test_gate_open_on_an_aborted_run_answers_3(tmp_path, capsys):
    run = Gates(tmp_path)
    run_path = tmp_path / "run.json"
    write_run(run_path, {**run.record, "status": "ABORTED", "status_reason": "aborted by the test"})
    before = run.log.read_bytes()
    assert cli.main(["gate", "open", "--gate", "G1", "--run", str(run_path), "--audit-log", str(run.log),
                     "--gate-record-id", "GR-G1-cli", "--at", "2026-10-20T11:00:00+08:00"]) == 3
    assert "is ABORTED" in capsys.readouterr().err and run.log.read_bytes() == before
    assert json.loads(run_path.read_text(encoding="utf-8"))["status"] == "ABORTED"


# ------------------------------------------------------------------ F3: one round of a gate is open at a time

def test_a_second_round_is_not_opened_while_the_first_is_open(tmp_path):
    run = verified(tmp_path)
    assert open_at(run, "G4", "GR-G4-a", t(MON, "21:10:00")) == t(MON, "21:10:00")
    before = written(run)
    refused(open_at(run, "G4", "GR-G4-b", t(MON, "21:20:00")), "G4 is open already as GR-G4-a", "E-GATE-OPENED")
    refused(g4(run, at=t(MON, "21:30:00"), gate_record_id="GR-G4-b"), "G4 is open already as GR-G4-a")
    assert written(run) == before


def test_the_next_round_opens_once_the_first_is_decided(tmp_path):
    run = verified(tmp_path)
    open_at(run, "G4", "GR-G4-a", t(MON, "21:10:00"))
    assert not isinstance(g4(run, at=t(MON, "21:30:00"), gate_record_id="GR-G4-a"), ValueError)
    assert open_at(run, "G4", "GR-G4-b", t(MON, "21:40:00")) == t(MON, "21:40:00")
    assert not isinstance(g4(run, at=t(MON, "21:50:00"), gate_record_id="GR-G4-b"), ValueError)
    assert openings(run, "GR-G4-a") == [t(MON, "21:10:00")] and openings(run, "GR-G4-b") == [t(MON, "21:40:00")]
    found = {code for code, _, _ in run.errors()} & OPENING_CODES
    assert not found, sorted(found)


def test_other_gates_open_beside_it(tmp_path):
    run = Gates(tmp_path)
    assert open_at(run, "G1", "GR-G1-a", "2026-10-20T10:02:00+08:00") == "2026-10-20T10:02:00+08:00"
    assert open_at(run, "G2", "GR-G2-a", "2026-10-20T10:03:00+08:00") == "2026-10-20T10:03:00+08:00"
    assert not isinstance(g1(run, at="2026-10-20T11:00:00+08:00", gate_record_id="GR-G1-a"), ValueError)
