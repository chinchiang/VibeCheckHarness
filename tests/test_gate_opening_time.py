# SPDX-License-Identifier: Apache-2.0
"""A gate's timeout is measured from when it was opened, also on the step-by-step commands and on the graph (#249).

Before: `gate approve` opened and decided a gate at the same `--at`, and the graph opened G1 at the run state's
wall-clock `updated_at` (or, with `at` in the past, at the decision), so a decision after the gate's timeout
(E-GATE-TIMEOUT) was written and only the reference validator said so afterwards. Now a gate is opened by its
gate_opened event (gates.writer.open_gate; `vibecheck gate open`; the graph writes it when the run stops at G1), and
decide_g1 and decide_gate measure the decision from that event's time, the one the validator measures from.
"""

import pytest
from test_gate_approver_check import FRANK, Gates
from test_gate_timing_check import KEYS, MON, TIMING_CODES, t
from test_graph_g1_g0b import Graph, outcome
from test_roe_gate_approver_check import ERIN, SUBJECT, Z3_KEY, people, verified, written

from vibecheck import __main__ as cli
from vibecheck.gates import decide_g1, decide_gate
from vibecheck.runs.manifest import write_run

from test_audit_log import z3
from test_gate_writer import INVARIANTS

LATE_G1 = "7 days, 0:00:01 after it was opened: its timeout is 168 h"
# what the validator says of a gate_opened it measures from: the whole report, not own_errors(), which leaves out the
# errors it reports on a gate record file (E-GATE-OPENED)
OPENING_CODES = TIMING_CODES | {"E-GATE-OPENED", "E-AUDIT-TS", "E-GATE-ORDER", "E-AUDIT-TAIL"}


def open_at(run, gate, gate_record_id, at):
    try:
        from vibecheck.gates import open_gate          # added by this change: a failure, not an error
        return open_gate(run.writer, run.record, gate=gate, gate_record_id=gate_record_id, at=at)
    except ValueError as refused:
        return refused
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"open_gate raised {error!r}")


def openings(run, gate_record_id):
    return [e["ts"] for e in run.writer.events() if e["event_type"] == "gate_opened"
            and e["idempotency_key"].endswith(f":gate_opened:{gate_record_id}")]


def g4(run, *, at, gate_record_id="GR-G4-open"):
    """The stored G4 record, or the ValueError decide_gate refused with; the caller's opened_at is the decision time."""
    try:
        record = decide_gate(run.root, run.writer, run.record, gate="G4", items=[SUBJECT], approvers=people(ERIN),
                             gate_record_id=gate_record_id, opened_at=at, at=at, countersigner=z3(run.root),
                             allow_test_keys=True)
    except ValueError as refused:
        return refused
    except Exception as error:
        pytest.fail(f"decide_gate raised {error!r}")
    return run.store(record)


def g1(run, *, at, gate_record_id="GR-G1-open"):
    try:
        record = decide_g1(run.root, run.writer, run.record, invariants=INVARIANTS, approvers=people(FRANK),
                           gate_record_id=gate_record_id, opened_at=at, at=at, countersigner=z3(run.root),
                           allow_test_keys=True)
    except ValueError as refused:
        return refused
    except Exception as error:
        pytest.fail(f"decide_g1 raised {error!r}")
    return run.store(record)


# ------------------------------------------------------------------ opening a gate

def test_a_gate_is_opened_once_and_keeps_its_time(tmp_path):
    run = verified(tmp_path)
    assert open_at(run, "G4", "GR-G4-open", t(MON, "21:05:00")) == t(MON, "21:05:00")
    assert open_at(run, "G4", "GR-G4-open", t(MON, "21:30:00")) == t(MON, "21:05:00")
    assert openings(run, "GR-G4-open") == [t(MON, "21:05:00")]


def test_a_decided_gate_is_not_opened_again(tmp_path):
    run = verified(tmp_path)
    assert not isinstance(g4(run, at=t(MON, "21:10:00")), ValueError)
    before = written(run)
    refused = open_at(run, "G4", "GR-G4-open", t(MON, "21:20:00"))
    assert isinstance(refused, ValueError) and "GR-G4-open is decided already" in str(refused)
    assert written(run) == before


def test_only_g1_to_g5_with_a_time_are_opened(tmp_path):
    # a time that is not RFC 3339 is the audit writer's to refuse (the event's schema), as for every other event
    run = verified(tmp_path)
    before = written(run)
    g0a = open_at(run, "G0a", "GR-G0a-open", t(MON, "21:05:00"))    # after the log's last event (the shared G3)
    assert isinstance(g0a, ValueError) and "open_gate opens" in str(g0a), g0a
    assert isinstance(open_at(run, "G4", "GR-G4-open", "2026-10-12 21:00"), ValueError)
    assert written(run) == before


# ------------------------------------------------------------------ the writers measure from the opening

def test_decide_gate_measures_its_timeout_from_the_opening(tmp_path):
    run = verified(tmp_path)
    assert open_at(run, "G4", "GR-G4-open", t(MON, "21:05:00")) == t(MON, "21:05:00")
    before = written(run)
    refused = g4(run, at=t("2026-10-15", "21:05:01"))
    assert isinstance(refused, ValueError), f"G4 was decided after its timeout: {refused}"
    assert "G4 is decided 3 days, 0:00:01 after it was opened: its timeout is 72 h" in str(refused)
    assert written(run) == before


def test_decide_gate_keeps_the_opening_it_measured_from(tmp_path):
    run = verified(tmp_path)
    assert open_at(run, "G4", "GR-G4-open", t(MON, "21:05:00")) == t(MON, "21:05:00")
    gate_record = g4(run, at=t(MON, "22:00:00"))
    assert not isinstance(gate_record, ValueError), f"G4 refused: {gate_record}"
    assert gate_record["opened_at"] == t(MON, "21:05:00") and gate_record["timestamp"] == t(MON, "22:00:00")
    assert openings(run, "GR-G4-open") == [t(MON, "21:05:00")]
    found = {code for code, _, _ in run.errors()} & OPENING_CODES
    assert not found, sorted(found)


def test_decide_g1_measures_its_timeout_from_the_opening(tmp_path):
    run = Gates(tmp_path)
    assert open_at(run, "G1", "GR-G1-open", t("2026-10-20", "10:02:00")) == t("2026-10-20", "10:02:00")  # after G0a
    before = run.written()
    refused = g1(run, at=t("2026-10-27", "10:02:01"))
    assert isinstance(refused, ValueError), f"G1 was decided after its timeout: {refused}"
    assert f"G1 is decided {LATE_G1}" in str(refused)
    assert run.written() == before
    gate_record = g1(run, at=t("2026-10-21", "10:00:00"))
    assert not isinstance(gate_record, ValueError), f"G1 refused: {gate_record}"
    assert gate_record["opened_at"] == t("2026-10-20", "10:02:00")
    assert openings(run, "GR-G1-open") == [t("2026-10-20", "10:02:00")]


def test_a_gate_never_opened_is_opened_when_it_is_decided(tmp_path):
    run = verified(tmp_path)
    gate_record = g4(run, at=t(MON, "22:00:00"), gate_record_id="GR-G4-unopened")
    assert not isinstance(gate_record, ValueError), f"G4 refused: {gate_record}"
    assert gate_record["opened_at"] == t(MON, "22:00:00") and openings(run, "GR-G4-unopened") == [t(MON, "22:00:00")]


# ------------------------------------------------------------------ the step-by-step commands

def test_gate_open_then_gate_approve_after_the_timeout_answers_3(tmp_path, capsys):
    run = Gates(tmp_path)
    run_path = tmp_path / "run.json"
    write_run(run_path, run.record)
    out = tmp_path / "g1.json"
    common = ["--run", str(run_path), "--audit-log", str(run.log), "--gate-record-id", "GR-G1-cli"]

    def approve(at):
        return cli.main(["gate", "approve", "--gate", "G1", "--root", str(run.root), *common, "--z3-key", str(Z3_KEY),
                         "--anchor-state", str(run.root.with_name(run.root.name + ".z3-state.json")),
                         "--invariants", INVARIANTS, "--approver", f"frank:app_owner:{KEYS / 'frank.TEST_ONLY.pem'}",
                         "--out", str(out), "--at", at, "--allow-test-keys"])

    assert cli.main(["gate", "open", "--gate", "G1", *common, "--at", t("2026-10-20", "10:02:00")]) == 0
    assert capsys.readouterr().out.strip() == t("2026-10-20", "10:02:00")
    before = (run_path.read_bytes(), run.log.read_bytes())
    assert approve(t("2026-10-27", "10:02:01")) == 3
    assert LATE_G1 in capsys.readouterr().err
    assert (run_path.read_bytes(), run.log.read_bytes()) == before and not out.exists()
    assert approve(t("2026-10-21", "10:00:00")) == 0 and out.exists()
    assert cli.main(["gate", "open", "--gate", "G1", *common, "--at", t("2026-10-21", "11:00:00")]) == 3
    assert "GR-G1-cli is decided already" in capsys.readouterr().err


# ------------------------------------------------------------------ the graph

def test_the_graph_opens_g1_when_it_stops_there_and_measures_from_it(tmp_path):
    graph = Graph(tmp_path)
    assert outcome(graph.start()) == (True, "WAITING_GATE", 0)
    opened = [e["ts"] for e in graph.events() if e["event_type"] == "gate_opened" and e["payload"]["gate"] == "G1"]
    assert opened == ["2026-10-12T20:50:01+08:00"]     # one second after its G0a, decided at the same `at`
    refused = graph.approve(at=t("2026-10-19", "20:50:02"))
    assert outcome(refused) == (False, "WAITING_GATE", 5), refused.message
    assert f"G1 is decided {LATE_G1}" in refused.message
    assert graph.gates() == [("G0a", "VERIFIED")] and graph.count("gate_decision", gate="G1") == 0
    assert outcome(graph.approve(at=t("2026-10-19", "20:50:01"))) == (True, "COMPLETED", 0)
    assert graph.count("gate_opened", gate="G1") == 1
    found = {code for code, _, _ in graph.errors()} & OPENING_CODES
    assert not found, sorted(found)
