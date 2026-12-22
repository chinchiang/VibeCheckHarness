# SPDX-License-Identifier: Apache-2.0
"""When G1-G5 may be decided is checked when the gate is decided, not only by the validator afterwards (docs/02 section
1.4, docs/03 section 5).

Before: decide_g1 and decide_gate wrote a gate record whatever its times were; only the reference validator said later
that it was decided outside the engagement validity (E-GATE-ENGAGEMENT) or the ROE validity (E-GATE-ROE-VALIDITY), after
its timeout (E-GATE-TIMEOUT), opened after it was decided (E-GATE-TIME), or, for G5, outside the ROE time window or past
its end (E-G5-WINDOW). Now both writers refuse such a decision before anything is written. The times are the ones the
validator measures: the gate_opened and gate_decision events, which the writers stamp with opened_at and at. Which G4 a
G5 names (E-G5-G4) is not checked here.
"""

import pytest
from s2chain import items_of, plan
import yaml
from test_g0b_gate_writer import Run, new_bundle
from test_gate_approver_check import FRANK, Gates
from test_graph_g1_g0b import Graph, outcome
from test_roe_gate_approver_check import ERIN, HEIDI, Z3_KEY, decide, g4, people, verified, written

from vibecheck import __main__ as cli
from vibecheck.gates import decide_g1, decide_gate
from vibecheck.runs.manifest import write_run

from test_audit_log import z3
from test_gate_writer import INVARIANTS

KEYS = Z3_KEY.parent
MON = "2026-10-12"                      # a Monday: the ROE's testing window is 20:00-23:00 (Asia/Taipei)
ENGAGEMENT_END = "2026-10-31T23:59:59+08:00"
TIMING_CODES = {"E-GATE-TIME", "E-GATE-ENGAGEMENT", "E-GATE-ROE-VALIDITY", "E-GATE-TIMEOUT", "E-G5-WINDOW"}


def t(day, hhmmss):
    return f"{day}T{hhmmss}+08:00"


def timing_of(run, gate, opened_at, at):
    try:
        from vibecheck.gates.writer import timing_problems        # added by this change: a failure, not an error
        return timing_problems(run.root, run.record, gate, opened_at, at)
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"timing_problems raised {error!r}")


def edit(root, name, change):
    path = root / "docs" / "examples" / name
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    change(doc)
    path.write_text(yaml.safe_dump(doc, allow_unicode=True), encoding="utf-8")


# ------------------------------------------------------------------ inside every rule: no problem

def test_lawful_times_have_no_problem(tmp_path):
    run = verified(tmp_path)
    assert timing_of(run, "G1", t("2026-10-20", "10:00:00"), t("2026-10-21", "11:00:00")) == []
    assert timing_of(run, "G3", t(MON, "21:10:00"), t(MON, "21:20:00")) == []
    assert timing_of(run, "G5", t(MON, "21:30:00"), t(MON, "22:59:59")) == []


def test_lawful_decisions_leave_no_timing_error_for_the_validator(tmp_path):
    run = verified(tmp_path)
    for gate, specs, at in (("G3", (ERIN, FRANK), t(MON, "22:00:00")), ("G4", (ERIN,), t(MON, "22:05:00")),
                            ("G5", (HEIDI, FRANK), t(MON, "22:10:00"))):
        gate_record = decide(run, gate, *specs, at=at)
        assert not isinstance(gate_record, ValueError), f"{gate} refused: {gate_record}"
    found = {code for code, _, _ in run.own_errors()} & TIMING_CODES
    assert not found, sorted(found)


# ------------------------------------------------------------------ each rule, alone

def test_opened_after_it_is_decided(tmp_path):
    run = verified(tmp_path)
    assert timing_of(run, "G3", t(MON, "21:20:00"), t(MON, "21:10:00")) == [
        f"G3 is opened at {t(MON, '21:20:00')}, after it is decided at {t(MON, '21:10:00')}"]


def test_decided_outside_the_engagement_validity(tmp_path):
    run = Gates(tmp_path)
    late, early = t("2026-11-01", "00:00:00"), t("2026-09-19", "23:59:59")
    span = f"2026-09-20T00:00:00+08:00 .. {ENGAGEMENT_END}"
    assert timing_of(run, "G1", late, late) == [f"G1 is decided at {late}, outside the engagement validity {span}"]
    assert timing_of(run, "G2", early, early) == [f"G2 is decided at {early}, outside the engagement validity {span}"]
    assert timing_of(run, "G1", ENGAGEMENT_END, ENGAGEMENT_END) == []                  # the last second is inside
    # the validator measures the decision, not the opening: a gate opened before the engagement began may be decided in it
    assert timing_of(run, "G1", t("2026-09-19", "23:00:00"), t("2026-09-20", "10:00:00")) == []


def test_decided_outside_the_roe_validity(tmp_path):
    run = verified(tmp_path)
    early = t("2026-09-30", "21:00:00")                  # inside the engagement (from 09-20), before the ROE (10-01)
    assert timing_of(run, "G4", early, early) == [
        f"G4 is decided at {early}, outside the ROE validity 2026-10-01T00:00:00+08:00 .. 2026-10-31T23:59:59+08:00"]
    first = t("2026-10-01", "00:00:00")
    assert timing_of(run, "G4", first, first) == []


def test_the_roe_validity_is_not_asked_of_g1_and_g2(tmp_path):
    run = verified(tmp_path)
    early = t("2026-09-30", "21:00:00")
    assert timing_of(run, "G1", early, early) == [] and timing_of(run, "G2", early, early) == []


def test_decided_after_the_timeout(tmp_path):
    run = verified(tmp_path)
    opened = t("2026-10-13", "10:00:00")
    assert timing_of(run, "G4", opened, t("2026-10-16", "10:00:00")) == []            # 72 h exactly
    assert timing_of(run, "G4", opened, t("2026-10-16", "10:00:01")) == [
        "G4 is decided 3 days, 0:00:01 after it was opened: its timeout is 72 h"]
    assert timing_of(run, "G3", opened, t("2026-10-16", "10:00:01")) == []            # G3: 168 h


def test_the_toolkit_timeout_when_the_engagement_has_none(tmp_path):
    run = verified(tmp_path)
    edit(run.root, "engagement.yaml", lambda doc: doc["gate_timeouts_hours"].pop("G4"))
    edit(run.root, "toolkit.yaml", lambda doc: doc["gate_timeouts_hours"].update(G4=2))
    opened = t("2026-10-13", "10:00:00")
    assert timing_of(run, "G4", opened, t("2026-10-13", "12:00:00")) == []
    assert timing_of(run, "G4", opened, t("2026-10-13", "12:00:01")) == [
        "G4 is decided 2:00:01 after it was opened: its timeout is 2 h"]


def test_no_timeout_anywhere_is_no_timeout(tmp_path):
    run = verified(tmp_path)
    for name in ("engagement.yaml", "toolkit.yaml"):
        edit(run.root, name, lambda doc: doc["gate_timeouts_hours"].pop("G3"))
    assert timing_of(run, "G3", t("2026-10-02", "10:00:00"), t("2026-10-30", "10:00:00")) == []


def test_g5_opened_or_decided_outside_every_roe_window(tmp_path):
    run = verified(tmp_path)
    assert timing_of(run, "G5", t(MON, "19:59:59"), t(MON, "20:10:00")) == [
        f"G5 is opened at {t(MON, '19:59:59')}, outside every ROE time window"]
    assert timing_of(run, "G5", t(MON, "22:30:00"), t(MON, "23:00:00")) == [
        f"G5 is decided at {t(MON, '23:00:00')}, outside every ROE time window",
        f"G5 is decided at {t(MON, '23:00:00')}, at or after its deadline {t(MON, '23:00:00')}"]


def test_g5_decided_in_a_later_window_is_past_its_deadline(tmp_path):
    run = verified(tmp_path)
    assert timing_of(run, "G5", t(MON, "22:30:00"), t("2026-10-13", "20:30:00")) == [
        f"G5 is decided at {t('2026-10-13', '20:30:00')}, at or after its deadline {t(MON, '23:00:00')}"]


def test_g5_timeout_shorter_than_its_window(tmp_path):
    run = verified(tmp_path)
    edit(run.root, "engagement.yaml", lambda doc: doc["gate_timeouts_hours"].update(G5=1))
    assert timing_of(run, "G5", t(MON, "20:10:00"), t(MON, "21:09:59")) == []
    assert timing_of(run, "G5", t(MON, "20:10:00"), t(MON, "21:10:00")) == [
        f"G5 is decided at {t(MON, '21:10:00')}, at or after its deadline {t(MON, '21:10:00')}"]


def test_g5_without_any_timeout_has_its_window(tmp_path):
    run = verified(tmp_path)
    for name in ("engagement.yaml", "toolkit.yaml"):
        edit(run.root, name, lambda doc: doc["gate_timeouts_hours"].pop("G5"))
    assert timing_of(run, "G5", t(MON, "20:10:00"), t(MON, "22:59:00")) == []


def test_a_run_without_a_verified_roe_is_left_to_the_approver_check(tmp_path):
    run = Run(new_bundle(tmp_path))
    early = t("2026-09-30", "10:00:00")
    assert timing_of(run, "G5", early, early) == []      # no ROE: approver_problems refuses it ("has no ROE ...")


def test_times_that_are_not_rfc3339(tmp_path):
    run = verified(tmp_path)
    assert timing_of(run, "G3", "2026-10-12 21:00", t(MON, "21:10:00")) == [
        f"G3 needs RFC 3339 times with an offset, got opened '2026-10-12 21:00' and decided '{t(MON, '21:10:00')}'"]


# ------------------------------------------------------------------ the writers refuse, and write nothing

def test_decide_gate_refuses_before_it_writes_anything(tmp_path):
    run = verified(tmp_path)
    g4(run)                                  # the G4 it names (E-G5-G4): the refusal is the window's alone
    before = written(run)
    refused = decide(run, "G5", HEIDI, FRANK, at=t(MON, "23:30:00"))
    assert isinstance(refused, ValueError), f"G5 was decided: {refused}"
    assert str(refused) == ("G5 cannot be decided by these approvers: "
                            f"G5 is opened at {t(MON, '23:30:00')}, outside every ROE time window; "
                            f"G5 is decided at {t(MON, '23:30:00')}, outside every ROE time window")
    assert written(run) == before


def test_decide_gate_refuses_after_its_timeout_and_writes_nothing(tmp_path):
    run = verified(tmp_path)
    before = written(run)
    try:
        decide_gate(run.root, run.writer, run.record, gate="G4", items=items_of("G4"), approvers=people(ERIN), gate_record_id="GR-G4-late", opened_at=t("2026-10-13", "10:00:00"),
                    at=t("2026-10-16", "10:00:01"), countersigner=z3(run.root), allow_test_keys=True)
    except ValueError as refused:
        assert "G4 is decided 3 days, 0:00:01 after it was opened: its timeout is 72 h" in str(refused)
    except Exception as error:
        pytest.fail(f"decide_gate raised {error!r}")
    else:
        pytest.fail("G4 was decided after its timeout")
    assert written(run) == before


def test_decide_g1_refuses_after_its_timeout_and_writes_nothing(tmp_path):
    run = Gates(tmp_path)
    before = run.written()
    try:
        decide_g1(run.root, run.writer, run.record, invariants=INVARIANTS, approvers=people(FRANK), gate_record_id="GR-G1-late",
                  opened_at=t("2026-10-20", "10:00:00"), at=t("2026-10-27", "10:00:01"), countersigner=z3(run.root),
                  allow_test_keys=True)
    except ValueError as refused:
        assert "G1 is decided 7 days, 0:00:01 after it was opened: its timeout is 168 h" in str(refused)
    except Exception as error:
        pytest.fail(f"decide_g1 raised {error!r}")
    else:
        pytest.fail("G1 was decided after its timeout")
    assert run.written() == before


def test_gate_approve_answers_3_outside_the_window(tmp_path, capsys):
    run = verified(tmp_path)
    g4(run, gate_record_id="GR-G4-x")        # the G4 it names (E-G5-G4)
    plan(run)                                # the S2 job it decides (E-G5-JOB)
    run_path = tmp_path / "run.json"
    write_run(run_path, run.record)
    before = (run_path.read_bytes(), run.log.read_bytes())
    out = tmp_path / "g5.json"

    def approve(at):
        return cli.main([
            "gate", "approve", "--gate", "G5", "--root", str(run.root), "--run", str(run_path), "--audit-log", str(run.log),
            "--z3-key", str(Z3_KEY), "--anchor-state", str(run.root.with_name(run.root.name + ".z3-state.json")),
            "--job-id", "job-s2-001", "--g4-gate-record-id", "GR-G4-x",
            "--gate-record-id", "GR-G5-cli",
            "--approver", f"heidi:security_reviewer:{KEYS / 'heidi.TEST_ONLY.pem'}",
            "--approver", f"frank:app_owner:{KEYS / 'frank.TEST_ONLY.pem'}",
            "--out", str(out), "--at", at, "--allow-test-keys"])

    assert approve(t("2026-10-13", "10:00:00")) == 3
    assert "outside every ROE time window" in capsys.readouterr().err
    assert (run_path.read_bytes(), run.log.read_bytes()) == before and not out.exists()
    assert approve(t("2026-10-13", "21:00:00")) == 0 and out.exists()


def test_the_graph_waits_on_at_g1_after_the_engagement_ended(tmp_path):
    # the decision is checked against the engagement validity; its G1 timeout, measured from the gate_opened the graph
    # writes when it stops at G1, is test_gate_opening_time's
    graph = Graph(tmp_path)
    assert outcome(graph.start()) == (True, "WAITING_GATE", 0)
    late = t("2026-11-02", "21:00:00")
    refused = graph.approve(at=late)
    assert outcome(refused) == (False, "WAITING_GATE", 5), refused.message
    assert f"G1 is decided at {late}, outside the engagement validity" in refused.message
    assert graph.gates() == [("G0a", "VERIFIED")] and graph.count("gate_decision", gate="G1") == 0
