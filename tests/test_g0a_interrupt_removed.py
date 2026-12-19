# SPDX-License-Identifier: Apache-2.0
"""The G0a interrupt of the M1 skeleton is gone from the run commands (#258, second part).

Before: `start_run(require_gate_interrupt=True)` stopped a white_box run at G0a, and `resume_run(gate_record_id=...)`
(`run resume --gate-record-id`) went on with an externally signed GateRecord that gates.writer had not written and
nothing had anchored: the reference validator does not take such a record. Now the only gate a run waits at is G1 of a
run that is not a Lane A one (tests/test_white_box_gate_path.py). G0a is decided by gates.writer, with its anchor, at
every start (#258, second part): a G0a GateRecord a checkpoint names is no authority for anything (N-15).
"""

from __future__ import annotations

import inspect
import json
import sqlite3

import pytest
from test_issue_214_run_record import EXAMPLES, ROOT, RUN, events, resume, start
from test_white_box_gate_path import LANE_A

from vibecheck import __main__ as cli
from vibecheck.graph import RunState, SqliteCheckpointer, resume_run, start_run
from vibecheck.graph.state import checkpoint_payload, state_content_hash


@pytest.mark.parametrize("function, removed", [(start_run, {"require_gate_interrupt"}),
                                               (resume_run, {"require_gate_interrupt", "gate_record_id"})])
def test_the_run_functions_take_no_g0a_interrupt(function, removed):
    assert removed & set(inspect.signature(function).parameters) == set()


def test_run_resume_takes_no_gate_record_id(tmp_path, capsys):
    arguments = ["run", "resume", RUN, "--state-dir", str(tmp_path), "--engagement", str(EXAMPLES / "engagement.yaml"),
                 "--key-registry", str(EXAMPLES / "key-registry.yaml"), "--toolkit", str(EXAMPLES / "toolkit.yaml")]
    with pytest.raises(SystemExit) as refused:
        cli.main([*arguments, "--gate-record-id", "GR-anything"])
    assert refused.value.code == 2
    assert "--gate-record-id" in capsys.readouterr().err
    assert cli.main([*arguments, "--json"]) == 6           # the control: without it the command runs (no such run)


def test_a_white_box_run_waits_at_g1_and_at_no_other_gate(tmp_path):
    result = start(tmp_path)
    assert (result.ok, result.status, result.exit_code) == (True, "WAITING_GATE", 0)
    assert [e["payload"]["gate"] for e in events(tmp_path) if e["event_type"] == "gate_opened"] == ["G1"]


def test_a_g0a_gate_record_a_checkpoint_names_is_no_authority(tmp_path):
    """A checkpoint (of a run of the removed interrupt, or forged) that names a G0a GateRecord: G0a is decided by
    gates.writer all the same, with its anchor, and the run's gate reference is that decision, not the name."""
    store = SqliteCheckpointer(tmp_path / "plain.sqlite")
    assert start(tmp_path, **LANE_A, checkpointer=store, stop_after_node="run_init").status == "RUNNING"
    latest = store.get_latest(RUN)
    forged = RunState.model_validate(latest.state).model_copy(update={"gate_records": {"G0a": "GR-old"}})
    with sqlite3.connect(tmp_path / "plain.sqlite") as connection:
        connection.execute("UPDATE checkpoints SET payload_blob = ?, state_sha256 = ? WHERE checkpoint_id = ?",
                           (json.dumps(checkpoint_payload(forged), sort_keys=True).encode("utf-8"),
                            state_content_hash(forged), latest.checkpoint_id))
    assert SqliteCheckpointer(tmp_path / "plain.sqlite").get_latest(RUN).state["gate_records"] == {"G0a": "GR-old"}

    done = resume(tmp_path, root=ROOT, checkpointer=SqliteCheckpointer(tmp_path / "plain.sqlite"))
    assert (done.ok, done.status) == (True, "COMPLETED")
    record = json.loads((tmp_path / "runs" / RUN / "run.json").read_text(encoding="utf-8"))
    assert [(ref["gate"], ref["gate_record_id"], ref["outcome"]) for ref in record["gate_records"]] == [
        ("G0a", f"GR-G0a-{RUN}-1", "VERIFIED")]
    decided = [e for e in events(tmp_path) if e["event_type"] == "gate_decision"]
    assert [e["payload"]["gate_record_id"] for e in decided] == [f"GR-G0a-{RUN}-1"]
    log = events(tmp_path)
    assert log[log.index(decided[0]) + 1]["payload"].get("reason") == "gate_decision"     # anchored
