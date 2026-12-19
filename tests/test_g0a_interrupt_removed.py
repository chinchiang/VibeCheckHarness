# SPDX-License-Identifier: Apache-2.0
"""The G0a interrupt of the M1 skeleton is gone from the run commands (#258, second part).

Before: `start_run(require_gate_interrupt=True)` stopped a white_box run at G0a, and `resume_run(gate_record_id=...)`
(`run resume --gate-record-id`) went on with an externally signed GateRecord that gates.writer had not written and
nothing had anchored: the reference validator does not take such a record. Now the only gate a run waits at is G1 of a
run with a B stage (tests/test_graph_g1_g0b.py). A G0a GateRecord that a checkpoint of an older run names is still
verified against its signatures again: the checkpoint is never trusted alone (N-15).
"""

from __future__ import annotations

import inspect
import json
import sqlite3

import pytest
from test_issue_214_run_record import EXAMPLES, RUN, events, resume, start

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


def test_a_white_box_run_does_not_stop_at_g0a(tmp_path):
    result = start(tmp_path)
    assert (result.ok, result.status, result.exit_code) == (True, "COMPLETED", 0)
    assert "gate_opened" not in [event["event_type"] for event in events(tmp_path)]


def test_a_g0a_gate_record_a_checkpoint_names_is_verified_again(tmp_path):
    """A checkpoint (of a run of the removed interrupt, or forged) that names a G0a GateRecord: the record is verified
    against its signatures, and one that is not there stops the run (exit 4, signature_invalid), m1_finish not run."""
    store = SqliteCheckpointer(tmp_path / "plain.sqlite")
    assert start(tmp_path, checkpointer=store, stop_after_node="run_init").status == "RUNNING"
    latest = store.get_latest(RUN)
    forged = RunState.model_validate(latest.state).model_copy(update={"gate_records": {"G0a": "GR-forged"}})
    with sqlite3.connect(tmp_path / "plain.sqlite") as connection:
        connection.execute("UPDATE checkpoints SET payload_blob = ?, state_sha256 = ? WHERE checkpoint_id = ?",
                           (json.dumps(checkpoint_payload(forged), sort_keys=True).encode("utf-8"),
                            state_content_hash(forged), latest.checkpoint_id))
    assert SqliteCheckpointer(tmp_path / "plain.sqlite").get_latest(RUN).state["gate_records"] == {"G0a": "GR-forged"}

    finished: list[str] = []
    result = resume(tmp_path, checkpointer=SqliteCheckpointer(tmp_path / "plain.sqlite"),
                    on_m1_finish=lambda state: finished.append(state.run_id))
    assert (result.ok, result.exit_code, finished) == (False, 4, [])
    assert "signature_invalid" in [event["event_type"] for event in events(tmp_path)]

    # the control: the same run, its checkpoint not changed, completes
    other = tmp_path / "control"
    other.mkdir()
    control = SqliteCheckpointer(other / "plain.sqlite")
    assert start(other, checkpointer=control, stop_after_node="run_init").status == "RUNNING"
    done = resume(other, checkpointer=SqliteCheckpointer(other / "plain.sqlite"),
                  on_m1_finish=lambda state: finished.append(state.run_id))
    assert (done.ok, done.status, finished) == (True, "COMPLETED", [RUN])

