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
from pathlib import Path
from typing import Any

import pytest
from test_issue_214_run_record import ALICE_KEY, AT, EXAMPLES, RUN, events, resume, start

from vibecheck import __main__ as cli
from vibecheck.graph import RunState, SqliteCheckpointer, open_run_ledger, resume_run, start_run
from vibecheck.graph.state import checkpoint_payload, state_content_hash
from vibecheck.keys import crypto
from vibecheck.keys.canonical import signing_payload
from vibecheck.models import validate_record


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


def signed_gate_record(run_id: str, gate_record_id: str) -> dict[str, Any]:
    """A G0a GateRecord of the removed interrupt, signed by alice (a G0a approver of the examples)."""
    private = crypto.load_private_pem(ALICE_KEY)
    body = {"gate_record_id": gate_record_id, "run_id": run_id, "gate": "G0a", "decision": "APPROVED", "decided_at": AT}
    return {**body, "signatures": [{
        "alg": "ed25519", "signer": "alice", "key_fingerprint": crypto.fingerprint(crypto.raw_public(private)),
        "value": crypto.sign_bytes(private, signing_payload(body)), "signed_at": AT}]}


RECORDS: dict[str, Any] = {
    "missing": None,
    "unsigned": {"gate_record_id": "GR-old", "run_id": RUN, "gate": "G0a", "decision": "APPROVED", "decided_at": AT,
                 "signatures": []},
    "of another run": signed_gate_record("run-somebody-else", "GR-old"),
    "changed after it was signed": {**signed_gate_record(RUN, "GR-old"), "decided_at": "2026-10-16T12:00:00Z"},
}


def named_by_the_checkpoint(state_dir: Path, record: dict[str, Any] | None) -> SqliteCheckpointer:
    """A white_box run stopped after run_init whose last checkpoint names G0a GateRecord GR-old (as a run of the removed
    interrupt left it, or as someone who can write the store puts it), `record` stored under that id."""
    store = SqliteCheckpointer(state_dir / "plain.sqlite")
    assert start(state_dir, checkpointer=store, stop_after_node="run_init").status == "RUNNING"
    if record is not None:
        open_run_ledger(state_dir, RUN).store_gate_record("GR-old", record)
    latest = store.get_latest(RUN)
    forged = RunState.model_validate(latest.state).model_copy(update={"gate_records": {"G0a": "GR-old"}})
    with sqlite3.connect(state_dir / "plain.sqlite") as connection:
        connection.execute("UPDATE checkpoints SET payload_blob = ?, state_sha256 = ? WHERE checkpoint_id = ?",
                           (json.dumps(checkpoint_payload(forged), sort_keys=True).encode("utf-8"),
                            state_content_hash(forged), latest.checkpoint_id))
    reopened = SqliteCheckpointer(state_dir / "plain.sqlite")
    assert reopened.get_latest(RUN).state["gate_records"] == {"G0a": "GR-old"}      # the checkpoint does load
    return reopened


@pytest.mark.parametrize("record", RECORDS.values(), ids=RECORDS.keys())
def test_a_g0a_gate_record_a_checkpoint_names_is_verified_again(tmp_path, record):
    """A checkpoint that names a G0a GateRecord: the record is verified against its signatures, and one that is not
    there, not signed, or of another run stops the run (exit 4, signature_invalid), m1_finish not run (N-15)."""
    finished: list[str] = []
    store = named_by_the_checkpoint(tmp_path, record)
    result = resume(tmp_path, checkpointer=store, on_m1_finish=lambda state: finished.append(state.run_id))
    assert (result.ok, result.exit_code, finished) == (False, 4, [])
    assert "signature_invalid" in [event["event_type"] for event in events(tmp_path)]
    assert "m1_finish" not in SqliteCheckpointer(tmp_path / "plain.sqlite").get_latest(RUN).state["completed_nodes"]


def test_a_signed_g0a_record_a_checkpoint_names_is_the_gate_ref_of_the_run(tmp_path):
    """The control: the record is this run's and signed. The run completes once, and its record refers to the record
    the node verified, its subject the engagement the run verified (run.schema.json gate_ref)."""
    finished: list[str] = []
    store = named_by_the_checkpoint(tmp_path, signed_gate_record(RUN, "GR-old"))
    done = resume(tmp_path, checkpointer=store, on_m1_finish=lambda state: finished.append(state.run_id))
    assert (done.ok, done.status, finished) == (True, "COMPLETED", [RUN])
    record = json.loads((tmp_path / "runs" / RUN / "run.json").read_text(encoding="utf-8"))
    validate_record("run", record)
    assert [(ref["gate"], ref["gate_record_id"], ref["outcome"]) for ref in record["gate_records"]] == [
        ("G0a", "GR-old", "VERIFIED")]
    assert record["gate_records"][0]["subject_hash"] == record["engagement_ref"]
