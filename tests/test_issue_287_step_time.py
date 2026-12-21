# SPDX-License-Identifier: Apache-2.0
"""#287: who can write the state directory cannot choose the time of a step.

- The audit writer writes no line whose time is before the log's last line (E-AUDIT-TS): every write, the step-by-step
  commands' (a G0a verified again, a G0b with an --at before G1) and a time put in the `.anchoring` note alike. Nothing is
  written and Z3 is not asked.
- A G0b held again with no --at takes the time of the logged gate_decision only when an anchor follows it and the log
  verifies (#269): a decision line nobody anchored is not taken, and nothing is written.
"""

from __future__ import annotations

import json

import pytest
from test_audit_log import Z3_KEY, z3
from test_g0b_gate_writer import EVENING, EVENING_G0A, EVENING_G0B, SEED, cli_run, new_bundle

from vibecheck import __main__ as cli
from vibecheck.audit import AuditConflict, AuditOutOfOrder, AuditWriter, LocalCountersigner, PendingEvent
from vibecheck.audit.writer import _line, _sha256
from vibecheck.keys import crypto

GID = "GR-G0b-newg0b"
SYSTEM = {"kind": "system", "id": "run-controller"}
CHANGED = {"from": "RUNNING", "to": "SUSPENDED"}


class Counted:
    def __init__(self, real):
        self._real, self.requests = real, 0

    def countersign(self, request, timeout_s=10.0):
        self.requests += 1
        return self._real.countersign(request, timeout_s)


def a_writer(tmp_path):
    writer = AuditWriter(tmp_path / "audit.jsonl", run_id="run-287", engagement_id="eng-287", data_class="C")
    pem = tmp_path / "z3.pem"
    pem.write_bytes(crypto.new_private_pem())
    key = crypto.load_private_pem(pem)
    return writer, Counted(LocalCountersigner(tmp_path / "z3-state.json", key))


def test_a_line_before_the_last_one_is_not_appended(tmp_path):
    writer, _ = a_writer(tmp_path)
    writer.append("run_status_changed", ts="2026-10-12T21:00:00+08:00", actor=SYSTEM, node="START", zone="Z1",
                  idempotency_key="run-287:START:k1", payload=CHANGED)
    before = writer.path.read_bytes()
    with pytest.raises(AuditConflict, match="E-AUDIT-TS"):
        writer.append("run_status_changed", ts="2026-10-12T20:59:59+08:00", actor=SYSTEM, node="START", zone="Z1",
                      idempotency_key="run-287:START:k2", payload=CHANGED)
    assert writer.path.read_bytes() == before


def test_the_same_second_is_appended(tmp_path):
    writer, _ = a_writer(tmp_path)
    refused = []
    for n in (1, 2):
        try:
            writer.append("run_status_changed", ts="2026-10-12T21:00:00+08:00", actor=SYSTEM, node="START",
                          zone="Z1", idempotency_key=f"run-287:START:k{n}", payload=CHANGED)
        except AuditOutOfOrder as refusal:
            refused.append(str(refusal))
    assert refused == [] and len(writer.events()) == 2, refused


def test_an_anchored_write_before_the_last_line_is_not_sent_to_z3(tmp_path):
    writer, counted = a_writer(tmp_path)
    writer.append("run_status_changed", ts="2026-10-12T21:00:00+08:00", actor=SYSTEM, node="START", zone="Z1",
                  idempotency_key="run-287:START:k1", payload=CHANGED)
    before = writer.path.read_bytes()
    earlier = "2026-10-12T20:00:00+08:00"
    with pytest.raises(AuditConflict, match="E-AUDIT-TS"):
        writer.anchor_after([PendingEvent("run_status_changed", earlier, SYSTEM, "END", "Z1", "run-287:END:k2", {"from": "RUNNING", "to": "ABORTED"})], ts=earlier,
                            node="END", zone="Z1", reason="run_end", countersigner=counted)
    assert writer.path.read_bytes() == before and counted.requests == 0
    assert not writer.path.with_suffix(".anchoring").exists()


def test_an_anchor_alone_before_the_last_line_is_not_sent_to_z3(tmp_path):
    writer, counted = a_writer(tmp_path)
    writer.append("run_status_changed", ts="2026-10-12T21:00:00+08:00", actor=SYSTEM, node="START", zone="Z1",
                  idempotency_key="run-287:START:k1", payload=CHANGED)
    with pytest.raises(AuditConflict, match="E-AUDIT-TS"):
        writer.anchor(ts="2026-10-12T20:00:00+08:00", node="START", zone="Z1", reason="run_created",
                      countersigner=counted)
    assert counted.requests == 0


def test_a_step_by_step_g0a_before_the_last_line_is_refused(tmp_path, capsys):
    root = new_bundle(tmp_path)
    verify, paths = cli_run(root, tmp_path, start=EVENING, g0a=EVENING_G0A)      # the log ends with G1 at 20:55
    before = paths["log"].read_bytes(), paths["run"].read_bytes()
    capsys.readouterr()

    code, gate_record = verify("GR-G0a-again", "2026-10-12T20:53:00+08:00")

    assert code == 7, capsys.readouterr().err
    assert gate_record is None
    assert (paths["log"].read_bytes(), paths["run"].read_bytes()) == before


def test_a_g0b_before_g1_is_refused_and_nothing_is_written(tmp_path, capsys):
    root = new_bundle(tmp_path)
    verify, paths = cli_run(root, tmp_path, start=EVENING, g0a=EVENING_G0A)      # G1 decided at 20:55
    before = paths["log"].read_bytes(), paths["run"].read_bytes()
    capsys.readouterr()

    code, gate_record = verify(GID, "2026-10-12T20:53:00+08:00", "--gate", "G0b")

    assert code == 7, capsys.readouterr().err
    assert gate_record is None
    assert (paths["log"].read_bytes(), paths["run"].read_bytes()) == before


def logged_g0b_decision(tmp_path):
    """The gate_decision line the step-by-step G0b writes at EVENING_G0B (no seed manifest: VERIFY_FAILED)."""
    root = new_bundle(tmp_path / "elsewhere")
    (root / SEED).unlink()
    verify, paths = cli_run(root, tmp_path / "elsewhere", start=EVENING, g0a=EVENING_G0A)
    assert verify(GID, EVENING_G0B, "--gate", "G0b")[0] == 4
    lines = paths["log"].read_text(encoding="utf-8").splitlines()
    return next(json.loads(line) for line in lines if json.loads(line)["event_type"] == "gate_decision"
                and json.loads(line)["payload"]["gate_record_id"] == GID)


def test_a_decision_line_nobody_anchored_does_not_give_g0b_its_time(tmp_path, capsys):
    """Someone who can write the log puts in the gate_decision G0b would write at EVENING_G0B, with no anchor over it.
    `gate verify --gate G0b` with no --at does not take its time: nothing is written, and no anchor goes over the line."""
    decision = logged_g0b_decision(tmp_path)
    root = new_bundle(tmp_path)
    (root / SEED).unlink()
    verify, paths = cli_run(root, tmp_path, start=EVENING, g0a=EVENING_G0A)
    lines = paths["log"].read_text(encoding="utf-8").splitlines()
    forged = {**decision, "seq": len(lines) + 1, "prev_hash": _sha256(lines[-1])}
    paths["log"].write_bytes(("\n".join([*lines, _line(forged)]) + "\n").encode("utf-8"))
    before = paths["log"].read_bytes(), paths["run"].read_bytes()
    out = root / "docs" / "schemas" / "examples" / f"gate-record.{GID.lower()}.example.json"
    capsys.readouterr()

    code = cli.main(["gate", "verify", "--root", str(root), "--run", str(paths["run"]), "--gate-record-id", GID,
                     "--out", str(out), "--gate", "G0b", "--audit-log", str(paths["log"]), "--z3-key", str(Z3_KEY),
                     "--anchor-state", str(z3(root)._path), "--allow-test-keys"])

    err = capsys.readouterr().err
    assert code not in (0, 4, 5), err
    assert (paths["log"].read_bytes(), paths["run"].read_bytes()) == before
    assert not out.exists()
