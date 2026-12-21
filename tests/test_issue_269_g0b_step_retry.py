# SPDX-License-Identifier: Apache-2.0
"""#269: the step-by-step `gate verify --gate G0b` that ends the run writes twice: the G0b decision with its anchor,
then the status change with the run_end or run_suspended anchor. When Z3 fails on the second write the log holds the
decision and the run record (written only when both are) does not. The same command held again, with no --at, is the
same decision: it takes the logged decision's time, writes only the end, and the bundle validates. Held again at
another time it is another decision for the same gate record: refused (exit 7), nothing written."""

from __future__ import annotations

import json

import pytest
from test_audit_log import Z3_KEY, z3
from test_g0b_gate_writer import (EVENING, EVENING_G0A, EVENING_G0B, MORNING, MORNING_G0A, MORNING_G0B, SEED, cli_run,
                                  new_bundle)
from test_gate_writer import semantic_errors

from vibecheck import __main__ as cli
from vibecheck import audit
from vibecheck.errors import Z3Unavailable

GID = "GR-G0b-newg0b"


def failing_on(monkeypatch, reason):
    """Z3 down for the anchor with this reason, and only for it."""
    real = audit.LocalCountersigner

    class Fails(real):
        def countersign(self, request, timeout_s=10.0):
            if (request.draft_anchor_event.get("payload") or {}).get("reason") == reason:
                raise Z3Unavailable("Z3 is down")
            return super().countersign(request, timeout_s)

    monkeypatch.setattr(audit, "LocalCountersigner", Fails)
    return lambda: monkeypatch.setattr(audit, "LocalCountersigner", real)


def again_without_at(root, paths):
    out = root / "docs" / "schemas" / "examples" / f"gate-record.{GID.lower()}.example.json"
    code = cli.main(["gate", "verify", "--root", str(root), "--run", str(paths["run"]), "--gate-record-id", GID,
                     "--out", str(out), "--gate", "G0b", "--audit-log", str(paths["log"]), "--z3-key", str(Z3_KEY),
                     "--anchor-state", str(z3(root)._path), "--allow-test-keys"])
    return code, (json.loads(out.read_text(encoding="utf-8")) if out.exists() else None)


def events(paths):
    return [json.loads(line) for line in paths["log"].read_text(encoding="utf-8").splitlines() if line]


def run_record(paths):
    return json.loads(paths["run"].read_text(encoding="utf-8"))


ENDINGS = [
    # no seed manifest: VERIFY_FAILED, ABORTED (run_end); the validator reports what the missing manifest is
    pytest.param(EVENING, EVENING_G0A, EVENING_G0B, True, "run_end", 4, "ABORTED", id="aborted"),
    # outside the testing window: VERIFIED, SUSPENDED (run_suspended)
    pytest.param(MORNING, MORNING_G0A, MORNING_G0B, False, "run_suspended", 5, "SUSPENDED", id="suspended"),
]


def baseline_errors(tmp_path, start, g0a, g0b, no_seed):
    """What the validator reports when the same G0b goes through at once: the retry must leave no more than that."""
    root = new_bundle(tmp_path / "baseline")
    if no_seed:
        (root / SEED).unlink()
    verify, _ = cli_run(root, tmp_path / "baseline", start=start, g0a=g0a)
    verify(GID, g0b, "--gate", "G0b")
    return sorted(semantic_errors(root))


@pytest.mark.parametrize(("start", "g0a", "g0b", "no_seed", "reason", "exit_code", "status"), ENDINGS)
def test_g0b_held_again_without_at_ends_the_run_at_the_logged_decision(tmp_path, monkeypatch, start, g0a, g0b, no_seed,
                                                                      reason, exit_code, status):
    root = new_bundle(tmp_path)
    if no_seed:
        (root / SEED).unlink()
    verify, paths = cli_run(root, tmp_path, start=start, g0a=g0a)
    restore = failing_on(monkeypatch, reason)
    assert verify(GID, g0b, "--gate", "G0b")[0] == 9
    restore()
    decided = [e for e in events(paths) if e["event_type"] == "gate_decision" and e["payload"]["gate_record_id"] == GID]
    assert len(decided) == 1 and run_record(paths)["status"] == "RUNNING"

    code, gate_record = again_without_at(root, paths)

    assert code == exit_code
    logged = events(paths)
    assert [e for e in logged if e["event_type"] == "gate_decision" and e["payload"]["gate_record_id"] == GID] == decided
    at = decided[0]["ts"]
    assert gate_record["timestamp"] == gate_record["opened_at"] == at
    changed = [e for e in logged if e["event_type"] == "run_status_changed"]
    assert changed[-1]["ts"] == at and changed[-1]["payload"]["to"] == status
    assert logged[-1]["event_type"] == "audit_anchor" and logged[-1]["payload"]["reason"] == reason
    record = run_record(paths)
    assert record["status"] == status
    assert [g["decided_at"] for g in record["gate_records"] if g["gate"] == "G0b"] == [at]
    assert sorted(semantic_errors(root)) == baseline_errors(tmp_path, start, g0a, g0b, no_seed)


def test_g0b_held_again_at_another_time_is_refused_and_nothing_is_written(tmp_path, monkeypatch, capsys):
    root = new_bundle(tmp_path)
    (root / SEED).unlink()
    verify, paths = cli_run(root, tmp_path, start=EVENING, g0a=EVENING_G0A)
    restore = failing_on(monkeypatch, "run_end")
    assert verify(GID, EVENING_G0B, "--gate", "G0b")[0] == 9
    restore()
    log_before, record_before = paths["log"].read_bytes(), paths["run"].read_bytes()
    capsys.readouterr()

    code, _ = verify(GID, "2026-10-12T21:05:00+08:00", "--gate", "G0b")

    assert code == 7
    assert EVENING_G0B in capsys.readouterr().err
    assert paths["log"].read_bytes() == log_before and paths["run"].read_bytes() == record_before
    # held again at the logged time, it ends the run
    assert again_without_at(root, paths)[0] == 4 and run_record(paths)["status"] == "ABORTED"


def test_a_g0b_that_goes_through_at_once_is_as_before(tmp_path):
    root = new_bundle(tmp_path)
    (root / SEED).unlink()
    verify, paths = cli_run(root, tmp_path, start=EVENING, g0a=EVENING_G0A)

    code, gate_record = verify(GID, EVENING_G0B, "--gate", "G0b")

    assert code == 4 and gate_record["timestamp"] == EVENING_G0B
    assert run_record(paths)["status"] == "ABORTED"
    assert [e["event_type"] for e in events(paths)][-2:] == ["run_status_changed", "audit_anchor"]
