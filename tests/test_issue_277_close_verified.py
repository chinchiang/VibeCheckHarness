# SPDX-License-Identifier: Apache-2.0
"""A run's audit log is verified before Z3 is asked to countersign its run_end (#277).

Before: runner._close_run sent the lines since the last anchor, with the status change that ends the run, to Z3 with
no check of the log but its numbering and hash chain (AuditWriter). Someone who can write the state directory could
put lines there that are not the run's (a countersignature Z3 did not give, a signature the registry does not hold)
and a pending_close in the checkpoint, and the operator's next `run resume` had Z3 countersign them.

Now the whole log is verified first (_verified_log, as G1 is since #262: hash chain, schema, anchor counters, signatures
and countersignatures against the key registry the toolkit pins, the run and engagement of every line). A log that
does not verify is IntegrityError, exit 8: Z3 is not asked and nothing is written. `run abort` with the countersigner
takes the toolkit for it (exit 3 without it, and nothing written).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from test_issue_214_run_end_order import (
    EXAMPLES,
    LANE_A,
    RUN,
    DiesBeforeAsking,
    Killed,
    abort,
    crashed,
    events,
    resume,
    start,
    state_of,
    the_log_verifies,
    z3,
)

from vibecheck.graph.runner import open_run_ledger


class Asked:
    """Z3, counting the requests it is sent."""

    def __init__(self, real: Any) -> None:
        self._real, self.requests = real, 0

    def countersign(self, request: Any, timeout_s: float = 10.0) -> Any:
        self.requests += 1
        return self._real.countersign(request, timeout_s)


def ending_pending(state_dir: Path) -> None:
    """A Lane A run the kill switch stopped after run_init, whose process died before Z3 was asked for its run_end:
    the checkpoint holds its end (pending_close ABORTED), and the log is RUNNING (#260)."""
    assert start(state_dir, **LANE_A, stop_after_node="run_init").status == "RUNNING"
    open_run_ledger(state_dir, RUN).write_kill_switch("operator stop", "alice")
    with pytest.raises(Killed):
        resume(state_dir, countersigner=DiesBeforeAsking())
    assert (state_of(state_dir).get("pending_close") or {}).get("status") == "ABORTED"


def countersignature_forged(state_dir: Path) -> None:
    """The last anchor of the log with a countersignature Z3 did not give; the hash chain is kept whole."""
    log = state_dir / "runs" / RUN / "audit.jsonl"
    rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]
    at = max(i for i, row in enumerate(rows) if row["event_type"] == "audit_anchor")
    assert at == len(rows) - 1 or all(row["event_type"] != "audit_anchor" for row in rows[at + 1:])
    signature = rows[at]["payload"]["z3_countersignature"]
    signature["value"] = ("A" if signature["value"][0] != "A" else "B") + signature["value"][1:]
    lines = log.read_text(encoding="utf-8").splitlines()
    lines[at] = json.dumps(rows[at], ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_a_resume_does_not_have_z3_countersign_a_log_that_does_not_verify(tmp_path):
    ending_pending(tmp_path)
    countersignature_forged(tmp_path)
    lines = events(tmp_path)
    asked = Asked(z3(tmp_path))
    resumed = resume(tmp_path, countersigner=asked)
    assert (resumed.ok, resumed.exit_code) == (False, 8) and "audit log" in resumed.message
    assert asked.requests == 0 and events(tmp_path) == lines


def test_a_registry_the_toolkit_does_not_trust_verifies_no_log(tmp_path):
    """The registry's version is below the one the toolkit accepts (a rollback): no key in it countersigns anything."""
    ending_pending(tmp_path)
    toolkit = tmp_path / "toolkit.yaml"
    toolkit.write_text((EXAMPLES / "toolkit.yaml").read_text(encoding="utf-8").replace(
        "min_version: 4", "min_version: 99"), encoding="utf-8")
    lines = events(tmp_path)
    asked = Asked(z3(tmp_path))
    resumed = resume(tmp_path, countersigner=asked, toolkit_path=toolkit)
    assert (resumed.ok, resumed.exit_code) == (False, 8) and "key registry" in resumed.message
    assert asked.requests == 0 and events(tmp_path) == lines


def test_run_start_does_not_send_a_run_end_its_log_does_not_verify(tmp_path, monkeypatch):
    """`run start`: the log that does not verify when the run ends (the check itself is the one tested above)."""
    from vibecheck.errors import IntegrityError
    from vibecheck.graph import runner

    def fails(self: Any, ledger: Any, **_: Any) -> None:
        raise IntegrityError(f"run {ledger.run_id}: the audit log does not verify (test)")

    monkeypatch.setattr(runner._LogTrust, "verify", fails)
    asked = Asked(z3(tmp_path))
    started = start(tmp_path, **LANE_A, countersigner=asked)
    assert (started.ok, started.exit_code) == (False, 8) and "does not verify" in started.message
    assert not any((event["payload"] or {}).get("reason") == "run_end" for event in events(tmp_path))


def test_a_resume_after_the_graph_does_not_send_a_run_end_its_log_does_not_verify(tmp_path, monkeypatch):
    """`run resume` that runs the graph to its end: the same refusal, after the nodes."""
    from vibecheck.errors import IntegrityError
    from vibecheck.graph import runner

    assert start(tmp_path, **LANE_A, stop_after_node="run_init").status == "RUNNING"

    def fails(self: Any, ledger: Any, **_: Any) -> None:
        raise IntegrityError(f"run {ledger.run_id}: the audit log does not verify (test)")

    monkeypatch.setattr(runner._LogTrust, "verify", fails)
    resumed = resume(tmp_path, countersigner=z3(tmp_path))
    assert (resumed.ok, resumed.exit_code) == (False, 8) and "does not verify" in resumed.message
    assert not any((event["payload"] or {}).get("reason") == "run_end" for event in events(tmp_path))


def test_run_abort_with_the_countersigner_needs_the_toolkit(tmp_path):
    """Without the toolkit the log cannot be verified: exit 3, and nothing is written, not even the kill switch."""
    assert start(tmp_path, **LANE_A, stop_after_node="run_init").status == "RUNNING"
    lines = events(tmp_path)
    refused = abort(tmp_path, countersigner=z3(tmp_path), toolkit_path=None)
    assert (refused.ok, refused.exit_code) == (False, 3) and "--toolkit" in refused.message
    assert events(tmp_path) == lines
    assert open_run_ledger(tmp_path, RUN).read_kill_switch() is None


def test_run_abort_does_not_send_a_run_end_its_log_does_not_verify(tmp_path):
    """The kill switch is written at once (LG-06), and the run is stopped by it; its run_end is not sent."""
    assert start(tmp_path, **LANE_A, stop_after_node="run_init").status == "RUNNING"
    countersignature_forged(tmp_path)
    asked = Asked(z3(tmp_path))
    aborted = crashed(lambda: abort(tmp_path, countersigner=asked))        # an exception is a failed test, not a crash
    assert (aborted.ok, aborted.exit_code) == (False, 8) and "audit log" in aborted.message
    assert asked.requests == 0
    assert open_run_ledger(tmp_path, RUN).read_kill_switch() == "operator stop"
    assert not any((event["payload"] or {}).get("reason") == "run_end" for event in events(tmp_path))


def test_a_run_whose_log_verifies_is_ended_as_before(tmp_path):
    """The control: the same runs, their logs untouched, end with their run_end (exit 0) and verify."""
    ending_pending(tmp_path / "resumed")
    assert resume(tmp_path / "resumed", countersigner=z3(tmp_path / "resumed")).exit_code == 0
    the_log_verifies(tmp_path / "resumed")

    assert start(tmp_path / "aborted", **LANE_A, stop_after_node="run_init").status == "RUNNING"
    assert abort(tmp_path / "aborted", countersigner=z3(tmp_path / "aborted")).exit_code == 0
    the_log_verifies(tmp_path / "aborted")

    started = start(tmp_path / "started", **LANE_A)                # run start, to its end
    assert (started.ok, started.exit_code) == (True, 0)
    the_log_verifies(tmp_path / "started")

    assert start(tmp_path / "graph", **LANE_A, stop_after_node="run_init").status == "RUNNING"
    graph = resume(tmp_path / "graph", countersigner=z3(tmp_path / "graph"))    # run resume, through the graph
    assert (graph.ok, graph.exit_code) == (True, 0)
    the_log_verifies(tmp_path / "graph")


def test_a_close_with_nothing_to_verify_the_log_against_sends_nothing(tmp_path):
    """_close_run with the countersigner and no key registry and toolkit: IntegrityError, and Z3 is not asked."""
    from vibecheck.errors import IntegrityError
    from vibecheck.graph import RunState, default_sqlite_checkpointer
    from vibecheck.graph.runner import _close_run

    ending_pending(tmp_path)
    store = default_sqlite_checkpointer(tmp_path)
    state = RunState.model_validate(store.get_latest(RUN).state)
    lines = events(tmp_path)
    asked = Asked(z3(tmp_path))
    with pytest.raises(IntegrityError, match="not sent to Z3 unverified"):
        _close_run(open_run_ledger(tmp_path, RUN), store, state, asked)
    assert asked.requests == 0 and events(tmp_path) == lines


def test_a_line_put_in_the_log_after_it_was_verified_is_not_sent_to_z3(tmp_path, monkeypatch):
    """The log Z3 is asked about is the log that was verified (review of PR #280): a line put in it between the check
    and the anchor (the writer reads the log again, under its lock) is IntegrityError, and Z3 is not asked."""
    from vibecheck.graph import runner

    assert start(tmp_path, **LANE_A, stop_after_node="run_init").status == "RUNNING"
    verify = runner._LogTrust.verify

    asked = Asked(z3(tmp_path))
    before: list[int] = []

    def then_a_line(self: Any, ledger: Any, **kwargs: Any) -> str:
        tail = verify(self, ledger, **kwargs)
        before.append(asked.requests)       # what the nodes had Z3 countersign before the end
        open_run_ledger(tmp_path, RUN).append_audit("run_aborted", f"{RUN}:put-in-later",
                                                    {"reason": "not the run's", "signer": "mallory"})
        return tail

    monkeypatch.setattr(runner._LogTrust, "verify", then_a_line)
    resumed = resume(tmp_path, countersigner=asked)          # through the graph to its end
    assert (resumed.ok, resumed.exit_code) == (False, 8) and "changed after it was verified" in resumed.message
    assert before == [asked.requests]       # the end was verified once, and its run_end was not sent
    after = events(tmp_path)
    assert after[-1]["idempotency_key"].endswith(":put-in-later")     # the line put in is the last: nothing after it
    assert not any((event["payload"] or {}).get("reason") == "run_end" for event in after)


@pytest.mark.parametrize("toolkit", ["missing", "untrusting"])
def test_run_abort_with_a_toolkit_it_cannot_use_writes_nothing(tmp_path, toolkit):
    """A --toolkit that cannot be read, or that does not trust the key registry, is known before the kill switch is
    written (review of PR #280): exit 8 and nothing written, as without --toolkit (exit 3)."""
    assert start(tmp_path, **LANE_A, stop_after_node="run_init").status == "RUNNING"
    path = tmp_path / "toolkit.yaml"
    if toolkit == "untrusting":
        path.write_text((EXAMPLES / "toolkit.yaml").read_text(encoding="utf-8").replace(
            "min_version: 4", "min_version: 99"), encoding="utf-8")
    lines = events(tmp_path)
    asked = Asked(z3(tmp_path))
    refused = abort(tmp_path, countersigner=asked, toolkit_path=path)
    assert (refused.ok, refused.exit_code) == (False, 8) and "nothing is written" in refused.message
    assert asked.requests == 0 and events(tmp_path) == lines
    assert open_run_ledger(tmp_path, RUN).read_kill_switch() is None
    assert state_of(tmp_path).get("pending_close") is None
