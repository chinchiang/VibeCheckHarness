# SPDX-License-Identifier: Apache-2.0
"""`run expire` and the white-box W5 verify the audit log before Z3 is asked to countersign its run_end (#281).

#277 verified the log in runner._close_run, before `run start`, `run resume` and `run abort` send a run_end. Two more
places send one, with AuditWriter.anchor_after and no check of the log: ops.expire_resumable_run (`run expire`) and
runs.w5.publish_w5_report (the end of `run whitebox`). Someone who can write the state directory could put a line
there that does not verify (a countersignature Z3 did not give) and wait for the operator's `run expire`.

Now both verify it first, as _close_run does (vibecheck.audit.trust): a log that does not verify, or a key registry the
toolkit does not trust, is exit 8, and Z3 is not asked; the log Z3 is asked about is the log that was verified.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from test_atomic_anchor import lines, needs_posix_w0, whitebox
from test_gate_writer import RUN_ID as GATES_RUN, fresh_engagement
from test_phase2_packaging_cli import COMMIT as WB_COMMIT, KEYS_DIR

from vibecheck import ops
from vibecheck.audit import AuditWriter, LocalCountersigner
from vibecheck.keys import crypto
from vibecheck.ops import OpsError, expire_resumable_run
from vibecheck.runs.manifest import config_dir_of, config_path, init_run, start_audit_log

AT = "2026-11-01T00:30:00+08:00"       # after the engagement's validity.not_after


def raised(call: Any) -> BaseException:
    """What `call` raised, whatever it is: a call that returns, or the wrong exception, is a failed assertion."""
    try:
        call()
    except Exception as exc:  # noqa: BLE001 - which one it is, is the assertion
        return exc
    pytest.fail("nothing was raised")


def exits(call: Any) -> Any:
    """What `call` returns; an exception is a failed test, not a crash (tools/mutation_check.py)."""
    try:
        return call()
    except Exception as exc:  # noqa: BLE001
        pytest.fail(f"the command raised {exc!r}")


class Asked:
    """Z3, counting the requests it is sent."""

    def __init__(self, real: Any) -> None:
        self._real, self.requests = real, 0

    def countersign(self, request: Any, timeout_s: float = 10.0) -> Any:
        self.requests += 1
        return self._real.countersign(request, timeout_s)


def last_countersignature_forged(log: Path) -> None:
    """The last line of the log, an anchor, with a countersignature Z3 did not give; the hash chain is kept whole."""
    rows = log.read_text(encoding="utf-8").splitlines()
    anchor = json.loads(rows[-1])
    assert anchor["event_type"] == "audit_anchor"
    value = anchor["payload"]["z3_countersignature"]["value"]
    anchor["payload"]["z3_countersignature"]["value"] = ("A" if value[0] != "A" else "B") + value[1:]
    rows[-1] = json.dumps(anchor, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    log.write_text("\n".join(rows) + "\n", encoding="utf-8")


class Suspended:
    """A white_box run SUSPENDED after its first anchors, as tests/test_atomic_anchor.py builds it for `run expire`."""

    def __init__(self, tmp_path: Path) -> None:
        self.root = fresh_engagement(tmp_path)
        self.z3 = LocalCountersigner(tmp_path / "anchor.state", crypto.load_private_pem(KEYS_DIR / "z3_executor.TEST_ONLY.pem"))
        self.record = init_run(self.root, run_id=GATES_RUN, repo_commit=WB_COMMIT, trigger="manual", plan="white_box")
        self.log = tmp_path / "audit.jsonl"
        self.writer = AuditWriter(self.log, run_id=GATES_RUN, engagement_id=self.record["engagement_id"],
                                  data_class=self.record["data_class"])
        start_audit_log(self.writer, self.record, at="2026-10-20T10:00:00+08:00", countersigner=self.z3, allow_test_keys=True)
        self.writer.append("run_status_changed", ts="2026-10-21T10:00:00+08:00",
                           actor={"kind": "system", "id": "run-controller"}, node="START", zone="Z1",
                           idempotency_key=f"{GATES_RUN}:START:suspend:1",
                           payload={"from": "RUNNING", "to": "SUSPENDED", "reason": "awaiting operator"})
        self.record["audit_anchors"].append(self.writer.anchor(ts="2026-10-21T10:00:00+08:00", node="START", zone="Z1",
                                                               reason="checkpoint", countersigner=self.z3))
        self.record["status"] = "SUSPENDED"

    def expire(self, countersigner: Any) -> Any:
        return expire_resumable_run(self.root, self.writer, self.record, at=AT, countersigner=countersigner,
                                    allow_test_keys=True)

    def refused(self) -> OpsError:
        """`run expire` refuses with exit 8, Z3 is not asked, and the log and the record are as they were."""
        before, kept = self.log.read_bytes(), copy.deepcopy(self.record)
        asked = Asked(self.z3)
        error = raised(lambda: self.expire(asked))
        assert isinstance(error, OpsError) and error.exit_code == 8, repr(error)
        assert asked.requests == 0 and self.log.read_bytes() == before and self.record == kept
        return error


def test_run_expire_does_not_have_z3_countersign_a_log_that_does_not_verify(tmp_path):
    run = Suspended(tmp_path)
    last_countersignature_forged(run.log)
    assert "does not verify" in str(run.refused())


def test_run_expire_with_a_key_registry_the_toolkit_does_not_trust_verifies_no_log(tmp_path):
    run = Suspended(tmp_path)
    toolkit = config_path(run.root, config_dir_of(run.record)) / "toolkit.yaml"
    toolkit.write_text(toolkit.read_text(encoding="utf-8").replace("min_version: 4", "min_version: 99"), encoding="utf-8")
    assert "key registry" in str(run.refused())


def test_run_expire_does_not_send_a_line_put_in_the_log_after_it_was_verified(tmp_path, monkeypatch):
    """The writer reads the log again under its lock: a line put in between the check and the anchor is not sent."""
    run = Suspended(tmp_path)
    real = getattr(ops, "verified_tail", None)

    def then_a_line(*args: Any, **kwargs: Any) -> Any:
        tail = real(*args, **kwargs) if real is not None else None
        run.writer.append("run_status_changed", ts="2026-10-22T10:00:00+08:00",
                          actor={"kind": "system", "id": "run-controller"}, node="START", zone="Z1",
                          idempotency_key=f"{GATES_RUN}:START:put-in-later",
                          payload={"from": "SUSPENDED", "to": "SUSPENDED", "reason": "not the run's"})
        return tail

    monkeypatch.setattr(ops, "verified_tail", then_a_line, raising=False)
    asked = Asked(run.z3)
    error = raised(lambda: run.expire(asked))
    assert isinstance(error, OpsError) and error.exit_code == 8 and "changed after it was verified" in str(error), repr(error)
    assert asked.requests == 0
    assert lines(run.log)[-1]["idempotency_key"] == f"{GATES_RUN}:START:put-in-later"     # nothing after it


def test_run_expire_of_a_log_that_verifies_ends_the_run_as_before(tmp_path):
    """The control."""
    run = Suspended(tmp_path)
    done = run.expire(run.z3)
    assert done["status"] == "COMPLETED_WITH_GAPS"
    assert [e["event_type"] for e in lines(run.log)][-3:] == ["resume_expired", "run_status_changed", "audit_anchor"]


# ------------------------------------------------------------------ W5 of `run whitebox`

@needs_posix_w0
def test_run_whitebox_does_not_have_z3_countersign_a_log_that_does_not_verify(tmp_path, monkeypatch):
    """The log is changed before W5 publishes (the countersignature of its last anchor): `run whitebox` exits 8, and
    its run_end is not sent."""
    from vibecheck.runs import whitebox as whitebox_module

    log = tmp_path / "bundle" / "docs" / "schemas" / "examples" / f"audit-event.{GATES_RUN}.example.jsonl"
    real = whitebox_module.publish_w5_report

    def forged_first(root: Path, writer: Any, record: dict[str, Any], **kwargs: Any) -> Any:
        last_countersignature_forged(log)
        return real(root, writer, record, **kwargs)

    monkeypatch.setattr(whitebox_module, "publish_w5_report", forged_first)
    code, written = exits(lambda: whitebox(tmp_path, monkeypatch, reason="no such reason", broken=object))
    assert written == log, written
    events = lines(log)
    assert code == 8, code
    assert not {"report_published", "run_status_changed"} & {e["event_type"] for e in events[-3:]}
    assert not any((e["payload"] or {}).get("reason") == "run_end" for e in events)


@needs_posix_w0
def test_a_whitebox_run_whose_log_verifies_is_published_as_before(tmp_path, monkeypatch):
    """The control: the same run, its log untouched, ends with its run_end, and the log verifies."""
    code, log = exits(lambda: whitebox(tmp_path, monkeypatch, reason="no such reason", broken=object))
    assert code == 0
    assert any((e["payload"] or {}).get("reason") == "run_end" for e in lines(log))


@needs_posix_w0
def test_run_whitebox_does_not_send_a_line_put_in_the_log_after_it_was_verified(tmp_path, monkeypatch):
    """As `run expire`: a line put in between W5's check and its anchor is not sent to Z3 (exit 8)."""
    from vibecheck.runs import w5
    from vibecheck.runs import whitebox as whitebox_module

    log = tmp_path / "bundle" / "docs" / "schemas" / "examples" / f"audit-event.{GATES_RUN}.example.jsonl"
    real_publish, real_tail = whitebox_module.publish_w5_report, getattr(w5, "verified_tail", None)
    writers: list[Any] = []

    def kept(root: Path, writer: Any, record: dict[str, Any], **kwargs: Any) -> Any:
        writers.append(writer)
        return real_publish(root, writer, record, **kwargs)

    def then_a_line(*args: Any, **kwargs: Any) -> Any:
        tail = real_tail(*args, **kwargs) if real_tail is not None else None
        writers[0].append("run_status_changed", ts=lines(log)[-1]["ts"],     # in order (#287): it is not refused for its time
                          actor={"kind": "system", "id": "run-controller"}, node="W5", zone="Z1",
                          idempotency_key=f"{GATES_RUN}:W5:put-in-later",
                          payload={"from": "RUNNING", "to": "RUNNING", "reason": "not the run's"})
        return tail

    monkeypatch.setattr(whitebox_module, "publish_w5_report", kept)
    monkeypatch.setattr(w5, "verified_tail", then_a_line, raising=False)
    code, _ = exits(lambda: whitebox(tmp_path, monkeypatch, reason="no such reason", broken=object))
    events = lines(log)
    assert code == 8, code
    assert events[-1]["idempotency_key"] == f"{GATES_RUN}:W5:put-in-later"      # nothing after it
