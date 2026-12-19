# SPDX-License-Identifier: Apache-2.0
"""R5: records are replaced atomically, and G1 signs off the invariants before its decision is anchored.

Path.write_text truncates and then writes; a crash in between leaves an empty or partial record. The crash is simulated
by making the final rename fail: the record must still hold its previous content and no temporary file may remain.
"""

import json
import os

import pytest

from test_audit_log import bundle_copy, errors_of
from test_gate_writer import INVARIANTS, RUN_ID, Run, fresh_engagement
from vibecheck.keys import yamlstrict
from vibecheck.runs import atomic
from vibecheck.runs.manifest import init_run, write_run


def test_a_record_is_written_and_replaced_whole(tmp_path):
    path = tmp_path / "record.json"
    atomic.write_text_atomic(path, "first\n")
    atomic.write_text_atomic(path, "second: 第二版\n")
    assert path.read_bytes() == "second: 第二版\n".encode()
    assert [p.name for p in tmp_path.iterdir()] == ["record.json"]


def fail_the_rename(monkeypatch):
    def refuse(source, destination):
        raise OSError("the process died before the rename")

    monkeypatch.setattr(atomic.os, "replace", refuse)


def test_a_write_that_fails_leaves_the_old_record_and_no_temporary_file(tmp_path, monkeypatch):
    path = tmp_path / "record.json"
    path.write_text("old\n", encoding="utf-8")
    fail_the_rename(monkeypatch)
    with pytest.raises(OSError, match="died before the rename"):
        atomic.write_text_atomic(path, "new\n")
    assert path.read_text(encoding="utf-8") == "old\n"
    assert [p.name for p in tmp_path.iterdir()] == ["record.json"]


def test_the_run_record_is_not_truncated_by_a_failed_write(tmp_path, monkeypatch):
    root = bundle_copy(tmp_path)
    record = init_run(root, run_id=RUN_ID, repo_commit="0123456789abcdef0123456789abcdef01234567", trigger="manual",
                      plan="white_box")
    path = tmp_path / "run.json"
    write_run(path, record)
    saved = path.read_bytes()
    assert json.loads(saved)["run_id"] == RUN_ID

    record["repo_commit"] = "f" * 40
    fail_the_rename(monkeypatch)
    try:
        write_run(path, record)
    except OSError:
        pass
    assert path.read_bytes() == saved


class Crash(BaseException):
    """The process dies; nothing after this point runs."""


def test_g1_signs_off_the_invariants_before_its_decision_is_anchored(tmp_path, monkeypatch):
    # If the process dies between the two steps, what is left must not be an anchored APPROVED over invariants that
    # carry no signoff. With the file written first, the crash leaves a signoff that no decision backs: nothing is
    # approved, and the validator says so.
    run = Run(fresh_engagement(tmp_path))
    run.claim()
    run.g0a()
    anchor_after = run.writer.anchor_after

    def die_at_the_decision(events, **fields):
        # the decision is written with its anchor, in one write (#264): the process dies before that write
        if "gate_decision" in [e.event_type for e in events]:
            raise Crash()
        return anchor_after(events, **fields)

    monkeypatch.setattr(run.writer, "anchor_after", die_at_the_decision)
    with pytest.raises(Crash):
        run.g1()

    events = run.save()
    assert "gate_decision" not in [e["event_type"] for e in events if e["node"] == "G1"]
    invariants = yamlstrict.load((run.root / INVARIANTS).read_text(encoding="utf-8"))
    assert invariants["signoff"] == {"gate_record_id": "GR-G1-gates", "status": "ACCEPTED"}
    # the run does not pin these invariants (no G1 decision set invariants_ref), so the bundle does not validate
    assert "E-DERIVED" in {code for code, _, message in errors_of(run.root) if "invariants_ref" in message}
    assert not [name for name in os.listdir((run.root / INVARIANTS).parent) if name.endswith(".tmp")]
