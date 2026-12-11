# SPDX-License-Identifier: Apache-2.0
"""#109: the runtime writes a run's audit log -- the hash chain, run_created and Z3-countersigned anchors.

As in #100 the oracle is the existing validator, on a copy of the example bundle. The Z3 executor key is injected; the
tests use the TEST ONLY fixture key, and the anchor counter (Z3 state across the engagement's runs) is passed in.
"""

import json
import os
import pathlib
import shutil
import subprocess
import sys

import pytest

from vchlib.bundle import load_bundle
from vchlib.checks import run_all

ROOT = pathlib.Path(__file__).resolve().parents[1]
RUN_ID = "run-2026-12-06-init"
Z3_KEY = ROOT / "tests" / "fixtures" / "TEST_ONLY_private_keys" / "z3_executor.TEST_ONLY.pem"


def bundle_copy(tmp_path):
    root = tmp_path / "bundle"
    shutil.copytree(ROOT / "docs", root / "docs")
    shutil.copyfile(ROOT / "requirements.txt", root / "requirements.txt")
    return root


def anchor_state(root, *, skip=0, key=None):
    """The state file of the bundle copy's local countersigner, beside the copy. A new one continues the numbering of the
    logs already in the bundle: the Z3 executor numbers every anchor of an engagement, across all runs
    (E-AUDIT-ANCHOR-GAP), and the example runs have used the first numbers. `skip` loses that many numbers. The file is
    seeded through the countersigner, which signs it: it refuses a state file its key did not sign."""
    path = root.with_name(root.name + ".z3-state.json")
    if not path.exists():
        last = {}
        for d in load_bundle(root).docs:
            for e in (d.data or []) if d.kind == "audit-event" else []:
                counter = (e.get("payload") or {}).get("anchor_counter")
                if e.get("event_type") == "audit_anchor" and isinstance(counter, int):
                    last[e["engagement_id"]] = max(counter, last.get(e["engagement_id"], 0))
        sys.path.insert(0, str(ROOT / "src"))
        from vibecheck.audit import LocalCountersigner
        from vibecheck.keys.crypto import load_private_pem

        LocalCountersigner(path, key or load_private_pem(Z3_KEY)).seed({k: v + skip for k, v in last.items()})
    return path


def z3(root, key=None):
    """The bundle copy's local countersigner (docs/08 section 11.19), signing with the Z3 executor's TEST ONLY key."""
    sys.path.insert(0, str(ROOT / "src"))
    from vibecheck.audit import LocalCountersigner
    from vibecheck.keys.crypto import load_private_pem

    key = key or load_private_pem(Z3_KEY)
    return LocalCountersigner(hand_over(anchor_state(root, key=key), key), key)


def hand_over(path, key):
    """Some tests change the Z3 key in the middle of a run. The countersigner refuses a state file another key signed,
    so the state is handed to the key now in use, as an operator rotating the Z3 key would have to: same numbers, signed
    again. (The product has no command for this yet.)"""
    sys.path.insert(0, str(ROOT / "src"))
    from vibecheck.audit import LocalCountersigner
    from vibecheck.keys import crypto

    state = json.loads(path.read_text(encoding="utf-8"))
    if (state.get("state_signature") or {}).get("key_fingerprint") != crypto.fingerprint(crypto.raw_public(key)):
        LocalCountersigner(path, key)._save(state)
    return path


def paths(root):
    examples = root / "docs" / "schemas" / "examples"
    return examples / "run.init.example.json", examples / f"audit-event.{RUN_ID}.example.jsonl"


def run_init(root, *extra):
    run_path, log_path = paths(root)
    if "--z3-key" in extra:                      # the caller's key replaces the default one (argparse keeps the last)
        from vibecheck.keys.crypto import load_private_pem as _load
        hand_over(anchor_state(root), _load(pathlib.Path(extra[extra.index("--z3-key") + 1])))
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    result = subprocess.run(
        [sys.executable, "-m", "vibecheck", "run", "init", "--root", str(root), "--run-id", RUN_ID,
         "--repo-commit", "0123456789abcdef0123456789abcdef01234567", "--trigger", "manual", "--out", str(run_path),
         "--audit-log", str(log_path), "--z3-key", str(Z3_KEY), "--anchor-state", str(anchor_state(root)),
         "--at", "2026-12-06T10:00:00+08:00", "--allow-test-keys", *extra],
        cwd=root, env=env, capture_output=True, text=True, timeout=120)
    assert (result.returncode, result.stderr) == (0, ""), result.stdout + result.stderr
    return json.loads(run_path.read_text(encoding="utf-8")), [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]


def errors_of(root):
    return [(issue.code, issue.where, issue.msg) for issue in run_all(load_bundle(root)).issues if issue.level == "error"]


def test_a_new_run_has_an_anchored_run_created_event(tmp_path):
    root = bundle_copy(tmp_path)
    run, events = run_init(root)

    assert [e["event_type"] for e in events] == ["run_created", "audit_anchor"]
    assert events[0]["payload"]["repo_commit"] == run["repo_commit"]
    assert [a["seq"] for a in run["audit_anchors"]] == [2]
    assert run["initiators"] == []                 # claims come later (claim_run), each signed by its person
    assert errors_of(root) == []


def codes_on_the_new_log(root):
    return {code for code, where, _ in errors_of(root) if RUN_ID in where or "run.init" in where}


def rewrite_log(root, edit):
    _, log_path = paths(root)
    lines = log_path.read_text(encoding="utf-8").splitlines()
    log_path.write_text("".join(line + "\n" for line in edit(lines)), encoding="utf-8")


def test_a_rewritten_line_breaks_the_chain(tmp_path):
    root = bundle_copy(tmp_path)
    run_init(root)
    rewrite_log(root, lambda lines: [lines[0].replace("0123456789abcdef", "fedcba9876543210")] + lines[1:])
    assert "E-AUDIT-CHAIN" in codes_on_the_new_log(root)


def test_a_dropped_line_breaks_the_numbering(tmp_path):
    root = bundle_copy(tmp_path)
    run_init(root)
    rewrite_log(root, lambda lines: lines[1:])
    assert "E-AUDIT-SEQ" in codes_on_the_new_log(root)


def test_an_anchor_signed_with_another_key_is_refused(tmp_path):
    root = bundle_copy(tmp_path)
    run_init(root, "--z3-key", str(Z3_KEY.with_name("alice.TEST_ONLY.pem")))
    assert "E-AUDIT-ANCHOR-SIG" in codes_on_the_new_log(root)


def test_a_skipped_anchor_number_is_a_gap(tmp_path):
    root = bundle_copy(tmp_path)
    anchor_state(root, skip=1)                   # the countersigner's state has lost a number
    run_init(root)
    assert "E-AUDIT-ANCHOR-GAP" in {code for code, _, _ in errors_of(root)}


def test_a_reopened_log_continues_its_chain_and_numbering(tmp_path):
    # the next node opens the same log: seq and prev_hash continue from its last line, and a second anchor follows
    sys.path.insert(0, str(ROOT / "src"))
    from vibecheck.audit import AuditWriter

    root = bundle_copy(tmp_path)
    run_path, log_path = paths(root)
    run, _ = run_init(root)
    writer = AuditWriter(log_path, run_id=RUN_ID, engagement_id=run["engagement_id"], data_class=run["data_class"])
    writer.append("config_loaded", ts="2026-12-06T10:01:00+08:00", actor={"kind": "system", "id": "run-controller"},
                  node="G0a", zone="Z1", idempotency_key=f"{RUN_ID}:G0a:config_loaded:1", payload={"file": "toolkit.yaml"})
    run["audit_anchors"].append(writer.anchor(ts="2026-12-06T10:01:00+08:00", node="G0a", zone="Z1", reason="config_loaded",
                                              countersigner=z3(root)))
    run_path.write_text(json.dumps(run, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    events = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert [(e["seq"], e["event_type"]) for e in events] == [(1, "run_created"), (2, "audit_anchor"), (3, "config_loaded"), (4, "audit_anchor")]
    assert errors_of(root) == []


# --- R4: one chain under concurrent writers; a damaged log is refused, not extended (docs/08 sections 6.1, 7.4) ---

CONTROLLER = {"kind": "system", "id": "run-controller"}
T1 = "2026-12-06T10:01:00+08:00"


def open_log(root, **options):
    """A fresh run's log and run record, and a factory for more writers on that log (the next node, another process)."""
    sys.path.insert(0, str(ROOT / "src"))
    from vibecheck.audit import AuditWriter

    run, _ = run_init(root)
    _, log_path = paths(root)
    return run, log_path, lambda **more: AuditWriter(log_path, run_id=RUN_ID, engagement_id=run["engagement_id"],
                                                     data_class=run["data_class"], **{**options, **more})


def note(writer, number):
    return writer.append("config_loaded", ts=T1, actor=CONTROLLER, node="G0a", zone="Z1",
                         idempotency_key=f"{RUN_ID}:G0a:config_loaded:{number}", payload={"file": f"file-{number}.yaml"})


def close_with_an_anchor(root, run, writer):
    run_path, _ = paths(root)
    run["audit_anchors"].append(writer.anchor(ts=T1, node="G0a", zone="Z1", reason="config_loaded", countersigner=z3(root)))
    run_path.write_text(json.dumps(run, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def test_the_next_event_continues_from_the_last_line_on_disk(tmp_path):
    import hashlib

    root = bundle_copy(tmp_path)
    _, log_path, writer = open_log(root)
    last = log_path.read_text(encoding="utf-8").splitlines()[-1]
    event = note(writer(), 1)
    assert (event["seq"], event["prev_hash"]) == (3, "sha256:" + hashlib.sha256(last.encode("utf-8")).hexdigest())


def test_two_writers_on_one_log_extend_one_chain(tmp_path):
    # Two nodes (or two processes) hold a writer each. Each write continues from the file, not from what the writer
    # remembers, so the second writer does not reuse the first one's seq and prev_hash and fork the chain.
    root = bundle_copy(tmp_path)
    run, log_path, writer = open_log(root)
    first, second = writer(), writer()
    for number in range(1, 7):
        note(first if number % 2 else second, number)
    close_with_an_anchor(root, run, second)

    events = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert [e["seq"] for e in events] == list(range(1, 10))
    assert errors_of(root) == []


APPEND_FROM_ANOTHER_PROCESS = """
import pathlib, sys
from vibecheck.audit import AuditWriter
log, run_id, engagement_id, data_class, who, count = sys.argv[1:]
writer = AuditWriter(pathlib.Path(log), run_id=run_id, engagement_id=engagement_id, data_class=data_class, lock_timeout=60)
for number in range(int(count)):
    writer.append("config_loaded", ts="2026-12-06T10:01:00+08:00", actor={"kind": "system", "id": "run-controller"},
                  node="G0a", zone="Z1", idempotency_key=f"{run_id}:G0a:config_loaded:{who}-{number}",
                  payload={"file": f"{who}-{number}.yaml"})
"""


def test_processes_writing_at_once_leave_consecutive_unbroken_lines(tmp_path):
    # docs/08 T-05: two processes writing at the same time -> seq is consecutive and no line is interleaved
    root = bundle_copy(tmp_path)
    run, log_path, writer = open_log(root)
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    workers = [subprocess.Popen([sys.executable, "-c", APPEND_FROM_ANOTHER_PROCESS, str(log_path), RUN_ID, run["engagement_id"],
                                 run["data_class"], who, "25"], env=env, stderr=subprocess.PIPE, text=True)
               for who in ("a", "b", "c")]
    failures = [(w.wait(timeout=120), w.stderr.read()) for w in workers]
    assert failures == [(0, "")] * 3
    close_with_an_anchor(root, run, writer())

    events = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert [e["seq"] for e in events] == list(range(1, 2 + 75 + 1 + 1))
    assert errors_of(root) == []


def test_a_writer_waits_for_the_lock_and_gives_up_as_unavailable(tmp_path):
    from vibecheck.audit import AuditUnavailable
    from vibecheck.audit.writer import _locked

    root = bundle_copy(tmp_path)
    _, log_path, writer = open_log(root, lock_timeout=0.3)
    before = log_path.read_bytes()
    with _locked(log_path.with_suffix(".lock"), 5):          # another writer is in the middle of its write
        with pytest.raises(AuditUnavailable):
            note(writer(), 1)
        assert log_path.read_bytes() == before
    assert note(writer(), 1)["seq"] == 3                     # once the lock is free the write goes through


def cut_the_last_line_short(data):
    return data[:-1]


def rewrite_the_first_line(data):
    return data.replace(b"0123456789abcdef", b"fedcba9876543210", 1)


def drop_the_first_line(data):
    return data.split(b"\n", 1)[1]


def end_with_a_line_that_is_not_an_event(data):
    return data + b"not json\n"


@pytest.mark.parametrize("damage, reason", [(cut_the_last_line_short, "the last line is unfinished"),
                                            (rewrite_the_first_line, "line 2 does not chain"),
                                            (drop_the_first_line, "line 1 has seq 2"),
                                            (end_with_a_line_that_is_not_an_event, "line 3 is not a JSON object")])
def test_a_damaged_log_is_refused_and_left_as_it_was(tmp_path, damage, reason):
    # A write cut short leaves a line without its newline; appending would glue the next event onto it. A broken chain
    # or numbering means the evidence was altered. The writer neither extends nor repairs such a log.
    from vibecheck.audit import AuditUnavailable

    root = bundle_copy(tmp_path)
    _, log_path, writer = open_log(root)
    log_path.write_bytes(damage(log_path.read_bytes()))
    before = log_path.read_bytes()
    with pytest.raises(AuditUnavailable, match=reason):
        note(writer(), 1)
    assert log_path.read_bytes() == before


def test_a_writer_for_another_run_does_not_write_into_this_log(tmp_path):
    from vibecheck.audit import AuditUnavailable, AuditWriter

    root = bundle_copy(tmp_path)
    run, log_path, _ = open_log(root)
    before = log_path.read_bytes()
    other = AuditWriter(log_path, run_id="run-2026-12-06-other", engagement_id=run["engagement_id"], data_class=run["data_class"])
    with pytest.raises(AuditUnavailable, match="belongs to run 'run-2026-12-06-init'"):
        note(other, 1)
    assert log_path.read_bytes() == before


# --- BL-37: deduplication on the writing side (docs/03 section 5.8, docs/08 section 6.3) ---

def test_an_event_written_again_is_not_a_new_line(tmp_path):
    # a node that runs again sends its events again; the log keeps one line per idempotency_key (E-AUDIT-IDEMPOTENCY)
    root = bundle_copy(tmp_path)
    run, log_path, writer = open_log(root)
    first = note(writer(), 1)
    written = log_path.read_bytes()

    again = note(writer(), 1)                    # by another writer: the restarted process
    assert (again["seq"], again["prev_hash"]) == (3, first["prev_hash"])
    assert log_path.read_bytes() == written

    assert note(writer(), 2)["seq"] == 4         # another key is another event
    close_with_an_anchor(root, run, writer())
    assert errors_of(root) == []


def test_an_anchor_written_again_is_the_anchor_already_there(tmp_path):
    from vibecheck.audit import AuditConflict

    root = bundle_copy(tmp_path)
    _, log_path, writer = open_log(root)
    note(writer(), 1)

    def anchor(at):
        try:
            return writer().anchor(ts=at, node="G0a", zone="Z1", reason="config_loaded", countersigner=z3(root))
        except AuditConflict as refused:
            return refused

    first = anchor(T1)
    written = log_path.read_bytes()
    note(writer(), 2)
    with_a_later_event = log_path.read_bytes()
    # written again after the log has grown: the entry is the one of the line already there, not of a new line
    assert anchor("2026-12-06T10:05:00+08:00") == first == {"seq": 4, "line_sha256": first["line_sha256"]}
    assert log_path.read_bytes() == with_a_later_event and with_a_later_event.startswith(written)


@pytest.mark.parametrize("change", [{"payload": {"file": "another.yaml"}}, {"event_type": "key_registry_loaded"},
                                    {"node": "G1"}, {"zone": "Z2"}, {"actor": {"kind": "system", "id": "gate-service"}},
                                    {"payload_refs": ["sha256:" + "0" * 64]}])
def test_the_same_key_with_other_content_is_refused(tmp_path, change):
    # Returning the old line here would let the caller go on with content the log does not hold.
    from vibecheck.audit import AuditConflict

    root = bundle_copy(tmp_path)
    _, log_path, writer = open_log(root)
    fields = {"event_type": "config_loaded", "ts": T1, "actor": CONTROLLER, "node": "G0a", "zone": "Z1",
              "idempotency_key": f"{RUN_ID}:G0a:config_loaded:1", "payload": {"file": "toolkit.yaml"}, "payload_refs": []}
    writer().append(fields.pop("event_type"), **fields)
    written = log_path.read_bytes()

    changed = {"event_type": "config_loaded", **fields, **change}
    with pytest.raises(AuditConflict, match="already in the log .seq 3. with other content"):
        writer().append(changed.pop("event_type"), **changed)
    assert log_path.read_bytes() == written


def test_the_same_event_at_a_later_time_is_still_the_same_event(tmp_path):
    from vibecheck.audit import AuditConflict

    root = bundle_copy(tmp_path)
    _, log_path, writer = open_log(root)
    first = note(writer(), 1)
    written = log_path.read_bytes()
    try:
        later = writer().append("config_loaded", ts="2026-12-06T11:00:00+08:00", actor=CONTROLLER, node="G0a", zone="Z1",
                                idempotency_key=f"{RUN_ID}:G0a:config_loaded:1", payload={"file": "file-1.yaml"})
    except AuditConflict as refused:
        later = refused
    assert later == first and log_path.read_bytes() == written

