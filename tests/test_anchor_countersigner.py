# SPDX-License-Identifier: Apache-2.0
"""The anchor countersigner numbers the anchors and keeps the number on disk (docs/08 sections 2.3 and 11.19).

2026-12-07 review R12: AuditWriter.anchor took anchor_counter from its caller. Nothing kept the engagement's numbering
between calls or across a restart, so a caller could reuse a number or skip one (E-AUDIT-ANCHOR-GAP), and the Z3 key
signed whatever number it was handed. The countersigner now gives out the number: one per anchor, counted across the
engagement's runs, stored before it answers, and only for a request that continues the chain it last signed.
"""
import json
import pathlib
import sys

import pytest
from cryptography.hazmat.primitives.serialization import load_pem_private_key

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from vibecheck import __main__ as cli  # noqa: E402
from vibecheck.audit import (AnchorRejected, AuditConflict, AuditUnavailable, AuditWriter, CountersignRequest, LocalCountersigner,  # noqa: E402
                             Z3Unavailable)
from vibecheck.audit.countersign import complete, event_line, sha256_text  # noqa: E402
from vibecheck.keys import crypto  # noqa: E402

Z3_KEY = ROOT / "tests" / "fixtures" / "TEST_ONLY_private_keys" / "z3_executor.TEST_ONLY.pem"
KEY = load_pem_private_key(Z3_KEY.read_bytes(), password=None)
AT = "2026-12-09T10:00:00+08:00"
CONTROLLER = {"kind": "system", "id": "run-controller"}


def writer(tmp_path, run_id="run-a", engagement_id="eng-1"):
    return AuditWriter(tmp_path / f"{run_id}.jsonl", run_id=run_id, engagement_id=engagement_id, data_class="C")


def note(log, name):
    return log.append("config_loaded", ts=AT, actor=CONTROLLER, node="G0a", zone="Z1",
                      idempotency_key=f"{log._run_id}:G0a:{name}", payload={"file": f"{name}.yaml"})


def anchor(log, z3, name, **more):
    return log.anchor(ts=AT, node="G0a", zone="Z1", reason="config_loaded", countersigner=z3, anchor_id=name, **more)


def must_anchor(log, z3, name):
    """An anchor the test expects to be written: a refusal is the test's failure, said as one."""
    try:
        return anchor(log, z3, name)
    except AnchorRejected as refused:
        pytest.fail(f"the countersigner refused an anchor that continues the log: {refused}")


def events(tmp_path, run_id="run-a"):
    return [json.loads(line) for line in (tmp_path / f"{run_id}.jsonl").read_text(encoding="utf-8").splitlines()]


def counters(tmp_path, run_id="run-a"):
    return [e["payload"]["anchor_counter"] for e in events(tmp_path, run_id) if e["event_type"] == "audit_anchor"]


def countersigner(tmp_path):
    return LocalCountersigner(tmp_path / "z3-state.json", KEY)


def draft(run_id, engagement_id, seq, prev):
    return {"seq": seq, "ts": AT, "run_id": run_id, "engagement_id": engagement_id, "event_type": "audit_anchor",
            "actor": {"kind": "system", "id": crypto.ANCHOR_SIGNER}, "node": "G0a", "zone": "Z1", "data_class": "internal",
            "idempotency_key": f"{run_id}:G0a:audit_anchor:x", "payload": {"reason": "x", "anchor_counter": None,
                                                                            "z3_countersignature": None},
            "payload_refs": [], "prev_hash": prev, "signature": None}


def rejection(z3, request):
    try:
        z3.countersign(request)
    except AnchorRejected as refused:
        return refused.reason
    return None


# ---------------------------------------------------------------- the number comes from the countersigner and is kept
def test_the_countersigner_numbers_an_engagements_anchors_across_its_runs(tmp_path):
    z3 = countersigner(tmp_path)
    first, second = writer(tmp_path, "run-a"), writer(tmp_path, "run-b")
    note(first, "one"), anchor(first, z3, "one")
    note(second, "one"), anchor(second, z3, "one")
    note(first, "two"), anchor(first, z3, "two")
    assert (counters(tmp_path, "run-a"), counters(tmp_path, "run-b")) == ([1, 3], [2])


def test_the_number_survives_a_restart(tmp_path):
    """A new process has a new countersigner object; the number is in the state file, not in the object."""
    log = writer(tmp_path)
    note(log, "one"), anchor(log, countersigner(tmp_path), "one")
    note(log, "two"), must_anchor(writer(tmp_path), countersigner(tmp_path), "two")
    assert counters(tmp_path) == [1, 2]


def test_each_engagement_has_its_own_numbering(tmp_path):
    z3 = countersigner(tmp_path)
    for run_id, engagement_id in (("run-a", "eng-1"), ("run-b", "eng-2"), ("run-c", "eng-1")):
        log = writer(tmp_path, run_id, engagement_id)
        note(log, "one"), anchor(log, z3, "one")
    assert [counters(tmp_path, r) for r in ("run-a", "run-b", "run-c")] == [[1], [1], [2]]


def test_the_countersignature_is_over_the_numbered_event(tmp_path):
    log = writer(tmp_path)
    note(log, "one"), anchor(log, countersigner(tmp_path), "one")
    event = events(tmp_path)[-1]
    signature = event["payload"]["z3_countersignature"]
    assert crypto.verify_bytes(crypto.b64(crypto.raw_public(KEY)), crypto.anchor_payload(event), signature["value"])
    forged = json.loads(json.dumps(event))
    forged["payload"]["anchor_counter"] = 7
    assert not crypto.verify_bytes(crypto.b64(crypto.raw_public(KEY)), crypto.anchor_payload(forged), signature["value"])


# ---------------------------------------------------------------- asking again uses up no number
def test_an_anchor_written_again_does_not_ask_the_countersigner(tmp_path):
    class Refuses:
        def countersign(self, request, timeout_s):
            pytest.fail("the anchor is already in the log; the countersigner must not be asked for another number")

    log = writer(tmp_path)
    note(log, "one")
    first = anchor(log, countersigner(tmp_path), "one")
    note(log, "two")
    try:
        again = anchor(log, Refuses(), "one")
    except AuditConflict as conflict:
        pytest.fail(f"the anchor's number is the countersigner's, not part of what the caller wrote: {conflict}")
    assert again == first
    assert counters(tmp_path) == [1]


def test_the_writer_sends_the_lines_since_the_last_anchor(tmp_path):
    class Spy:
        def __init__(self):
            self.real, self.seen = countersigner(tmp_path), []

        def countersign(self, request, timeout_s):
            self.seen.append((request.seq, [json.loads(line)["seq"] for line in request.lines_since_last_anchor]))
            return self.real.countersign(request, timeout_s)

    spy, log = Spy(), writer(tmp_path)
    note(log, "one"), note(log, "two")
    anchor(log, spy, "one")
    note(log, "three")
    try:
        anchor(log, spy, "two")
    except AnchorRejected:
        pass                                     # what was sent is asserted below
    assert spy.seen == [(3, [1, 2]), (5, [4])]


def test_a_writer_that_died_after_the_answer_gets_the_same_number(tmp_path, monkeypatch):
    """The countersigner has stored number 1 and answered; the writer dies before the line is on disk. Running again
    sends the same request and must get number 1 back, not 2 (a gap, E-AUDIT-ANCHOR-GAP)."""
    z3, log = countersigner(tmp_path), writer(tmp_path)
    note(log, "one")

    def dies(self, event):
        raise AuditUnavailable("the process died before the write")

    with monkeypatch.context() as patched:
        patched.setattr(AuditWriter, "_write", dies)
        with pytest.raises(AuditUnavailable):
            anchor(log, z3, "one")
    assert counters(tmp_path) == []

    anchor(writer(tmp_path), countersigner(tmp_path), "one")
    note(log, "two"), must_anchor(log, z3, "two")
    assert counters(tmp_path) == [1, 2]


LATER = "2026-12-09T10:05:00+08:00"


def test_a_writer_that_died_gets_the_same_number_when_it_runs_again_later(tmp_path, monkeypatch):
    """Security review S1 (2026-12-09): a node that runs again stamps its draft with a new ts. The retry was a new
    request (the key hashed the ts), refused as counter_regression, and every later anchor as chain_mismatch."""
    z3, log = countersigner(tmp_path), writer(tmp_path)
    note(log, "one")

    def dies(self, event):
        raise AuditUnavailable("the process died before the write")

    with monkeypatch.context() as patched:
        patched.setattr(AuditWriter, "_write", dies)
        with pytest.raises(AuditUnavailable):
            anchor(log, z3, "one")
    try:
        writer(tmp_path).anchor(ts=LATER, node="G0a", zone="Z1", reason="config_loaded", countersigner=countersigner(tmp_path),
                                anchor_id="one")
    except (AnchorRejected, AuditUnavailable) as refused:   # refused by Z3, or by the writer before it is sent (#266)
        pytest.fail(f"the retry of an answered anchor was refused: {refused}")
    note(log, "two"), must_anchor(log, z3, "two")
    assert counters(tmp_path) == [1, 2]


def test_the_retried_anchor_carries_the_ts_that_was_signed(tmp_path):
    z3 = countersigner(tmp_path)
    first = z3.countersign(CountersignRequest("eng-1", "run-a", 1, draft("run-a", "eng-1", 1, sha256_text("run-a")), []))
    later = draft("run-a", "eng-1", 1, sha256_text("run-a"))
    later["ts"] = LATER
    try:
        again = countersigner(tmp_path).countersign(CountersignRequest("eng-1", "run-a", 1, later, []))
    except AnchorRejected as refused:
        pytest.fail(f"a retry that differs only in ts was refused: {refused}")
    assert again == first and again.ts == AT
    event = complete(later, again)
    assert event["ts"] == AT
    assert crypto.verify_bytes(crypto.b64(crypto.raw_public(KEY)), crypto.anchor_payload(event), again.countersignature["value"])


def test_the_written_anchor_line_is_the_one_the_countersigner_recorded(tmp_path, monkeypatch):
    """The anchor written on the retry has the signed ts, so its line hash is the one the countersigner chains from."""
    z3, log = countersigner(tmp_path), writer(tmp_path)
    note(log, "one")
    with monkeypatch.context() as patched:
        patched.setattr(AuditWriter, "_write", lambda self, event: (_ for _ in ()).throw(AuditUnavailable("died")))
        with pytest.raises(AuditUnavailable):
            anchor(log, z3, "one")
    try:
        entry = writer(tmp_path).anchor(ts=LATER, node="G0a", zone="Z1", reason="config_loaded",
                                        countersigner=countersigner(tmp_path), anchor_id="one")
    except (AnchorRejected, AuditUnavailable) as refused:   # refused by Z3, or by the writer before it is sent (#266)
        pytest.fail(f"the retry of an answered anchor was refused: {refused}")
    state = json.loads((tmp_path / "z3-state.json").read_text(encoding="utf-8"))
    assert events(tmp_path)[-1]["ts"] == AT and entry["line_sha256"] == state["runs"]["run-a"]["line_sha256"]


def test_a_retry_with_other_content_is_still_refused(tmp_path):
    """Only the ts may differ: another reason, actor or prev_hash at the anchored seq still rewrites history."""
    z3 = countersigner(tmp_path)
    z3.countersign(CountersignRequest("eng-1", "run-a", 1, draft("run-a", "eng-1", 1, sha256_text("run-a")), []))
    other = draft("run-a", "eng-1", 1, sha256_text("run-a"))
    other["ts"], other["payload"]["reason"] = LATER, "something else"
    assert rejection(countersigner(tmp_path), CountersignRequest("eng-1", "run-a", 1, other, [])) == "counter_regression"


def test_a_draft_without_a_ts_is_malformed(tmp_path):
    bare = draft("run-a", "eng-1", 1, sha256_text("run-a"))
    del bare["ts"]
    try:
        reason = rejection(countersigner(tmp_path), CountersignRequest("eng-1", "run-a", 1, bare, []))
    except KeyError as missing:
        pytest.fail(f"a draft without a ts got past the request check: {missing!r}")
    assert reason == "malformed_request"


def test_the_same_request_gets_the_same_answer(tmp_path):
    z3 = countersigner(tmp_path)
    request = CountersignRequest("eng-1", "run-a", 1, draft("run-a", "eng-1", 1, sha256_text("run-a")), [])
    first = z3.countersign(request)
    try:
        again = countersigner(tmp_path).countersign(request)
    except AnchorRejected as refused:
        pytest.fail(f"the request the countersigner has just answered was refused: {refused}")
    assert again == first and first.anchor_counter == 1


# ---------------------------------------------------------------- a request that does not continue the chain is refused
def anchored(tmp_path):
    """One run with an event and an anchor; returns the countersigner, the two lines and the hash of the anchor line."""
    z3, log = countersigner(tmp_path), writer(tmp_path)
    note(log, "one"), anchor(log, z3, "one")
    lines = (tmp_path / "run-a.jsonl").read_text(encoding="utf-8").splitlines()
    return z3, lines, sha256_text(lines[-1])


def test_an_anchor_that_would_rewrite_an_anchored_line_is_refused(tmp_path):
    z3, lines, _ = anchored(tmp_path)
    rewritten = json.loads(lines[0])
    rewritten["payload"] = {"file": "another.yaml"}
    line = event_line(rewritten)
    request = CountersignRequest("eng-1", "run-a", 2, draft("run-a", "eng-1", 2, sha256_text(line)), [line])
    assert rejection(z3, request) == "counter_regression"


def test_lines_that_do_not_follow_the_last_anchor_are_refused(tmp_path):
    z3, _, last = anchored(tmp_path)
    other = {**json.loads(event_line(draft("run-a", "eng-1", 3, "sha256:" + "0" * 64))), "event_type": "config_loaded"}
    line = event_line(other)
    assert rejection(z3, CountersignRequest("eng-1", "run-a", 4, draft("run-a", "eng-1", 4, sha256_text(line)), [line])) == "chain_mismatch"
    # the anchor itself must follow the last line that was sent
    assert rejection(z3, CountersignRequest("eng-1", "run-a", 3, draft("run-a", "eng-1", 3, "sha256:" + "0" * 64), [])) == "chain_mismatch"
    # and a request that does continue the chain is still signed
    assert z3.countersign(CountersignRequest("eng-1", "run-a", 3, draft("run-a", "eng-1", 3, last), [])).anchor_counter == 2


def test_a_run_without_a_recorded_anchor_must_start_at_the_first_line(tmp_path):
    """The state file was lost or replaced: the log says the run is anchored, the countersigner has no record of it."""
    _, lines, last = anchored(tmp_path)
    (tmp_path / "z3-state.json").unlink()
    fresh = countersigner(tmp_path)
    assert rejection(fresh, CountersignRequest("eng-1", "run-a", 3, draft("run-a", "eng-1", 3, last), [])) == "unknown_run"
    log = writer(tmp_path)
    note(log, "two")
    with pytest.raises(AnchorRejected, match="unknown_run"):
        anchor(log, fresh, "two")
    assert counters(tmp_path) == [1] and not (tmp_path / "z3-state.json").exists()


@pytest.mark.parametrize("change", [{"event_type": "config_loaded"}, {"run_id": "run-b"}, {"engagement_id": "eng-2"}, {"seq": 2},
                                    {"payload": {"reason": "x", "anchor_counter": 5, "z3_countersignature": None}}])
def test_a_request_that_is_not_a_draft_anchor_of_its_run_is_refused(tmp_path, change):
    request = CountersignRequest("eng-1", "run-a", 1, {**draft("run-a", "eng-1", 1, sha256_text("run-a")), **change}, [])
    assert rejection(countersigner(tmp_path), request) == "malformed_request"
    assert not (tmp_path / "z3-state.json").exists()


def test_a_run_cannot_move_to_another_engagement(tmp_path):
    z3, _, last = anchored(tmp_path)
    assert rejection(z3, CountersignRequest("eng-2", "run-a", 3, draft("run-a", "eng-2", 3, last), [])) == "malformed_request"


def test_a_refused_anchor_writes_nothing_and_uses_no_number(tmp_path):
    z3, lines, _ = anchored(tmp_path)
    state = (tmp_path / "z3-state.json").read_bytes()
    log_path = tmp_path / "run-a.jsonl"
    log_path.write_text(lines[0] + "\n", encoding="utf-8")            # the anchor line was cut off the log
    log = writer(tmp_path)
    with pytest.raises(AnchorRejected, match="counter_regression"):
        anchor(log, z3, "again")
    assert log_path.read_text(encoding="utf-8") == lines[0] + "\n" and (tmp_path / "z3-state.json").read_bytes() == state


# ---------------------------------------------------------------- a state file that cannot be used is not numbered from
@pytest.mark.parametrize("content", ["", "{not json", "[]", json.dumps({"version": 2, "engagements": {}, "runs": {}}),
                                     json.dumps({"version": 1, "engagements": [], "runs": {}})])
def test_a_damaged_state_file_stops_the_anchor(tmp_path, content):
    """Starting again from 1 would repeat numbers the engagement has already used."""
    (tmp_path / "z3-state.json").write_text(content, encoding="utf-8")
    log = writer(tmp_path)
    note(log, "one")
    with pytest.raises(Z3Unavailable):
        anchor(log, countersigner(tmp_path), "one")
    assert counters(tmp_path) == [] and (tmp_path / "z3-state.json").read_text(encoding="utf-8") == content


def test_a_damaged_state_file_of_another_version_is_refused_even_when_signed(tmp_path):
    """The version is checked for itself: since the state file is signed, an unsigned file of another version is refused
    for its missing signature and says nothing about the version check."""
    z3, log = countersigner(tmp_path), writer(tmp_path)
    z3._save({"version": 2, "engagements": {}, "runs": {}})
    note(log, "one")
    try:
        anchor(log, z3, "one")
    except Z3Unavailable as refused:
        assert "version" in str(refused)
    else:
        pytest.fail("the countersigner numbered from a signed state file of another version")
    assert counters(tmp_path) == []


def test_the_state_is_on_disk_before_the_answer(tmp_path, monkeypatch):
    """A number that could not be stored is not given out: after a crash it would be given out a second time."""
    import os

    real = os.replace

    def fails(source, target):
        # the countersigner's state file only: the writer notes the request it sends with a replace of its own (#266)
        if pathlib.Path(target).name.endswith(".anchoring"):
            return real(source, target)
        raise OSError("disk full")

    log = writer(tmp_path)
    note(log, "one")
    with monkeypatch.context() as patched:
        patched.setattr(os, "replace", fails)
        with pytest.raises(Z3Unavailable):
            anchor(log, countersigner(tmp_path), "one")
    assert counters(tmp_path) == []
    anchor(log, countersigner(tmp_path), "one")
    assert counters(tmp_path) == [1]


# ---------------------------------------------------------------- one name, one anchor
def test_a_node_names_each_of_its_anchors(tmp_path):
    z3, log = countersigner(tmp_path), writer(tmp_path)
    note(log, "one"), anchor(log, z3, "GR-1")
    note(log, "two"), anchor(log, z3, "GR-2")
    assert [e["idempotency_key"] for e in events(tmp_path) if e["event_type"] == "audit_anchor"] == [
        "run-a:G0a:audit_anchor:GR-1", "run-a:G0a:audit_anchor:GR-2"]
    assert counters(tmp_path) == [1, 2]


# ---------------------------------------------------------------- the command line
def init(tmp_path, run_id, *extra):
    return cli.main(["run", "init", "--root", str(ROOT), "--run-id", run_id, "--repo-commit", "0" * 40, "--trigger", "manual",
                     "--out", str(tmp_path / f"{run_id}.json"), "--audit-log", str(tmp_path / f"{run_id}.jsonl"),
                     "--z3-key", str(Z3_KEY), "--allow-test-keys", "--at", "2026-10-20T10:00:00+08:00", *extra])


def test_the_command_line_takes_the_state_file_not_a_number(tmp_path, capsys):
    state = ["--anchor-state", str(tmp_path / "z3-state.json")]
    assert init(tmp_path, "run-2026-12-09-a", *state) == 0 and init(tmp_path, "run-2026-12-09-b", *state) == 0
    assert (counters(tmp_path, "run-2026-12-09-a"), counters(tmp_path, "run-2026-12-09-b")) == ([1], [2])
    for refused, message in ((["--anchor-counter", "1", *state], "unrecognized arguments: --anchor-counter"),
                             ([], "--audit-log needs --z3-key and --anchor-state")):
        try:
            code = init(tmp_path, "run-2026-12-09-c", *refused)
        except SystemExit as stopped:
            code = stopped.code
        except Exception as error:                 # noqa: BLE001 - a traceback is the failure this test reports
            pytest.fail(f"the command line went on without the state file: {error!r}")
        assert code == 2 and message in capsys.readouterr().err
    assert not (tmp_path / "run-2026-12-09-c.jsonl").exists()


def test_a_seeded_state_continues_the_numbering_and_only_the_countersigner_can_write_one(tmp_path):
    """Numbering that starts above zero (an engagement whose earlier anchors are already on record) needs a state file.
    The countersigner refuses one its key did not sign, so it has to write the seed itself."""
    z3, log = countersigner(tmp_path), writer(tmp_path)
    z3.seed({"eng-1": 4})
    note(log, "one")
    try:
        must_anchor(log, z3, "one")
    except Z3Unavailable as refused:
        pytest.fail(f"the countersigner refused the state file it seeded: {refused}")
    assert counters(tmp_path) == [5]

    for refused in ("replace", "negative", "boolean"):
        other = tmp_path / refused
        other.mkdir()
        fresh = LocalCountersigner(other / "z3-state.json", KEY)
        try:
            if refused == "replace":
                fresh.seed({"eng-1": 1})
                fresh.seed({"eng-1": 0})             # would hand out number 1 a second time
            else:
                fresh.seed({"eng-1": -1 if refused == "negative" else True})
        except (FileExistsError, ValueError):
            pass
        else:
            pytest.fail(f"seed accepted a {refused} seed")
    assert json.loads((tmp_path / "replace" / "z3-state.json").read_text(encoding="utf-8"))["engagements"] == {"eng-1": 1}
    assert not (tmp_path / "negative" / "z3-state.json").exists() and not (tmp_path / "boolean" / "z3-state.json").exists()

    # the same content written by hand, without the countersigner's signature, is not a state file
    byhand = tmp_path / "byhand"
    byhand.mkdir()
    (byhand / "z3-state.json").write_text(json.dumps({"version": 1, "engagements": {"eng-1": 4}, "runs": {}}), encoding="utf-8")
    log2 = AuditWriter(byhand / "run-a.jsonl", run_id="run-a", engagement_id="eng-1", data_class="C")
    note(log2, "one")
    try:
        anchor(log2, LocalCountersigner(byhand / "z3-state.json", KEY), "one")
    except Z3Unavailable:
        pass
    else:
        pytest.fail("the countersigner numbered from a state file it did not sign")

