# SPDX-License-Identifier: Apache-2.0
"""Issue #214, item 3: a run started, resumed or aborted from the command line can be closed with its `run_end` anchor.

Before: start_run, resume_run and abort_run took a countersigner, but `run start`, `run resume` and `run abort` had no
--z3-key and --anchor-state, so no run of the command had an anchor; and a countersigner that could not be used ended
start_run with an exception, the run COMPLETED, unanchored and not resumable. Without the two options `run start` is
refused (#258): the run could never be closed with its anchor, and its log would never pass the validator."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from test_issue_214_run_end_order import LANE_A, AtRunEnd

from vibecheck import __main__ as cli
from vibecheck.audit import LocalCountersigner, verify_audit_log
from vibecheck.errors import Z3Unavailable
from vibecheck.graph import abort_run, default_sqlite_checkpointer, get_run_status, resume_run, start_run
from vibecheck.graph.state import run_record_content_hash
from vibecheck.keys import crypto, yamlstrict
from vibecheck.models import RecordInvalid, validate_record

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "docs" / "examples"
KEYS = ROOT / "tests" / "fixtures" / "TEST_ONLY_private_keys"
ALICE_KEY = KEYS / "alice.TEST_ONLY.pem"
Z3_KEY = KEYS / "z3_executor.TEST_ONLY.pem"
AT = "2026-10-15T12:00:00Z"
LATER = "2026-10-15T12:05:00Z"        # after G1 is opened at AT: what a resume at it is refused for is its approver
RUN = "run-214-anchor-cli"
CONFIG = ["--engagement", str(EXAMPLES / "engagement.yaml"), "--key-registry", str(EXAMPLES / "key-registry.yaml"),
          "--toolkit", str(EXAMPLES / "toolkit.yaml")]


def start_command(state_dir: Path, *more: str) -> list[str]:
    return ["run", "start", "--state-dir", str(state_dir), "--run-id", RUN, "--root", str(ROOT), *CONFIG,
            "--repo", str(state_dir), "--commit", "a" * 40, "--sign", "--signer", "alice", "--key", str(ALICE_KEY),
            "--at", AT, "--json", *more]


def lane_a_command(state_dir: Path, *more: str) -> list[str]:
    """A run that ends without a gate (#258, second part: a white_box run waits at G1): Lane A, which nobody claims."""
    return ["run", "start", "--state-dir", str(state_dir), "--run-id", RUN, "--root", str(ROOT), *CONFIG,
            "--repo", str(state_dir), "--commit", "a" * 40, "--kind", "lane_a", "--trigger", "pull_request",
            "--pr-origin", "same_repo", "--at", AT, "--json", *more]


def anchor_options(state_dir: Path, key: Path = Z3_KEY) -> list[str]:
    return ["--z3-key", str(key), "--anchor-state", str(state_dir / "z3-anchors.json")]


def command(arguments: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, dict[str, Any]]:
    """(exit code, the JSON the command printed); a command that argparse refuses exits 2 with nothing printed."""
    try:
        code = cli.main(arguments)
    except SystemExit as stop:
        capsys.readouterr()
        return int(stop.code or 0), {}
    out = capsys.readouterr().out.strip()
    return code, dict(json.loads(out)) if out else {}


def events(state_dir: Path) -> list[dict[str, Any]]:
    path = state_dir / "runs" / RUN / "audit.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    return [json.loads(line) for line in lines if line.strip()]


def run_end_anchors(state_dir: Path) -> list[dict[str, Any]]:
    return [event for event in events(state_dir)
            if event["event_type"] == "audit_anchor" and (event.get("payload") or {}).get("reason") == "run_end"]


def record_of(state_dir: Path) -> dict[str, Any]:
    return dict(json.loads((state_dir / "runs" / RUN / "run.json").read_text(encoding="utf-8")))


def the_run_is_closed_with_its_anchor(state_dir: Path) -> None:
    """One run_end anchor, last in the log, countersigned by the registered Z3 key, and named by the run record, which
    is still a run record and the one the last checkpoint hashed."""
    log = events(state_dir)
    assert len(run_end_anchors(state_dir)) == 1
    assert log[-1]["event_type"] == "audit_anchor" and log[-1]["payload"].get("reason") == "run_end"
    registry = yamlstrict.load((EXAMPLES / "key-registry.yaml").read_text(encoding="utf-8"))
    verified = verify_audit_log(state_dir / "runs" / RUN / "audit.jsonl", registry=registry)
    assert (verified.ok, list(verified.problems)) == (True, [])
    record = record_of(state_dir)
    try:
        validate_record("run", record)
    except RecordInvalid as exc:
        pytest.fail(f"run.json is not a run record: {exc}")
    # every anchor of the log, the run_end anchor last (a black_box run has the anchors of its claim and gates too)
    assert [entry.get("seq") for entry in record["audit_anchors"]] == [
        event["seq"] for event in log if event["event_type"] == "audit_anchor"]
    assert record["audit_anchors"][-1].get("seq") == log[-1]["seq"]
    assert run_record_content_hash(record) == default_sqlite_checkpointer(state_dir).get_latest(RUN).state_sha256


class Unavailable:
    def countersign(self, request: Any, timeout_s: float = 10.0) -> Any:
        raise Z3Unavailable("the countersigner cannot be reached (test)")


def run_arguments(state_dir: Path) -> dict[str, Any]:
    return {"state_dir": state_dir, "run_id": RUN, "engagement_path": EXAMPLES / "engagement.yaml",
            "key_registry_path": EXAMPLES / "key-registry.yaml", "toolkit_path": EXAMPLES / "toolkit.yaml",
            "allow_test_keys": True, "at": AT, "root": ROOT}


def started(state_dir: Path, **more: Any) -> Any:
    """Started with the anchor countersigner of `anchor_options` (#258: every run has one)."""
    signer = LocalCountersigner(state_dir / "z3-anchors.json", crypto.load_private_pem(Z3_KEY))
    return start_run(**{**run_arguments(state_dir), "repo_path": state_dir, "repo_commit": "a" * 40,
                        "signer_id": "alice", "signer_key_path": ALICE_KEY, "countersigner": signer, **more})


# ================================================================ the three commands
def test_run_start_closes_the_run_with_its_anchor(tmp_path, capsys):
    """The reproduction in the issue, from the command: the audit log of a finished run had no anchor."""
    code, printed = command(lane_a_command(tmp_path, "--allow-test-keys", *anchor_options(tmp_path)), capsys)
    assert (code, printed.get("status")) == (0, "COMPLETED")
    the_run_is_closed_with_its_anchor(tmp_path)


def test_run_start_with_the_key_in_a_child_process_closes_the_run_too(tmp_path, capsys):
    code, printed = command(lane_a_command(tmp_path, "--allow-test-keys", "--z3-subprocess", *anchor_options(tmp_path)), capsys)
    assert (code, printed.get("status")) == (0, "COMPLETED")
    the_run_is_closed_with_its_anchor(tmp_path)


def test_run_resume_closes_the_run_with_its_anchor(tmp_path, capsys):
    assert started(tmp_path, **LANE_A, stop_after_node="run_init").status == "RUNNING"
    assert run_end_anchors(tmp_path) == []
    code, printed = command(["run", "resume", RUN, "--state-dir", str(tmp_path), *CONFIG, "--at", AT, "--allow-test-keys",
                             "--root", str(ROOT), "--json", *anchor_options(tmp_path)], capsys)
    assert (code, printed.get("status")) == (0, "COMPLETED")
    the_run_is_closed_with_its_anchor(tmp_path)


def test_run_abort_closes_the_run_with_its_anchor(tmp_path, capsys):
    assert started(tmp_path, plan="black_box").status == "WAITING_GATE"
    code, printed = command(["run", "abort", RUN, "--state-dir", str(tmp_path), "--reason", "operator stop", "--sign",
                             "--signer", "alice", "--key", str(ALICE_KEY), "--key-registry", str(EXAMPLES / "key-registry.yaml"),
                             "--toolkit", str(EXAMPLES / "toolkit.yaml"),
                             "--allow-test-keys", "--json", *anchor_options(tmp_path)], capsys)
    assert (code, printed.get("status")) == (0, "ABORTED")
    the_run_is_closed_with_its_anchor(tmp_path)
    assert record_of(tmp_path)["status_reason"] == "operator stop"


def test_a_run_the_command_does_not_end_gets_no_anchor(tmp_path, capsys):
    """A resume that is refused (its G1 approver signs with a key that is not theirs) leaves the run where it was, with
    no anchor of its end: nothing is countersigned (#258: the gate a run waits at is G1 of a black_box run)."""
    assert started(tmp_path, plan="black_box").status == "WAITING_GATE"
    log, countersigned = events(tmp_path), (tmp_path / "z3-anchors.json").read_bytes()
    code, printed = command(["run", "resume", RUN, "--state-dir", str(tmp_path), *CONFIG, "--at", LATER, "--allow-test-keys",
                             "--root", str(ROOT), "--invariants", "docs/examples/invariants.yaml",
                             "--approver", f"frank:app_owner:{ALICE_KEY}", "--json", *anchor_options(tmp_path)], capsys)
    assert (code, printed.get("ok")) == (5, False)
    assert "signs with a key the key registry does not hold" in str(printed.get("message"))
    assert get_run_status(state_dir=tmp_path, run_id=RUN).status == "WAITING_GATE"
    assert run_end_anchors(tmp_path) == []
    assert (events(tmp_path), (tmp_path / "z3-anchors.json").read_bytes()) == (log, countersigned)


# ================================================================ without the options, and with half of them
def test_without_the_options_the_run_is_not_started(tmp_path, capsys):
    """#258 replaces the decision of 2026-12-15 (a run started without --z3-key was not refused and had no anchor): its
    log had no run_end anchor, which the validator refuses (E-AUDIT-TAIL). Exit 3, and nothing is written."""
    code, printed = command(start_command(tmp_path, "--allow-test-keys"), capsys)
    assert (code, printed.get("ok"), printed.get("status")) == (3, False, None)
    assert "countersigner" in str(printed.get("message"))
    assert not (tmp_path / "runs").exists()
    code, printed = command(["run", "resume", RUN, "--state-dir", str(tmp_path), *CONFIG, "--at", AT, "--allow-test-keys",
                             "--json"], capsys)
    assert (code, printed.get("ok")) == (6, False)          # and nothing was there to resume


@pytest.mark.parametrize("options", [
    ["--z3-key", str(Z3_KEY)],
    ["--anchor-state", "z3-anchors.json"],
    ["--z3-subprocess"],
])
def test_half_of_the_options_is_refused_before_the_run_starts(tmp_path, capsys, options):
    code, _ = command(start_command(tmp_path, "--allow-test-keys", *options), capsys)
    assert code == 2
    assert not (tmp_path / "runs").exists()


def test_a_published_test_only_key_is_refused_without_allow_test_keys(tmp_path, capsys):
    """An anchor signed with a key everybody has proves nothing. The engagement of the examples is signed with TEST
    ONLY keys too, so the command would stop at G0a anyway: what is asked here is that it stops before the run exists."""
    code, _ = command(start_command(tmp_path, *anchor_options(tmp_path)), capsys)
    assert code == 2
    assert not (tmp_path / "runs").exists()
    # the control: the same command with --allow-test-keys runs, to G1 (#258, second part)
    code, printed = command(start_command(tmp_path, "--allow-test-keys", *anchor_options(tmp_path)), capsys)
    assert (code, printed.get("status")) == (0, "WAITING_GATE")


def test_a_key_file_that_cannot_be_read_is_refused_before_the_run_starts(tmp_path, capsys):
    code, _ = command(start_command(tmp_path, "--allow-test-keys", *anchor_options(tmp_path, tmp_path / "no-such.pem")), capsys)
    assert code == 2
    assert not (tmp_path / "runs").exists()


# ================================================================ a countersigner that cannot be used
def test_a_countersigner_that_cannot_be_reached_suspends_the_run(tmp_path):
    """08 section 6.1: Z3Unavailable -> SUSPENDED, exit 9. It used to leave start_run with the exception, the run
    COMPLETED with no anchor."""
    real = LocalCountersigner(tmp_path / "z3-anchors.json", crypto.load_private_pem(Z3_KEY))
    try:
        result = started(tmp_path, **LANE_A, countersigner=AtRunEnd(Unavailable(), real))
    except Z3Unavailable:
        pytest.fail("start_run raised Z3Unavailable")
    assert (result.ok, result.status, result.exit_code) == (False, "SUSPENDED", 9)
    assert get_run_status(state_dir=tmp_path, run_id=RUN).status == "SUSPENDED"
    record = record_of(tmp_path)
    # the anchors of run_created and of G0a (#258, second part), and none of the run's end
    assert (record["status"], [entry.get("seq") for entry in record["audit_anchors"]]) == (
        "SUSPENDED", [event["seq"] for event in events(tmp_path) if event["event_type"] == "audit_anchor"])
    assert run_end_anchors(tmp_path) == [] and len(record["audit_anchors"]) == 2
    assert "Z3Unavailable" in (record["status_reason"] or "")
    assert run_record_content_hash(record) == default_sqlite_checkpointer(tmp_path).get_latest(RUN).state_sha256
    assert "anchor_rejected" not in [event["event_type"] for event in events(tmp_path)]      # nothing was refused


def test_an_abort_and_a_resume_are_suspended_the_same_way_and_keep_the_reason_of_the_abort(tmp_path):
    assert started(tmp_path, plan="black_box").status == "WAITING_GATE"
    try:
        aborted = abort_run(state_dir=tmp_path, run_id=RUN, reason="operator stop", signer_id="alice",
                            signer_key_path=ALICE_KEY, key_registry_path=EXAMPLES / "key-registry.yaml",
                            allow_test_keys=True, at=AT, countersigner=Unavailable(),
                            toolkit_path=EXAMPLES / "toolkit.yaml")
    except Z3Unavailable:
        pytest.fail("abort_run raised Z3Unavailable")
    assert (aborted.ok, aborted.status, aborted.exit_code) == (False, "SUSPENDED", 9)
    reason = record_of(tmp_path)["status_reason"] or ""
    assert reason.startswith("operator stop") and "Z3Unavailable" in reason

    other = tmp_path / "resumed"
    other.mkdir()
    assert started(other, **LANE_A, stop_after_node="run_init").status == "RUNNING"
    try:        # G0a's anchor is the first one the resume asks for (#258, second part)
        resumed = resume_run(**run_arguments(other), countersigner=Unavailable())
    except Z3Unavailable:
        pytest.fail("resume_run raised Z3Unavailable")
    assert (resumed.ok, resumed.status, resumed.exit_code) == (False, "SUSPENDED", 9)


def test_a_state_file_signed_with_another_key_suspends_the_run_started_from_the_command(tmp_path, capsys):
    """A real cause of Z3Unavailable: the state file of the countersigner is not one this key signed (S3)."""
    other = crypto.load_private_pem(KEYS / "alice.TEST_ONLY.pem")
    LocalCountersigner(tmp_path / "z3-anchors.json", other).seed({"eng-acme-invoices-2026q4": 3})
    try:
        code, printed = command(start_command(tmp_path, "--allow-test-keys", *anchor_options(tmp_path)), capsys)
    except Z3Unavailable:
        pytest.fail("run start raised Z3Unavailable")
    # #258, second part: the first anchor the run asks for is that of its run_created, in run_init; Z3Unavailable there
    # left start_run with the exception (the command with a traceback). #264: run_created is written with its anchor or
    # not at all: the run did not start (no status), and its log is empty
    assert (code, printed.get("status")) == (9, None)
    assert events(tmp_path) == []
    assert run_end_anchors(tmp_path) == []
