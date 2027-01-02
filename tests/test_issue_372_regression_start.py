# SPDX-License-Identifier: Apache-2.0
"""#372, the third part: `run init --kind regression` makes the regression run of a draft of a run that ended.

Before: a run record was made with no parent and no baseline (init_run wrote None), and run_created pins the baseline,
so a regression run could not be made afterwards either (E-RUN-COMMIT, E-RUN-FOLLOWUP)."""
import json

import pytest
from test_audit_log import Z3_KEY, z3
from test_g0b_gate_writer import key
from test_gate_timing_check import MON, t
from test_gate_writer import semantic_errors
from test_issue_310_job_proxy import pytestmark  # noqa: F401 -- the mark skips this file without a proxy
from test_issue_362_b6_report import report, reported
from test_issue_372_regression_drafts import PLAN_ID, plan_file, plan_of

from vibecheck import __main__ as cli
from vibecheck.audit import AuditWriter, Z3Unavailable
from vibecheck.keys.canonical import content_hash
from vibecheck.runs.claim import claim_run
from vibecheck.runs.manifest import init_run, write_run

NEW, FIXED_COMMIT = "run-2026-12-18-reg", "89abcdef0123456789abcdef0123456789abcdef"
START_AT, G0A_AT = t(MON, "22:10:00"), t(MON, "22:11:00")


def ended(tmp_path, monkeypatch, capfd):
    """The run of #357 that proved a defect, with its report and its regression draft FD-001."""
    run, log = reported(tmp_path, monkeypatch, capfd)
    assert report(run, log) == 0, capfd.readouterr().err
    capfd.readouterr()
    run.events()                                                          # the run record, as a file of the bundle
    return run


def typed(argv):
    try:
        return cli.main(argv)
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"vibecheck {argv[0]} {argv[1]} raised {error!r}")


def new_files(run):
    return run.examples / "run.regression.example.json", run.examples / f"audit-event.{NEW}.example.jsonl"


def start(run, *, draft="FD-001", parent=None, at=START_AT, change=()):
    """`vibecheck run init --kind regression` as a person types it: its exit code."""
    out, log = new_files(run)
    argv = ["run", "init", "--root", str(run.root), "--run-id", NEW, "--repo-commit", FIXED_COMMIT, "--trigger", "manual",
            "--plan", "black_box", "--out", str(out), "--audit-log", str(log), "--z3-key", str(Z3_KEY),
            "--anchor-state", str(z3(run.root)._path), "--allow-test-keys", "--at", at, "--kind", "regression",
            "--parent-run", str(parent or run.examples / "run.newg0b.example.json"), "--parent-audit-log", str(run.log),
            "--plans-dir", str(run.examples), "--draft", draft]
    for flag in change:
        at_ = argv.index(flag)
        del argv[at_:at_ + 2]
    return typed(argv)


def g0a(run, *, plans=True, at=G0A_AT):
    """`vibecheck gate verify --gate G0a` on the new run, as a person types it: its exit code."""
    out, log = new_files(run)
    argv = ["gate", "verify", "--gate", "G0a", "--root", str(run.root), "--run", str(out), "--audit-log", str(log),
            "--z3-key", str(Z3_KEY), "--anchor-state", str(z3(run.root)._path), "--gate-record-id", "GR-G0a-reg",
            "--out", str(run.examples / "gate-record.gr-g0a-reg.example.json"), "--at", at, "--allow-test-keys"]
    return typed(argv + (["--plans-dir", str(run.examples)] if plans else []))


def claimed(run):
    out, log = new_files(run)
    record = json.loads(out.read_text(encoding="utf-8"))
    writer = AuditWriter(log, run_id=NEW, engagement_id=record["engagement_id"], data_class=record["data_class"])
    claim_run(writer, record, person_id="alice", role="test_lead", key=key("alice"), at=START_AT, countersigner=z3(run.root),
              allow_test_keys=True)
    write_run(out, record)


def lines(run):
    return [json.loads(line) for line in new_files(run)[1].read_text(encoding="utf-8").splitlines()]


def files(run):
    return {p.name: p.read_bytes() for p in sorted(run.examples.iterdir()) if p.is_file() and not p.name.endswith(".lock")}


def refused(run, capfd, message, code=3, **how):
    before = files(run)
    assert start(run, **how) == code
    assert message in capfd.readouterr().err
    assert files(run) == before and not any(p.exists() for p in new_files(run))


# ------------------------------------------------------------------ the run of a draft

def test_the_regression_run_of_a_draft_is_made_with_its_parent(tmp_path, monkeypatch, capfd):
    run = ended(tmp_path, monkeypatch, capfd)
    before = files(run)
    assert start(run) == 0, capfd.readouterr().err
    out, log = new_files(run)
    record = json.loads(out.read_text(encoding="utf-8"))
    old = run.record["run_id"]
    assert (record["run_kind"], record["parent_run_id"], record["baseline_run_id"]) == ("regression", old, old)
    assert record["plan_ids"] == [PLAN_ID] and record["invariants_ref"] is None
    assert record["reuse"] == [run.record["invariants_ref"], content_hash(plan_of(run))]
    assert record["followup_drafts"] == [] and record["repo_commit"] == FIXED_COMMIT and record["status"] == "RUNNING"
    events = lines(run)
    assert [(e["node"], e["event_type"]) for e in events] == [("START", "run_created"), ("START", "audit_anchor")]
    assert events[0]["payload"]["baseline_run_id"] == old and events[0]["payload"]["run_kind"] == "regression"
    # the parent's files are read, never written
    assert {name: data for name, data in files(run).items() if name in before} == before
    assert sorted(set(files(run)) - set(before)) == sorted(p.name for p in new_files(run))
    # until its G0a the run's log does not pin the plan (E-GATE-ORDER wants G0a first); nothing else is said of the bundle
    assert sorted({code for code, _, _ in semantic_errors(run.root)}) == ["E-AUDIT-ARTIFACT"]

    # the run goes on as any run: its claim, and its G0a, which pins the plan of the draft; G1 is next
    claimed(run)
    assert g0a(run) == 0, capfd.readouterr().err
    record = json.loads(out.read_text(encoding="utf-8"))
    assert [(e["node"], e["event_type"]) for e in lines(run)[-4:]] == [
        ("G0a", "gate_decision"), ("G0a", "audit_anchor"), ("CMD-5", "artifact_stored"), ("CMD-5", "audit_anchor")]
    assert lines(run)[-2]["payload"] == {"artifact": "commander-plan", "plan_id": PLAN_ID, "sha256": content_hash(plan_of(run))}
    assert record["gate_records"][-1]["outcome"] == "VERIFIED" and record["audit_anchors"][-1]["seq"] == lines(run)[-1]["seq"]
    assert {name: data for name, data in files(run).items() if name in before} == before
    assert semantic_errors(run.root) == []


def test_a_run_that_is_no_regression_run_has_no_parent(tmp_path, monkeypatch, capfd):
    run = ended(tmp_path, monkeypatch, capfd)
    for more in ({"parent_run_id": "run-2026-12-17-g0b"}, {"baseline_run_id": "run-2026-12-17-g0b"}, {"plan_ids": [PLAN_ID]},
                 {"reuse": [run.record["invariants_ref"]]}):
        with pytest.raises(ValueError, match="has no parent, baseline, plan of a draft or reuse"):
            init_run(run.root, run_id=NEW, repo_commit=FIXED_COMMIT, trigger="manual", plan="black_box", **more)
    whole = {"parent_run_id": "run-2026-12-17-g0b", "baseline_run_id": "run-2026-12-17-g0b", "plan_ids": [PLAN_ID]}
    for missing in whole:
        with pytest.raises(ValueError, match="is made with its parent, its baseline and the plan"):
            init_run(run.root, run_id=NEW, repo_commit=FIXED_COMMIT, trigger="manual", plan="black_box", run_kind="regression",
                     **{k: v for k, v in whole.items() if k != missing})
    with pytest.raises(ValueError, match="is not its own parent or baseline"):
        init_run(run.root, run_id=NEW, repo_commit=FIXED_COMMIT, trigger="manual", plan="black_box", run_kind="regression",
                 **{**whole, "parent_run_id": NEW})
    # the command: what belongs to a regression run is asked for with it, and refused without it
    for flag in ("--parent-run", "--parent-audit-log", "--plans-dir", "--draft", "--audit-log"):
        with pytest.raises(SystemExit):
            start(run, change=[flag])
    with pytest.raises(SystemExit):
        start(run, change=["--kind"])
    assert "require --kind regression" in capfd.readouterr().err and not any(p.exists() for p in new_files(run))


# ------------------------------------------------------------------ what no regression run comes from

def test_no_run_comes_from_a_draft_the_parent_has_not(tmp_path, monkeypatch, capfd):
    run = ended(tmp_path, monkeypatch, capfd)
    refused(run, capfd, "has no draft FD-002: its drafts are ['FD-001']", draft="FD-002")

    def parent(**change):
        path = run.root / "parent.json"
        path.write_text(json.dumps({**run.record, **change}), encoding="utf-8")
        return path
    refused(run, capfd, "is RUNNING: a regression run is started from a run that ended COMPLETED", parent=parent(status="RUNNING"))
    refused(run, capfd, "pins no CMD-5 plan of the run", parent=parent(plan_ids=[]))
    refused(run, capfd, "does not verify", parent=parent(engagement_id="eng-other-2026q4"), code=8)


def test_no_run_comes_from_a_plan_that_changed(tmp_path, monkeypatch, capfd):
    run = ended(tmp_path, monkeypatch, capfd)
    kept = plan_file(run).read_bytes()
    plan = plan_of(run)
    plan["followup_drafts"][0]["testcase_ids"] = []
    plan_file(run).write_text(json.dumps(plan), encoding="utf-8")
    refused(run, capfd, "is not the plan it pins")
    plan_file(run).unlink()
    refused(run, capfd, "is not the plan it pins")
    plan_file(run).write_bytes(kept)
    # a log that lost its end gives nothing
    kept_lines = run.log.read_text(encoding="utf-8").splitlines()
    run.log.write_text("\n".join(kept_lines[:-1]) + "\n", encoding="utf-8")
    run.events()
    refused(run, capfd, "does not end with its report and its run_end anchor")


def test_no_run_comes_from_a_draft_of_another_kind_or_a_run_without_its_report(tmp_path, monkeypatch, capfd):
    from vibecheck.runs import regression

    run = ended(tmp_path, monkeypatch, capfd)
    drafts = regression._drafts_in_log
    with monkeypatch.context() as m:
        m.setattr(regression, "_drafts_in_log", lambda *a: {**drafts(*a), "followup_drafts": [
            {**drafts(*a)["followup_drafts"][0], "run_kind": "followup"}]})
        refused(run, capfd, "FD-001 is not a regression draft of the plan")
    with monkeypatch.context() as m:
        m.setattr(regression, "_drafts_in_log", lambda *a: {**drafts(*a), "budget_tokens": 10 ** 12})
        refused(run, capfd, "asks for 1000000000000 tokens and the run's total is")
    read = regression._read_log

    def no_report(*a):
        log = read(*a)
        return type(log)([e for e in log.events if e["event_type"] != "report_published"], log.tail, log.own)
    with monkeypatch.context() as m:
        m.setattr(regression, "_read_log", no_report)
        refused(run, capfd, "does not end with its report and its run_end anchor")

    def another_end(*a):
        log = read(*a)
        return type(log)([*log.events, next(e for e in log.events if (e["node"], e["event_type"]) == ("CMD-5", "audit_anchor"))],
                         log.tail, log.own)
    with monkeypatch.context() as m:
        m.setattr(regression, "_read_log", another_end)
        refused(run, capfd, "does not end with its report and its run_end anchor")

    def unanchored_pin(*a):
        log = read(*a)
        return type(log)([e for e in log.events if (e["node"], e["event_type"]) != ("CMD-5", "audit_anchor")], log.tail, log.own)
    with monkeypatch.context() as m:
        m.setattr(regression, "_read_log", unanchored_pin)
        refused(run, capfd, "pins no CMD-5 plan of the run")


# ------------------------------------------------------------------ the plan the run's log pins

def test_g0a_pins_the_plan_the_run_was_made_from_and_no_other(tmp_path, monkeypatch, capfd):
    run = ended(tmp_path, monkeypatch, capfd)
    assert start(run) == 0, capfd.readouterr().err
    claimed(run)
    out, log = new_files(run)
    before, kept = (files(run), plan_file(run).read_bytes())
    assert g0a(run, plans=False) == 3
    assert "its G0a needs --plans-dir" in capfd.readouterr().err and files(run) == before
    plan = plan_of(run)
    plan["followup_drafts"][0]["testcase_ids"] = []
    plan_file(run).write_text(json.dumps(plan), encoding="utf-8")
    changed = files(run)
    assert g0a(run) == 3
    assert "is not the plan run run-2026-12-18-reg was made from" in capfd.readouterr().err and files(run) == changed
    plan_file(run).unlink()
    assert g0a(run) == 3 and "is not the plan run" in capfd.readouterr().err
    plan_file(run).write_bytes(kept)

    # Z3 signs G0a and not the plan: G0a stays decided, and held again the plan is pinned, once
    write = AuditWriter.anchor_after

    def down(self, events, **kw):
        if kw["reason"] == "cmd5_plan":
            raise Z3Unavailable("Z3 is not there")
        return write(self, events, **kw)
    with monkeypatch.context() as m:
        m.setattr(AuditWriter, "anchor_after", down)
        assert g0a(run) == 9
    assert "Z3 is not there" in capfd.readouterr().err
    assert [e["event_type"] for e in lines(run)][-2:] == ["gate_decision", "audit_anchor"]
    assert [g["outcome"] for g in json.loads(out.read_text(encoding="utf-8"))["gate_records"]] == ["VERIFIED"]
    for _ in range(2):
        assert g0a(run) == 0, capfd.readouterr().err
        assert [(e["node"], e["event_type"]) for e in lines(run)].count(("CMD-5", "artifact_stored")) == 1
        assert [e["event_type"] for e in lines(run)].count("gate_decision") == 1 and semantic_errors(run.root) == []
    record = json.loads(out.read_text(encoding="utf-8"))
    assert record["audit_anchors"][-1]["seq"] == lines(run)[-1]["seq"]


def test_the_g0a_of_another_run_takes_no_plan(tmp_path, monkeypatch, capfd):
    run = ended(tmp_path, monkeypatch, capfd)
    assert start(run) == 0, capfd.readouterr().err
    out, _ = new_files(run)
    record = json.loads(out.read_text(encoding="utf-8"))
    from vibecheck.runs.regression import plan_to_pin
    assert plan_to_pin(run.record, None) is None
    with pytest.raises(ValueError, match="--plans-dir is for the G0a of a regression run"):
        plan_to_pin(run.record, run.examples)
    assert plan_to_pin(record, run.examples) == plan_of(run)
    with pytest.raises(ValueError, match="is not the plan run"):
        plan_to_pin({**record, "plan_ids": ["plan-other-cmd5"]}, run.examples)
    with pytest.raises(ValueError, match="is not the plan run"):
        plan_to_pin({**record, "reuse": record["reuse"][:1]}, run.examples)


# ------------------------------------------------------------------ Z3 is not there

def test_a_start_z3_did_not_sign_is_held_again(tmp_path, monkeypatch, capfd):
    run = ended(tmp_path, monkeypatch, capfd)
    write = AuditWriter.anchor_after

    def down(self, events, **kw):
        raise Z3Unavailable("Z3 is not there")
    with monkeypatch.context() as m:
        m.setattr(AuditWriter, "anchor_after", down)
        assert start(run) == 9
    out, log = new_files(run)
    assert "Z3 is not there" in capfd.readouterr().err and not out.exists() and write is AuditWriter.anchor_after
    assert start(run) == 0, capfd.readouterr().err
    assert [e["event_type"] for e in lines(run)] == ["run_created", "audit_anchor"]
    assert len(json.loads(out.read_text(encoding="utf-8"))["audit_anchors"]) == 1


# ------------------------------------------------------------------ review of PR 375: the times

def test_no_run_starts_before_its_parent_has_ended(tmp_path, monkeypatch, capfd):
    """It was made (exit 0), and E-RUN-BASELINE was said of it for good: run_created pins the baseline."""
    run = ended(tmp_path, monkeypatch, capfd)
    ended_at = json.loads(run.log.read_text(encoding="utf-8").splitlines()[-1])["ts"]
    for at in (t(MON, "20:00:00"), ended_at):
        refused(run, capfd, f"a regression run starts after its parent has ended: run {run.record['run_id']} ended at {ended_at}", at=at)
    assert start(run) == 0, capfd.readouterr().err
    assert sorted({code for code, _, _ in semantic_errors(run.root)}) == ["E-AUDIT-ARTIFACT"]     # until G0a, and no E-RUN-BASELINE


@pytest.mark.parametrize("clock, waited", [("22:11:00.250000", [0.75]), ("22:11:01", []), ("22:10:00", []), ("23:00:00", [])])
def test_the_log_of_the_run_is_not_ahead_of_the_clock_after_g0a(tmp_path, monkeypatch, capfd, clock, waited):
    """The plan is pinned the second after G0a. Decided now, the log's last line was a second ahead of the clock, and the
    next step of the run was refused (E-AUDIT-TS): that second is waited for. A time given with --at is not waited for."""
    from datetime import datetime

    from vibecheck.runs import regression

    run = ended(tmp_path, monkeypatch, capfd)
    assert start(run) == 0, capfd.readouterr().err
    claimed(run)
    slept = []
    monkeypatch.setattr(regression, "_now", lambda: datetime.fromisoformat(t(MON, "22:11:00").replace("22:11:00", clock)))
    monkeypatch.setattr(regression.time, "sleep", slept.append)
    assert g0a(run) == 0, capfd.readouterr().err
    assert slept == waited and lines(run)[-1]["ts"] == t(MON, "22:11:01")
