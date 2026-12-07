# SPDX-License-Identifier: Apache-2.0
"""#102 (BL-22, reading side): a node checks the state of every artifact it consumes (docs/08 section 11.13).

Four states: not yet produced (pending, its producing node has not finished), not applicable (outside the run's phase
plan), produced (readable, hash equal) and should exist but missing. The runtime judges a run by its own record. The
oracle is the validator: the runtime calls a config_refs key missing exactly when the validator reports E-RUN-CONFIG or
E-DERIVED on it.
"""

import copy

import pytest

from test_audit_log import Z3_KEY, bundle_copy, errors_of, next_anchor_counter
from test_gate_writer import INVARIANTS, Run, fresh_engagement
from vibecheck.audit import AuditWriter
from vibecheck.keys.crypto import load_private_pem
from vibecheck.runs import artifacts
from vibecheck.runs.manifest import init_run, start_audit_log, write_run

RUN_ID = "run-2026-12-07-life"


def saved_run_init(root):
    """A white-box run saved at run_init: before W0.5 and G1 (docs/08 section 11.13 acceptance: saving before G1)."""
    examples = root / "docs" / "schemas" / "examples"
    record = init_run(root, run_id=RUN_ID, repo_commit="0123456789abcdef0123456789abcdef01234567", trigger="manual",
                      plan="white_box")
    writer = AuditWriter(examples / f"audit-event.{RUN_ID}.example.jsonl", run_id=RUN_ID,
                         engagement_id=record["engagement_id"], data_class=record["data_class"])
    start_audit_log(writer, record, at="2026-10-20T10:00:00+08:00", anchor_counter=next_anchor_counter(root),
                    key=load_private_pem(Z3_KEY))
    write_run(examples / "run.life.example.json", record)
    return record


def config_errors(root, run_file="run.life"):
    """The config_refs keys the validator flags on this run (E-RUN-CONFIG, E-DERIVED)."""
    return {key for code, where, msg in errors_of(root) if code in ("E-RUN-CONFIG", "E-DERIVED") and run_file in where
            for key in artifacts.ARTIFACTS if f"config_refs.{key}" in where + msg}


def approved_run(tmp_path):
    """A run past G1 on a fresh engagement (tests/test_gate_writer.py): the invariants are produced."""
    run = Run(fresh_engagement(tmp_path))
    run.claim()
    run.g0a()
    run.g1()
    run.save()
    return run


def test_before_g1_the_invariants_are_pending_and_block_w2(tmp_path):
    root = bundle_copy(tmp_path)
    record = saved_run_init(root)

    assert artifacts.artifact_state(root, record, "invariants") == artifacts.Pending("G1")
    with pytest.raises(artifacts.ArtifactBlocked) as blocked:
        artifacts.require(root, record, "invariants", consumer="W2")
    assert blocked.value.key == "invariants" and isinstance(blocked.value.state, artifacts.Pending)
    assert errors_of(root) == [] and config_errors(root) == set()


def test_after_g1_the_invariants_are_produced_and_may_be_used(tmp_path):
    run = approved_run(tmp_path)
    ref = run.record["config_refs"]["invariants"]

    assert artifacts.artifact_state(run.root, run.record, "invariants") == artifacts.Produced(ref["path"], ref["sha256"])
    assert artifacts.require(run.root, run.record, "invariants", consumer="W2") == ref
    assert config_errors(run.root, "run.gates") == set()


def test_invariants_whose_hash_differs_are_missing(tmp_path):
    run = approved_run(tmp_path)
    path = run.root / INVARIANTS
    path.write_text(path.read_text(encoding="utf-8").replace('"round": 1', '"round": 2', 1), encoding="utf-8")

    state = artifacts.artifact_state(run.root, run.record, "invariants")
    assert isinstance(state, artifacts.Missing)
    with pytest.raises(artifacts.ArtifactBlocked):
        artifacts.require(run.root, run.record, "invariants", consumer="W2")
    assert "invariants" in config_errors(run.root, "run.gates")


def test_invariants_still_pending_after_g1_approved_are_missing_not_pending(tmp_path):
    run = approved_run(tmp_path)
    run.record["config_refs"]["invariants"] = {"state": "pending", "expected_node": "G1"}
    run.save()

    assert isinstance(artifacts.artifact_state(run.root, run.record, "invariants"), artifacts.Missing)
    assert "invariants" in config_errors(run.root, "run.gates")


def test_a_not_applicable_seed_manifest_skips_only_unplanned_consumers(tmp_path):
    root = bundle_copy(tmp_path)
    record = saved_run_init(root)            # white-box only: no G0b, job or G3-G5 is planned

    assert isinstance(artifacts.artifact_state(root, record, "seed_manifest"), artifacts.NotApplicable)
    assert artifacts.require(root, record, "seed_manifest", consumer="G0b", planned=False) is None
    # the plan grew a B phase: "not applicable" does not carry over, the precondition is checked again
    with pytest.raises(artifacts.ArtifactBlocked) as blocked:
        artifacts.require(root, record, "seed_manifest", consumer="G0b", planned=True)
    assert isinstance(blocked.value.state, artifacts.NotApplicable)
    assert config_errors(root) == set()


def test_invariants_are_never_not_applicable_in_a_lane_b_run(tmp_path):
    root = bundle_copy(tmp_path)
    record = saved_run_init(root)
    record["config_refs"]["invariants"] = {"state": "not_applicable", "reason": "skipped"}
    write_run(root / "docs" / "schemas" / "examples" / "run.life.example.json", record)

    assert isinstance(artifacts.artifact_state(root, record, "invariants"), artifacts.Missing)
    assert "invariants" in config_errors(root)


def test_a_seed_manifest_is_not_applicable_no_longer_once_the_run_has_black_box_content():
    record = {"status": "RUNNING", "run_kind": "initial", "jobs": {"J-1": {}}, "gate_records": [],
              "config_refs": {"seed_manifest": {"state": "not_applicable", "reason": "white-box only"}}}
    assert isinstance(artifacts.artifact_state(None, record, "seed_manifest"), artifacts.Missing)


def test_resume_rechecks_the_artifacts_of_a_healthy_run(tmp_path):
    run = approved_run(tmp_path)
    states = artifacts.check_resume(run.root, run.record)
    assert isinstance(states["invariants"], artifacts.Produced) and isinstance(states["models"], artifacts.Produced)
    assert isinstance(states["seed_manifest"], artifacts.NotApplicable)


def test_resume_is_blocked_by_a_missing_artifact_and_fakes_nothing(tmp_path):
    """docs/08 section 11.13 acceptance: resume with a required artifact missing is blocked, no empty one is made."""
    run = approved_run(tmp_path)
    (run.root / INVARIANTS).unlink()
    before = copy.deepcopy(run.record)

    with pytest.raises(artifacts.ResumeBlocked) as blocked:
        artifacts.check_resume(run.root, run.record)
    assert set(blocked.value.missing) == {"invariants"}
    assert run.record == before and not (run.root / INVARIANTS).exists()
    assert "invariants" in config_errors(run.root, "run.gates")


def test_a_completed_white_box_run_has_its_invariants_and_no_seed_manifest(tmp_path):
    """docs/08 section 11.13 acceptance: a white-box only run completes with the seed manifest not applicable."""
    run = approved_run(tmp_path)
    run.record["status"] = "COMPLETED"
    run.save()

    states = artifacts.check_resume(run.root, run.record)
    assert isinstance(states["invariants"], artifacts.Produced)
    assert isinstance(states["seed_manifest"], artifacts.NotApplicable)
    assert config_errors(run.root, "run.gates") == set()


def test_a_completed_run_leaves_nothing_pending(tmp_path):
    root = bundle_copy(tmp_path)
    record = saved_run_init(root)
    record["status"] = "COMPLETED"           # completed without ever reaching G1
    write_run(root / "docs" / "schemas" / "examples" / "run.life.example.json", record)

    assert isinstance(artifacts.artifact_state(root, record, "invariants"), artifacts.Missing)
    assert "invariants" in config_errors(root)


def test_a_run_aborted_before_g1_may_keep_its_invariants_pending(tmp_path):
    root = bundle_copy(tmp_path)
    record = saved_run_init(root)
    record["status"], record["status_reason"] = "ABORTED", "stopped by the test lead"
    write_run(root / "docs" / "schemas" / "examples" / "run.life.example.json", record)

    assert artifacts.artifact_state(root, record, "invariants") == artifacts.Pending("G1")
    assert "invariants" not in config_errors(root)
