# SPDX-License-Identifier: Apache-2.0
"""Issue #214, item 3 (the rest): the run.json that `run start`, `resume` and `abort` write is a run record of
run.schema.json, the one `run init` makes for the same configuration, and state_sha256 is its content hash (08 7.1).

Before: run.json was the dump of RunState, 22 fields of which 13 are not in the schema and 73 of the schema's 82
required fields were missing; what a run had done (completed nodes, pending interrupt, executed side effects) was in
run.json and was what resume and abort started from. Now that state is in the checkpoint only, next to the record and
under a hash of its own."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from test_issue_214_run_end_order import LANE_A

from vibecheck import __main__ as cli
from vibecheck.audit import LocalCountersigner
from vibecheck.errors import IntegrityError
from vibecheck.graph import (
    RunLedger,
    abort_run,
    default_sqlite_checkpointer,
    get_run_status,
    new_run_state,
    open_run_ledger,
    resume_run,
    start_run,
)
from vibecheck.graph.state import (
    RUNTIME_FIELDS,
    checkpoint_payload,
    run_record_content_hash,
    run_state_to_run_record,
    state_content_hash,
    state_of_checkpoint_payload,
)
from vibecheck.keys import crypto, yamlstrict
from vibecheck.keys.canonical import content_hash
from vibecheck.models import RecordInvalid, validate_record
from vibecheck.runs.manifest import init_run

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "docs" / "examples"
KEYS = ROOT / "tests" / "fixtures" / "TEST_ONLY_private_keys"
ALICE_KEY = KEYS / "alice.TEST_ONLY.pem"
Z3_KEY = KEYS / "z3_executor.TEST_ONLY.pem"
AT = "2026-10-15T12:00:00Z"
RUN = "run-214-schema"
COMMIT = "a" * 40
# what a node of the M1 graph may change in the record; every other field is the one run_init pinned
CHANGED_BY_THE_RUN = {"status", "status_reason", "current_node", "errors", "gate_records", "audit_anchors", "initiators"}
# runtime fields whose name the schema does not have: none of them may be in run.json
NOT_IN_THE_SCHEMA = {"schema_version", "thread_id", "repo_path", "completed_nodes", "initiator_claim", "engagement_hash",
                     "pending_interrupt", "audit_event_ids", "executed_side_effects", "final_artifact_hash",
                     "created_at", "updated_at"}


def config_files(directory: Path = EXAMPLES) -> dict[str, Path]:
    return {"engagement_path": directory / "engagement.yaml", "key_registry_path": directory / "key-registry.yaml",
            "toolkit_path": directory / "toolkit.yaml"}


def countersigner(state_dir: Path) -> LocalCountersigner:
    return LocalCountersigner(state_dir / "z3-anchors.json", crypto.load_private_pem(Z3_KEY))


def start(state_dir: Path, **more: Any) -> Any:
    """Every run is started with the anchor countersigner (#258): it ends with its countersigned run_end anchor."""
    return start_run(**{"countersigner": countersigner(state_dir), "state_dir": state_dir, "run_id": RUN, **config_files(), "root": ROOT, "repo_path": state_dir,
                        "repo_commit": COMMIT, "signer_id": "alice", "signer_key_path": ALICE_KEY,
                        "allow_test_keys": True, "at": AT, **more})


def resume(state_dir: Path, **more: Any) -> Any:
    return resume_run(**{"countersigner": countersigner(state_dir), "state_dir": state_dir, "run_id": RUN, **config_files(), "root": ROOT,
                         "allow_test_keys": True, "at": AT, **more})


def abort(state_dir: Path, **more: Any) -> Any:
    return abort_run(state_dir=state_dir, run_id=RUN, reason="operator stop", signer_id="alice",
                     signer_key_path=ALICE_KEY, key_registry_path=EXAMPLES / "key-registry.yaml", allow_test_keys=True,
                     toolkit_path=EXAMPLES / "toolkit.yaml", at=AT, **more)


def load_yaml(path: Path) -> Any:
    return yamlstrict.load(path.read_text(encoding="utf-8"))


def record_of(state_dir: Path, run_id: str = RUN) -> dict[str, Any]:
    return dict(json.loads((state_dir / "runs" / run_id / "run.json").read_text(encoding="utf-8")))


def pinned(record: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in record.items() if key not in CHANGED_BY_THE_RUN}


def the_record_is_a_run_record(state_dir: Path, run_id: str = RUN, checkpointer: Any = None) -> dict[str, Any]:
    """run.json is valid against run.schema.json, has exactly the fields of the record `run init` makes, none of the
    runtime ones, and is what the last checkpoint hashed."""
    record = record_of(state_dir, run_id)
    try:
        validate_record("run", record)
    except RecordInvalid as exc:
        pytest.fail(f"run.json is not a run record: {exc}")
    fresh = init_run(ROOT, run_id=run_id, repo_commit=COMMIT, trigger="manual", plan="white_box")
    assert set(record) == set(fresh)
    assert set(record) & NOT_IN_THE_SCHEMA == set()
    last = (checkpointer or default_sqlite_checkpointer(state_dir)).get_latest(run_id)
    assert last is not None
    assert content_hash(record) == run_record_content_hash(record) == last.state_sha256
    return record


# ================================================================ run.json is a run record, at every step
def test_the_record_of_a_finished_run_is_the_one_run_init_makes_for_its_configuration(tmp_path):
    """The reproduction in the issue: `run start` wrote a RunState dump that the schema refuses. #258, second part: a
    white_box run waits at G1 (its approval is tests/test_white_box_gate_path.py); a Lane A run ends without a gate."""
    assert start(tmp_path).status == "WAITING_GATE"
    record = the_record_is_a_run_record(tmp_path)
    fresh = init_run(ROOT, run_id=RUN, repo_commit=COMMIT, trigger="manual", plan="white_box")
    assert pinned(record) == pinned(fresh)
    assert (record["status"], record["current_node"], record["status_reason"], record["errors"]) == (
        "WAITING_GATE", "G1_invariant_gate", None, [])
    assert record["initiators"] == ["alice"]          # the person whose initiator_claim start_run verified (N-24)

    lane_a = tmp_path / "lane-a"
    assert start(lane_a, **LANE_A).status == "COMPLETED"
    record = the_record_is_a_run_record(lane_a)
    fresh = init_run(ROOT, run_id=RUN, repo_commit=COMMIT, trigger="pull_request", plan="white_box",
                     run_kind="lane_a", pr_origin="same_repo")
    assert pinned(record) == pinned(fresh)
    assert (record["status"], record["current_node"], record["status_reason"], record["errors"]) == (
        "COMPLETED", None, None, [])             # an ended run is at no node (E-RUN-STATUS, #251)
    assert record["initiators"] == []                 # nobody claims a Lane A run


def test_the_record_pins_the_owner_and_the_configuration_of_the_engagement(tmp_path):
    start(tmp_path)
    record = record_of(tmp_path)
    engagement = load_yaml(EXAMPLES / "engagement.yaml")
    toolkit = load_yaml(EXAMPLES / "toolkit.yaml")

    assert record.get("run_owner") == engagement["run_owner"]                         # 03 section 5.1, E-RUN
    assert (record.get("engagement_id"), record.get("data_class")) == (engagement["engagement_id"], engagement["data_class"])
    assert record.get("engagement_ref") == content_hash(engagement)
    assert record.get("key_registry_ref") == content_hash(load_yaml(EXAMPLES / "key-registry.yaml"))
    assert record.get("owasp_llm_version") == (engagement.get("owasp_llm_version") or toolkit["owasp_llm_default"])
    assert record.get("rule_version")
    assert (record.get("run_kind"), record.get("trigger"), record.get("pr_origin"), record.get("repo_commit")) == (
        "initial", "manual", None, COMMIT)
    refs = record.get("config_refs") or {}
    for key in ("models", "agents", "tools", "calibration"):                          # run_init must have made these
        assert refs[key]["sha256"] == content_hash(load_yaml(ROOT / refs[key]["path"])), key


@pytest.mark.parametrize("node", ["run_init", "G0a_engagement_check"])
def test_a_run_stopped_after_a_node_has_a_run_record_and_its_progress_in_the_checkpoint(tmp_path, node):
    start(tmp_path, stop_after_node=node)
    record = the_record_is_a_run_record(tmp_path)
    assert (record["status"], record["current_node"]) == ("RUNNING", node)
    state = default_sqlite_checkpointer(tmp_path).get_latest(RUN).state
    assert state["completed_nodes"][-1] == node
    assert state["repo_path"] == str(tmp_path)


def test_a_gate_an_abort_and_a_resume_each_leave_a_run_record(tmp_path):
    waiting = start(tmp_path, plan="black_box")
    assert waiting.status == "WAITING_GATE"
    assert the_record_is_a_run_record(tmp_path)["status"] == "WAITING_GATE"
    assert default_sqlite_checkpointer(tmp_path).get_latest(RUN).state["pending_interrupt"] is not None

    aborted = abort(tmp_path)
    assert (aborted.ok, aborted.status) == (True, "ABORTED")
    record = the_record_is_a_run_record(tmp_path)
    assert (record["status"], record["status_reason"]) == ("ABORTED", "operator stop")

    other = tmp_path / "resumed"
    other.mkdir()
    start(other, **LANE_A, stop_after_node="run_init")
    resumed = resume(other)
    assert (resumed.ok, resumed.status) == (True, "COMPLETED")
    assert the_record_is_a_run_record(other)["status"] == "COMPLETED"


def test_resume_and_abort_start_from_the_checkpoint_not_from_run_json(tmp_path):
    """run.json no longer holds what the run has done, so nothing written into it can move the run: a record that
    says COMPLETED does not end a run whose last checkpoint is at its first node."""
    start(tmp_path, **LANE_A, stop_after_node="run_init")
    path = tmp_path / "runs" / RUN / "run.json"
    path.write_text(json.dumps({**record_of(tmp_path), "status": "COMPLETED", "current_node": "m1_finish"}), encoding="utf-8")

    assert get_run_status(state_dir=tmp_path, run_id=RUN).status == "RUNNING"
    finished: list[str] = []
    resumed = resume(tmp_path, on_m1_finish=lambda state: finished.append(state.run_id))
    assert (resumed.ok, resumed.status, finished) == (True, "COMPLETED", [RUN])
    the_record_is_a_run_record(tmp_path)


def test_a_verified_gate_record_is_in_the_record_as_a_gate_ref(tmp_path):
    """The G0a the run verifies (gates.writer, #258: the G0a a resume named, `--gate-record-id`, is gone) is in the
    record as a reference to its stored GateRecord, the run waiting at G1."""
    assert start(tmp_path, plan="black_box").status == "WAITING_GATE"
    record = the_record_is_a_run_record(tmp_path)
    assert [(ref.get("gate"), ref.get("gate_record_id"), ref.get("outcome")) for ref in record["gate_records"]] == [
        ("G0a", f"GR-G0a-{RUN}-1", "VERIFIED")]
    assert record["gate_records"][0].get("subject_hash") == record["engagement_ref"]
    stored = json.loads((tmp_path / "runs" / RUN / "gates" / f"GR-G0a-{RUN}-1.json").read_text(encoding="utf-8"))
    assert (stored["gate"], stored["outcome"]) == ("G0a", "VERIFIED")


def test_the_run_end_anchor_is_in_the_record(tmp_path):
    countersigner = LocalCountersigner(tmp_path / "z3-anchors.json", crypto.load_private_pem(Z3_KEY))
    assert start(tmp_path, **LANE_A, countersigner=countersigner).status == "COMPLETED"
    record = the_record_is_a_run_record(tmp_path)

    lines = (tmp_path / "runs" / RUN / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    anchors = [json.loads(line) for line in lines if json.loads(line)["event_type"] == "audit_anchor"]
    # run_created and G0a's gate decision are anchored too (#258, second part), the run_end anchor last
    assert [anchor["payload"].get("reason") for anchor in anchors] == ["run_created", "gate_decision", "run_end"]
    assert [entry.get("seq") for entry in record["audit_anchors"]] == [anchor["seq"] for anchor in anchors]
    assert record["audit_anchors"] == open_run_ledger(tmp_path, RUN).audit_anchor_entries()


def test_without_a_countersigner_there_is_no_record(tmp_path):
    """#258: a run without the countersigner had a record with no anchor, which the validator refuses (E-AUDIT-TAIL);
    such a run is not started."""
    assert (start(tmp_path, countersigner=None).exit_code, (tmp_path / "runs" / RUN).exists()) == (3, False)


# ================================================================ lane_a
def test_a_lane_a_run_has_its_pr_origin_and_no_invariants(tmp_path):
    result = start(tmp_path, run_kind="lane_a", trigger="pull_request", pr_origin="fork", signer_id=None,
                   signer_key_path=None)
    assert (result.ok, result.status) == (True, "COMPLETED")
    record = record_of(tmp_path)
    try:
        validate_record("run", record)
    except RecordInvalid as exc:
        pytest.fail(f"run.json is not a run record: {exc}")
    assert (record.get("run_kind"), record.get("trigger"), record.get("pr_origin")) == ("lane_a", "pull_request", "fork")
    assert (record.get("config_refs", {}).get("invariants") or {}).get("state") == "not_applicable"   # E-RUN-LANE-A
    assert record.get("initiators") == []                                             # no human started it
    assert record.get("run_owner") == load_yaml(EXAMPLES / "engagement.yaml")["run_owner"]


@pytest.mark.parametrize("more", [
    {"run_kind": "lane_a", "trigger": "pull_request", "signer_id": None, "signer_key_path": None},   # no pr_origin
    {"run_kind": "initial", "pr_origin": "same_repo"},                                                # not a lane_a run
])
def test_a_pr_origin_goes_with_lane_a_and_only_with_it(tmp_path, more):
    result = start(tmp_path, **more)
    assert (result.ok, result.exit_code) == (False, 3)
    assert not (tmp_path / "runs").exists()


def test_run_init_makes_the_same_record_as_before_for_the_other_run_kinds():
    record = init_run(ROOT, run_id=RUN, repo_commit=COMMIT, trigger="manual", plan="white_box")
    assert (record["run_kind"], record["pr_origin"], record["status"], record["initiators"]) == (
        "initial", None, "RUNNING", [])
    assert record["config_refs"]["invariants"] == {"state": "pending", "expected_node": "G1"}
    with pytest.raises(ValueError):
        init_run(ROOT, run_id=RUN, repo_commit=COMMIT, trigger="pull_request", plan="white_box", run_kind="lane_a")
    with pytest.raises(ValueError):
        init_run(ROOT, run_id=RUN, repo_commit=COMMIT, trigger="manual", plan="white_box", pr_origin="fork")


# ================================================================ the configuration directory
def test_a_file_outside_the_configuration_directory_is_refused(tmp_path):
    """What G0a verifies has to be what the record pins by hash: a copy of the engagement somewhere else is not it."""
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    for name in ("engagement.yaml", "toolkit.yaml", "key-registry.yaml"):
        (elsewhere / name).write_bytes((EXAMPLES / name).read_bytes())
    for key, name in (("engagement_path", "engagement.yaml"), ("toolkit_path", "toolkit.yaml"),
                      ("key_registry_path", "key-registry.yaml")):
        state_dir = tmp_path / key
        result = start(state_dir, **{key: elsewhere / name})
        assert (result.ok, result.exit_code) == (False, 3), key
        assert not (state_dir / "runs").exists()


def test_another_configuration_directory_is_the_one_the_record_pins(tmp_path):
    root = tmp_path / "project"
    (root / "config").mkdir(parents=True)
    for source in EXAMPLES.glob("*.yaml"):
        (root / "config" / source.name).write_bytes(source.read_bytes())
    state_dir = tmp_path / "state"
    result = start(state_dir, **LANE_A, root=root, config_dir="config", **config_files(root / "config"))
    assert (result.ok, result.status) == (True, "COMPLETED")
    record = record_of(state_dir)
    assert {record["config_refs"][key]["path"] for key in ("models", "agents", "tools", "calibration")} == {
        "config/models.yaml", "config/agents.yaml", "config/tools.yaml", "config/calibration.yaml"}
    # and the example directory's files are then not this run's
    refused = start(tmp_path / "state2", **LANE_A, root=root, config_dir="config")
    assert (refused.ok, refused.exit_code) == (False, 3)


# ================================================================ the runtime half of a checkpoint
def clear_store(state_dir: Path) -> Any:
    return default_sqlite_checkpointer(state_dir, encrypted=False)


def rewrite_last_payload(state_dir: Path, change: Any) -> None:
    with sqlite3.connect(state_dir / "checkpoints.sqlite") as connection:
        seq, blob = connection.execute("SELECT seq, payload_blob FROM checkpoints ORDER BY seq DESC LIMIT 1").fetchone()
        payload = change(json.loads(bytes(blob).decode("utf-8")))
        connection.execute("UPDATE checkpoints SET payload_blob = ? WHERE seq = ?",
                           (json.dumps(payload, sort_keys=True).encode("utf-8"), seq))


def test_a_checkpoint_holds_the_record_and_the_runtime_state_apart(tmp_path):
    start(tmp_path, checkpointer=clear_store(tmp_path), stop_after_node="G0a_engagement_check")
    with sqlite3.connect(tmp_path / "checkpoints.sqlite") as connection:
        blob = connection.execute("SELECT payload_blob FROM checkpoints ORDER BY seq DESC LIMIT 1").fetchone()[0]
    payload = json.loads(bytes(blob).decode("utf-8"))
    assert set(payload) == {"record", "runtime", "runtime_sha256"}
    assert payload["record"] == record_of(tmp_path)
    assert set(payload["runtime"]) == set(RUNTIME_FIELDS)
    assert payload["runtime_sha256"] == content_hash(payload["runtime"])
    assert payload["runtime"]["completed_nodes"] == ["run_init", "G0a_engagement_check"]


def test_a_changed_runtime_state_is_refused_though_state_sha256_still_matches(tmp_path):
    """state_sha256 covers the record only (08 7.1), so the runtime half has a hash of its own: without it, someone who
    can write the table could mark the gate node as done and the row would load."""
    start(tmp_path, checkpointer=clear_store(tmp_path), plan="black_box")

    def skip_the_gate(payload: dict[str, Any]) -> dict[str, Any]:
        runtime = {**payload["runtime"], "completed_nodes": ["run_init", "G0a_engagement_check"], "pending_interrupt": None}
        return {**payload, "runtime": runtime}

    rewrite_last_payload(tmp_path, skip_the_gate)
    with pytest.raises(IntegrityError, match="runtime_sha256"):
        clear_store(tmp_path).get_latest(RUN)
    finished: list[str] = []
    resumed = resume(tmp_path, checkpointer=clear_store(tmp_path), on_m1_finish=lambda state: finished.append(state.run_id))
    assert (resumed.ok, resumed.exit_code, finished) == (False, 8, [])


def test_a_changed_record_is_refused_by_state_sha256(tmp_path):
    start(tmp_path, checkpointer=clear_store(tmp_path), plan="black_box")
    rewrite_last_payload(tmp_path, lambda payload: {**payload, "record": {**payload["record"], "status": "RUNNING"}})
    with pytest.raises(IntegrityError, match="state_sha256"):
        clear_store(tmp_path).get_latest(RUN)


def test_a_payload_is_one_run(tmp_path):
    state = new_run_state(init_run(ROOT, run_id=RUN, repo_commit=COMMIT, trigger="manual", plan="white_box"),
                          repo_path="/repo", at=AT)
    payload = checkpoint_payload(state)
    assert state_of_checkpoint_payload(payload) == state
    assert payload["record"] == run_state_to_run_record(state)
    assert state_content_hash(state) == content_hash(payload["record"])

    runtime = {**payload["runtime"], "thread_id": "run-somebody-else"}
    with pytest.raises(IntegrityError, match="another run"):
        state_of_checkpoint_payload({**payload, "runtime": runtime, "runtime_sha256": content_hash(runtime)})
    runtime = {**payload["runtime"], "schema_version": "1"}
    with pytest.raises(IntegrityError, match="schema_version"):
        state_of_checkpoint_payload({**payload, "runtime": runtime, "runtime_sha256": content_hash(runtime)})


def test_a_record_the_schema_refuses_is_not_checkpointed_or_written(tmp_path):
    state = new_run_state(init_run(ROOT, run_id=RUN, repo_commit=COMMIT, trigger="manual", plan="white_box"),
                          repo_path="/repo", at=AT).model_copy(update={"status": "NOT_A_STATUS"})
    store = clear_store(tmp_path)
    with pytest.raises(IntegrityError):
        store.put(thread_id=RUN, node="run_init", next_node=None, state=state)
    assert store.get_latest(RUN) is None
    ledger = RunLedger(tmp_path, RUN, engagement_id=state.engagement_id)
    with pytest.raises(RecordInvalid):
        ledger.write_snapshot(state)
    assert not ledger.snapshot_path.exists()


def test_a_checkpoint_of_the_older_state_cannot_be_resumed(tmp_path):
    """08 section 11.21, the fallback for LG-14: no resume across versions. The old payload was the flat state, with
    no run record in it; it is refused with exit 8 and the run does not move."""
    start(tmp_path, checkpointer=clear_store(tmp_path), stop_after_node="run_init")

    def as_version_1(payload: dict[str, Any]) -> dict[str, Any]:
        return {"schema_version": "1", "run_id": RUN, "thread_id": RUN, "engagement_id": "eng-acme-invoices-2026q4",
                "repo_path": "/repo", "repo_commit": COMMIT, "status": "RUNNING", "current_node": "run_init",
                "completed_nodes": ["run_init"], "created_at": AT, "updated_at": AT}

    rewrite_last_payload(tmp_path, as_version_1)
    finished: list[str] = []
    resumed = resume(tmp_path, checkpointer=clear_store(tmp_path), on_m1_finish=lambda state: finished.append(state.run_id))
    assert (resumed.ok, resumed.exit_code, finished) == (False, 8, [])
    assert "cannot be resumed" in resumed.message
    assert abort(tmp_path, checkpointer=clear_store(tmp_path)).exit_code == 8


# ================================================================ the command
def test_the_command_takes_the_configuration_directory_and_writes_a_run_record(tmp_path, capsys):
    arguments = ["run", "start", "--state-dir", str(tmp_path), "--run-id", RUN, "--root", str(ROOT),
                 "--engagement", str(EXAMPLES / "engagement.yaml"), "--key-registry", str(EXAMPLES / "key-registry.yaml"),
                 "--toolkit", str(EXAMPLES / "toolkit.yaml"), "--repo", str(tmp_path), "--commit", COMMIT,
                 "--sign", "--signer", "alice", "--key", str(ALICE_KEY), "--at", AT, "--allow-test-keys", "--json",
                 "--z3-key", str(Z3_KEY), "--anchor-state", str(tmp_path / "z3-anchors.json")]
    assert cli.main(arguments) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "WAITING_GATE"     # a white_box run waits at G1 (#258)
    record = the_record_is_a_run_record(tmp_path)
    assert record["config_refs"]["models"]["path"] == "docs/examples/models.yaml"

    lane_a = ["run", "start", "--state-dir", str(tmp_path / "lane-a"), "--run-id", RUN, "--root", str(ROOT),
              "--config-dir", "docs/examples", "--engagement", str(EXAMPLES / "engagement.yaml"),
              "--key-registry", str(EXAMPLES / "key-registry.yaml"), "--toolkit", str(EXAMPLES / "toolkit.yaml"),
              "--repo", str(tmp_path), "--commit", COMMIT, "--kind", "lane_a", "--trigger", "pull_request",
              "--pr-origin", "same_repo", "--at", AT, "--allow-test-keys", "--json",
              "--z3-key", str(Z3_KEY), "--anchor-state", str(tmp_path / "lane-a-anchors.json")]
    assert cli.main(lane_a) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "COMPLETED"
    assert record_of(tmp_path / "lane-a")["pr_origin"] == "same_repo"

    elsewhere = tmp_path / "engagement.yaml"
    elsewhere.write_bytes((EXAMPLES / "engagement.yaml").read_bytes())
    assert cli.main([*arguments[:9], str(elsewhere), *arguments[10:]]) == 3
