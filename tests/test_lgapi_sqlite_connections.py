# SPDX-License-Identifier: Apache-2.0
"""SqliteCheckpointer closes every connection it opens.

Before: each operation was `with self._connect() as conn:`. A sqlite3 connection used as a context manager commits or
rolls back, and stays open; the connection was closed when the garbage collector got to it. A process that runs many
runs (the test suite under coverage, PR #225) ran out of file descriptors below 1024, and select() in the tests of the
MVP-0a web server failed with `filedescriptor out of range`."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

import pytest

from vibecheck.audit import LocalCountersigner
from vibecheck.errors import IntegrityError
from vibecheck.graph import SqliteCheckpointer, generate_checkpoint_key, lgapi, new_run_state, start_run
from vibecheck.keys import crypto
from vibecheck.runs.manifest import init_run

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "docs" / "examples"
ALICE_KEY = ROOT / "tests" / "fixtures" / "TEST_ONLY_private_keys" / "alice.TEST_ONLY.pem"
Z3_KEY = ROOT / "tests" / "fixtures" / "TEST_ONLY_private_keys" / "z3_executor.TEST_ONLY.pem"
RUN = "run-sqlite-connections"


@pytest.fixture
def opened(monkeypatch) -> list[sqlite3.Connection]:
    """Every connection the checkpointer module opens during the test."""
    connections: list[sqlite3.Connection] = []
    connect = sqlite3.connect

    def recording(*arguments: Any, **options: Any) -> sqlite3.Connection:
        connection = connect(*arguments, **options)
        connections.append(connection)
        return connection

    monkeypatch.setattr(lgapi.sqlite3, "connect", recording)
    return connections


def still_open(connections: list[sqlite3.Connection]) -> int:
    count = 0
    for connection in connections:
        try:
            connection.execute("SELECT 1")
        except sqlite3.ProgrammingError:      # "Cannot operate on a closed database."
            continue
        count += 1
    return count


def state() -> Any:
    record = init_run(ROOT, run_id=RUN, repo_commit="a" * 40, trigger="manual", plan="white_box")
    return new_run_state(record, repo_path="/repo", at="2026-12-15T00:00:00Z")


def test_every_operation_of_the_store_closes_its_connection(tmp_path, opened):
    store = SqliteCheckpointer(tmp_path / "checkpoints.sqlite", encryption_key=generate_checkpoint_key())
    saved = store.put(thread_id=RUN, node="run_init", next_node=None, state=state())
    assert store.get_latest(RUN) is not None
    assert len(store.list_checkpoints(RUN)) == 1
    assert store.get_metadata(saved.checkpoint_id) is not None
    store.delete_thread(RUN)
    assert store.get_latest(RUN) is None
    assert len(opened) >= 6          # the control: the operations did open connections, and the fixture saw them
    assert still_open(opened) == 0


def test_an_operation_that_fails_closes_its_connection_too(tmp_path, opened):
    store = SqliteCheckpointer(tmp_path / "checkpoints.sqlite")
    saved = store.put(thread_id=RUN, node="run_init", next_node=None, state=state())
    with sqlite3.connect(tmp_path / "checkpoints.sqlite") as other:
        other.execute("UPDATE checkpoints SET state_sha256 = ? WHERE checkpoint_id = ?", ("sha256:" + "0" * 64, saved.checkpoint_id))
    other.close()
    with pytest.raises(IntegrityError):
        store.get_latest(RUN)
    assert still_open(opened) == 0


def test_what_an_operation_wrote_is_committed_before_its_connection_closes(tmp_path):
    store = SqliteCheckpointer(tmp_path / "checkpoints.sqlite")
    store.put(thread_id=RUN, node="run_init", next_node="G0a_engagement_check", state=state())
    again = SqliteCheckpointer(tmp_path / "checkpoints.sqlite")
    assert [checkpoint.node for checkpoint in again.list_checkpoints(RUN)] == ["run_init"]


def test_a_whole_run_leaves_no_connection_open(tmp_path, opened):
    result = start_run(state_dir=tmp_path, run_id=RUN, engagement_path=EXAMPLES / "engagement.yaml",  # Lane A: no G1 (#258)
                       key_registry_path=EXAMPLES / "key-registry.yaml", toolkit_path=EXAMPLES / "toolkit.yaml",
                       root=ROOT, repo_path=tmp_path, repo_commit="a" * 40, run_kind="lane_a", trigger="pull_request", pr_origin="same_repo",
                       allow_test_keys=True, at="2026-10-15T12:00:00Z",
                       countersigner=LocalCountersigner(tmp_path / "z3-anchors.json", crypto.load_private_pem(Z3_KEY)))
    assert result.status == "COMPLETED"
    assert len(opened) > 0
    assert still_open(opened) == 0
