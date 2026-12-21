# SPDX-License-Identifier: Apache-2.0
"""#285: the runs a compromised key leaves unended say how they are ended (06 section 1.9, items 1 and 3).

- The owner's only key revoked as compromised, no new key: anyone else's `run abort` writes the kill switch and leaves
  the ABORTED end pending (exit 5), as ending a SUSPENDED run takes a run_resume signed by its run_owner or an
  initiator (03 section 5.6). The exit 5 names them and says the key is reissued first; once org_root has reissued it,
  the owner's `run resume` with the new key ends the run ABORTED.
- The Z3 executor's key revoked as compromised: no end is countersigned (exit 8, PR #286); the message says the run is
  run again as a new run.
"""

from __future__ import annotations

import json
from pathlib import Path

from test_atomic_anchor import a_frozen_clock
from test_audit_log import z3
from test_g0b_gate_writer import EVENING, KEYS
from test_gate_writer import key
from test_graph_g1_g0b import Graph, outcome, suspended
from test_issue_278_compromised_abort import (CLAIMED_THEN_REVOKED, IN_THE_ENGAGEMENT, Asked, run_ends,
                                              z3_compromised)

from vibecheck.graph.runner import abort_run
from vibecheck.keys import crypto, yamlstrict


def _registry(graph: Graph) -> tuple[Path, dict]:
    path = graph.common["key_registry_path"]
    return path, yamlstrict.load(path.read_text(encoding="utf-8"))


def _signed(graph: Graph, path: Path, registry: dict) -> None:
    registry["signatures"] = [crypto.sign_document(registry, "org_root", key("org_root"))]
    path.write_text(json.dumps(registry, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")   # JSON is YAML


def owner_key_compromised(graph: Graph) -> None:
    """alice's key (the run's owner and only initiator) revoked as compromised; no new key of hers yet."""
    path, registry = _registry(graph)
    old = next(entry for entry in registry["entries"] if entry["person_id"] == "alice")
    old.update(revoked_at=CLAIMED_THEN_REVOKED, revocation_reason="compromised")
    registry["issued_at"] = CLAIMED_THEN_REVOKED          # a registry revokes no key after it was issued
    _signed(graph, path, registry)


def reissued(graph: Graph) -> Path:
    """org_root registers a new key of alice's; returns its path."""
    path, registry = _registry(graph)
    old = next(entry for entry in registry["entries"] if entry["person_id"] == "alice")
    new_key = graph.root / "alice.reissued.pem"
    new_key.write_bytes(crypto.new_private_pem())
    raw = crypto.raw_public(crypto.load_private_pem(new_key))
    registry["entries"].append({**old, "public_key": crypto.b64(raw), "fingerprint": crypto.fingerprint(raw),
                                "revoked_at": None, "revocation_reason": None})
    _signed(graph, path, registry)
    return new_key


def aborted_by(graph: Graph, signer: str, countersigner: Asked):
    return abort_run(state_dir=graph.state_dir, run_id=graph.common["run_id"], reason="alice's key is compromised",
                     signer_id=signer, signer_key_path=KEYS / f"{signer}.TEST_ONLY.pem",
                     key_registry_path=graph.common["key_registry_path"], allow_test_keys=True,
                     countersigner=countersigner, toolkit_path=graph.common["toolkit_path"], at=EVENING)


def test_an_abort_by_another_signer_says_who_ends_the_run_and_that_a_compromised_key_is_reissued_first(
        tmp_path, monkeypatch):
    graph = suspended(tmp_path)
    a_frozen_clock(monkeypatch, IN_THE_ENGAGEMENT)
    owner_key_compromised(graph)
    asked = Asked(z3(graph.root))

    result = aborted_by(graph, "carol", asked)

    assert outcome(result)[2] == 5, result.message
    assert "alice" in result.message and "run resume" in result.message, result.message
    assert "compromised" in result.message and "reissue" in result.message, result.message
    assert asked.run_ends == 0 and run_ends(graph) == []


def test_once_the_owner_key_is_reissued_the_owner_ends_the_run_aborted(tmp_path, monkeypatch):
    graph = suspended(tmp_path)
    a_frozen_clock(monkeypatch, IN_THE_ENGAGEMENT)
    owner_key_compromised(graph)
    assert outcome(aborted_by(graph, "carol", Asked(z3(graph.root))))[2] == 5
    new_key = reissued(graph)
    asked = Asked(z3(graph.root))

    result = graph.resume(EVENING, signer_id="alice", signer_key_path=new_key, countersigner=asked)

    assert outcome(result)[1] == "ABORTED", result.message
    assert asked.run_ends == 1 and len(run_ends(graph)) == 1
    last = graph.events()[-1]
    assert last["event_type"] == "audit_anchor" and last["payload"]["reason"] == "run_end"
    assert graph.count("run_status_changed", to="ABORTED") == 1


def test_a_run_whose_z3_key_is_compromised_is_run_again_as_a_new_run(tmp_path, monkeypatch):
    graph = suspended(tmp_path)
    a_frozen_clock(monkeypatch, IN_THE_ENGAGEMENT)
    z3_compromised(graph)
    asked = Asked(z3(graph.root))

    result = aborted_by(graph, "alice", asked)

    assert outcome(result)[2] == 8, result.message
    assert "new run" in result.message, result.message
    assert asked.requests == 0 and run_ends(graph) == []
