# SPDX-License-Identifier: Apache-2.0
"""A run whose log a key revoked as compromised signed in is ended ABORTED (#278; 06 section 1.9, item 1).

Before: a key revoked as compromised makes every signature it gave invalid (03 section 6.1, step 5), so the log of a
run it signed in did not verify again: every `run resume` was exit 8, and `run abort` with the countersigner wrote
its kill switch but did not send its run_end either (#277: exit 8). The run waited for an end nothing could write.

Now a run whose run_end gives it ABORTED is ended when every line its log fails on was signed by a key revoked as
compromised before that key's `revoked_at`: Z3 countersigns the ABORTED end. Anything else in the log that does not
verify (a countersignature Z3 did not give, a line the key signed after it was revoked), and every other end of a run,
is exit 8 as before, and nothing is sent. The exit 8 of such a log says how the run is ended.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from test_atomic_anchor import a_frozen_clock
from test_audit_log import z3
from test_g0b_gate_writer import EVENING, KEYS
from test_gate_writer import key
from test_issue_214_run_end_order import AtRunEnd, DiesBeforeAsking, Killed
from test_graph_g1_g0b import Graph, outcome, suspended

from vibecheck.graph.runner import abort_run
from vibecheck.keys import crypto, yamlstrict

CLAIMED_THEN_REVOKED = "2026-10-12T10:00:00+08:00"    # after alice's initiator_claim (09:50), before the abort
REVOKED_BEFORE_THE_CLAIM = "2026-10-12T09:00:00+08:00"
REVOKED_AFTER_THE_RESUME = "2026-10-12T22:00:00+08:00"
IN_THE_ENGAGEMENT = "2026-10-12T21:30:00+08:00"       # the graph's clock: run_resume and run_end in the engagement


class Asked:
    """Z3, counting the requests it is sent, and those for a run_end."""

    def __init__(self, real: Any) -> None:
        self._real, self.requests, self.run_ends = real, 0, 0

    def countersign(self, request: Any, timeout_s: float = 10.0) -> Any:
        self.requests += 1
        self.run_ends += (request.draft_anchor_event.get("payload") or {}).get("reason") == "run_end"
        return self._real.countersign(request, timeout_s)


def compromised(graph: Graph, revoked_at: str = CLAIMED_THEN_REVOKED) -> Path:
    """alice's key revoked as compromised in the run's key registry, which org_root signs again, and a new key of
    hers registered with it (she is the run's owner: ending a SUSPENDED run takes her signed run_resume). Returns the
    new key's path."""
    path = graph.common["key_registry_path"]
    registry = yamlstrict.load(path.read_text(encoding="utf-8"))
    old = next(entry for entry in registry["entries"] if entry["person_id"] == "alice")
    old.update(revoked_at=revoked_at, revocation_reason="compromised")
    pem = crypto.new_private_pem()
    new_key = graph.root / "alice.new.pem"
    new_key.write_bytes(pem)
    raw = crypto.raw_public(crypto.load_private_pem(new_key))
    registry["issued_at"] = revoked_at                 # a registry revokes no key after it was issued
    registry["entries"].append({**old, "public_key": crypto.b64(raw), "fingerprint": crypto.fingerprint(raw),
                                "revoked_at": None, "revocation_reason": None})
    registry["signatures"] = [crypto.sign_document(registry, "org_root", key("org_root"))]
    path.write_text(json.dumps(registry, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")   # JSON is YAML
    return new_key


def countersignature_forged(graph: Graph) -> None:
    """The last anchor of the log with a countersignature Z3 did not give; the hash chain is kept whole."""
    log = graph.state_dir / "runs" / graph.common["run_id"] / "audit.jsonl"
    lines = log.read_text(encoding="utf-8").splitlines()
    anchor = json.loads(lines[-1])
    assert anchor["event_type"] == "audit_anchor"
    signature = anchor["payload"]["z3_countersignature"]
    signature["value"] = ("A" if signature["value"][0] != "A" else "B") + signature["value"][1:]
    lines[-1] = json.dumps(anchor, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    log.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))      # LF on every platform: no CR in the log


def aborted(graph: Graph, signer_key: Path, countersigner: Any) -> Any:
    try:
        return abort_run(state_dir=graph.state_dir, run_id=graph.common["run_id"], reason="alice's key is compromised",
                         signer_id="alice", signer_key_path=signer_key, key_registry_path=graph.common["key_registry_path"],
                         allow_test_keys=True, countersigner=countersigner, toolkit_path=graph.common["toolkit_path"],
                         at=EVENING)
    except Exception as error:  # noqa: BLE001 - a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"abort_run raised {error!r}")


def run_ends(graph: Graph) -> list[dict[str, Any]]:
    return [e for e in graph.events() if e["event_type"] == "audit_anchor" and e["payload"].get("reason") == "run_end"]


def test_an_approved_run_a_compromised_key_signed_in_is_not_resumed_and_says_how_it_ends(tmp_path, monkeypatch):
    """G1 approved, then SUSPENDED; alice's key is revoked as compromised. Resumed (with her new key), the run does not
    end COMPLETED over a log that does not verify: exit 8, no run_end sent or written, and the message names `run
    abort`. (G0a and G0b, verified again, anchor their own lines first, as they do for any resume.)"""
    graph = suspended(tmp_path)
    a_frozen_clock(monkeypatch, IN_THE_ENGAGEMENT)
    new_key = compromised(graph)
    asked = Asked(z3(graph.root))
    result = graph.resume(EVENING, signer_id="alice", signer_key_path=new_key, countersigner=asked)
    assert outcome(result)[2] == 8, result.message
    assert "revoked as compromised" in result.message and "run abort" in result.message
    assert run_ends(graph) == [] and asked.run_ends == 0


def test_run_abort_ends_an_approved_run_a_compromised_key_signed_in(tmp_path, monkeypatch):
    """The same run, aborted with the countersigner: ABORTED, its log ending with its run_end, which Z3 was asked for
    once. A resume after it finds the run ended (exit 7)."""
    graph = suspended(tmp_path)
    a_frozen_clock(monkeypatch, IN_THE_ENGAGEMENT)
    new_key = compromised(graph)
    asked = Asked(z3(graph.root))
    result = aborted(graph, new_key, asked)
    assert outcome(result) == (True, "ABORTED", 0), result.message
    assert asked.requests == asked.run_ends == 1
    last = graph.events()[-1]
    assert last["event_type"] == "audit_anchor" and last["payload"]["reason"] == "run_end"
    assert graph.count("run_status_changed", to="ABORTED") == 1
    again = graph.resume(EVENING, signer_id="alice", signer_key_path=new_key)
    assert outcome(again)[2] == 7, again.message


def test_a_run_that_ends_completed_over_a_compromised_key_is_not_ended(tmp_path, monkeypatch):
    """Only an ABORTED end is taken over such a log: a run whose COMPLETED end waits for its run_end (the process died
    before Z3 was asked), resumed after alice's key was revoked as compromised, is exit 8 and no run_end is sent."""
    graph = suspended(tmp_path)
    a_frozen_clock(monkeypatch, IN_THE_ENGAGEMENT)
    with pytest.raises(Killed):
        graph.signed(EVENING, countersigner=AtRunEnd(DiesBeforeAsking(), z3(graph.root)))
    assert run_ends(graph) == []
    new_key = compromised(graph, revoked_at=REVOKED_AFTER_THE_RESUME)      # after alice signed the resume too
    asked = Asked(z3(graph.root))
    result = graph.resume(EVENING, signer_id="alice", signer_key_path=new_key, countersigner=asked)
    assert outcome(result)[2] == 8 and "run abort" in result.message, result.message
    assert asked.run_ends == 0 and run_ends(graph) == []


def test_a_log_that_fails_on_more_than_a_compromised_key_is_not_ended(tmp_path, monkeypatch):
    """A countersignature Z3 did not give, besides the compromised key: exit 8 as before (#277), Z3 not asked."""
    graph = suspended(tmp_path)
    a_frozen_clock(monkeypatch, IN_THE_ENGAGEMENT)
    new_key = compromised(graph)
    countersignature_forged(graph)
    asked = Asked(z3(graph.root))
    result = aborted(graph, new_key, asked)
    assert outcome(result)[2] == 8 and "z3_countersignature" in result.message, result.message
    assert "revoked as compromised" not in result.message
    assert asked.requests == 0 and run_ends(graph) == []


def test_a_line_signed_after_the_key_was_revoked_is_not_ended(tmp_path, monkeypatch):
    """The compromised key is taken as revoked at its revoked_at, not as never revoked: a line it signed after that
    (here alice's claim, with the key revoked before it) does not verify either way, and the run is not ended."""
    graph = suspended(tmp_path)
    a_frozen_clock(monkeypatch, IN_THE_ENGAGEMENT)
    new_key = compromised(graph, revoked_at=REVOKED_BEFORE_THE_CLAIM)
    asked = Asked(z3(graph.root))
    result = aborted(graph, new_key, asked)
    assert outcome(result)[2] == 8, result.message
    assert asked.requests == 0 and run_ends(graph) == []


def test_a_run_no_compromised_key_signed_in_is_aborted_as_before(tmp_path, monkeypatch):
    """The control: the same run, its registry untouched, aborted by alice's key: ABORTED, and the log verifies."""
    graph = suspended(tmp_path)
    a_frozen_clock(monkeypatch, IN_THE_ENGAGEMENT)
    asked = Asked(z3(graph.root))
    result = aborted(graph, KEYS / "alice.TEST_ONLY.pem", asked)
    assert outcome(result) == (True, "ABORTED", 0), result.message
    assert asked.requests == 1 and len(run_ends(graph)) == 1
    assert graph.errors() == []


Z3_REVOKED_AFTER_THE_LAST_ANCHOR = "2026-10-12T11:00:00+08:00"    # the run was SUSPENDED (anchored) at 09:55:01


def z3_compromised(graph: Graph, revoked_at: str = Z3_REVOKED_AFTER_THE_LAST_ANCHOR) -> None:
    """The Z3 executor's key revoked as compromised in the run's key registry, which org_root signs again, and a new Z3
    key registered with it. Z3 itself still signs with the old key: no other key can go on with its state."""
    path = graph.common["key_registry_path"]
    registry = yamlstrict.load(path.read_text(encoding="utf-8"))
    old = next(entry for entry in registry["entries"] if entry["person_id"] == "z3-executor")
    old.update(revoked_at=revoked_at, revocation_reason="compromised")
    new_key = graph.root / "z3.new.pem"
    new_key.write_bytes(crypto.new_private_pem())
    raw = crypto.raw_public(crypto.load_private_pem(new_key))
    registry["issued_at"] = revoked_at
    registry["entries"].append({**old, "public_key": crypto.b64(raw), "fingerprint": crypto.fingerprint(raw),
                                "revoked_at": None, "revocation_reason": None})
    registry["signatures"] = [crypto.sign_document(registry, "org_root", key("org_root"))]
    path.write_text(json.dumps(registry, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def test_a_run_whose_z3_key_is_compromised_is_not_ended_with_that_key(tmp_path, monkeypatch):
    """Z3's own key revoked as compromised after the run's last anchor: every anchor of the log was countersigned
    before it was revoked, but the run_end would be countersigned with it after. `run abort` (alice's key is good) is
    exit 8, says why, and nothing is sent to Z3 or written as the end."""
    graph = suspended(tmp_path)
    a_frozen_clock(monkeypatch, IN_THE_ENGAGEMENT)
    z3_compromised(graph)
    asked = Asked(z3(graph.root))
    result = aborted(graph, KEYS / "alice.TEST_ONLY.pem", asked)
    assert outcome(result)[2] == 8, result.message
    assert "Z3 executor's key" in result.message and "revoked as compromised" in result.message
    assert "run abort` with the countersigner" not in result.message
    assert asked.requests == 0 and run_ends(graph) == []
    assert graph.count("run_status_changed", to="ABORTED") == 0


def test_a_run_whose_z3_key_and_owner_key_are_compromised_is_not_ended(tmp_path, monkeypatch):
    """Both alice's key and Z3's revoked as compromised: alice's relaxation does not cover Z3's key, exit 8 as well."""
    graph = suspended(tmp_path)
    a_frozen_clock(monkeypatch, IN_THE_ENGAGEMENT)
    new_key = compromised(graph)
    z3_compromised(graph, revoked_at=CLAIMED_THEN_REVOKED)
    asked = Asked(z3(graph.root))
    result = aborted(graph, new_key, asked)
    assert outcome(result)[2] == 8, result.message
    assert asked.requests == 0 and run_ends(graph) == []
