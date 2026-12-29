# SPDX-License-Identifier: Apache-2.0
"""#111: the runtime claims a run and writes its G0a and G1 gates, so the white-box phase may start (docs/02 sections 1.4-1.5).

As in #100/#109 the oracle is the existing validator, on a copy of the example bundle. Every key is injected: the
claimant's and the approvers' TEST ONLY keys, and the Z3 executor key that countersigns the anchors.

G1 is checked on a fresh engagement instead: the validator knows one invariants.yaml per bundle, whose signoff names the
G1 record that approved it, and a run may carry another run's G1 approval only from an ancestor. So the G1 test removes
the example runs' artefacts (the copy then only lacks the schema examples, E-SCHEMA-NO-EXAMPLE) and hands this run's own
invariants to G1.
"""

import json

import pytest
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from test_audit_log import Z3_KEY, bundle_copy, errors_of, z3
from vibecheck.audit import AuditWriter
from vibecheck.gates import Approver, decide_g1, verify_g0a
from vibecheck.runs.claim import claim_run
from vibecheck.runs.manifest import init_run, start_audit_log, write_run

RUN_ID = "run-2026-12-06-gates"
KEYS = Z3_KEY.parent
T0 = "2026-10-20T10:00:00+08:00"   # inside the engagement validity (2026-09-20..2026-10-31)
T1 = "2026-10-20T10:01:00+08:00"
T2 = "2026-10-20T15:00:00+08:00"
T3 = "2026-10-21T11:00:00+08:00"
INVARIANTS = "docs/examples/invariants.yaml"   # the caller provides the invariants; producing them is a later node


def key(name):
    return load_pem_private_key((KEYS / f"{name}.TEST_ONLY.pem").read_bytes(), password=None)


def fresh_engagement(tmp_path):
    """The example engagement before any run: every example run artefact removed, invariants drafted for this run."""
    root = bundle_copy(tmp_path)
    for path in (root / "docs" / "schemas" / "examples").iterdir():
        if path.is_file():
            path.unlink()
    invariants = root / INVARIANTS
    invariants.write_text(invariants.read_text(encoding="utf-8").replace("run_id: run-2026-09-23-001", f"run_id: {RUN_ID}"),
                          encoding="utf-8")
    return root


def semantic_errors(root):
    return [e for e in errors_of(root) if e[0] != "E-SCHEMA-NO-EXAMPLE"]


class Run:
    """A new white-box run on a bundle copy, its audit log open for writing."""

    def __init__(self, root, z3_key=None):
        self.root, self.examples, self._z3_key = root, root / "docs" / "schemas" / "examples", z3_key
        self.record = init_run(root, run_id=RUN_ID, repo_commit="0123456789abcdef0123456789abcdef01234567", trigger="manual",
                               plan="white_box")
        self.log = self.examples / f"audit-event.{RUN_ID}.example.jsonl"
        self.writer = AuditWriter(self.log, run_id=RUN_ID, engagement_id=self.record["engagement_id"],
                                  data_class=self.record["data_class"])
        start_audit_log(self.writer, self.record, at=T0, countersigner=self.z3(), allow_test_keys=True)

    def z3(self, z3_key=None):
        """The engagement's countersigner: its state file sits beside the bundle copy, so a second Run on the same copy
        (a node that runs again) meets the numbers the first one used."""
        return z3(self.root, z3_key if z3_key is not None else self._z3_key)

    def claim(self):
        claim_run(self.writer, self.record, person_id="alice", role="test_lead", key=key("alice"), at=T0,
                  countersigner=self.z3(), allow_test_keys=True)

    def store(self, gate_record):
        path = self.examples / f"gate-record.{gate_record['gate_record_id'].lower()}.example.json"
        path.write_text(json.dumps(gate_record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return gate_record

    def g0a(self):
        return self.store(verify_g0a(self.root, self.writer, self.record, gate_record_id="GR-G0a-gates", opened_at=T0, at=T1,
                              countersigner=self.z3(), allow_test_keys=True))

    def g1(self, signing_key="frank"):
        frank = Approver("frank", "app_owner", key(signing_key))  # engagement.yaml gate_approvers.G1
        return self.store(decide_g1(self.root, self.writer, self.record, invariants=INVARIANTS, approvers=[frank],
                             gate_record_id="GR-G1-gates", opened_at=T2, at=T3, countersigner=self.z3(), allow_test_keys=True))

    def save(self):
        write_run(self.examples / "run.gates.example.json", self.record)
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]


def test_a_person_claims_the_run(tmp_path):
    run = Run(bundle_copy(tmp_path))
    claim_run(run.writer, run.record, person_id="alice", role="test_lead", key=key("alice"), at=T0,
              countersigner=run.z3(), allow_test_keys=True)
    events = run.save()

    claim = next(e for e in events if e["event_type"] == "initiator_claim")
    assert claim["actor"] == {"kind": "human", "id": "alice"} and (claim["signature"] or {}).get("signer") == "alice"
    assert run.record["initiators"] == ["alice"]
    assert errors_of(run.root) == []


def test_each_person_who_claims_the_run_has_their_own_signed_claim_in_the_log(tmp_path):
    """Before #357: the second claim and its anchor had the key of the first anchor, so nothing was written, and the
    run record named an initiator the log knew nothing of (E-RUN-CLAIM)."""
    run = Run(bundle_copy(tmp_path))
    for who, role in (("alice", "test_lead"), ("erin", "security_reviewer"), ("erin", "security_reviewer")):
        claim_run(run.writer, run.record, person_id=who, role=role, key=key(who), at=T0, countersigner=run.z3(),
                  allow_test_keys=True)
    events = run.save()

    claims = [(e["actor"]["id"], (e["signature"] or {}).get("signer"), events[i + 1]["event_type"])
              for i, e in enumerate(events) if e["event_type"] == "initiator_claim"]
    assert claims == [("alice", "alice", "audit_anchor"), ("erin", "erin", "audit_anchor")]
    assert run.record["initiators"] == ["alice", "erin"] and len(events) == 6      # run_created and its anchor, two claims and theirs
    assert errors_of(run.root) == []


def test_g0a_verifies_the_signed_engagement(tmp_path):
    run = Run(bundle_copy(tmp_path))
    run.claim()
    run.store(verify_g0a(run.root, run.writer, run.record, gate_record_id="GR-G0a-gates", opened_at=T0, at=T1,
                         countersigner=run.z3(), allow_test_keys=True))
    events = run.save()

    decision = next(e for e in events if e["event_type"] == "gate_decision")
    assert decision["payload"]["gate"] == "G0a" and decision["payload"]["outcome"] == "VERIFIED"
    assert events[-1]["event_type"] == "audit_anchor"          # every gate_decision is anchored right away
    assert [(g["gate"], g["outcome"]) for g in run.record["gate_records"]] == [("G0a", "VERIFIED")]
    assert errors_of(run.root) == []


def test_g1_approves_the_invariants(tmp_path):
    run = Run(fresh_engagement(tmp_path))
    run.claim()
    run.g0a()
    run.g1()
    events = run.save()

    assert [e["event_type"] for e in events[-3:]] == ["gate_opened", "gate_decision", "audit_anchor"]
    assert [(g["gate"], g["outcome"]) for g in run.record["gate_records"]] == [("G0a", "VERIFIED"), ("G1", "APPROVED")]
    assert run.record["config_refs"]["invariants"]["path"] == INVARIANTS
    assert semantic_errors(run.root) == []


def gate_order_errors_of_a_w1_event(run):
    run.writer.append("tool_invocation_start", ts="2026-10-21T12:00:00+08:00",
                      actor={"kind": "system", "id": "run-controller"}, node="W1", zone="Z2",
                      idempotency_key=f"{RUN_ID}:W1:inv-w1-rules-rls:start",
                      payload={"adapter": "rules:rls", "tool_version": "1.0.0", "invocation_id": "inv-w1-rules-rls"})
    run.save()
    return [e for e in semantic_errors(run.root) if e[0] == "E-GATE-ORDER"]


def test_after_g0a_and_g1_the_white_box_phase_may_start(tmp_path):
    run = Run(fresh_engagement(tmp_path))
    run.claim()
    run.g0a()
    run.g1()
    assert gate_order_errors_of_a_w1_event(run) == []


def test_without_g1_the_white_box_phase_may_not_start(tmp_path):
    run = Run(fresh_engagement(tmp_path))
    run.claim()
    run.g0a()
    assert any("without an APPROVED G1" in msg for _, _, msg in gate_order_errors_of_a_w1_event(run))


# ---------------------------------------------------------------- counterexamples: the validator catches each one
def codes(run):
    run.save()
    return {code for code, _, _ in semantic_errors(run.root)}


def test_a_g1_record_edited_after_its_decision_is_caught(tmp_path):
    run = Run(fresh_engagement(tmp_path))
    run.claim()
    run.g0a()
    g1 = run.g1()
    g1["decisions"][0]["note"] = "edited after the decision"
    run.store(g1)
    assert "E-AUDIT-GATE" in codes(run)


def test_an_approver_signing_with_another_persons_key_is_caught(tmp_path, monkeypatch):
    run = Run(fresh_engagement(tmp_path))
    run.claim()
    run.g0a()
    # decide_g1 refuses this itself (tests/test_gate_approver_check.py); the validator must still catch the record of a
    # writer that did not
    monkeypatch.setattr("vibecheck.gates.writer.refuse_unauthorised_approvers", lambda *a, **k: None)
    run.g1(signing_key="erin")             # the record names frank, the signature is erin's
    assert codes(run) & {"E-SIG-SIGNER", "E-SIG-BAD", "E-SIG-EXTRA", "E-SIG-MISSING", "E-GATE-APPROVER"}


def test_a_white_box_event_without_g0a_is_caught(tmp_path):
    run = Run(fresh_engagement(tmp_path))
    run.claim()
    assert any("without a VERIFIED G0a" in msg for _, _, msg in gate_order_errors_of_a_w1_event(run))


def test_g0a_fails_on_a_tampered_engagement_signature(tmp_path):
    root = fresh_engagement(tmp_path)          # the example runs' own G0a records verified the untampered engagement
    engagement = root / "docs" / "examples" / "engagement.yaml"
    text = engagement.read_text(encoding="utf-8")
    engagement.write_text(text.replace('purpose: "ACME', 'purpose: "Tampered ACME', 1), encoding="utf-8")
    run = Run(root)
    run.claim()
    g0a = run.g0a()
    assert g0a["outcome"] == "VERIFY_FAILED" and not any(r["ok"] for r in g0a["verification"]["signer_results"])
    assert "E-GATE-G0-VERIFY" not in codes(run)          # the validator agrees with the runtime's verification


# ---------------------------------------------------------------- BL-37: a node that runs again leaves the log as it was
class Crash(BaseException):
    """The process dies; nothing after this point runs."""


def run_to_g1(root, monkeypatch, *, die_at=None):
    """START, the claim, G0a and G1 with the same inputs every time (times and record ids); the countersigner numbers
    the anchors from its state file, which a second call finds as the first one left it."""
    run = Run(root)
    append, anchor_after = run.writer.append, run.writer.anchor_after

    def maybe_die(event_type, **fields):
        if event_type == die_at:
            raise Crash()
        return append(event_type, **fields)

    def maybe_die_with_the_anchor(events, **fields):
        # an event written with its anchor (#264) dies before the one write of both
        if die_at in [e.event_type for e in events]:
            raise Crash()
        return anchor_after(events, **fields)

    monkeypatch.setattr(run.writer, "append", maybe_die)
    monkeypatch.setattr(run.writer, "anchor_after", maybe_die_with_the_anchor)
    run.claim()
    run.g0a()
    run.g1()
    run.save()
    return run


def test_the_whole_flow_run_again_writes_nothing_new(tmp_path, monkeypatch):
    root = fresh_engagement(tmp_path)
    first = run_to_g1(root, monkeypatch)
    log, record = first.log.read_bytes(), json.loads(json.dumps(first.record))
    assert semantic_errors(root) == []

    try:
        again = run_to_g1(root, monkeypatch)
    except Exception as error:      # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"running the flow again raised {error!r}")
    assert again.log.read_bytes() == log
    assert again.record == record
    assert semantic_errors(root) == []


def test_g1_that_died_before_its_decision_is_finished_by_running_it_again(tmp_path, monkeypatch):
    # the gap PR #133 left open: gate_opened is already in the log when G1 runs again
    root = fresh_engagement(tmp_path)
    try:
        run_to_g1(root, monkeypatch, die_at="gate_decision")
        died = False
    except Crash:
        died = True
    assert died

    run = run_to_g1(root, monkeypatch)
    events = [json.loads(line) for line in run.log.read_text(encoding="utf-8").splitlines()]
    assert [e["event_type"] for e in events if e["node"] == "G1"] == ["gate_opened", "gate_decision", "audit_anchor"]
    assert [(g["gate"], g["outcome"]) for g in run.record["gate_records"]] == [("G0a", "VERIFIED"), ("G1", "APPROVED")]
    assert semantic_errors(root) == []

