# SPDX-License-Identifier: Apache-2.0
"""gates.verify_g0b and `vibecheck gate verify --gate G0b` (docs/02 section 1.4, docs/08 sections 3 and 11.13; #238).

policy.check_roe gives the verdict; the gate writer turns it into what a run keeps: the G0b gate record, its anchored
gate_decision, the run's roe_ref, the pinned seed manifest and, when the run cannot go on, the status change. As in
tests/test_gate_writer.py the oracle is the reference validator on a copy of the example bundle. G0b follows an
APPROVED G1 (docs/02 section 1.3), and the validator knows one invariants.yaml per bundle, so the copy is the example
engagement before any run (test_gate_writer.fresh_engagement): the run this file writes is the only one, its
invariants are the bundle's, and the whole bundle must validate (E-SCHEMA-NO-EXAMPLE aside: the examples are gone).

A G0b that did not verify pins no seed manifest (docs/08 section 11.13), so "the producing node of the seed manifest
finished" means a VERIFIED G0b, in the validator (E-RUN-CONFIG) and in runs.artifacts alike.
"""

import copy
import json
import shutil

import pytest
import yaml
from test_audit_log import ROOT, Z3_KEY, bundle_copy, errors_of, z3
from test_gate_writer import INVARIANTS, key, semantic_errors
from test_issue_232_roe_rules import set_in

from vibecheck import __main__ as cli
from vibecheck.audit import AuditWriter
from vibecheck.gates import Approver, decide_g1, verify_g0a, verify_g0b
from vibecheck.keys import crypto
from vibecheck.keys.canonical import content_hash
from vibecheck.keys.yamlstrict import load as load_yaml
from vibecheck.runs import artifacts
from vibecheck.runs.claim import claim_run
from vibecheck.runs.manifest import init_run, start_audit_log, write_run
from vibecheck.runs.resume import resume_suspended_run

RUN_ID = "run-2026-12-17-g0b"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
KEYS = Z3_KEY.parent
# Monday 2026-10-12: inside the ROE's validity; its testing window that day is 20:00-23:00
MORNING, MORNING_G0A, MORNING_G0B = "2026-10-12T09:50:00+08:00", "2026-10-12T09:51:00+08:00", "2026-10-12T10:00:00+08:00"
EVENING, EVENING_G0A, EVENING_G0B = "2026-10-12T20:50:00+08:00", "2026-10-12T20:51:00+08:00", "2026-10-12T21:00:00+08:00"
LATER = "2026-10-12T22:00:00+08:00"
G1_AT = {MORNING: ("2026-10-12T09:52:00+08:00", "2026-10-12T09:55:00+08:00"),       # opened and decided, between G0a and G0b
         EVENING: ("2026-10-12T20:52:00+08:00", "2026-10-12T20:55:00+08:00")}
SEED = "docs/examples/seed-manifest.yaml"
PENDING = {"state": "pending", "expected_node": "G0b"}
SAME = lambda d: None  # noqa: E731


def rewrite(path, change, signers=()):
    """Apply `change` to the YAML document at `path`; with `signers`, sign it again with their TEST ONLY keys."""
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    change(doc)
    if signers:
        doc["signatures"] = [crypto.sign_document(doc, who, key(who)) for who in signers]
    path.write_text(yaml.safe_dump(doc, allow_unicode=True), encoding="utf-8")


def fresh(root):
    """The engagement of `root` before any run (as test_gate_writer.fresh_engagement): the example runs' artefacts
    removed, the invariants drafted for this file's run."""
    for path in (root / "docs" / "schemas" / "examples").iterdir():
        if path.is_file():
            path.unlink()
    invariants = root / INVARIANTS
    invariants.write_text(invariants.read_text(encoding="utf-8").replace("run_id: run-2026-09-23-001", f"run_id: {RUN_ID}"),
                          encoding="utf-8")
    return root


def new_bundle(tmp_path):
    return fresh(bundle_copy(tmp_path))


def lite_copy(tmp_path):
    """The lite variant as files: the example bundle with the variant's overlay applied (vchlib load_variant)."""
    root = bundle_copy(tmp_path)
    overlay = ROOT / "docs" / "examples" / "variants" / "lite"
    shutil.copytree(overlay / "docs", root / "docs", dirs_exist_ok=True)
    for line in (overlay / "removed.txt").read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            (root / line.strip()).unlink()
    return fresh(root)


class Run:
    """A claimed run on a bundle copy, G0a verified and G1 approved, G0b next."""

    def __init__(self, root, *, plan="black_box", start=EVENING, g0a=EVENING_G0A, g1="frank"):
        self.root, self.examples = root, root / "docs" / "schemas" / "examples"
        self.record = init_run(root, run_id=RUN_ID, repo_commit=COMMIT, trigger="manual", plan=plan)
        self.log = self.examples / f"audit-event.{RUN_ID}.example.jsonl"
        self.writer = AuditWriter(self.log, run_id=RUN_ID, engagement_id=self.record["engagement_id"],
                                  data_class=self.record["data_class"])
        start_audit_log(self.writer, self.record, at=start, countersigner=z3(root), allow_test_keys=True)
        claim_run(self.writer, self.record, person_id="alice", role="test_lead", key=key("alice"), at=start,
                  countersigner=z3(root), allow_test_keys=True)
        if g0a is not None:
            self.store(verify_g0a(root, self.writer, self.record, gate_record_id="GR-G0a-newg0b", opened_at=start, at=g0a,
                                  countersigner=z3(root), allow_test_keys=True))
        if g0a is not None and g1:
            opened, decided = G1_AT[start]
            approver = Approver(g1, "app_owner", key(g1))                               # engagement.yaml gate_approvers.G1
            try:
                g1_record = decide_g1(root, self.writer, self.record, invariants=INVARIANTS, approvers=[approver],
                                      gate_record_id="GR-G1-newg0b", opened_at=opened, at=decided, countersigner=z3(root),
                                      allow_test_keys=True)
            except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
                pytest.fail(f"decide_g1 raised {error!r}")
            self.store(g1_record)

    def g0a_again(self, at, gate_record_id="GR-G0a-again"):
        return self.store(verify_g0a(self.root, self.writer, self.record, gate_record_id=gate_record_id, opened_at=at, at=at,
                                     countersigner=z3(self.root), allow_test_keys=True))

    def resume(self, at, who="alice"):
        resume_suspended_run(self.root, self.writer, self.record, person_id=who, key=key(who), at=at,
                             countersigner=z3(self.root), allow_test_keys=True)

    def store(self, gate_record):
        path = self.examples / f"gate-record.{gate_record['gate_record_id'].lower()}.example.json"
        path.write_text(json.dumps(gate_record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return gate_record

    def g0b(self, at=EVENING_G0B, gate_record_id="GR-G0b-newg0b", refusal=None, **options):
        """The G0b gate record, stored; or, with `refusal`, the message of the ValueError that refused to hold G0b."""
        try:
            record = verify_g0b(self.root, self.writer, self.record, gate_record_id=gate_record_id, opened_at=at, at=at,
                                countersigner=z3(self.root), **{"allow_test_keys": True, **options})
        except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
            if refusal is not None and isinstance(error, ValueError):
                return str(error)
            pytest.fail(f"verify_g0b raised {error!r}")
        assert refusal is None, f"G0b was held ({record['outcome']}), expected a refusal: {refusal}"
        return self.store(record)

    def events(self):
        write_run(self.examples / "run.newg0b.example.json", self.record)
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def types(self):
        return [e["event_type"] for e in self.events()]

    def errors(self):
        """What the validator says about the bundle with this run in it."""
        self.events()
        return semantic_errors(self.root)

    def own_errors(self):
        """What the validator says about this run's own files. A test that alters roe.yaml or the engagement makes the
        validator report the document itself as well; that is the test's doing, not the gate writer's."""
        return [e for e in self.errors() if RUN_ID in e[1] + e[2] or "newg0b" in e[1]]

    def seed(self):
        return self.record["config_refs"]["seed_manifest"]


def reason_of(gate_record):
    return gate_record["verification"]["signer_results"][0]["reason"] or ""


def summary(run, gate_record):
    return gate_record["outcome"], gate_record["decisions"][0]["decision"], run.record["status"]


# ------------------------------------------------------------------ the five verdicts

def test_a_verified_roe_inside_its_window_lets_the_run_go_on(tmp_path):
    run = Run(new_bundle(tmp_path))
    gate_record = run.g0b()
    roe = load_yaml((run.root / "docs" / "examples" / "roe.yaml").read_text(encoding="utf-8"))

    assert summary(run, gate_record) == ("VERIFIED", "accept", "RUNNING"), reason_of(gate_record)
    assert gate_record["gate"] == "G0b" and gate_record["signatures"] == []
    assert gate_record["artifact"] == {"kind": "roe", "sha256": content_hash(roe)}
    assert gate_record["decisions"][0]["item_id"] == "roe:eng-acme-invoices-2026q4@1"
    assert [a["person_id"] for a in gate_record["approvers"]] == ["alice", "carol", "dave"]          # the ROE signatories
    results = gate_record["verification"]["signer_results"]
    assert [(r["person_id"], r["ok"], r["reason"]) for r in results] == [(who, True, None) for who in ("alice", "carol", "dave", "grace")]
    assert run.record["roe_ref"] == content_hash(roe)
    seed = load_yaml((run.root / SEED).read_text(encoding="utf-8"))
    assert run.seed() == {"path": SEED, "sha256": content_hash(seed)}
    assert run.record["status_reason"] is None and run.record["current_node"] == "run_init"
    assert run.types()[-4:] == ["key_registry_loaded", "roe_verified", "gate_decision", "audit_anchor"]
    verified = run.events()[-3]
    assert verified["node"] == "G0b" and verified["payload"] == {"roe": "eng-acme-invoices-2026q4@1",
                                                                 "signers": ["alice", "carol", "dave", "grace"]}
    assert [(g["gate"], g["outcome"]) for g in run.record["gate_records"]] == [("G0a", "VERIFIED"), ("G1", "APPROVED"), ("G0b", "VERIFIED")]
    assert run.errors() == []
    assert isinstance(artifacts.artifact_state(run.root, run.record, "seed_manifest"), artifacts.Produced)


def test_outside_the_testing_window_the_roe_is_verified_and_the_run_is_suspended(tmp_path):
    run = Run(new_bundle(tmp_path), start=MORNING, g0a=MORNING_G0A)
    gate_record = run.g0b(at=MORNING_G0B)

    assert summary(run, gate_record) == ("VERIFIED", "accept", "SUSPENDED")
    assert "OutsideWindow" in reason_of(gate_record) and run.record["status_reason"] == reason_of(gate_record)
    assert run.seed().get("path") == SEED                 # the ROE verified: what G0b read is pinned for the resume
    assert run.record["current_node"] == "run_init"       # a suspended run goes on from where it stood
    events = run.events()
    assert [e["event_type"] for e in events[-5:]] == ["roe_verified", "gate_decision", "audit_anchor", "run_status_changed", "audit_anchor"]
    assert events[-2]["payload"] == {"from": "RUNNING", "to": "SUSPENDED"}
    assert events[-1]["payload"]["reason"] == "run_suspended"
    assert len(run.record["audit_anchors"]) == sum(1 for e in events if e["event_type"] == "audit_anchor")
    assert run.errors() == []


def test_an_roe_past_not_after_is_expired_and_the_run_is_suspended(tmp_path):
    root = new_bundle(tmp_path)
    rewrite(root / "docs" / "examples" / "roe.yaml", set_in("validity", "not_after", value="2026-10-11T23:59:59+08:00"),
            ("alice", "carol", "dave", "grace"))
    run = Run(root)
    gate_record = run.g0b()

    assert summary(run, gate_record) == ("EXPIRED", "needs_info", "SUSPENDED")       # nobody decided: E-GATE-OUTCOME
    assert reason_of(gate_record) and run.seed() == PENDING
    assert run.record["roe_ref"] == gate_record["artifact"]["sha256"]
    assert run.types()[-5:] == ["roe_verify_failed", "gate_decision", "audit_anchor", "run_status_changed", "audit_anchor"]
    assert run.own_errors() == []


def test_only_l5_fails_the_verification_and_suspends_the_run(tmp_path):
    root = lite_copy(tmp_path)
    # the lite engagement lets alice attest her own ROE by naming her in role_consolidation; naming someone else leaves
    # L-5 as the only rule broken
    rewrite(root / "docs" / "examples" / "engagement.yaml", set_in("role_consolidation", "person_id", value="carol"), ("alice",))
    run = Run(root, g1="alice")                            # the lite engagement's G1 approver
    gate_record = run.g0b()

    assert summary(run, gate_record) == ("VERIFY_FAILED", "reject", "SUSPENDED"), reason_of(gate_record)
    assert "(L-5)" in reason_of(gate_record) and run.seed() == PENDING
    assert run.record["current_node"] == "run_init"
    assert run.events()[-1]["payload"]["reason"] == "run_suspended"
    # the consolidation this test took away is what let alice hold several roles at one gate; nothing else is wrong
    assert {e[0] for e in run.own_errors()} == {"E-GATE-SOD"}


def test_a_rule_violation_fails_the_verification_and_aborts_the_run(tmp_path):
    root = new_bundle(tmp_path)
    rewrite(root / "docs" / "examples" / "roe.yaml", set_in("stop_conditions", "max_5xx_ratio", value=0.06),
            ("alice", "carol", "dave", "grace"))
    run = Run(root)
    gate_record = run.g0b()

    assert summary(run, gate_record) == ("VERIFY_FAILED", "reject", "ABORTED")
    assert "E-ROE-STOP" in reason_of(gate_record) and run.record["status_reason"] == reason_of(gate_record)
    assert run.seed() == PENDING and run.record["current_node"] is None
    events = run.events()
    assert [e["event_type"] for e in events[-5:]] == ["roe_verify_failed", "gate_decision", "audit_anchor", "run_status_changed", "audit_anchor"]
    assert events[-5]["payload"]["reason"] == reason_of(gate_record)
    assert events[-2]["payload"] == {"from": "RUNNING", "to": "ABORTED"} and events[-2]["node"] == "END"
    assert events[-1]["payload"]["reason"] == "run_end"
    assert run.own_errors() == []
    assert isinstance(artifacts.artifact_state(run.root, run.record, "seed_manifest"), artifacts.Pending)


# ------------------------------------------------------------------ the documents G0b needs

def test_without_a_seed_manifest_the_verification_fails_and_nothing_is_pinned(tmp_path):
    root = new_bundle(tmp_path)
    (root / SEED).unlink()
    run = Run(root)
    gate_record = run.g0b()

    assert summary(run, gate_record) == ("VERIFY_FAILED", "reject", "ABORTED")
    assert "required for G0b: seed manifest" in reason_of(gate_record)
    assert run.seed() == PENDING
    assert run.own_errors() == []                          # in particular no E-RUN-CONFIG: a failed G0b produced nothing


def test_a_seed_manifest_that_does_not_fit_its_schema_fails_the_verification(tmp_path):
    root = new_bundle(tmp_path)
    rewrite(root / SEED, lambda d: d.update(unknown_field=True))
    run = Run(root)
    gate_record = run.g0b()

    assert summary(run, gate_record) == ("VERIFY_FAILED", "reject", "ABORTED")
    assert "seed-manifest.yaml cannot be read" in reason_of(gate_record) and run.seed() == PENDING


def test_a_seed_manifest_for_another_engagement_fails_the_verification(tmp_path):
    root = new_bundle(tmp_path)
    rewrite(root / SEED, set_in("engagement_id", value="eng-someone-else"))
    run = Run(root)
    gate_record = run.g0b()

    assert summary(run, gate_record) == ("VERIFY_FAILED", "reject", "ABORTED")
    assert "E-ROE-SEED-MANIFEST" in reason_of(gate_record) and run.seed() == PENDING


def test_without_licenses_the_verification_fails(tmp_path):
    root = new_bundle(tmp_path)
    (root / "docs" / "examples" / "licenses.yaml").unlink()
    run = Run(root)
    gate_record = run.g0b()

    assert summary(run, gate_record) == ("VERIFY_FAILED", "reject", "ABORTED")
    assert "required for G0b: licenses.yaml" in reason_of(gate_record)


def test_a_signature_that_does_not_verify_is_named_in_the_record(tmp_path):
    root = new_bundle(tmp_path)

    def swap(d):
        d["signatures"][1]["value"] = d["signatures"][2]["value"]          # carol's entry carries dave's signature
    rewrite(root / "docs" / "examples" / "roe.yaml", swap)
    run = Run(root)
    gate_record = run.g0b()

    assert summary(run, gate_record) == ("VERIFY_FAILED", "reject", "ABORTED")
    assert [(r["person_id"], r["ok"]) for r in gate_record["verification"]["signer_results"]] == [
        ("alice", True), ("carol", False), ("dave", True), ("grace", True)]
    assert [e for e in run.own_errors() if e[0].startswith("E-GATE")] == []       # E-GATE-G0-VERIFY recomputes the same


def test_tools_and_models_are_the_ones_run_init_pinned(tmp_path):
    run = Run(new_bundle(tmp_path))
    rewrite(run.root / "docs" / "examples" / "tools.yaml", lambda d: d.update(version=d.get("version", 0) + 1))
    before = run.log.read_text(encoding="utf-8")

    assert "G0b may not consume tools" in run.g0b(refusal="tools.yaml changed")
    assert run.log.read_text(encoding="utf-8") == before and len(run.record["gate_records"]) == 2


# ------------------------------------------------------------------ verified again

def test_a_second_verification_meets_the_pinned_seed_manifest(tmp_path):
    run = Run(new_bundle(tmp_path))
    run.g0b()
    again = run.g0b(at=LATER, gate_record_id="GR-G0b-again")

    assert summary(run, again) == ("VERIFIED", "accept", "RUNNING")
    assert run.types().count("roe_verified") == 2          # each verification has its own events
    assert run.errors() == []


def validates_with_the_earlier_roe_kept(run, earlier):
    """`earlier` is a G0b record of the ROE that was since signed again. Its G0b kept that ROE beside roe.yaml
    (roe-archive/<hex>.yaml), and the validator judges the record by it (#252): the whole bundle validates. Before #252
    the bundle held one roe.yaml and the record was E-DERIVED."""
    kept = run.root / "docs" / "examples" / "roe-archive" / f"{earlier['artifact']['sha256'].removeprefix('sha256:')}.yaml"
    assert kept.is_file() and content_hash(load_yaml(kept.read_text(encoding="utf-8"))) == earlier["artifact"]["sha256"]
    assert run.errors() == []
    return True


def another_seed_manifest(run):
    """Put another seed manifest in the run's configuration; returns its content hash."""
    rewrite(run.root / SEED, lambda d: d["seeds"].update(extra_seed=copy.deepcopy(next(iter(d["seeds"].values())))))
    return content_hash(load_yaml((run.root / SEED).read_text(encoding="utf-8")))


def test_a_newly_signed_roe_with_another_seed_manifest_is_pinned_anew(tmp_path):
    # decided 2026-12-18 (docs/08 section 11.13): the ROE names the seed manifest it was signed for, so a newly signed
    # ROE with another manifest is a verification like any other, and the run pins what that verification read
    run = Run(new_bundle(tmp_path))
    first = run.g0b()
    pinned = dict(run.seed())
    changed = another_seed_manifest(run)
    rewrite(run.root / "docs" / "examples" / "roe.yaml", set_in("db_access", "seed_manifest_sha256", value=changed),
            ("alice", "carol", "dave", "grace"))
    again = run.g0b(at=LATER, gate_record_id="GR-G0b-again")

    assert summary(run, again) == ("VERIFIED", "accept", "RUNNING"), reason_of(again)
    assert changed != pinned["sha256"] and run.seed() == {"path": SEED, "sha256": changed}
    assert run.record["roe_ref"] == again["artifact"]["sha256"] != first["artifact"]["sha256"]
    assert isinstance(artifacts.artifact_state(run.root, run.record, "seed_manifest"), artifacts.Produced)
    assert validates_with_the_earlier_roe_kept(run, first)


def test_another_seed_manifest_under_the_same_roe_fails_the_verification(tmp_path):
    run = Run(new_bundle(tmp_path))
    run.g0b()
    pinned = dict(run.seed())
    another_seed_manifest(run)
    again = run.g0b(at=LATER, gate_record_id="GR-G0b-again")

    assert summary(run, again) == ("VERIFY_FAILED", "reject", "ABORTED"), reason_of(again)
    assert "E-ROE-SEED-MANIFEST" in reason_of(again)
    assert run.seed() == pinned                            # what was pinned stays pinned: the file no longer matches it
    assert isinstance(artifacts.artifact_state(run.root, run.record, "seed_manifest"), artifacts.Missing)


# ------------------------------------------------------------------ when G0b cannot be held at all

def refused(run, why, **options):
    before, record = run.log.read_text(encoding="utf-8"), json.dumps(run.record, sort_keys=True)
    assert why in run.g0b(refusal=why, **options)
    assert run.log.read_text(encoding="utf-8") == before and json.dumps(run.record, sort_keys=True) == record


def test_a_white_box_run_has_no_g0b(tmp_path):
    refused(Run(new_bundle(tmp_path), plan="white_box"), "has no B stage")


def test_g0b_needs_a_verified_g0a(tmp_path):
    refused(Run(new_bundle(tmp_path), g0a=None), "no VERIFIED G0a")


def test_g0b_needs_an_approved_g1(tmp_path):
    refused(Run(new_bundle(tmp_path), g1=None), "no APPROVED G1")


def test_g0b_needs_a_g1_that_was_not_turned_down_since(tmp_path):
    run = Run(new_bundle(tmp_path))
    run.record["gate_records"].append({**run.record["gate_records"][1], "outcome": "REJECTED"})
    refused(run, "no APPROVED G1")


def test_a_resumed_run_verifies_g0a_again_before_g0b(tmp_path):
    run = Run(new_bundle(tmp_path), start=MORNING, g0a=MORNING_G0A)
    run.g0b(at=MORNING_G0B)                                # SUSPENDED: outside the window
    run.resume(EVENING)
    refused(run, "no VERIFIED G0a since", at=EVENING_G0B, gate_record_id="GR-G0b-again")

    run.g0a_again(EVENING_G0A)
    again = run.g0b(at=EVENING_G0B, gate_record_id="GR-G0b-again")
    assert summary(run, again) == ("VERIFIED", "accept", "RUNNING"), reason_of(again)
    assert run.errors() == []


def test_every_resume_needs_its_own_g0a(tmp_path):
    run = Run(new_bundle(tmp_path), start=MORNING, g0a=MORNING_G0A)
    run.g0b(at=MORNING_G0B)
    run.resume(EVENING)
    run.g0a_again(EVENING_G0A)
    night = "2026-10-12T23:30:00+08:00"                    # the window closed at 23:00: SUSPENDED again
    assert summary(run, run.g0b(at=night, gate_record_id="GR-G0b-night")) == ("VERIFIED", "accept", "SUSPENDED")
    run.resume("2026-10-13T20:10:00+08:00")
    # the G0a after the first resume is not one after the second
    refused(run, "no VERIFIED G0a since", at="2026-10-13T20:20:00+08:00", gate_record_id="GR-G0b-tuesday")


def test_a_g0a_that_failed_after_the_resume_does_not_count(tmp_path):
    run = Run(new_bundle(tmp_path), start=MORNING, g0a=MORNING_G0A)
    run.g0b(at=MORNING_G0B)
    run.resume(EVENING)
    # the engagement's validity ended: this G0a is VERIFY_FAILED
    rewrite(run.root / "docs" / "examples" / "engagement.yaml", set_in("validity", "not_after", value="2026-10-12T20:50:30+08:00"))
    assert run.g0a_again(EVENING_G0A)["outcome"] == "VERIFY_FAILED"
    refused(run, "no VERIFIED G0a", at=EVENING_G0B, gate_record_id="GR-G0b-again")
    # and it is the log that says so: a run record that calls that G0a VERIFIED does not make it one
    run.record["gate_records"][-1]["outcome"] = "VERIFIED"
    refused(run, "no VERIFIED G0a since", at=EVENING_G0B, gate_record_id="GR-G0b-again")


def test_g0a_is_verified_while_the_run_is_running(tmp_path):
    run = Run(new_bundle(tmp_path), start=MORNING, g0a=MORNING_G0A)
    run.g0b(at=MORNING_G0B)                                # SUSPENDED
    before, record = run.log.read_text(encoding="utf-8"), json.dumps(run.record, sort_keys=True)
    with pytest.raises(ValueError, match="is SUSPENDED: G0a is verified while the run is RUNNING"):
        verify_g0a(run.root, run.writer, run.record, gate_record_id="GR-G0a-again", opened_at=EVENING, at=EVENING_G0A,
                   countersigner=z3(run.root), allow_test_keys=True)
    assert run.log.read_text(encoding="utf-8") == before and json.dumps(run.record, sort_keys=True) == record


def test_g0b_needs_a_g0a_that_did_not_fail_since(tmp_path):
    run = Run(new_bundle(tmp_path))
    run.record["gate_records"].append({**run.record["gate_records"][0], "outcome": "VERIFY_FAILED"})
    refused(run, "no VERIFIED G0a")


def test_g0b_is_verified_while_the_run_is_running(tmp_path):
    run = Run(new_bundle(tmp_path), start=MORNING, g0a=MORNING_G0A)
    run.g0b(at=MORNING_G0B)                                # SUSPENDED: outside the window
    refused(run, "is SUSPENDED", at=EVENING_G0B, gate_record_id="GR-G0b-again")


def test_g0b_needs_an_roe(tmp_path):
    root = new_bundle(tmp_path)
    (root / "docs" / "examples" / "roe.yaml").unlink()
    refused(Run(root), "nothing for G0b to verify")


def test_g0b_needs_a_signed_roe(tmp_path):
    root = new_bundle(tmp_path)
    rewrite(root / "docs" / "examples" / "roe.yaml", lambda d: d.update(signatures=[]))
    refused(Run(root), "signatures")


def test_g0b_refuses_the_published_z3_key_unless_told(tmp_path):
    refused(Run(new_bundle(tmp_path)), "TEST ONLY", allow_test_keys=False)


# ------------------------------------------------------------------ "the producing node finished" (docs/08 section 11.13)

def record_with(seed_ref, *gates):
    return {"config_refs": {"seed_manifest": seed_ref}, "jobs": {}, "status": "RUNNING", "run_kind": "initial",
            "gate_records": [{"gate": gate, "outcome": outcome} for gate, outcome in gates]}


@pytest.mark.parametrize("outcome", ["VERIFY_FAILED", "EXPIRED"])
def test_a_g0b_that_did_not_verify_leaves_the_seed_manifest_pending(tmp_path, outcome):
    record = record_with(PENDING, ("G0a", "VERIFIED"), ("G0b", outcome))
    assert not artifacts.producer_finished(record, "seed_manifest")
    assert artifacts.artifact_state(tmp_path, record, "seed_manifest") == artifacts.Pending("G0b")


def test_a_verified_g0b_without_a_pinned_seed_manifest_is_missing_it(tmp_path):
    record = record_with(PENDING, ("G0b", "VERIFY_FAILED"), ("G0b", "VERIFIED"))
    assert artifacts.producer_finished(record, "seed_manifest")
    assert isinstance(artifacts.artifact_state(tmp_path, record, "seed_manifest"), artifacts.Missing)


@pytest.mark.parametrize("gate", ["G3", "G4", "G5"])
def test_a_later_gate_still_means_the_seed_manifest_was_due(tmp_path, gate):
    assert artifacts.producer_finished(record_with(PENDING, (gate, "APPROVED")), "seed_manifest")


@pytest.mark.parametrize("outcome", ["VERIFIED", "VERIFY_FAILED"])
def test_any_g0b_is_black_box_content_in_a_white_box_run(tmp_path, outcome):
    record = record_with({"state": "not_applicable", "reason": "white-box only"}, ("G0b", outcome))
    assert isinstance(artifacts.artifact_state(tmp_path, record, "seed_manifest"), artifacts.Missing)


def config_errors(run, change):
    """E-RUN-CONFIG on this run's record after `change` to its seed manifest reference."""
    change(run.record["config_refs"])
    run.events()
    return [msg for code, where, msg in errors_of(run.root) if code == "E-RUN-CONFIG" and "run.newg0b" in where]


def test_the_validator_wants_the_seed_manifest_after_a_verified_g0b(tmp_path):
    run = Run(new_bundle(tmp_path))
    run.g0b()
    problems = config_errors(run, lambda refs: refs.update(seed_manifest=dict(PENDING)))
    assert len(problems) == 1 and "should exist but missing" in problems[0]


def test_the_validator_takes_any_g0b_as_black_box_content(tmp_path):
    root = new_bundle(tmp_path)
    (root / SEED).unlink()
    run = Run(root)
    assert run.g0b()["outcome"] == "VERIFY_FAILED"
    problems = config_errors(run, lambda refs: refs.update(seed_manifest={"state": "not_applicable", "reason": "white-box only"}))
    assert len(problems) == 1 and "not_applicable but the run has black-box content" in problems[0]


# ------------------------------------------------------------------ vibecheck gate verify --gate G0b

def cli_run(root, tmp_path, *, start, g0a):
    examples = root / "docs" / "schemas" / "examples"
    paths = {"run": examples / "run.newg0b.example.json", "log": examples / f"audit-event.{RUN_ID}.example.jsonl"}
    common = ["--audit-log", str(paths["log"]), "--z3-key", str(Z3_KEY), "--anchor-state", str(z3(root)._path), "--allow-test-keys"]
    assert cli.main(["run", "init", "--root", str(root), "--run-id", RUN_ID, "--repo-commit", COMMIT, "--trigger", "manual",
                     "--plan", "black_box", "--out", str(paths["run"]), "--at", start, *common]) == 0
    assert cli.main(["run", "claim", "--run", str(paths["run"]), "--claimant", f"alice:test_lead:{KEYS / 'alice.TEST_ONLY.pem'}",
                     "--at", start, *common]) == 0

    def verify(gate_record_id, at, *extra):
        out = examples / f"gate-record.{gate_record_id.lower()}.example.json"
        code = cli.main(["gate", "verify", "--root", str(root), "--run", str(paths["run"]), "--gate-record-id", gate_record_id,
                         "--out", str(out), "--at", at, *extra, *common])
        return code, (json.loads(out.read_text(encoding="utf-8")) if out.exists() else None)

    assert verify("GR-G0a-newg0b", g0a)[0] == 0               # no --gate: G0a, as before
    assert cli.main(["gate", "approve", "--root", str(root), "--run", str(paths["run"]), "--invariants", INVARIANTS,
                     "--gate-record-id", "GR-G1-newg0b", "--approver", f"frank:app_owner:{KEYS / 'frank.TEST_ONLY.pem'}",
                     "--out", str(examples / "gate-record.gr-g1-newg0b.example.json"), "--at", G1_AT[start][1], *common]) == 0
    return verify, paths


def test_cli_verifies_g0b_and_the_bundle_validates(tmp_path, capsys):
    root = new_bundle(tmp_path)
    verify, paths = cli_run(root, tmp_path, start=EVENING, g0a=EVENING_G0A)
    g0a = json.loads((paths["run"].parent / "gate-record.gr-g0a-newg0b.example.json").read_text(encoding="utf-8"))
    assert g0a["gate"] == "G0a"

    code, gate_record = verify("GR-G0b-newg0b", EVENING_G0B, "--gate", "G0b")
    assert code == 0 and gate_record["gate"] == "G0b" and gate_record["outcome"] == "VERIFIED"
    record = json.loads(paths["run"].read_text(encoding="utf-8"))
    assert record["config_refs"]["seed_manifest"]["path"] == SEED and record["status"] == "RUNNING"
    assert semantic_errors(root) == []
    assert cli.main(["gate", "list", "--run", str(paths["run"]), "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert [g["gate"] for g in listed["recorded"]] == ["G0a", "G1", "G0b"] and "G1" not in listed["pending"]


def test_cli_exits_5_when_g0b_verified_but_the_run_is_suspended(tmp_path, capsys):
    root = new_bundle(tmp_path)
    verify, paths = cli_run(root, tmp_path, start=MORNING, g0a=MORNING_G0A)

    code, gate_record = verify("GR-G0b-newg0b", MORNING_G0B, "--gate", "G0b")
    assert code == 5 and gate_record["outcome"] == "VERIFIED"
    assert "is SUSPENDED" in capsys.readouterr().err
    assert json.loads(paths["run"].read_text(encoding="utf-8"))["status"] == "SUSPENDED"
    assert semantic_errors(root) == []


def test_cli_exits_4_when_g0b_fails_and_saves_the_aborted_run(tmp_path):
    root = new_bundle(tmp_path)
    (root / SEED).unlink()
    verify, paths = cli_run(root, tmp_path, start=EVENING, g0a=EVENING_G0A)

    code, gate_record = verify("GR-G0b-newg0b", EVENING_G0B, "--gate", "G0b")
    assert code == 4 and gate_record["outcome"] == "VERIFY_FAILED"
    record = json.loads(paths["run"].read_text(encoding="utf-8"))
    assert record["status"] == "ABORTED" and record["config_refs"]["seed_manifest"] == PENDING


def test_cli_exits_3_when_g0b_cannot_be_held(tmp_path, capsys):
    root = new_bundle(tmp_path)
    (root / "docs" / "examples" / "roe.yaml").unlink()
    verify, paths = cli_run(root, tmp_path, start=EVENING, g0a=EVENING_G0A)

    code, gate_record = verify("GR-G0b-newg0b", EVENING_G0B, "--gate", "G0b")
    assert code == 3 and gate_record is None
    assert "nothing for G0b to verify" in capsys.readouterr().err
