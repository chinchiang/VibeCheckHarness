# SPDX-License-Identifier: Apache-2.0
"""The runtime's G0a means VERIFIED the way the validator does (2026-12-07 review, R1-R3).

verify_g0a looked only at the signatures that were on the engagement: each had to verify at issued_at. So one signature by
anybody in the key registry gave VERIFIED (the gate record still listed every signatory as an approver), the registry
itself was never checked against the toolkit's root pin, a key that had expired between issued_at and the verification
passed, and the published TEST ONLY keys were trusted. The validator (check_signed_doc, g_key_registry, check_backdating,
E-KR-TEST-ONLY under --real-run) and MVP-0a's own G0a refuse all of these.

As in test_gate_writer the oracle is the validator: a VERIFY_FAILED record the runtime writes must be one the validator
accepts as a truthful record (no E-GATE-G0-VERIFY)."""
import json
import os
import subprocess
import sys

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_audit_log import ROOT, Z3_KEY
from test_gate_writer import INVARIANTS, T0, T1, T2, T3, Run, codes, fresh_engagement, key
from vchlib.bundle import load_bundle
from vchlib.checks_integrity import g_key_registry
from vchlib.checks_signatures import check_signed_doc
from vchlib.context import Ctx
from vchlib.report import Report
from vibecheck.audit import AuditConflict
from vibecheck.gates import Approver, decide_g1, verify_g0a
from vibecheck.keys import crypto, yamlstrict
from vibecheck.keys.canonical import signing_payload
from vibecheck.keys import registry as keyreg
from vibecheck.keys.registry import parse_dt, registry_problems, signatory_problems

EXAMPLES = "docs/examples"
LATER = "2026-10-22T09:00:00+08:00"


def load(root, name):
    return yamlstrict.load((root / EXAMPLES / name).read_text(encoding="utf-8"))


def store(root, name, doc):
    (root / EXAMPLES / name).write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")   # JSON is YAML


def resign(doc, *names):
    doc["signatures"] = [crypto.sign_document(doc, name, key(name)) for name in names]
    return doc


def edit_engagement(root, change, signers=("frank", "carol")):
    doc = load(root, "engagement.yaml")
    change(doc)
    store(root, "engagement.yaml", resign(doc, *signers) if signers else doc)


def edit_registry(root, change, sign=True):
    doc = load(root, "key-registry.yaml")
    change(doc)
    store(root, "key-registry.yaml", resign(doc, "org_root") if sign else doc)


def edit_toolkit(root, change):
    doc = load(root, "toolkit.yaml")
    change(doc)
    store(root, "toolkit.yaml", doc)


def entry(registry, person):
    return next(e for e in registry["entries"] if e["person_id"] == person and not e.get("revoked_at"))


def g0a(root, **options):
    zk = options.pop("z3_key", None)
    run = Run(root, z3_key=zk)
    run.claim()
    record = run.store(verify_g0a(run.root, run.writer, run.record, gate_record_id="GR-G0a-gates", opened_at=T0, at=T1,
                                  countersigner=run.z3(),
                                  **{"allow_test_keys": True, **options}))
    return run, record


def reasons(record):
    return {r["person_id"]: r["reason"] for r in record["verification"]["signer_results"]}


def verified_signers(run):
    return next(e for e in run.save() if e["event_type"] == "engagement_verified")["payload"]["signers"]


def failed(run, record):
    """VERIFY_FAILED, recorded as such everywhere, and a record the validator finds truthful."""
    assert record["outcome"] == "VERIFY_FAILED" and record["decisions"][0]["decision"] == "reject"
    assert [(g["gate"], g["outcome"]) for g in run.record["gate_records"]] == [("G0a", "VERIFY_FAILED")]
    assert "E-GATE-G0-VERIFY" not in codes(run)
    return reasons(record)


# ---------------------------------------------------------------- the signatories
def test_the_signed_engagement_is_verified_without_a_reason(tmp_path):
    run, record = g0a(fresh_engagement(tmp_path))
    assert record["outcome"] == "VERIFIED" and reasons(record) == {"frank": None, "carol": None}
    assert verified_signers(run) == ["frank", "carol"]
    assert "E-GATE-G0-VERIFY" not in codes(run)


def test_a_signatory_who_did_not_sign_fails_the_gate(tmp_path):
    root = fresh_engagement(tmp_path)
    edit_engagement(root, lambda d: None, signers=("frank",))            # carol (management) never signed
    run, record = g0a(root)
    why = failed(run, record)
    assert why == {"frank": "missing_signatory:carol"}
    assert record["verification"]["signer_results"][0]["ok"] is True    # frank's own signature is fine
    assert verified_signers(run) == []


def test_a_signature_by_somebody_who_is_not_a_signatory_fails_the_gate(tmp_path):
    root = fresh_engagement(tmp_path)
    edit_engagement(root, lambda d: None, signers=("frank", "carol", "alice"))
    run, record = g0a(root)
    assert failed(run, record) == {"frank": None, "carol": None, "alice": "unexpected_signer"}
    assert verified_signers(run) == ["frank", "carol"]


def test_one_signature_by_an_outsider_is_not_an_approval(tmp_path):
    """The reported case: anybody in the registry signs once, and the record names frank and carol as approvers."""
    root = fresh_engagement(tmp_path)
    edit_engagement(root, lambda d: None, signers=("alice",))
    run, record = g0a(root)
    why = failed(run, record)
    assert why == {"alice": "missing_signatory:frank; missing_signatory:carol; unexpected_signer"}
    assert record["verification"]["signer_results"][0]["ok"] is True
    assert verified_signers(run) == []


def test_a_signatory_signs_in_the_role_of_their_key(tmp_path):
    root = fresh_engagement(tmp_path)
    edit_engagement(root, lambda d: d["signatories"][0].update(role="management"))      # frank's key is an app_owner key
    run, record = g0a(root)
    assert failed(run, record) == {"frank": "role_mismatch", "carol": None}
    assert verified_signers(run) == ["carol"]


def test_an_engagement_without_a_signature_cannot_be_verified(tmp_path):
    root = fresh_engagement(tmp_path)
    edit_engagement(root, lambda d: d.update(signatures=[]), signers=())
    run = Run(root)
    run.claim()
    try:
        got = verify_g0a(run.root, run.writer, run.record, gate_record_id="GR-G0a-gates", opened_at=T0, at=T1,
                         countersigner=run.z3(), allow_test_keys=True)
    except Exception as exc:  # noqa: BLE001 - the test is about which exception
        got = exc
    assert isinstance(got, ValueError) and "carries no signature" in str(got), repr(got)
    assert run.record["gate_records"] == []


# ---------------------------------------------------------------- the key registry
OTHER_ROOT = crypto.fingerprint(crypto.raw_public(key("alice")))

REGISTRY = [
    ("registry_root_signature", lambda root: edit_registry(root, lambda d: d.update(issued_at="2026-09-16T09:00:00+08:00"), sign=False)),
    ("registry_root_signature", lambda root: edit_registry(root, lambda d: d.update(signatures=[]), sign=False)),
    ("registry_root_pin; registry_root_signature", lambda root: edit_toolkit(root, lambda d: d["org_root_key"].update(fingerprint=OTHER_ROOT))),
    ("registry_rollback", lambda root: edit_toolkit(root, lambda d: d["key_registry"].update(min_version=5))),
    ("registry_location", lambda root: edit_toolkit(root, lambda d: d["key_registry"].update(location="elsewhere/key-registry.yaml"))),
]


@pytest.mark.parametrize("expected,change", REGISTRY, ids=["edited", "unsigned", "another-root", "rolled-back", "moved"])
def test_a_registry_the_toolkit_does_not_vouch_for_fails_the_gate(tmp_path, expected, change):
    root = fresh_engagement(tmp_path)
    change(root)
    run, record = g0a(root)
    why = failed(run, record)
    assert why == {"frank": expected, "carol": None}
    assert all(r["ok"] for r in record["verification"]["signer_results"])     # the signatures are fine: the registry is not
    assert verified_signers(run) == []


def test_a_registry_signed_by_a_swapped_root_is_refused(tmp_path):
    """Somebody replaces the registry: their own root key, their own entry for frank. Every signature then 'verifies'."""
    root = fresh_engagement(tmp_path)
    doc = load(root, "key-registry.yaml")
    doc["org_root_public_key"] = crypto.b64(crypto.raw_public(key("alice")))
    doc["signatures"] = [{**crypto.sign_document(doc, "org_root", key("alice"))}]
    store(root, "key-registry.yaml", doc)
    run, record = g0a(root)
    assert "registry_root_pin" in failed(run, record)["frank"]


# ---------------------------------------------------------------- the time of the verification
def expire(person, when):
    return lambda root: edit_registry(root, lambda d: entry(d, person).update(not_after=when))


def retire(person, when):
    def _apply(d):
        entry(d, person).update(revoked_at=when, revocation_reason="retired")
        d["issued_at"] = when

    return lambda root: edit_registry(root, _apply)


@pytest.mark.parametrize("change", [expire("frank", "2026-10-01T00:00:00+08:00"), retire("frank", "2026-10-01T00:00:00+08:00")],
                         ids=["expired", "retired"])
def test_a_key_no_longer_valid_at_the_first_verification_fails_the_gate(tmp_path, change):
    """issued_at (2026-09-18) is what the engagement says about itself; the key ended on 2026-10-01 and G0a runs on 10-20."""
    root = fresh_engagement(tmp_path)
    change(root)
    run, record = g0a(root)
    why = failed(run, record)
    assert why == {"frank": "key_not_valid_at_verification", "carol": None}
    assert record["verification"]["signer_results"][0]["ok"] is True          # valid at issued_at, as the validator recomputes
    assert verified_signers(run) == ["carol"]


@pytest.mark.parametrize("change", [expire("frank", "2026-10-21T00:00:00+08:00"), retire("frank", "2026-10-21T00:00:00+08:00")],
                         ids=["expired", "retired"])
def test_a_key_that_ends_after_the_first_verification_does_not_undo_it(tmp_path, change):
    """A second G0a (a resume re-verifies) of the engagement that was verified while the key was valid still passes."""
    root = fresh_engagement(tmp_path)
    run, first = g0a(root)
    assert first["outcome"] == "VERIFIED"
    change(root)
    again = verify_g0a(run.root, run.writer, run.record, gate_record_id="GR-G0a-again", opened_at=LATER, at=LATER,
                       countersigner=run.z3(), allow_test_keys=True)
    assert again["outcome"] == "VERIFIED" and reasons(again) == {"frank": None, "carol": None}


def test_a_failed_verification_is_not_a_first_verification(tmp_path):
    root = fresh_engagement(tmp_path)
    expire("frank", "2026-10-01T00:00:00+08:00")(root)
    run, first = g0a(root)
    again = verify_g0a(run.root, run.writer, run.record, gate_record_id="GR-G0a-again", opened_at=LATER, at=LATER,
                       countersigner=run.z3(), allow_test_keys=True)
    assert first["outcome"] == again["outcome"] == "VERIFY_FAILED"
    assert reasons(again) == {"frank": "key_not_valid_at_verification", "carol": None}


def test_a_changed_engagement_is_verified_for_the_first_time_again(tmp_path):
    root = fresh_engagement(tmp_path)
    run, first = g0a(root)
    expire("frank", "2026-10-21T00:00:00+08:00")(root)
    edit_engagement(root, lambda d: d.update(purpose="another engagement"))
    try:
        again = verify_g0a(run.root, run.writer, run.record, gate_record_id="GR-G0a-again", opened_at=LATER, at=LATER,
                           countersigner=run.z3(), allow_test_keys=True)
    except AuditConflict as refused:      # the second verification reused the keys of the first one's events
        again = refused
    assert not isinstance(again, AuditConflict), again
    assert first["outcome"] == "VERIFIED" and again["outcome"] == "VERIFY_FAILED"
    assert reasons(again) == {"frank": "key_not_valid_at_verification", "carol": None}
    # the second verification is not the first one written again: its events have their own idempotency keys
    keys = [json.loads(line)["idempotency_key"] for line in run.log.read_text(encoding="utf-8").splitlines()]
    assert len(keys) == len(set(keys)) and f"{run.record['run_id']}:G0a:engagement_verified:2" in keys


# ---------------------------------------------------------------- the published TEST ONLY keys
def test_the_example_registry_is_refused_unless_test_keys_are_allowed(tmp_path):
    root = fresh_engagement(tmp_path)
    run, record = g0a(root, allow_test_keys=False, z3_key=Ed25519PrivateKey.generate())
    why = failed(run, record)
    assert why["frank"].startswith("test_only_key:org_root; test_only_key:alice") and "test_only_key:frank" in why["frank"]
    assert why["carol"] is None and verified_signers(run) == []


def test_test_keys_are_refused_by_default(tmp_path):
    """The default is the safe one: a caller has to ask for TEST ONLY keys."""
    run = Run(fresh_engagement(tmp_path))
    run.claim()
    with pytest.raises(ValueError, match="z3_key is the published TEST ONLY key 'z3_executor'"):
        verify_g0a(run.root, run.writer, run.record, gate_record_id="GR-G0a-gates", opened_at=T0, at=T1,
                   countersigner=run.z3())
    assert run.record["gate_records"] == []
    run.g0a()
    frank, real = Approver("frank", "app_owner", key("frank")), Ed25519PrivateKey.generate()
    for approver, z3, message in ((frank, real, "the key of approver frank is the published TEST ONLY key 'frank'"),
                                  (Approver("frank", "app_owner", real), key("z3_executor"), "z3_key is the published TEST ONLY key")):
        try:
            decide_g1(run.root, run.writer, run.record, invariants=INVARIANTS, approvers=[approver], gate_record_id="GR-G1-gates",
                      opened_at=T2, at=T3, countersigner=run.z3(z3))
        except ValueError as refused:
            assert message in str(refused)
        except Exception as exc:  # noqa: BLE001 -- e.g. the countersigner's own check (#216): that is past the key check
            pytest.fail(f"G1 went past the TEST ONLY key check and stopped later: {exc!r}")
        else:
            pytest.fail("G1 took a TEST ONLY key without being asked to")
    assert [g["gate"] for g in run.record["gate_records"]] == ["G0a"]


def test_a_key_of_ones_own_is_not_a_test_key():
    assert keyreg.test_only_private_name(Ed25519PrivateKey.generate()) is None
    assert keyreg.test_only_private_name(key("z3_executor")) == "z3_executor" and keyreg.test_only_private_name(key("org_root")) == "org_root"
    registry = load(ROOT, "key-registry.yaml")
    assert keyreg.test_only_keys(registry)[0] == "org_root" and len(keyreg.test_only_keys(registry)) == 1 + len(registry["entries"])
    own = Ed25519PrivateKey.generate()
    registry["org_root_public_key"] = crypto.b64(crypto.raw_public(own))
    registry["entries"] = [{**entry(registry, "frank"), "public_key": crypto.b64(crypto.raw_public(own))}]
    assert keyreg.test_only_keys(registry) == []


def cli(tmp_path, *extra):
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    return subprocess.run(
        [sys.executable, "-m", "vibecheck", "run", "init", "--root", str(ROOT), "--run-id", "run-2026-12-07-keys",
         "--repo-commit", "0123456789abcdef0123456789abcdef01234567", "--trigger", "manual", "--out", str(tmp_path / "run.json"),
         "--audit-log", str(tmp_path / "audit.jsonl"), "--z3-key", str(Z3_KEY), "--anchor-state", str(tmp_path / "z3-state.json"),
         "--at", "2026-12-07T10:00:00+08:00", *extra], cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)


def test_the_cli_refuses_a_test_key_as_the_z3_key(tmp_path):
    refused = cli(tmp_path)
    assert refused.returncode == 2 and "--z3-key is the published TEST ONLY key 'z3_executor'" in refused.stderr
    assert not (tmp_path / "audit.jsonl").exists() and not (tmp_path / "run.json").exists()
    allowed = cli(tmp_path, "--allow-test-keys")
    assert (allowed.returncode, allowed.stderr) == (0, "") and (tmp_path / "audit.jsonl").exists()


# ---------------------------------------------------------------- the same answers as the validator
def validator_codes(root, group):
    R, c = Report(), Ctx(load_bundle(root))
    group(R, c)
    return {i.code for i in R.errors}


PARITY = [
    ("valid", lambda root: None),
    ("missing", lambda root: edit_engagement(root, lambda d: None, signers=("frank",))),
    ("extra", lambda root: edit_engagement(root, lambda d: None, signers=("frank", "carol", "alice"))),
    ("role", lambda root: edit_engagement(root, lambda d: d["signatories"][0].update(role="management"))),
    *[(f"registry-{i}", change) for i, (_, change) in enumerate(REGISTRY)],
]


@pytest.mark.parametrize("name,change", PARITY, ids=[p[0] for p in PARITY])
def test_the_runtime_and_the_validator_find_the_same_documents_at_fault(tmp_path, name, change):
    root = fresh_engagement(tmp_path)
    change(root)
    engagement, registry, toolkit = (load(root, n) for n in ("engagement.yaml", "key-registry.yaml", "toolkit.yaml"))
    kr = validator_codes(root, g_key_registry) & {"E-KR-ROOT-PIN", "E-KR-ROOT-SIG", "E-KR-ROLLBACK", "E-KR-LOCATION"}
    names = {"registry_root_pin": "E-KR-ROOT-PIN", "registry_root_signature": "E-KR-ROOT-SIG",
             "registry_rollback": "E-KR-ROLLBACK", "registry_location": "E-KR-LOCATION"}
    assert {names[p] for p in registry_problems(registry, toolkit)} == kr

    signed = validator_codes(root, lambda R, c: check_signed_doc(R, c, "engagement.yaml", c.engagement, c.engagement["signatories"]))
    per_signature, missing = signatory_problems(registry, signing_payload(engagement), engagement["signatures"],
                                                engagement["signatories"], parse_dt(engagement["issued_at"]))
    found = {reason.split(":")[0] for reasons_ in per_signature for reason in reasons_} | {m.split(":")[0] for m in missing}
    wanted = {"E-SIG-EXTRA": "unexpected_signer", "E-SIG-MISSING": "missing_signatory", "E-SIG-ROLE": "role_mismatch"}
    assert found == {wanted[code] for code in signed if code in wanted}
