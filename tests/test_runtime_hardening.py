# SPDX-License-Identifier: Apache-2.0
"""Regression tests for the 2026-12-07 review, runtime findings R7, R8 and R12.

R7: the fencing token went no further than the dispatch journal; the sender never saw it and there was no egress check.
R8: a private key could only be an unencrypted PEM.
R12: lease_seconds was not validated, an operation ID was shared by every run and job, and the G1 invariants path could
leave the root.
"""

import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_gate_writer import T2, T3, Approver, Run, fresh_engagement, key
from test_run_init import ROOT, bundle_copy
from vchlib import crypto as ref_crypto

from vibecheck import __main__ as cli
from vibecheck.executor.dispatch import DispatchJournal, Operation, OperationMismatch, Sent
from vibecheck.executor.ledger import SqliteJobLedger, StaleLease
from vibecheck.gates import decide_g1
from vibecheck.keys import crypto

LONG = 3600
PASSPHRASE = b"correct horse battery staple"


def pem(tmp_path, *, passphrase=None, name="key.pem", private=None):
    private = private or Ed25519PrivateKey.generate()
    protection = serialization.BestAvailableEncryption(passphrase) if passphrase else serialization.NoEncryption()
    path = tmp_path / name
    path.write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, protection))
    return path, crypto.b64(crypto.raw_public(private))


# --- R8: encrypted private keys -------------------------------------------------------------------------------------

@pytest.mark.parametrize("module", [crypto, ref_crypto], ids=["runtime", "reference"])
def test_an_encrypted_key_opens_with_its_passphrase(tmp_path, module):
    path, public = pem(tmp_path, passphrase=PASSPHRASE)
    try:
        loaded = module.load_private_pem(path, PASSPHRASE)
    except Exception as exc:  # noqa: BLE001 - any failure to open it is the defect
        pytest.fail(f"an encrypted PEM did not open with its passphrase: {exc!r}")
    assert module.b64(module.raw_public(loaded)) == public


@pytest.mark.parametrize("module", [crypto, ref_crypto], ids=["runtime", "reference"])
def test_an_encrypted_key_without_a_passphrase_says_so(tmp_path, module):
    path, _ = pem(tmp_path, passphrase=PASSPHRASE)
    for missing in (None, b""):
        try:
            module.load_private_pem(path, missing)
        except Exception as exc:  # noqa: BLE001 - the kind and the message are what is asserted
            assert isinstance(exc, module.KeyPassphraseRequired), repr(exc)
            assert "encrypted and needs a passphrase" in str(exc)
        else:
            pytest.fail("an encrypted key opened without a passphrase")


@pytest.mark.parametrize("module", [crypto, ref_crypto], ids=["runtime", "reference"])
def test_a_wrong_passphrase_is_refused_without_naming_it(tmp_path, module):
    path, _ = pem(tmp_path, passphrase=PASSPHRASE)
    with pytest.raises(ValueError, match="wrong passphrase") as caught:
        module.load_private_pem(path, b"not the passphrase")
    assert not isinstance(caught.value, module.KeyPassphraseRequired)
    assert "not the passphrase" not in str(caught.value)


@pytest.mark.parametrize("module", [crypto, ref_crypto], ids=["runtime", "reference"])
def test_an_unencrypted_key_still_opens_with_or_without_a_passphrase(tmp_path, module):
    path, public = pem(tmp_path)
    for password in (None, PASSPHRASE):
        try:
            loaded = module.load_private_pem(path, password)
        except Exception as exc:  # noqa: BLE001
            pytest.fail(f"an unencrypted PEM did not open (password={password!r}): {exc!r}")
        assert module.b64(module.raw_public(loaded)) == public


def test_the_legacy_openssl_header_counts_as_encrypted():
    assert crypto.is_encrypted_pem(b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n")
    assert crypto.is_encrypted_pem(b"-----BEGIN EC PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n")
    assert not crypto.is_encrypted_pem(b"-----BEGIN PRIVATE KEY-----\n")


def cli_run_init(root, tmp_path, key_path, capsys):
    """`vibecheck run init --audit-log`; returns (exit code or None, stderr, the audit events written)."""
    log = tmp_path / "audit.jsonl"
    argv = ["run", "init", "--root", str(root), "--run-id", "run-2026-12-08-key", "--repo-commit", "0" * 40,
            "--trigger", "manual", "--out", str(tmp_path / "run.json"), "--audit-log", str(log), "--z3-key", str(key_path),
            "--anchor-counter", "1", "--at", "2026-10-20T10:00:00+08:00"]
    code = None
    try:
        cli.main(argv)
    except SystemExit as exc:
        code = exc.code
    events = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []
    return code, capsys.readouterr().err, events


@pytest.fixture
def no_terminal(monkeypatch):
    monkeypatch.delenv(cli.PASSPHRASE_ENV, raising=False)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False, raising=False)

    def never(prompt):
        raise AssertionError("the passphrase prompt was shown although no terminal is attached")
    monkeypatch.setattr(cli.getpass, "getpass", never)


def test_the_cli_takes_the_passphrase_from_the_environment(tmp_path, capsys, monkeypatch, no_terminal):
    key_path, public = pem(tmp_path, passphrase=PASSPHRASE)
    monkeypatch.setenv(cli.PASSPHRASE_ENV, PASSPHRASE.decode())
    code, err, events = cli_run_init(bundle_copy(tmp_path), tmp_path, key_path, capsys)
    assert (code, err) == (None, ""), err
    anchor = [e for e in events if e["event_type"] == "audit_anchor"]
    assert len(anchor) == 1 and crypto.verify_bytes(public, crypto.anchor_payload(anchor[0]),
                                                    anchor[0]["payload"]["z3_countersignature"]["value"])


def test_the_cli_asks_for_the_passphrase_at_a_terminal(tmp_path, capsys, monkeypatch, no_terminal):
    key_path, _ = pem(tmp_path, passphrase=PASSPHRASE)
    prompts = []
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: prompts.append(prompt) or PASSPHRASE.decode())
    code, err, events = cli_run_init(bundle_copy(tmp_path), tmp_path, key_path, capsys)
    assert (code, err) == (None, ""), err
    assert len(prompts) == 1 and str(key_path) in prompts[0]
    assert [e["event_type"] for e in events].count("audit_anchor") == 1


def test_the_cli_refuses_an_encrypted_key_it_cannot_open(tmp_path, capsys, monkeypatch, no_terminal):
    key_path, _ = pem(tmp_path, passphrase=PASSPHRASE)
    root = bundle_copy(tmp_path)
    code, err, events = cli_run_init(root, tmp_path, key_path, capsys)
    assert code == 2 and "is encrypted" in err and cli.PASSPHRASE_ENV in err and events == []
    assert not (tmp_path / "run.json").exists()
    monkeypatch.setenv(cli.PASSPHRASE_ENV, "not the passphrase")
    code, err, events = cli_run_init(root, tmp_path, key_path, capsys)
    assert code == 2 and "wrong passphrase" in err and "not the passphrase" not in err and events == []
    assert "Traceback" not in err


def test_the_cli_warns_about_an_unencrypted_key_that_is_not_a_test_key(tmp_path, capsys, no_terminal):
    key_path, _ = pem(tmp_path)
    code, err, events = cli_run_init(bundle_copy(tmp_path), tmp_path, key_path, capsys)
    assert code is None and "is not encrypted" in err and str(key_path) in err
    assert [e["event_type"] for e in events].count("audit_anchor") == 1


# --- R12: lease length ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("bad", [-1, 1.9, True, "30", None], ids=repr)
def test_a_lease_length_that_is_not_a_whole_number_of_seconds_is_refused(tmp_path, bad):
    with pytest.raises(ValueError, match="lease_seconds must be"):
        SqliteJobLedger(tmp_path / "ledger.sqlite", lease_seconds=bad)
    assert not (tmp_path / "ledger.sqlite").exists()


def test_whole_lease_lengths_are_accepted(tmp_path):
    for seconds in (0, 1, LONG):
        try:
            SqliteJobLedger(tmp_path / f"ledger-{seconds}.sqlite", lease_seconds=seconds)
        except ValueError as exc:
            pytest.fail(f"a lease of {seconds} seconds was refused: {exc}")


# --- R7: the fencing token reaches the sender, and the ledger answers the egress check ---------------------------------

def test_the_sender_is_handed_the_lease_and_its_fencing_token(tmp_path):
    path = tmp_path / "z3.sqlite"
    SqliteJobLedger(path, lease_seconds=0).claim("run-1", "job-1", "worker-a", None)        # expires at once
    lease = SqliteJobLedger(path, lease_seconds=LONG).claim("run-1", "job-1", "worker-b", None)
    seen = []

    def send(*args):
        seen.append(args)
        return Sent("cas://response", 0.1)
    DispatchJournal(path).dispatch(lease, Operation("op-1", idempotent=False, reserved_usd=1.0), send)
    assert seen == [(lease,)] and seen[0][0].fencing_token == 2


def test_the_egress_check_passes_only_the_live_lease(tmp_path):
    path = tmp_path / "z3.sqlite"
    old = SqliteJobLedger(path, lease_seconds=0).claim("run-1", "job-1", "worker-a", None)
    ledger = SqliteJobLedger(path, lease_seconds=LONG)
    live = ledger.claim("run-1", "job-1", "worker-b", None)
    assert ledger.check(live) is None
    with pytest.raises(StaleLease):
        ledger.check(old)
    with pytest.raises(StaleLease):
        ledger.check(type(live)(live.run_id, live.job_id, "worker-a", live.fencing_token, live.lease_expires_at))
    with pytest.raises(StaleLease):
        ledger.check(type(live)("run-1", "job-other", live.holder, live.fencing_token, live.lease_expires_at))
    ledger.renew(live)                       # the check left no transaction open and wrote nothing
    assert ledger.lookup("run-1", "job-1").fencing_token == 2
    ledger.complete(live, "cas://result")
    with pytest.raises(StaleLease):
        ledger.check(live)                   # a finished job lets nothing more out


def test_an_expired_lease_fails_the_egress_check(tmp_path):
    ledger = SqliteJobLedger(tmp_path / "z3.sqlite", lease_seconds=0)
    lease = ledger.claim("run-1", "job-1", "worker-a", None)
    with pytest.raises(StaleLease):
        ledger.check(lease)


# --- R12: an operation ID belongs to one job ---------------------------------------------------------------------------

def two_jobs(tmp_path, second=("run-2", "job-1")):
    path = tmp_path / "z3.sqlite"
    ledger = SqliteJobLedger(path, lease_seconds=LONG)
    return DispatchJournal(path), ledger.claim("run-1", "job-1", "worker-a", None), ledger.claim(*second, "worker-b", None)


@pytest.mark.parametrize("second", [("run-2", "job-1"), ("run-1", "job-2")], ids=["another-run", "another-job"])
def test_another_job_is_not_answered_with_the_result_of_a_reused_operation_id(tmp_path, second):
    journal, first, other = two_jobs(tmp_path, second)
    operation = Operation("op-1", idempotent=False, reserved_usd=1.0)
    journal.dispatch(first, operation, lambda _lease: Sent("cas://first-job", 0.5))
    sent = []
    try:
        result = journal.dispatch(other, operation, lambda _lease: sent.append("sent") or Sent("cas://other-job", 0.5))
    except OperationMismatch as exc:
        assert "run-1/job-1" in str(exc)
    else:
        pytest.fail(f"{second} was handed {result.response_ref} for an operation ID first used by run-1/job-1")
    assert sent == []
    assert journal.status("op-1").response_ref == "cas://first-job"


def test_an_operation_id_cannot_change_from_a_write_to_a_read(tmp_path):
    # an unknown write re-dispatched as "idempotent" would be sent again without reconciliation
    journal, lease, _ = two_jobs(tmp_path)

    def crash(_lease):
        raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        journal.dispatch(lease, Operation("op-1", idempotent=False, reserved_usd=1.0), crash)
    sent = []
    with pytest.raises(OperationMismatch):
        journal.dispatch(lease, Operation("op-1", idempotent=True, reserved_usd=1.0),
                         lambda _lease: sent.append("again") or Sent("cas://dup", 0.0))
    assert sent == [] and journal.status("op-1").state == "outcome_unknown"


def test_the_same_job_still_gets_its_recorded_result(tmp_path):
    journal, lease, _ = two_jobs(tmp_path)
    operation = Operation("op-1", idempotent=False, reserved_usd=1.0)
    journal.dispatch(lease, operation, lambda _lease: Sent("cas://first", 0.5))
    try:
        again = journal.dispatch(lease, operation, lambda _lease: Sent("cas://dup", 0.5))
    except OperationMismatch as exc:
        pytest.fail(f"the job was refused its own operation: {exc}")
    assert again.response_ref == "cas://first"


# --- R12: the G1 invariants stay inside the root -------------------------------------------------------------------------

def g1(run, invariants):
    return decide_g1(run.root, run.writer, run.record, invariants=invariants, approvers=[Approver("frank", "app_owner", key("frank"))],
                     gate_record_id="GR-G1-gates", opened_at=T2, at=T3, anchor_counter=run.next_counter(),
                     z3_key=key("z3_executor"), allow_test_keys=True)


@pytest.mark.parametrize("how", ["dotdot", "absolute", "symlink"])
def test_g1_does_not_read_or_rewrite_invariants_outside_the_root(tmp_path, how):
    run = Run(fresh_engagement(tmp_path))
    run.claim()
    run.g0a()
    outside = tmp_path / "outside.yaml"
    outside.write_bytes((run.root / "docs/examples/invariants.yaml").read_bytes())
    before, events, record = outside.read_bytes(), run.log.read_bytes(), json.dumps(run.record, sort_keys=True)
    if how == "symlink":
        (run.root / "docs/examples/linked.yaml").symlink_to(outside)
    given = {"dotdot": "../outside.yaml", "absolute": str(outside), "symlink": "docs/examples/linked.yaml"}[how]
    with pytest.raises(ValueError, match="is not a path inside"):
        g1(run, given)
    assert outside.read_bytes() == before and run.log.read_bytes() == events
    assert json.dumps(run.record, sort_keys=True) == record


def test_g1_still_takes_a_path_under_the_root(tmp_path):
    run = Run(fresh_engagement(tmp_path))
    run.claim()
    run.g0a()
    try:
        gate_record = g1(run, "docs/examples/invariants.yaml")
    except ValueError as exc:
        pytest.fail(f"a path under the root was refused: {exc}")
    assert gate_record["outcome"] == "APPROVED"
    assert run.record["config_refs"]["invariants"]["path"] == "docs/examples/invariants.yaml"
    assert ROOT != run.root
