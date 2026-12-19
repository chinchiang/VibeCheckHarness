# SPDX-License-Identifier: Apache-2.0
"""Regression tests for separate-process Z3 countersigner (BL-36) and engagement-isolated CAS (BL-29; #146)."""

from __future__ import annotations

import base64
import json
import secrets
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from vibecheck.audit import (
    AnchorRejected,
    AuditWriter,
    CountersignRequest,
    LocalCountersigner,
    SubprocessCountersigner,
    Z3Unavailable,
)
from vibecheck.audit.subprocess_z3 import PASSPHRASE_ENV
from vibecheck.keys import crypto
from vibecheck.lite import generate_encrypted_key
from vibecheck.store import (
    FilesystemContentStore,
    IntegrityError,
    LocalKekProvider,
    NotFound,
    ReferenceExpired,
)

ROOT = Path(__file__).resolve().parents[1]
TEST_Z3_KEY = ROOT / "tests" / "fixtures" / "TEST_ONLY_private_keys" / "z3_executor.TEST_ONLY.pem"
PASS = b"z3-subprocess-secret-passphrase"
T0 = "2026-10-01T10:00:00+00:00"
T1 = "2026-10-01T10:05:00+00:00"


# ================================================================ Z3 subprocess countersigner (BL-36)
def test_subprocess_countersigner_isolates_key_and_signs_anchors(tmp_path: Path) -> None:
    key_path = tmp_path / "z3-executor.pem"
    z3_key = generate_encrypted_key(key_path, PASS)
    z3_pub_b64 = crypto.b64(crypto.raw_public(z3_key))
    state_path = tmp_path / "z3.state.json"

    cs = SubprocessCountersigner(state_path, key_path, env={PASSPHRASE_ENV: PASS.decode("utf-8")})
    assert not hasattr(cs, "key")

    log_path = tmp_path / "audit.jsonl"
    writer = AuditWriter(log_path, run_id="run-2026-10-01-001", engagement_id="eng-z3-001", data_class="C")
    writer.append("run_created", ts=T0, actor={"kind": "system", "id": "run-controller"}, node="START", zone="Z1",
                  idempotency_key="run-2026-10-01-001:START:1",
                  payload={"run_kind": "initial", "trigger": "manual", "repo_commit": "0" * 40, "baseline_run_id": None})
    anchor_ref = writer.anchor(ts=T0, node="START", zone="Z1", reason="run_created", countersigner=cs)
    assert anchor_ref["seq"] == 2

    lines = [json.loads(ln) for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    anchor_event = lines[-1]
    assert anchor_event["payload"]["anchor_counter"] == 1
    sig = anchor_event["payload"]["z3_countersignature"]
    assert sig["signer"] == crypto.ANCHOR_SIGNER
    assert crypto.verify_bytes(z3_pub_b64, crypto.anchor_payload(anchor_event), sig["value"])


def test_subprocess_countersigner_idempotent_retry_and_no_retry_on_reject(tmp_path: Path) -> None:
    key_path = tmp_path / "z3-executor.pem"
    generate_encrypted_key(key_path, PASS)
    state_path = tmp_path / "z3.state.json"

    # Wrapper script: fails once on first attempt (simulating transient crash), succeeds on retry, counts invocations.
    count_file = tmp_path / "calls.txt"
    wrapper = tmp_path / "flaky_z3.py"
    wrapper.write_text(
        "import pathlib, subprocess, sys\n"
        f"cf = pathlib.Path({str(count_file)!r})\n"
        "n = int(cf.read_text()) + 1 if cf.exists() else 1\n"
        "cf.write_text(str(n))\n"
        "if n == 1:\n"
        "    sys.exit(1)\n"
        f"proc = subprocess.run([sys.executable, '-m', 'vibecheck.audit.subprocess_z3', '--state', {str(state_path)!r}, '--key', {str(key_path)!r}], input=sys.stdin.read(), text=True, capture_output=True)\n"
        "sys.stdout.write(proc.stdout)\n"
        "sys.exit(proc.returncode)\n",
        encoding="utf-8",
    )

    cs = SubprocessCountersigner(
        state_path,
        key_path,
        max_retries=2,
        retry_delay_s=0.0,
        env={PASSPHRASE_ENV: PASS.decode("utf-8")},
        command=[sys.executable, str(wrapper)],
    )
    from vibecheck.audit.countersign import sha256_text

    rid = "run-2026-10-01-002"
    draft = {
        "seq": 1, "ts": T0, "run_id": rid, "engagement_id": "eng-z3-002", "data_class": "C",
        "event_type": "audit_anchor", "actor": {"kind": "system", "id": "audit-writer"},
        "node": "START", "zone": "Z1", "idempotency_key": f"{rid}:anchor:1",
        "prev_hash": sha256_text(rid),
        "payload": {"reason": "run_created", "anchor_counter": None, "z3_countersignature": None},
    }
    req = CountersignRequest(engagement_id="eng-z3-002", run_id=rid, seq=1, draft_anchor_event=draft, lines_since_last_anchor=[])
    resp1 = cs.countersign(req, timeout_s=10.0)
    assert resp1.anchor_counter == 1
    assert int(count_file.read_text()) == 2  # failed once, succeeded on retry

    # Retrying the same request with a newer ts returns the exact same counter, sig, and original ts (idempotent!)
    draft_retry = {**draft, "ts": T1}
    req_retry = CountersignRequest(engagement_id="eng-z3-002", run_id=rid, seq=1, draft_anchor_event=draft_retry, lines_since_last_anchor=[])
    resp2 = cs.countersign(req_retry, timeout_s=10.0)
    assert resp2 == resp1

    # AnchorRejected must NOT be retried (only 1 invocation)
    calls_before = int(count_file.read_text())
    bad_draft = {**draft, "seq": 2, "prev_hash": "sha256:" + "f" * 64}
    bad_req = CountersignRequest(engagement_id="eng-z3-002", run_id=rid, seq=2, draft_anchor_event=bad_draft, lines_since_last_anchor=[])
    with pytest.raises(Exception) as exc_rej:
        cs.countersign(bad_req, timeout_s=10.0)
    assert isinstance(exc_rej.value, AnchorRejected) and exc_rej.value.reason == "chain_mismatch"
    assert int(count_file.read_text()) == calls_before + 1


def test_subprocess_countersigner_timeout_and_test_key_guard(tmp_path: Path) -> None:
    slow = tmp_path / "slow.py"
    slow.write_text("import time; time.sleep(5)\n", encoding="utf-8")
    cs_slow = SubprocessCountersigner(
        tmp_path / "s.json",
        tmp_path / "k.pem",
        max_retries=0,
        command=[sys.executable, str(slow)],
    )
    req = CountersignRequest(engagement_id="eng-1", run_id="run-1", seq=1, draft_anchor_event={}, lines_since_last_anchor=[])
    with pytest.raises(Z3Unavailable) as exc_to:
        cs_slow.countersign(req, timeout_s=0.1)
    assert "timed out" in str(exc_to.value)

    # Published TEST ONLY key refused unless allow_test_keys=True
    cs_test = SubprocessCountersigner(tmp_path / "s2.json", TEST_Z3_KEY, max_retries=0, allow_test_keys=False)
    with pytest.raises(Exception) as exc_tk:
        cs_test.countersign(req, timeout_s=10.0)
    assert isinstance(exc_tk.value, Z3Unavailable) and "TEST ONLY" in str(exc_tk.value)


def test_subprocess_countersigner_concurrent_runs_have_consecutive_counters(tmp_path: Path) -> None:
    key_path = tmp_path / "z3-executor.pem"
    generate_encrypted_key(key_path, PASS)
    state_path = tmp_path / "z3.state.json"

    def anchor_one(idx: int) -> int:
        rid = f"run-2026-10-01-{idx:03d}"
        cs = SubprocessCountersigner(state_path, key_path, env={PASSPHRASE_ENV: PASS.decode("utf-8")})
        writer = AuditWriter(tmp_path / f"{rid}.jsonl", run_id=rid, engagement_id="eng-conc", data_class="C")
        writer.append("run_created", ts=T0, actor={"kind": "system", "id": "run-controller"}, node="START", zone="Z1",
                      idempotency_key=f"{rid}:START:1",
                      payload={"run_kind": "initial", "trigger": "manual", "repo_commit": "0" * 40, "baseline_run_id": None})
        writer.anchor(ts=T0, node="START", zone="Z1", reason="run_created", countersigner=cs)
        lines = [json.loads(ln) for ln in (tmp_path / f"{rid}.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
        return int(lines[-1]["payload"]["anchor_counter"])

    with ThreadPoolExecutor(max_workers=4) as pool:
        counters = sorted(pool.map(anchor_one, range(1, 5)))
    assert counters == [1, 2, 3, 4]


# ================================================================ Engagement-isolated CAS (BL-29)
def test_cas_engagement_isolation_and_hash_not_authorization(tmp_path: Path) -> None:
    kek = LocalKekProvider(secrets.token_bytes(32))
    assert kek._kek_for("eng-alpha") != kek._kek_for("eng-beta")
    store_a = FilesystemContentStore(tmp_path, engagement_id="eng-alpha", kek_provider=kek)
    store_b = FilesystemContentStore(tmp_path, engagement_id="eng-beta", kek_provider=kek)

    payload = b"confidential-source-slice-bytes"
    ref = store_a.put(payload, "application/octet-stream", "C", 30, "run-1", "W0", now="2026-10-01T00:00:00+00:00")
    assert store_a.exists(ref)
    assert not store_b.exists(ref)
    assert store_a.get(ref, "run-1", now="2026-10-10T00:00:00+00:00") == payload

    # Cross-engagement read fails with NotFound
    with pytest.raises(NotFound):
        store_b.get(ref, "run-1", now="2026-10-10T00:00:00+00:00")

    # Even if an attacker copies the raw ciphertext into eng-beta and adds a ref, AAD/KEK binding rejects it with IntegrityError!
    hex_d = ref.removeprefix("sha256:")
    src_obj = store_a.root / "sha256" / hex_d[:2] / hex_d[2:4] / hex_d
    dst_obj = store_b.root / "sha256" / hex_d[:2] / hex_d[2:4] / hex_d
    dst_obj.parent.mkdir(parents=True, exist_ok=True)
    dst_obj.write_bytes(src_obj.read_bytes())
    store_b.put(b"dummy", "text/plain", "P", 30, "run-b", "W0", now="2026-10-01T00:00:00+00:00")
    # Create a ref in eng-beta pointing at the stolen ciphertext
    b_ref_dir = store_b.root / "refs" / hex_d[:2] / hex_d[2:4] / hex_d
    b_ref_dir.mkdir(parents=True, exist_ok=True)
    (b_ref_dir / "run-b.stolen.json").write_text(json.dumps({
        "ref_id": "stolen", "engagement_id": "eng-beta", "run_id": "run-b", "producer_node": "W0",
        "media_type": "application/octet-stream", "data_class": "C",
        "retention_starts_at": "2026-10-01T00:00:00+00:00", "retention_days": 30,
        "legal_hold": False, "created_at": "2026-10-01T00:00:00+00:00", "revoked_at": None,
    }), encoding="utf-8")
    with pytest.raises(IntegrityError):
        store_b.get(ref, "run-b", now="2026-10-10T00:00:00+00:00")

    # Hash is NOT authorization: another run in the SAME engagement without a ref gets ReferenceExpired
    with pytest.raises(ReferenceExpired):
        store_a.get(ref, "run-2", now="2026-10-10T00:00:00+00:00")


def test_cas_tamper_detection_and_kek_destruction(tmp_path: Path) -> None:
    kek = LocalKekProvider(secrets.token_bytes(32))
    store = FilesystemContentStore(tmp_path, engagement_id="eng-tamper", kek_provider=kek)
    ref = store.put(b"integrity-sensitive-data", "text/plain", "C", 30, "run-1", "W1", now="2026-10-01T00:00:00+00:00")

    # Flip 1 byte in stored ciphertext (N-23) -> IntegrityError
    hex_d = ref.removeprefix("sha256:")
    obj_path = store.root / "sha256" / hex_d[:2] / hex_d[2:4] / hex_d
    orig = obj_path.read_text(encoding="utf-8")
    env = json.loads(orig)
    ct = bytearray(base64.b64decode(env["ciphertext"]))
    ct[0] ^= 0x01
    env["ciphertext"] = base64.b64encode(bytes(ct)).decode("ascii")
    obj_path.write_text(json.dumps(env), encoding="utf-8")
    with pytest.raises(IntegrityError):
        store.get(ref, "run-1", now="2026-10-05T00:00:00+00:00")

    # Restore valid object, then destroy engagement KEK -> NotFound
    obj_path.write_text(orig, encoding="utf-8")
    assert store.get(ref, "run-1", now="2026-10-05T00:00:00+00:00") == b"integrity-sensitive-data"
    kek.destroy("eng-tamper")
    with pytest.raises(NotFound):
        store.get(ref, "run-1", now="2026-10-05T00:00:00+00:00")


def test_cas_independent_lifecycle_refs_legal_hold_and_gc(tmp_path: Path) -> None:
    kek = LocalKekProvider(secrets.token_bytes(32))
    store = FilesystemContentStore(tmp_path, engagement_id="eng-gc", kek_provider=kek)
    data = b"shared-artifact-content"

    # Put same content twice with different retention_days and runs -> same ref, independent lifecycle
    ref1 = store.put(data, "application/json", "C", 10, "run-short", "W1", now="2026-10-01T00:00:00+00:00")
    ref2 = store.put(data, "application/json", "P", 60, "run-long", "W1", legal_hold=True, now="2026-10-01T00:00:00+00:00")
    assert ref1 == ref2

    # After 15 days: run-short is expired (ReferenceExpired), run-long still readable!
    with pytest.raises(ReferenceExpired):
        store.get(ref1, "run-short", now="2026-10-16T00:00:00+00:00")
    assert store.get(ref1, "run-long", now="2026-10-16T00:00:00+00:00") == data

    # GC at day 15: deletes run-short's expired ref, skips run-long (legal_hold), keeps ciphertext
    rep1 = store.gc("2026-10-16T00:00:00+00:00")
    assert rep1.references_deleted == 1
    assert rep1.contents_deleted == 0
    assert rep1.skipped_legal_hold == 1
    assert store.exists(ref1)

    # Even at day 90, legal_hold protects run-long's ref and ciphertext
    rep2 = store.gc("2026-12-30T00:00:00+00:00")
    assert rep2.references_deleted == 0
    assert rep2.contents_deleted == 0
    assert rep2.skipped_legal_hold == 1
    assert store.exists(ref1)

    # Release legal_hold and revoke/expire -> GC deletes both ref and ciphertext
    store.set_legal_hold(ref1, "run-long", False)
    store.revoke(ref1, "run-long", now="2026-12-30T00:00:00+00:00")
    with pytest.raises(ReferenceExpired):
        store.get(ref1, "run-long", now="2026-10-10T00:00:00+00:00")
    rep3 = store.gc("2026-12-30T00:00:00+00:00")
    assert rep3.references_deleted == 1
    assert rep3.contents_deleted == 1
    assert rep3.skipped_legal_hold == 0
    assert not store.exists(ref1)


# ================================================================ lifecycle references are authenticated (review of #146: C1, C2)
def _ref_dir(store: FilesystemContentStore, ref: str) -> Path:
    hex_d = ref.removeprefix("sha256:")
    return store.root / "refs" / hex_d[:2] / hex_d[2:4] / hex_d


def _read_or_error(store: FilesystemContentStore, ref: str, run_id: str, now: str) -> object:
    """The bytes read, or the CAS error class raised; anything else is a failed assertion."""
    try:
        return store.get(ref, run_id, now=now)
    except (IntegrityError, ReferenceExpired, NotFound) as exc:
        return type(exc)
    except Exception as exc:
        pytest.fail(f"unexpected {type(exc).__name__}: {exc}")


def test_cas_forged_or_edited_lifecycle_reference_is_rejected(tmp_path: Path) -> None:
    kek = LocalKekProvider(secrets.token_bytes(32))
    store = FilesystemContentStore(tmp_path, engagement_id="eng-refs", kek_provider=kek)
    day0, day5, day60 = "2026-10-01T00:00:00+00:00", "2026-10-06T00:00:00+00:00", "2026-11-30T00:00:00+00:00"
    ref = store.put(b"run-1 only", "text/plain", "C", 30, "run-1", "W1", now=day0)
    (own,) = _ref_dir(store, ref).glob("run-1.*.json")
    original = own.read_text(encoding="utf-8")

    # C1: a copy of run-1's reference renamed to run-2 does not let run-2 read
    forged = json.loads(original)
    forged["run_id"], forged["ref_id"] = "run-2", "forged"
    (_ref_dir(store, ref) / "run-2.forged.json").write_text(json.dumps(forged), encoding="utf-8")
    assert _read_or_error(store, ref, "run-2", day5) is IntegrityError
    (_ref_dir(store, ref) / "run-2.forged.json").unlink()

    # C2: an expired reference cannot be reopened by editing its retention on disk
    assert _read_or_error(store, ref, "run-1", day60) is ReferenceExpired
    edited = json.loads(original)
    edited["retention_days"] = 100000
    own.write_text(json.dumps(edited), encoding="utf-8")
    assert _read_or_error(store, ref, "run-1", day60) is IntegrityError
    own.write_text(original, encoding="utf-8")
    assert _read_or_error(store, ref, "run-1", day5) == b"run-1 only"

    # a genuine reference of run-2 to another object does not carry over to this object
    other = store.put(b"run-2 content", "text/plain", "C", 30, "run-2", "W1", now=day0)
    (theirs,) = _ref_dir(store, other).glob("run-2.*.json")
    (_ref_dir(store, ref) / theirs.name).write_text(theirs.read_text(encoding="utf-8"), encoding="utf-8")
    assert _read_or_error(store, ref, "run-2", day5) is IntegrityError
    assert _read_or_error(store, other, "run-2", day5) == b"run-2 content"


def test_cas_gc_does_not_act_on_a_tampered_reference(tmp_path: Path) -> None:
    kek = LocalKekProvider(secrets.token_bytes(32))
    store = FilesystemContentStore(tmp_path, engagement_id="eng-gc-tamper", kek_provider=kek)
    day0, day5 = "2026-10-01T00:00:00+00:00", "2026-10-06T00:00:00+00:00"
    ref = store.put(b"keep me", "text/plain", "C", 30, "run-1", "W1", now=day0)
    (own,) = _ref_dir(store, ref).glob("run-1.*.json")
    original = own.read_text(encoding="utf-8")
    shortened = json.loads(original)
    shortened["retention_days"] = 1
    own.write_text(json.dumps(shortened), encoding="utf-8")
    report = store.gc(day5)
    assert (report.references_deleted, report.contents_deleted) == (0, 0)
    assert store.exists(ref) and own.is_file()
    own.write_text(original, encoding="utf-8")
    assert _read_or_error(store, ref, "run-1", day5) == b"keep me"


def test_cas_reference_key_is_bound_to_the_engagement_kek(tmp_path: Path) -> None:
    master = secrets.token_bytes(32)
    store = FilesystemContentStore(tmp_path, engagement_id="eng-key", kek_provider=LocalKekProvider(master))
    day0, day5 = "2026-10-01T00:00:00+00:00", "2026-10-06T00:00:00+00:00"
    ref = store.put(b"content", "text/plain", "C", 30, "run-1", "W1", now=day0)
    key_file = store.root / "refs.key"
    assert key_file.is_file()

    # not over-tightened: a second store object over the same root and KEK reads, revokes and holds as before
    again = FilesystemContentStore(tmp_path, engagement_id="eng-key", kek_provider=LocalKekProvider(master))
    assert _read_or_error(again, ref, "run-1", day5) == b"content"
    again.set_legal_hold(ref, "run-1", True)
    assert _read_or_error(store, ref, "run-1", day5) == b"content"
    again.set_legal_hold(ref, "run-1", False)
    again.revoke(ref, "run-1", now=day5)
    assert _read_or_error(store, ref, "run-1", day5) is ReferenceExpired

    # a replaced or removed key file does not make the old references trusted
    ref2 = store.put(b"second", "text/plain", "C", 30, "run-1", "W1", now=day0)
    saved = key_file.read_bytes()
    key_file.write_bytes(base64.b64encode(secrets.token_bytes(60)))
    assert _read_or_error(store, ref2, "run-1", day5) is IntegrityError
    key_file.unlink()
    assert _read_or_error(store, ref2, "run-1", day5) is IntegrityError
    try:                                   # a new put must not mint a fresh key next to references made under the old one
        store.put(b"third", "text/plain", "C", 30, "run-1", "W1", now=day0)
    except IntegrityError:
        pass
    else:
        pytest.fail("put regenerated the reference key while references exist")
    assert not key_file.exists()
    key_file.unlink(missing_ok=True)
    key_file.write_bytes(saved)
    assert _read_or_error(store, ref2, "run-1", day5) == b"second"


# ================================================================ #156 review follow-ups (C3-C6, Z1/Z2/Z4, S3)
def test_c3_kek_destruction_persists_across_reconstructed_providers(tmp_path: Path) -> None:
    master = secrets.token_bytes(32)
    tombstones = tmp_path / "tombstones"
    kek1 = LocalKekProvider(master, tombstone_dir=tombstones)
    store1 = FilesystemContentStore(tmp_path / "cas", engagement_id="eng-c3", kek_provider=kek1)
    ref = store1.put(b"ephemeral-secret", "text/plain", "C", 30, "run-1", "W0", now=T0)
    assert store1.get(ref, "run-1", now=T1) == b"ephemeral-secret"

    kek1.destroy("eng-c3")
    # Reconstruct a brand-new provider with the same master key (simulating process restart)
    kek2 = LocalKekProvider(master, tombstone_dir=tombstones)
    store2 = FilesystemContentStore(tmp_path / "cas", engagement_id="eng-c3", kek_provider=kek2)
    with pytest.raises(Exception) as exc:
        store2.get(ref, "run-1", now=T1)
    assert isinstance(exc.value, NotFound)


def test_c4_cas_concurrent_put_put_and_put_gc(tmp_path: Path) -> None:
    master = secrets.token_bytes(32)
    kek = LocalKekProvider(master, tombstone_dir=tmp_path / "tomb")
    store = FilesystemContentStore(tmp_path / "cas", engagement_id="eng-c4", kek_provider=kek)
    day0, day40 = "2026-10-01T00:00:00+00:00", "2026-11-10T00:00:00+00:00"
    payload = b"concurrent-shared-blob"
    # Seed an already-expired ref so gc has real work to do concurrently with fresh puts.
    store.put(payload, "application/octet-stream", "C", 1, "run-old", "W0", now=day0)

    def _put_worker(idx: int) -> str:
        r = store.put(payload, "application/octet-stream", "C", 30, f"run-w-{idx}", "W0", now=day40)
        assert store.get(r, f"run-w-{idx}", now=day40) == payload
        return r

    def _gc_worker(_: int) -> None:
        store.gc(now=day40)

    with ThreadPoolExecutor(max_workers=6) as pool:
        futs = [pool.submit(_put_worker, i) for i in range(8)] + [pool.submit(_gc_worker, i) for i in range(4)]
        for f in futs:
            f.result()


def test_c5_c6_store_clock_authorized_run_and_gc_invalid_ref_count(tmp_path: Path) -> None:
    import datetime as dt

    master = secrets.token_bytes(32)
    fixed_t0 = dt.datetime(2026, 10, 1, 0, 0, 0, tzinfo=dt.timezone.utc)
    fixed_t1 = dt.datetime(2026, 10, 5, 0, 0, 0, tzinfo=dt.timezone.utc)
    current = [fixed_t0]
    store = FilesystemContentStore(
        tmp_path / "cas",
        engagement_id="eng-c5c6",
        kek_provider=LocalKekProvider(master),
        clock=lambda: current[0],
        authorized_run_id="run-auth",
    )
    ref = store.put(b"clock-data", "text/plain", "C", 30, "run-auth", "W1")
    current[0] = fixed_t1
    assert store.get(ref, "run-auth") == b"clock-data"

    # C5: caller cannot spoof another run_id on put or get when authorized_run_id is bound
    with pytest.raises(Exception) as spo_put:
        store.put(b"spoofed", "text/plain", "C", 30, "run-other", "W1")
    assert isinstance(spo_put.value, ReferenceExpired)
    with pytest.raises(Exception) as spo_exc:
        store.get(ref, "run-other")
    assert isinstance(spo_exc.value, ReferenceExpired)

    # C6: gc reports both unparseable and unauthentic references
    rdir = store.root / "refs" / ref.split(":")[1][:2] / ref.split(":")[1][2:4] / ref.split(":")[1]
    (rdir / "run-bad.corrupt.json").write_text("{not valid json", encoding="utf-8")
    (rdir / "run-bad.forged.json").write_text(json.dumps({"ref_id": "forged", "mac": "0" * 64}), encoding="utf-8")
    report = store.gc()
    assert report.invalid_references == 2


def test_z2_z4_s3_subprocess_key_protection_client_verify_and_state_integrity(tmp_path: Path) -> None:
    import os

    from vibecheck.audit import LocalCountersigner

    # Z2: unencrypted non-test key is refused by subprocess when allow_test_keys=False
    unenc_key = tmp_path / "unencrypted.pem"
    unenc_key.write_bytes(crypto.new_private_pem())
    if os.name == "posix":
        unenc_key.chmod(0o600)
    cs_unenc = SubprocessCountersigner(tmp_path / "s-unenc.json", unenc_key, max_retries=0, allow_test_keys=False)
    req = CountersignRequest(engagement_id="eng-1", run_id="run-1", seq=1, draft_anchor_event={}, lines_since_last_anchor=[])
    with pytest.raises(Exception) as exc_unenc:
        cs_unenc.countersign(req, timeout_s=10.0)
    assert isinstance(exc_unenc.value, Z3Unavailable) and "unencrypted" in str(exc_unenc.value)

    # Z2: encrypted key with permissions wider than 0600 is refused on POSIX
    enc_key = tmp_path / "wide.pem"
    z3_priv = generate_encrypted_key(enc_key, PASS)
    z3_pub_b64 = crypto.b64(crypto.raw_public(z3_priv))
    if os.name == "posix":
        enc_key.chmod(0o644)
        cs_wide = SubprocessCountersigner(
            tmp_path / "s-wide.json", enc_key, max_retries=0, allow_test_keys=False,
            env={PASSPHRASE_ENV: PASS.decode("utf-8")},
        )
        with pytest.raises(Exception) as exc_wide:
            cs_wide.countersign(req, timeout_s=10.0)
        assert isinstance(exc_wide.value, Z3Unavailable) and "0600" in str(exc_wide.value)
        enc_key.chmod(0o600)

    # Z4: client verifies countersignature with Z3 public key; forged response is rejected
    rogue = tmp_path / "rogue.py"
    rogue.write_text(
        'import json; print(json.dumps({"ok": True, "anchor_counter": 1, '
        '"countersignature": {"alg": "ed25519", "key_fingerprint": "ed25519:SHA256:fake", "value": "AAAA"}, '
        '"ts": "2026-10-01T10:00:00+00:00"}))\n',
        encoding="utf-8",
    )
    cs_rogue = SubprocessCountersigner(
        tmp_path / "s-rogue.json", enc_key, max_retries=0, z3_public_key=z3_pub_b64,
        command=[sys.executable, str(rogue)],
    )
    log_rogue = AuditWriter(tmp_path / "rogue.jsonl", run_id="run-rogue", engagement_id="eng-rogue", data_class="C")
    log_rogue.append("run_created", ts=T0, actor={"kind": "system", "id": "rc"}, node="START", zone="Z1",
                     idempotency_key="run-rogue:START:1", payload={"run_kind": "initial", "trigger": "manual", "repo_commit": "0" * 40, "baseline_run_id": None})
    with pytest.raises(Exception) as exc_z4:
        log_rogue.anchor(ts=T0, node="START", zone="Z1", reason="run_created", countersigner=cs_rogue)
    assert isinstance(exc_z4.value, Z3Unavailable) and "Z4" in str(exc_z4.value)

    # S3: tampering with countersigner state file is detected on next load
    state_s3 = tmp_path / "s3.state.json"
    cs_s3 = LocalCountersigner(state_s3, z3_priv)
    log_s3 = AuditWriter(tmp_path / "s3.jsonl", run_id="run-s3", engagement_id="eng-s3", data_class="C")
    log_s3.append("run_created", ts=T0, actor={"kind": "system", "id": "rc"}, node="START", zone="Z1",
                  idempotency_key="run-s3:START:1", payload={"run_kind": "initial", "trigger": "manual", "repo_commit": "0" * 40, "baseline_run_id": None})
    log_s3.anchor(ts=T0, node="START", zone="Z1", reason="run_created", countersigner=cs_s3)
    raw_state = json.loads(state_s3.read_text(encoding="utf-8"))
    raw_state["engagements"]["eng-s3"] = 999
    state_s3.write_text(json.dumps(raw_state), encoding="utf-8")
    with pytest.raises(Exception) as exc_s3:
        log_s3.anchor(ts=T1, node="END", zone="Z1", reason="run_completed", countersigner=cs_s3)
    assert isinstance(exc_s3.value, Z3Unavailable) and "S3" in str(exc_s3.value)

    # Retry cap test: max_retries=2 calls child process exactly 3 times
    counter_file = tmp_path / "retry-count.txt"
    counter_file.write_text("0", encoding="utf-8")
    fail_script = tmp_path / "always_fail.py"
    fail_script.write_text(
        f"import pathlib, sys; p = pathlib.Path({str(counter_file)!r}); "
        "p.write_text(str(int(p.read_text()) + 1)); sys.exit(1)\n",
        encoding="utf-8",
    )
    cs_retry = SubprocessCountersigner(
        tmp_path / "s-retry.json", enc_key, max_retries=2, retry_delay_s=0.0,
        command=[sys.executable, str(fail_script)],
    )
    with pytest.raises(Z3Unavailable):
        cs_retry.countersign(req, timeout_s=5.0)
    assert int(counter_file.read_text()) == 3


def test_z1_runtime_wiring_cas_and_anchor_rejected_in_graph(tmp_path: Path) -> None:
    from vibecheck.graph import open_run_ledger, start_run

    examples = ROOT / "docs" / "examples"
    cas_root = tmp_path / "cas-wired"
    res = start_run(
        state_dir=tmp_path / "state",
        countersigner=LocalCountersigner(tmp_path / "state-z3.json", crypto.load_private_pem(TEST_Z3_KEY)),
        run_id="run-z1-cas",
        engagement_path=examples / "engagement.yaml",
        key_registry_path=examples / "key-registry.yaml",
        toolkit_path=examples / "toolkit.yaml",
        root=ROOT,
        repo_path=tmp_path,
        repo_commit="a" * 40,
        run_kind="lane_a",                  # to m1_finish without a gate to approve (#258, second part)
        trigger="pull_request",
        pr_origin="same_repo",
        allow_test_keys=True,
        at="2026-10-15T12:00:00Z",
        cas_root=cas_root,
    )
    assert res.ok and res.status == "COMPLETED"
    assert list((cas_root / "eng-acme-invoices-2026q4" / "sha256").rglob("*"))

    # AnchorRejected transitions run to SUSPENDED and records anchor_rejected audit event (S3)
    def _raise_anchor(_st: object) -> None:
        raise AnchorRejected("chain_mismatch", "simulated anchor rejection")

    res_susp = start_run(
        state_dir=tmp_path / "state2",
        countersigner=LocalCountersigner(tmp_path / "state2-z3.json", crypto.load_private_pem(TEST_Z3_KEY)),
        run_id="run-s3-susp",
        engagement_path=examples / "engagement.yaml",
        key_registry_path=examples / "key-registry.yaml",
        toolkit_path=examples / "toolkit.yaml",
        root=ROOT,
        repo_path=tmp_path,
        repo_commit="b" * 40,
        run_kind="lane_a",                  # to m1_finish without a gate to approve (#258, second part)
        trigger="pull_request",
        pr_origin="same_repo",
        allow_test_keys=True,
        at="2026-10-15T12:00:00Z",
        on_m1_finish=_raise_anchor,
    )
    assert not res_susp.ok and res_susp.status == "SUSPENDED" and res_susp.exit_code == 9
    events = open_run_ledger(tmp_path / "state2", "run-s3-susp").read_audit_events()
    assert any(e["event_type"] == "anchor_rejected" for e in events)
