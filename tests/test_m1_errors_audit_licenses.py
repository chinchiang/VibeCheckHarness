# SPDX-License-Identifier: Apache-2.0
"""Tests for M1 foundation: errors table (T-02), audit verify (T-05 / N-22), and licenses check (T-01 / N-29 / M1-X7; #149)."""

from __future__ import annotations

import json
import random
import re
from pathlib import Path

import pytest

from vibecheck import __main__ as cli
from vibecheck.audit import AnchorRejected, AuditUnavailable, AuditWriter, LocalCountersigner, Z3Unavailable, verify_audit_log
from vibecheck.errors import (
    ERROR_TABLE,
    NEVER_RETRY,
    ConfigInvalid,
    SignatureInvalid,
    StrictJSONConfigError,
    StrictYAMLConfigError,
    lookup_error,
)
from vibecheck.keys import crypto, jsonstrict, yamlstrict
from vibecheck.models import RecordInvalid
from vibecheck.store import IntegrityError, NotFound, ReferenceExpired
from vibecheck.licenses import check_licenses

ROOT = Path(__file__).resolve().parents[1]
KEYS = ROOT / "tests" / "fixtures" / "TEST_ONLY_private_keys"


# ================================================================ T-02: §6.1 error table
def test_error_table_covers_every_section_6_1_error_class() -> None:
    spec_text = (ROOT / "docs" / "08-implementation-spec.md").read_text(encoding="utf-8")
    sec61 = spec_text.split("| 例外（`error_class`） |", 1)[1].split("### 6.2", 1)[0]
    documented: set[str] = set()
    for line in sec61.splitlines():
        if line.startswith("| `"):
            first_cell = line.split("|")[1]
            documented.update(re.findall(r"`([A-Z][A-Za-z0-9]+)`", first_cell))
    assert documented <= set(ERROR_TABLE), sorted(documented - set(ERROR_TABLE))
    for name in NEVER_RETRY:
        assert ERROR_TABLE[name].retryable is False, name


def test_error_exit_codes_and_runtime_lookup() -> None:
    assert ConfigInvalid("bad").exit_code == 3
    assert SignatureInvalid("bad sig").exit_code == 4
    assert StrictYAMLConfigError("dup", signed=False).exit_code == 3
    assert StrictYAMLConfigError("dup", signed=True).exit_code == 4
    assert StrictJSONConfigError("dup", signed=False).exit_code == 3
    assert StrictJSONConfigError("dup", signed=True).exit_code == 4

    assert lookup_error(AnchorRejected("chain_mismatch", "x")).exit_code == 9
    assert lookup_error(Z3Unavailable("down")).retryable is True
    assert lookup_error(AuditUnavailable("locked")).exit_code == 9
    assert lookup_error(ReferenceExpired("exp")).exit_code == 8
    assert lookup_error(NotFound("miss")).exit_code == 8
    assert lookup_error(IntegrityError("bad")).exit_code == 8
    assert lookup_error(RecordInvalid("run", ["x"])).error_class == "SchemaInvalid"


# ================================================================ T-05: audit verify & N-22
def test_audit_verify_passes_repo_example_and_cli(capsys: pytest.CaptureFixture[str]) -> None:
    log_path = ROOT / "docs" / "schemas" / "examples" / "audit-event.run-2026-09-23-001.example.jsonl"
    reg_path = ROOT / "docs" / "examples" / "key-registry.yaml"
    tk_path = ROOT / "docs" / "examples" / "toolkit.yaml"
    run_path = ROOT / "docs" / "schemas" / "examples" / "run.example.json"

    reg = yamlstrict.load(reg_path.read_text(encoding="utf-8"))
    tk = yamlstrict.load(tk_path.read_text(encoding="utf-8"))
    run_doc = jsonstrict.loads(run_path.read_text(encoding="utf-8"))

    res = verify_audit_log(log_path, registry=reg, toolkit=tk, run_record=run_doc)
    assert res.ok and res.exit_code == 0 and res.events_checked > 0 and res.anchors_checked > 0, res.problems

    rc = cli.main([
        "audit", "verify",
        "--log", str(log_path),
        "--key-registry", str(reg_path),
        "--toolkit", str(tk_path),
        "--run", str(run_path),
        "--json",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and out["exit_code"] == 0


def test_audit_verify_n22_detects_1000_random_tamperings(tmp_path: Path) -> None:
    """N-22 (M1-X5): >=1,000 random tamperings on an anchored audit log must be detected 100% of the time."""
    z3_key = crypto.load_private_pem(KEYS / "z3_executor.TEST_ONLY.pem")
    reg = yamlstrict.load((ROOT / "docs" / "examples" / "key-registry.yaml").read_text(encoding="utf-8"))
    log_path = tmp_path / "audit.jsonl"
    writer = AuditWriter(log_path, run_id="run-2026-10-01-001", engagement_id="eng-acme-invoices-2026q4", data_class="C")
    cs = LocalCountersigner(tmp_path / "anchor.state", z3_key)
    for i in range(1, 5):
        writer.append(
            "run_created" if i == 1 else "tool_invocation_start",
            ts=f"2026-10-01T10:0{i}:00+08:00",
            actor={"kind": "system", "id": "run-controller"},
            node="START" if i == 1 else "W1",
            zone="Z1",
            idempotency_key=f"run-2026-10-01-001:ev:{i}",
            payload={"run_kind": "initial", "trigger": "manual", "repo_commit": "0" * 40, "baseline_run_id": None}
            if i == 1 else {"adapter": "rules:rls", "job_id": f"job-{i}"},
        )
    anchor_ref = writer.anchor(ts="2026-10-01T10:09:00+08:00", node="W1", zone="Z1", reason="phase_end", countersigner=cs)
    run_pin = {"run_id": "run-2026-10-01-001", "engagement_id": "eng-acme-invoices-2026q4", "audit_anchors": [anchor_ref]}

    orig_bytes = log_path.read_bytes()
    orig_lines = orig_bytes.decode("utf-8").split("\n")[:-1]
    assert verify_audit_log(log_path, registry=reg, run_record=run_pin).ok

    rng = random.Random(20261211)
    tampered_path = tmp_path / "tampered.jsonl"
    detected = 0
    total = 1000
    for i in range(total):
        kind = i % 6
        if kind == 0:
            # Flip a single byte in the raw file
            buf = bytearray(orig_bytes)
            pos = rng.randrange(len(buf))
            buf[pos] ^= rng.randint(1, 127)
            tampered_path.write_bytes(bytes(buf))
        elif kind == 1:
            # Drop one line
            drop = rng.randrange(len(orig_lines))
            tampered_path.write_text("\n".join(ln for j, ln in enumerate(orig_lines) if j != drop) + "\n", encoding="utf-8")
        elif kind == 2:
            # Swap two distinct lines
            a, b = rng.sample(range(len(orig_lines)), 2)
            swapped = list(orig_lines)
            swapped[a], swapped[b] = swapped[b], swapped[a]
            tampered_path.write_text("\n".join(swapped) + "\n", encoding="utf-8")
        elif kind == 3:
            # Mutate a JSON payload field without updating chain/signature
            idx = rng.randrange(len(orig_lines))
            ev = json.loads(orig_lines[idx])
            ev["node"] = f"TAMPERED-{i}"
            mod = list(orig_lines)
            mod[idx] = json.dumps(ev, ensure_ascii=False, separators=(",", ":"))
            tampered_path.write_text("\n".join(mod) + "\n", encoding="utf-8")
        elif kind == 4:
            # Tamper anchor_counter or z3_countersignature on the anchor line
            ev = json.loads(orig_lines[-1])
            if i % 2 == 0:
                ev["payload"]["anchor_counter"] = 999
            else:
                ev["payload"]["z3_countersignature"]["value"] = "A" * 86 + "=="
            mod = list(orig_lines[:-1]) + [json.dumps(ev, ensure_ascii=False, separators=(",", ":"))]
            tampered_path.write_text("\n".join(mod) + "\n", encoding="utf-8")
        else:
            # Strip trailing LF or inject CR
            if i % 2 == 0:
                tampered_path.write_bytes(orig_bytes[:-1])
            else:
                tampered_path.write_bytes(orig_bytes.replace(b"\n", b"\r\n", 1))

        r = verify_audit_log(tampered_path, registry=reg, run_record=run_pin)
        if not r.ok and r.exit_code == 8:
            detected += 1

    assert detected == total, f"detected {detected}/{total}"

    # Without run_record pin: verify z3_countersignature check and CR line-ending check independently
    ev_anchor = json.loads(orig_lines[-1])
    ev_anchor["payload"]["z3_countersignature"]["value"] = "A" * 86 + "=="
    bad_sig_path = tmp_path / "bad_sig.jsonl"
    bad_sig_path.write_text("\n".join(orig_lines[:-1] + [json.dumps(ev_anchor, ensure_ascii=False, separators=(",", ":"))]) + "\n", encoding="utf-8")
    r_sig = verify_audit_log(bad_sig_path, registry=reg)
    assert not r_sig.ok and any("invalid z3_countersignature" in p for p in r_sig.problems)

    cr_single = tmp_path / "cr_single.jsonl"
    cr_single.write_bytes((orig_lines[0] + "\r\n").encode("utf-8"))
    r_cr = verify_audit_log(cr_single, registry=reg)
    assert not r_cr.ok and any("contains CR" in p for p in r_cr.problems)


# ================================================================ T-01: licenses check (N-29, M1-X7)
def test_licenses_check_passes_repo_and_enforces_n29_and_m1x7(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    lic_path = ROOT / "docs" / "examples" / "licenses.yaml"
    req_path = ROOT / "requirements.txt"

    ok = check_licenses(req_path, lic_path)
    assert ok.ok and ok.exit_code == 0 and ok.packages_checked >= 5, ok.problems

    # N-29: unregistered dependency fails with exit code 10
    bad_req = tmp_path / "req_unlisted.txt"
    bad_req.write_text("jsonschema==4.23.0\nunlisted-mystery-pkg==1.0.0\n", encoding="utf-8")
    r_n29 = check_licenses(bad_req, lic_path)
    assert not r_n29.ok and r_n29.exit_code == 10
    assert any("unlisted-mystery-pkg" in p for p in r_n29.problems)

    # M1-X7: LiteLLM 1.82.7 / 1.82.8 forbidden even though LiteLLM is in licenses.yaml
    for bad_ver in ("1.82.7", "1.82.8"):
        bad_litellm = tmp_path / f"req_litellm_{bad_ver}.txt"
        bad_litellm.write_text(f"litellm=={bad_ver}\n", encoding="utf-8")
        r_ban = check_licenses(bad_litellm, lic_path)
        assert not r_ban.ok and r_ban.exit_code == 10
        assert any("forbidden" in p and bad_ver in p for p in r_ban.problems)

    # --require-hashes rejects unhashed entry, accepts hashed entry
    hashed = tmp_path / "req_hashed.lock"
    hashed.write_text(
        "jsonschema==4.23.0 \\\n    --hash=sha256:" + "a" * 64 + "\n",
        encoding="utf-8",
    )
    assert check_licenses(hashed, lic_path, require_hashes=True).exit_code == 0
    unhashed = tmp_path / "req_unhashed.lock"
    unhashed.write_text("jsonschema==4.23.0\n", encoding="utf-8")
    assert check_licenses(unhashed, lic_path, require_hashes=True).exit_code == 10

    # CLI roundtrip
    rc = cli.main(["licenses", "check", "--lock", str(req_path), "--licenses", str(lic_path), "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and out["exit_code"] == 0
