# SPDX-License-Identifier: Apache-2.0
"""Regression tests for runtime security and consistency hardening (2026-12-10 audit)."""

from __future__ import annotations

import copy
import json

import pytest
from test_g0a_trust import edit_engagement, g0a
from test_gate_writer import RUN_ID, T0, T1, T2, T3, Run, fresh_engagement, key
from test_run_init import bundle_copy

from vibecheck import __main__ as cli
from vibecheck.audit import AnchorRejected, AuditUnavailable, AuditWriter, LocalCountersigner
from vibecheck.audit.countersign import CountersignRequest, event_line, sha256_text
from vibecheck.gates import decide_g1, verify_g0a
from vibecheck.models import RecordInvalid


def test_g0a_fails_when_engagement_key_registry_ref_differs_from_toolkit(tmp_path):
    root = fresh_engagement(tmp_path)
    edit_engagement(root, lambda d: d.update(key_registry_ref="docs/examples/other-registry.yaml"))
    _, record = g0a(root)
    assert record["outcome"] == "VERIFY_FAILED"
    assert "engagement_registry_location" in (record["verification"]["signer_results"][0]["reason"] or "")


def test_g0a_fails_when_engagement_issued_at_is_in_the_future(tmp_path):
    root = fresh_engagement(tmp_path)
    edit_engagement(root, lambda d: d.update(issued_at="2026-10-20T10:15:00+08:00"))
    _, record = g0a(root)
    assert record["outcome"] == "VERIFY_FAILED"
    assert "issued_at_in_future" in (record["verification"]["signer_results"][0]["reason"] or "")


def test_g0a_fails_when_verified_outside_engagement_validity(tmp_path):
    root = fresh_engagement(tmp_path)
    run = Run(root)
    run.claim()
    after_end = "2026-11-05T10:00:00+08:00"
    record = verify_g0a(run.root, run.writer, run.record, gate_record_id="GR-G0a-late", opened_at=T0, at=after_end,
                        countersigner=run.z3(), allow_test_keys=True)
    assert record["outcome"] == "VERIFY_FAILED"
    assert "engagement_outside_validity" in (record["verification"]["signer_results"][0]["reason"] or "")


def test_decide_g1_refuses_empty_approvers(tmp_path):
    root = fresh_engagement(tmp_path)
    run = Run(root)
    run.claim()
    run.g0a()
    with pytest.raises(ValueError, match="at least one approver"):
        decide_g1(run.root, run.writer, run.record, invariants="docs/examples/invariants.yaml", approvers=[],
                  gate_record_id="GR-G1-empty", opened_at=T2, at=T3, countersigner=run.z3(), allow_test_keys=True)


def test_audit_writer_rejects_duplicate_json_keys_in_existing_log(tmp_path):
    log = tmp_path / "audit.jsonl"
    writer = AuditWriter(log, run_id=RUN_ID, engagement_id="eng-1", data_class="P")
    raw_dup = (f'{{"seq":1,"seq":1,"ts":"{T0}","run_id":"{RUN_ID}","engagement_id":"eng-1",'
               f'"event_type":"run_created","actor":{{"kind":"system","id":"run-controller"}},"node":"START",'
               f'"zone":"Z1","data_class":"P","idempotency_key":"k1","payload":{{}},"payload_refs":[],'
               f'"prev_hash":"{sha256_text(RUN_ID)}","signature":null}}\n')
    log.write_text(raw_dup, encoding="utf-8")
    with pytest.raises(AuditUnavailable):
        writer.append("config_loaded", ts=T1, actor={"kind": "system", "id": "run-controller"}, node="G0a", zone="Z1",
                      idempotency_key="k2", payload={"file": "toolkit.yaml"})


def test_audit_writer_validates_event_before_writing(tmp_path):
    log = tmp_path / "audit.jsonl"
    writer = AuditWriter(log, run_id=RUN_ID, engagement_id="eng-1", data_class="P")
    with pytest.raises(RecordInvalid):
        writer.append("run_created", ts="not-a-timestamp", actor={"kind": "system", "id": "run-controller"},
                      node="START", zone="Z1", idempotency_key="k1", payload={})
    assert not log.exists()


def test_countersigner_rejects_foreign_engagement_or_anchor_in_intermediate_lines(tmp_path):
    z3 = LocalCountersigner(tmp_path / "z3-state.json", key("z3_executor"))
    first_prev = sha256_text(RUN_ID)

    def make_draft(seq, prev):
        return {"seq": seq, "ts": T1, "run_id": RUN_ID, "engagement_id": "eng-1", "event_type": "audit_anchor",
                "actor": {"kind": "system", "id": "z3-executor"}, "node": "START", "zone": "Z1", "data_class": "P",
                "idempotency_key": f"{RUN_ID}:START:audit_anchor:1",
                "payload": {"reason": "run_created", "anchor_counter": None, "z3_countersignature": None},
                "payload_refs": [], "prev_hash": prev, "signature": None}

    foreign_line = event_line({"seq": 1, "ts": T0, "run_id": RUN_ID, "engagement_id": "eng-OTHER",
                               "event_type": "run_created", "actor": {"kind": "system", "id": "run-controller"},
                               "node": "START", "zone": "Z1", "data_class": "P", "idempotency_key": "k1",
                               "payload": {}, "payload_refs": [], "prev_hash": first_prev, "signature": None})
    with pytest.raises(AnchorRejected) as exc_info:
        z3.countersign(CountersignRequest("eng-1", RUN_ID, 2, make_draft(2, sha256_text(foreign_line)), [foreign_line]))
    assert exc_info.value.reason == "chain_mismatch"

    nested_anchor = event_line({"seq": 1, "ts": T0, "run_id": RUN_ID, "engagement_id": "eng-1",
                                "event_type": "audit_anchor", "actor": {"kind": "system", "id": "z3-executor"},
                                "node": "START", "zone": "Z1", "data_class": "P", "idempotency_key": "k1",
                                "payload": {"reason": "x", "anchor_counter": 1, "z3_countersignature": None},
                                "payload_refs": [], "prev_hash": first_prev, "signature": None})
    with pytest.raises(AnchorRejected) as exc_info2:
        z3.countersign(CountersignRequest("eng-1", RUN_ID, 2, make_draft(2, sha256_text(nested_anchor)), [nested_anchor]))
    assert exc_info2.value.reason == "chain_mismatch"

    dup_line = foreign_line.replace('"engagement_id":"eng-OTHER"', '"engagement_id":"eng-1","engagement_id":"eng-1"')
    with pytest.raises(AnchorRejected) as exc_info3:
        z3.countersign(CountersignRequest("eng-1", RUN_ID, 2, make_draft(2, sha256_text(dup_line)), [dup_line]))
    assert exc_info3.value.reason == "chain_mismatch"


def test_cli_requires_a_subcommand():
    with pytest.raises(SystemExit) as stopped:
        cli.main([])
    assert stopped.value.code == 2


def test_cli_rejects_audit_flags_without_audit_log_and_bad_at(tmp_path):
    root = bundle_copy(tmp_path)
    base = ["run", "init", "--root", str(root), "--run-id", RUN_ID, "--repo-commit", "0" * 40,
            "--trigger", "manual", "--out", str(tmp_path / "run.json")]
    with pytest.raises(SystemExit) as stopped:
        cli.main([*base, "--at", T0])
    assert stopped.value.code == 2

    with pytest.raises(SystemExit) as stopped2:
        cli.main([*base, "--audit-log", str(tmp_path / "a.jsonl"), "--z3-key", str(tmp_path / "k.pem"),
                  "--anchor-state", str(tmp_path / "s.json"), "--at", "not-a-date"])
    assert stopped2.value.code == 2


def test_cli_maps_domain_errors_to_spec_exit_codes(tmp_path, capsys):
    root = bundle_copy(tmp_path)
    base = ["run", "init", "--root", str(root), "--run-id", RUN_ID, "--repo-commit", "0" * 40,
            "--trigger", "manual", "--out", str(tmp_path / "run.json")]

    # StrictYAMLError -> exit code 3
    bad_root = copy.deepcopy(root)
    (bad_root / "docs" / "examples" / "toolkit.yaml").write_text("a: 1\na: 2\n", encoding="utf-8")
    code = cli.main(base)
    err = capsys.readouterr().err
    assert code == 3 and "Traceback" not in err

    # FileNotFoundError -> exit code 6
    (bad_root / "docs" / "examples" / "toolkit.yaml").unlink()
    code2 = cli.main(base)
    err2 = capsys.readouterr().err
    assert code2 == 6 and "Traceback" not in err2
    assert not (tmp_path / "run.json").exists()
    assert json.dumps({"ok": True})
