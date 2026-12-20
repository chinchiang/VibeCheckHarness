# SPDX-License-Identifier: Apache-2.0
"""Operational CLI backends: report withdrawal (BL-54), key compromise impact (BL-53), and run resume_expired (BL-69).

References:
  - docs/06-security-legal-limitations.md section 1.9 (#1 key compromise impact, #4 report withdrawal)
  - docs/03-system-architecture.md section 5.2 (resume_expired -> COMPLETED_WITH_GAPS)
  - docs/08-implementation-spec.md section 4.1 (exit codes)
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .audit import AnchorCountersigner, AuditWriter, PendingEvent
from .audit.trust import verified_tail
from .errors import IntegrityError
from .keys import crypto, jsonstrict, yamlstrict
from .keys.canonical import signing_payload
from .keys.registry import by_fingerprint, parse_dt, registry_problems, signature_ok, test_only_private_name
from .models import validate_record
from .runs.atomic import write_text_atomic
from .runs.manifest import CONFIG_DIR, config_dir_of, config_path

WITHDRAWAL_REASONS: tuple[str, ...] = (
    "confirmation_overturned",
    "approval_invalidated",
    "key_compromised",
    "factual_error",
    "other",
)
RESUMABLE_STATES: tuple[str, ...] = ("SUSPENDED", "STOPPED")
_SKIP_DIRS: frozenset[str] = frozenset({".git", ".venv", "__pycache__", "node_modules"})

KEY_COMPROMISE_RECOVERY = (
    "依 docs/06 §1.9 第 1 點：已結束的 run 以 run_end 錨點封口，不得在舊 run 內重簽。"
    "請開立新的 followup run（parent_run_id 指向舊 run），由另一位具相同角色的人重新核准受影響關卡（不使用 carried_from），"
    "並以 vibecheck report withdraw --reason key_compromised 撤回舊報告。"
)


class OpsError(Exception):
    """Operational command failure with a docs/08 section 4.1 exit code."""

    def __init__(self, message: str, *, exit_code: int = 3) -> None:
        super().__init__(message)
        self.exit_code = exit_code


@dataclass(frozen=True)
class SignerKey:
    person_id: str
    key: Ed25519PrivateKey


@dataclass(frozen=True)
class ImpactItem:
    path: str
    kind: str
    role_or_event: str
    run_id: str | None
    record_id: str | None
    ts: str | None


@dataclass(frozen=True)
class ImpactReport:
    fingerprint: str
    registry_entry: dict[str, Any] | None
    affected_runs: tuple[str, ...]
    affected_reports: tuple[str, ...]
    items: tuple[ImpactItem, ...]
    recovery_guidance: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "registry_entry": self.registry_entry,
            "affected_runs": list(self.affected_runs),
            "affected_reports": list(self.affected_reports),
            "items": [asdict(item) for item in self.items],
            "recovery_guidance": self.recovery_guidance,
        }


def _load_yaml_config(root: Path, config_dir: str, name: str) -> dict[str, Any]:
    path = config_path(root, config_dir) / name
    data = yamlstrict.load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise OpsError(f"{name}: expected a YAML mapping", exit_code=4 if name in ("key-registry.yaml", "engagement.yaml") else 3)
    return data


def _consolidation_person(engagement: dict[str, Any]) -> str | None:
    rc = engagement.get("role_consolidation") or {}
    if engagement.get("assurance_profile") == "lite" and rc.get("acknowledged") is True:
        pid = rc.get("person_id")
        return pid if isinstance(pid, str) else None
    return None


def withdraw_report(
    root: Path,
    *,
    withdrawal_id: str,
    report_manifest: Path,
    reason: str,
    detail: str,
    test_lead: SignerKey,
    security_reviewer: SignerKey,
    withdrawn_at: str,
    customer_notified_at: str | None = None,
    superseded_by: Path | None = None,
    config_dir: str = CONFIG_DIR,
    allow_test_keys: bool = False,
) -> dict[str, Any]:
    """Build, sign (test_lead + security_reviewer), and validate an engagement-level report-withdrawal document (BL-54)."""
    if reason not in WITHDRAWAL_REASONS:
        raise OpsError(f"unsupported withdrawal reason {reason!r}", exit_code=2)
    if not detail or not detail.strip():
        raise OpsError("withdrawal detail must be non-empty", exit_code=2)

    at_dt = parse_dt(withdrawn_at)
    if at_dt is None:
        raise OpsError(f"withdrawn_at is not a valid RFC 3339 date-time: {withdrawn_at!r}", exit_code=2)
    if customer_notified_at is not None:
        notified_dt = parse_dt(customer_notified_at)
        if notified_dt is None:
            raise OpsError(f"customer_notified_at is not a valid RFC 3339 date-time: {customer_notified_at!r}", exit_code=2)
        if notified_dt < at_dt:
            raise OpsError("customer_notified_at cannot be earlier than withdrawn_at", exit_code=5)

    toolkit = _load_yaml_config(root, config_dir, "toolkit.yaml")
    registry = _load_yaml_config(root, config_dir, "key-registry.yaml")
    engagement = _load_yaml_config(root, config_dir, "engagement.yaml")

    reg_probs = registry_problems(registry, toolkit)
    if reg_probs:
        raise OpsError(f"key-registry verification failed: {', '.join(reg_probs)}", exit_code=4)

    if not allow_test_keys:
        for label, signer in (("test_lead", test_lead), ("security_reviewer", security_reviewer)):
            tname = test_only_private_name(signer.key)
            if tname is not None:
                raise OpsError(
                    f"{label} key is the published TEST ONLY key {tname!r} (pass allow_test_keys=True for tests)",
                    exit_code=4,
                )

    old_report = jsonstrict.loads(report_manifest.read_text(encoding="utf-8"))
    if not isinstance(old_report, dict):
        raise OpsError(f"{report_manifest}: expected a JSON object", exit_code=3)

    eng_id = engagement.get("engagement_id")
    if old_report.get("engagement_id") is not None and old_report.get("engagement_id") != eng_id:
        raise OpsError(
            f"report engagement_id {old_report.get('engagement_id')!r} does not match engagement {eng_id!r}",
            exit_code=5,
        )
    gen_dt = parse_dt(old_report.get("generated_at"))
    if gen_dt is None or at_dt < gen_dt:
        raise OpsError(
            f"withdrawn_at ({withdrawn_at}) cannot precede report generated_at ({old_report.get('generated_at')})",
            exit_code=5,
        )

    superseded_id: str | None = None
    if superseded_by is not None:
        new_report = jsonstrict.loads(superseded_by.read_text(encoding="utf-8"))
        if not isinstance(new_report, dict):
            raise OpsError(f"{superseded_by}: expected a JSON object", exit_code=3)
        if new_report.get("engagement_id") is not None and new_report.get("engagement_id") != eng_id:
            raise OpsError("superseded_by report belongs to a different engagement", exit_code=5)
        if new_report.get("report_id") == old_report.get("report_id") or new_report.get("run_id") == old_report.get("run_id"):
            raise OpsError("superseded_by report must come from a different run of the same engagement", exit_code=5)
        new_gen = parse_dt(new_report.get("generated_at"))
        if new_gen is None or new_gen <= gen_dt:
            raise OpsError("superseded_by report must be generated after the withdrawn report", exit_code=5)
        superseded_id = str(new_report["report_id"])

    if test_lead.person_id == security_reviewer.person_id:
        if test_lead.person_id != _consolidation_person(engagement):
            raise OpsError(
                f"test_lead and security_reviewer must be two distinct people (got {test_lead.person_id!r}); "
                "only an acknowledged lite role_consolidation allows one person to sign both",
                exit_code=5,
            )

    fp_tl = crypto.fingerprint(crypto.raw_public(test_lead.key))
    fp_sr = crypto.fingerprint(crypto.raw_public(security_reviewer.key))

    doc: dict[str, Any] = {
        "withdrawal_id": withdrawal_id,
        "engagement_id": eng_id,
        "withdrawn_report_id": old_report["report_id"],
        "withdrawn_run_id": old_report["run_id"],
        "superseded_by_report_id": superseded_id,
        "reason": reason,
        "detail": detail,
        "withdrawn_at": withdrawn_at,
        "customer_notified_at": customer_notified_at,
        "signers": [
            {"person_id": test_lead.person_id, "role": "test_lead", "key_fingerprint": fp_tl},
            {"person_id": security_reviewer.person_id, "role": "security_reviewer", "key_fingerprint": fp_sr},
        ],
    }
    doc["signatures"] = [
        crypto.sign_document(doc, test_lead.person_id, test_lead.key),
        crypto.sign_document(doc, security_reviewer.person_id, security_reviewer.key),
    ]

    # Verify both signatures against the trusted key registry (including E-SIG-BACKDATED: key must be active as of registry issued_at).
    payload = signing_payload(doc)
    reg_issued = parse_dt(registry.get("issued_at"))
    fp_index = by_fingerprint(registry)
    for signer_ref, sig in zip(doc["signers"], doc["signatures"], strict=True):
        role = signer_ref["role"]
        if not signature_ok(registry, payload, sig, at_dt, need_role=role):
            raise OpsError(
                f"signature verification failed for {signer_ref['person_id']} ({role}) at {withdrawn_at}",
                exit_code=4,
            )
        entry = fp_index.get(signer_ref["key_fingerprint"]) or {}
        if entry.get("revoked_at") is not None:
            raise OpsError(
                f"key {signer_ref['key_fingerprint']} ({signer_ref['person_id']}) is revoked in key-registry and cannot sign a withdrawal",
                exit_code=4,
            )
        entry_na = parse_dt(entry.get("not_after"))
        if reg_issued is not None and entry_na is not None and entry_na < reg_issued:
            raise OpsError(
                f"key {signer_ref['key_fingerprint']} ({signer_ref['person_id']}) is already expired as of key-registry issued_at",
                exit_code=4,
            )

    validate_record("report-withdrawal", doc)
    return doc


def write_withdrawal(path: Path, doc: dict[str, Any]) -> None:
    """Validate and atomically write a report-withdrawal JSON file."""
    validate_record("report-withdrawal", doc)
    write_text_atomic(path, json.dumps(doc, ensure_ascii=False, indent=2) + "\n")


def _iter_bundle_files(root: Path) -> list[Path]:
    out: list[Path] = []
    for p in sorted(root.rglob("*")):
        if any(part in _SKIP_DIRS for part in p.relative_to(root).parts):
            continue
        if p.is_file() and p.suffix in (".yaml", ".json", ".jsonl"):
            out.append(p)
    return out


def _infer_kind(path: Path) -> str:
    name = path.name
    if name.endswith(".yaml"):
        return name.removesuffix(".yaml")
    if ".example." in name:
        return name.split(".", 1)[0]
    return path.stem


def _record_id_of(data: dict[str, Any]) -> str | None:
    for key in ("gate_record_id", "withdrawal_id", "feedback_id", "report_id", "run_id", "engagement_id", "roe_id", "registry_id"):
        val = data.get(key)
        if isinstance(val, str):
            return val
    return None


def keys_impact(root: Path, *, fingerprint: str) -> ImpactReport:
    """Scan a bundle directory for every signed document, audit event, run, and report impacted by a key fingerprint (BL-53)."""
    if not root.is_dir():
        raise OpsError(f"bundle root not found: {root}", exit_code=6)
    if not fingerprint.startswith("ed25519:SHA256:"):
        raise OpsError(f"invalid key fingerprint format: {fingerprint!r}", exit_code=2)

    registry_entry: dict[str, Any] | None = None
    items: list[ImpactItem] = []
    affected_runs: set[str] = set()
    affected_engagements: set[str] = set()
    all_runs: dict[str, str | None] = {}      # run_id -> engagement_id
    all_reports: list[tuple[str, str | None]] = []  # (report_id, run_id)

    for path in _iter_bundle_files(root):
        rel = path.relative_to(root).as_posix()
        kind = _infer_kind(path)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue

        if path.suffix == ".jsonl":
            for ln in text.splitlines():
                if not ln.strip():
                    continue
                try:
                    ev = jsonstrict.loads(ln)
                except ValueError:
                    continue
                if not isinstance(ev, dict):
                    continue
                rid = ev.get("run_id") if isinstance(ev.get("run_id"), str) else None
                sig = ev.get("signature")
                if isinstance(sig, dict) and sig.get("key_fingerprint") == fingerprint:
                    items.append(ImpactItem(
                        path=rel,
                        kind="audit-event",
                        role_or_event=str(ev.get("event_type") or "audit-event"),
                        run_id=rid,
                        record_id=f"seq:{ev.get('seq')}",
                        ts=ev.get("ts") if isinstance(ev.get("ts"), str) else None,
                    ))
                    if rid:
                        affected_runs.add(rid)
                payload = ev.get("payload")
                if isinstance(payload, dict):
                    cs = payload.get("z3_countersignature")
                    if isinstance(cs, dict) and cs.get("key_fingerprint") == fingerprint:
                        items.append(ImpactItem(
                            path=rel,
                            kind="audit-event",
                            role_or_event="audit_anchor:z3_countersignature",
                            run_id=rid,
                            record_id=f"seq:{ev.get('seq')}",
                            ts=ev.get("ts") if isinstance(ev.get("ts"), str) else None,
                        ))
                        if rid:
                            affected_runs.add(rid)
            continue

        try:
            data = yamlstrict.load(text) if path.suffix == ".yaml" else jsonstrict.loads(text)
        except (yamlstrict.StrictYAMLError, ValueError):
            continue
        if not isinstance(data, dict):
            continue

        if "entries" in data and "org_root_public_key" in data and isinstance(data.get("entries"), list):
            for entry in data["entries"]:
                if isinstance(entry, dict) and entry.get("fingerprint") == fingerprint:
                    registry_entry = dict(entry)

        if "run_id" in data and "status" in data and "config_refs" in data:
            r_id = data.get("run_id")
            e_id = data.get("engagement_id")
            if isinstance(r_id, str):
                all_runs[r_id] = e_id if isinstance(e_id, str) else None

        if "report_id" in data and "run_id" in data and "audit_anchor" in data:
            rep_id = data.get("report_id")
            r_id = data.get("run_id")
            if isinstance(rep_id, str):
                all_reports.append((rep_id, r_id if isinstance(r_id, str) else None))

        doc_run_id = data.get("run_id") if isinstance(data.get("run_id"), str) else (
            data.get("withdrawn_run_id") if isinstance(data.get("withdrawn_run_id"), str) else None
        )
        doc_rec_id = _record_id_of(data)
        doc_ts = next(
            (data[k] for k in ("decided_at", "withdrawn_at", "issued_at", "submitted_at", "created_at") if isinstance(data.get(k), str)),
            None,
        )

        # Match signatures[]
        sigs = data.get("signatures")
        if isinstance(sigs, list):
            for sig in sigs:
                if isinstance(sig, dict) and sig.get("key_fingerprint") == fingerprint:
                    items.append(ImpactItem(
                        path=rel,
                        kind=kind,
                        role_or_event=f"signature:{sig.get('signer', '')}",
                        run_id=doc_run_id,
                        record_id=doc_rec_id,
                        ts=doc_ts,
                    ))
                    if doc_run_id:
                        affected_runs.add(doc_run_id)
                    if kind in ("engagement", "roe") and isinstance(data.get("engagement_id"), str):
                        affected_engagements.add(data["engagement_id"])

        # Match single signature object (e.g. feedback.schema.json)
        single_sig = data.get("signature")
        if isinstance(single_sig, dict) and single_sig.get("key_fingerprint") == fingerprint:
            items.append(ImpactItem(
                path=rel,
                kind=kind,
                role_or_event=f"signature:{single_sig.get('signer', '')}",
                run_id=doc_run_id,
                record_id=doc_rec_id,
                ts=doc_ts,
            ))
            if doc_run_id:
                affected_runs.add(doc_run_id)

        # Match ownership_results[] inside run records
        for own in data.get("ownership_results") or []:
            if isinstance(own, dict):
                osig = own.get("signature")
                if isinstance(osig, dict) and osig.get("key_fingerprint") == fingerprint:
                    items.append(ImpactItem(
                        path=rel,
                        kind="ownership_result",
                        role_or_event=f"ownership:{own.get('target_id', '')}",
                        run_id=doc_run_id,
                        record_id=doc_rec_id,
                        ts=own.get("verified_at") if isinstance(own.get("verified_at"), str) else doc_ts,
                    ))
                    if doc_run_id:
                        affected_runs.add(doc_run_id)

    for r_id, e_id in all_runs.items():
        if e_id is not None and e_id in affected_engagements:
            affected_runs.add(r_id)

    affected_reports = sorted({rep_id for rep_id, r_id in all_reports if r_id in affected_runs})

    return ImpactReport(
        fingerprint=fingerprint,
        registry_entry=registry_entry,
        affected_runs=tuple(sorted(affected_runs)),
        affected_reports=tuple(affected_reports),
        items=tuple(items),
        recovery_guidance=KEY_COMPROMISE_RECOVERY,
    )


def expire_resumable_run(
    root: Path,
    writer: AuditWriter,
    record: dict[str, Any],
    *,
    at: str,
    countersigner: AnchorCountersigner,
    reason: str = "engagement validity expired before run resumed",
    allow_test_keys: bool = False,
) -> dict[str, Any]:
    """Close a SUSPENDED or STOPPED run after engagement.validity.not_after via anchored resume_expired (BL-69)."""
    if not allow_test_keys:
        z3_key = getattr(countersigner, "key", None)
        if z3_key is not None:
            tname = test_only_private_name(z3_key)
            if tname is not None:
                raise OpsError(
                    f"z3_key is the published TEST ONLY key {tname!r} (allow_test_keys is for tests)",
                    exit_code=4,
                )

    prev_status = record.get("status")
    if prev_status not in RESUMABLE_STATES:
        raise OpsError(
            f"run {record.get('run_id')} is {prev_status!r}; resume_expired only applies to SUSPENDED or STOPPED runs",
            exit_code=7,
        )

    at_dt = parse_dt(at)
    if at_dt is None:
        raise OpsError(f"at is not a valid RFC 3339 date-time: {at!r}", exit_code=2)

    cfg_dir = config_dir_of(record)
    engagement = _load_yaml_config(root, cfg_dir, "engagement.yaml")
    not_after_raw = (engagement.get("validity") or {}).get("not_after")
    not_after_dt = parse_dt(not_after_raw)
    if not_after_dt is None:
        raise OpsError("engagement.yaml has no valid validity.not_after", exit_code=4)
    if at_dt <= not_after_dt:
        raise OpsError(
            f"cannot write resume_expired at {at}: engagement validity has not ended yet (not_after={not_after_raw})",
            exit_code=5,
        )

    rid = str(record["run_id"])
    controller = {"kind": "system", "id": "run-controller"}
    # the run's end and its anchor are written together or not at all (docs/08 section 11.19, #264)
    ending = [PendingEvent("resume_expired", at, controller, "START", "Z1", f"{rid}:START:resume_expired:1",
                           {"from_status": prev_status, "engagement_not_after": not_after_raw, "reason": reason}),
              PendingEvent("run_status_changed", at, controller, "START", "Z1", f"{rid}:START:run_status_changed:expired",
                           {"from": prev_status, "to": "COMPLETED_WITH_GAPS", "reason": reason})]
    # the log is verified before Z3 countersigns its run_end, and Z3 is asked about the log that was verified (#281, #277)
    try:
        tail = verified_tail(writer.path, run_id=writer.run_id, engagement_id=writer.engagement_id,
                             registry=_load_yaml_config(root, cfg_dir, "key-registry.yaml"),
                             toolkit=_load_yaml_config(root, cfg_dir, "toolkit.yaml"), allow_test_keys=allow_test_keys)
        anchor = writer.anchor_after(ending, ts=at, node="START", zone="Z1", reason="run_end", countersigner=countersigner,
                                     verified_tail=tail)
    except IntegrityError as exc:
        raise OpsError(f"{exc}; nothing is written", exit_code=8) from exc
    anchors = record.setdefault("audit_anchors", [])
    if anchor not in anchors:
        anchors.append(anchor)

    record["status"] = "COMPLETED_WITH_GAPS"
    record["status_reason"] = reason
    record["current_node"] = None
    record["resume_node"] = None
    record["resume_deadline"] = None
    gaps = list(record.get("gaps") or [])
    if not any(isinstance(g, dict) and g.get("kind") == "expired" and g.get("ref") == rid for g in gaps):
        gaps.append({"kind": "expired", "ref": rid, "reason": reason})
    record["gaps"] = gaps

    validate_record("run", record)
    return record
