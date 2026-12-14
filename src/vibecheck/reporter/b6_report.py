# SPDX-License-Identifier: Apache-2.0
"""L6 B6 JSON/SARIF 2.1.0 report, traceability matrix, Publisher, and signed Feedback (M4-X7, §4.2, §11.16; #178)."""

from __future__ import annotations

import datetime as dt
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .. import __version__
from ..aggregator.rules import RULE_VERSION
from ..errors import PolicyDenied
from ..keys import crypto
from ..keys.registry import test_only_private_name
from ..pii import detect_pii_hits

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"

_FAIL_STATUSES = frozenset({"CONFIRMED_EXECUTABLE", "CONFIRMED_CORROBORATED", "LIKELY"})
_FAIL_LEVELS: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "none",
}
_PUBLISHABLE_STATUSES = frozenset({"CONFIRMED_EXECUTABLE", "CONFIRMED_CORROBORATED", "LIKELY"})
_HIGH_SEVERITIES = frozenset({"critical", "high"})

FEEDBACK_LABELS = frozenset({"false_positive", "true_positive", "wont_fix", "duplicate", "needs_info"})
FEEDBACK_ROLES = frozenset({"security_reviewer", "app_owner"})
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{16,}\b"),
    re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"),
    re.compile(r"(?i)\b(?:password|api_key|secret_key|access_token)\s*[:=]\s*['\"]?[^\s'\"]{6,}"),
)

FIX_BRIEF_MAX_CHARS: int = 1500


@dataclass(frozen=True)
class TraceabilityRow:
    """One row of the B6 traceability matrix: threat x requirement x testcase (docs/08 §11.16)."""

    threat_id: str
    taxonomy: str
    dfd_element_ids: tuple[str, ...]
    source_cluster_id: str | None
    cluster_fingerprint: str | None
    source_finding_ids: tuple[str, ...]
    requirement_id: str
    requirement_source: str
    asvs_level: str | None
    testcase_id: str | None
    adapter: str | None
    safety_class: str | None
    g4_decision: str | None
    result_ids: tuple[str, ...]
    outcome: str | None
    controls_passed: str | None
    fail_oracles: tuple[str, ...]
    evidence_class: str | None
    verdict_status: str
    provisional: bool
    baseline_state: str | None
    severity: str
    observed_build_id: str | None
    build_verified: bool
    gap_kind: str | None = None
    gap_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["dfd_element_ids"] = list(self.dfd_element_ids)
        d["source_finding_ids"] = list(self.source_finding_ids)
        d["result_ids"] = list(self.result_ids)
        d["fail_oracles"] = list(self.fail_oracles)
        return d


def validate_traceability_integrity(
    rows: Sequence[TraceabilityRow | Mapping[str, Any]],
    *,
    known_finding_ids: set[str],
    known_testcase_ids: set[str],
    known_result_ids: set[str],
) -> list[str]:
    """Verify every traceability row links cleanly from findings -> testcase -> test results without broken links (M4-X7)."""
    violations: list[str] = []
    for idx, raw in enumerate(rows):
        row = raw.to_dict() if isinstance(raw, TraceabilityRow) else dict(raw)
        tid = row.get("threat_id")
        if not tid:
            violations.append(f"row[{idx}]: missing threat_id")
        for fid in row.get("source_finding_ids") or ():
            if fid not in known_finding_ids:
                violations.append(f"row[{idx}] ({tid}): dangling source_finding_id {fid!r}")
        tc_id = row.get("testcase_id")
        res_ids = list(row.get("result_ids") or ())
        gap_kind = row.get("gap_kind")
        if tc_id is None:
            if not gap_kind:
                violations.append(f"row[{idx}] ({tid}): missing both testcase_id and gap_kind")
            if res_ids:
                violations.append(f"row[{idx}] ({tid}): result_ids present without testcase_id")
        else:
            if tc_id not in known_testcase_ids:
                violations.append(f"row[{idx}] ({tid}): dangling testcase_id {tc_id!r}")
            if not res_ids and not gap_kind:
                violations.append(f"row[{idx}] ({tid}): testcase {tc_id!r} has no result_ids and no gap_kind")
            for rid in res_ids:
                if rid not in known_result_ids:
                    violations.append(f"row[{idx}] ({tid}): dangling result_id {rid!r}")
    return violations


def build_b6_report_json(
    *,
    run_record: Mapping[str, Any],
    clusters: Sequence[Mapping[str, Any]],
    verdicts: Sequence[Mapping[str, Any]],
    traceability: Sequence[TraceabilityRow | Mapping[str, Any]],
    test_results: Sequence[Mapping[str, Any]] = (),
    known_finding_ids: set[str] | None = None,
    known_testcase_ids: set[str] | None = None,
    known_result_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Build deterministic B6 JSON report and enforce traceability chain integrity (M4-X7)."""
    if known_finding_ids is not None and known_testcase_ids is not None and known_result_ids is not None:
        broken = validate_traceability_integrity(
            traceability,
            known_finding_ids=known_finding_ids,
            known_testcase_ids=known_testcase_ids,
            known_result_ids=known_result_ids,
        )
        if broken:
            raise PolicyDenied("B6 traceability matrix has broken links: " + "; ".join(broken))

    verdict_by_cluster: dict[str, Mapping[str, Any]] = {}
    for v in verdicts:
        if v.get("superseded_by") is not None:
            continue
        verdict_by_cluster[str(v["cluster_id"])] = v
    counts: dict[str, int] = {}
    findings_out: list[dict[str, Any]] = []
    for cl in clusters:
        cid = str(cl["cluster_id"])
        v = verdict_by_cluster.get(cid, {})
        status = str(v.get("status", "UNCORROBORATED"))
        counts[status] = counts.get(status, 0) + 1
        findings_out.append({
            "cluster_id": cid,
            "fingerprint": cl.get("fingerprint"),
            "cwe_bucket": cl.get("cwe_bucket", "other"),
            "severity": str(v.get("severity") or cl.get("severity") or "medium"),
            "status": status,
            "provisional": bool(v.get("provisional", False)),
            "rules": list(v.get("rules", [])),
            "canonical_location": cl.get("canonical_location"),
            "baseline_state": cl.get("baseline_state"),
        })

    trace_dicts = [r.to_dict() if isinstance(r, TraceabilityRow) else dict(r) for r in traceability]
    return {
        "schema_version": "b6-report/1.0",
        "run_id": run_record.get("run_id"),
        "engagement_id": run_record.get("engagement_id"),
        "repo_commit": run_record.get("repo_commit"),
        "rule_version": RULE_VERSION,
        "counts": counts,
        "findings": findings_out,
        "traceability": trace_dicts,
        "test_results": [dict(tr) for tr in test_results],
    }


def render_b6_sarif(
    *,
    run_record: Mapping[str, Any],
    clusters: Sequence[Mapping[str, Any]],
    verdicts: Sequence[Mapping[str, Any]],
    feedbacks: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Render B6 SARIF 2.1.0 compliant with §3.27.9-3.27.10 kind/level rules and signed feedback suppressions (M4-X7)."""
    verdict_by_cluster: dict[str, Mapping[str, Any]] = {}
    for v in verdicts:
        if v.get("superseded_by") is not None:
            continue
        verdict_by_cluster[str(v["cluster_id"])] = v
    suppression_by_fp: dict[str, list[dict[str, Any]]] = {}
    for fb in feedbacks:
        fp = str(fb.get("fingerprint") or "")
        sup_status = fb.get("sarif_suppression")
        if fp and sup_status in ("accepted", "underReview"):
            suppression_by_fp.setdefault(fp, []).append({
                "kind": "external",
                "status": str(sup_status),
                "justification": str(fb.get("reason") or ""),
            })

    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for cl in clusters:
        cid = str(cl["cluster_id"])
        bucket = str(cl.get("cwe_bucket", "other"))
        v = verdict_by_cluster.get(cid, {})
        status = str(v.get("status", "UNCORROBORATED"))
        severity = str(v.get("severity") or cl.get("severity") or "medium").lower()
        rule_id = f"vibecheck/{bucket}"
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": f"VibeCheck security finding ({bucket})"},
            }

        # SARIF 2.1.0 §3.27.9 & §3.27.10 + docs/08 §11.16: level only meaningful when kind == "fail"; otherwise "none"
        if status in _FAIL_STATUSES:
            kind = "fail"
            level = _FAIL_LEVELS.get(severity, "warning")
        elif status == "FIXED":
            kind, level = "pass", "none"
        elif status == "REJECTED":
            kind, level = "notApplicable", "none"
        elif status == "UNCORROBORATED":
            kind, level = "open", "none"
        else:
            kind, level = "review", "none"

        fp = str(cl.get("fingerprint") or "")
        res: dict[str, Any] = {
            "ruleId": rule_id,
            "kind": kind,
            "level": level,
            "message": {"text": f"{cid} ({bucket}, {severity}): {status}"},
            "partialFingerprints": {"vibecheck/v1": fp},
            "properties": {
                "vc_cluster_id": cid,
                "vc_verdict_id": v.get("verdict_id"),
                "vc_status": status,
                "vc_severity": severity,
                "vc_provisional": bool(v.get("provisional", False)),
            },
        }
        if cl.get("baseline_state") is not None:
            res["baselineState"] = str(cl["baseline_state"])
        if fp in suppression_by_fp:
            res["suppressions"] = suppression_by_fp[fp]

        loc = cl.get("canonical_location") or {}
        file_path = loc.get("file")
        if isinstance(file_path, str) and file_path:
            sink = loc.get("sink") or {}
            raw_line = sink.get("line")
            line = raw_line if isinstance(raw_line, int) and raw_line >= 1 else 1
            res["locations"] = [{
                "physicalLocation": {
                    "artifactLocation": {"uri": quote(file_path, safe="/")},
                    "region": {"startLine": line},
                },
            }]
        results.append(res)

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "VibeCheck Harness",
                    "version": __version__,
                    "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
                },
            },
            "results": results,
            "properties": {
                "vc_run_id": run_record.get("run_id"),
                "vc_repo_commit": run_record.get("repo_commit"),
            },
        }],
    }


def scan_fix_brief_for_leaks(text: str) -> list[str]:
    """Scan a fix brief for PII (L2 detector) or secret material before publishing (docs/08 §11.16)."""
    leaks: list[str] = []
    for pii_hit in detect_pii_hits(text):
        leaks.append(f"pii:{pii_hit}")
    for pat in _SECRET_PATTERNS:
        if pat.search(text):
            leaks.append(f"secret:{pat.pattern}")
    return leaks


def build_fix_brief(
    *,
    cluster: Mapping[str, Any],
    verdict: Mapping[str, Any],
    invariant_text: str,
    acceptance_testcase_id: str,
    evidence_summary: str,
) -> str:
    """Build deterministic <=1500-char fix brief for developer AI assistants (docs/08 §11.16)."""
    loc = cluster.get("canonical_location") or {}
    sink = loc.get("sink") or {}
    file_path = str(loc.get("file") or "unknown")
    line = sink.get("line") or 1
    symbol = str(loc.get("symbol") or "unknown")
    bucket = str(cluster.get("cwe_bucket") or "other")
    status = str(verdict.get("status") or "UNCORROBORATED")
    provisional_tag = " (provisional)" if verdict.get("provisional") else ""

    body = (
        f"Bucket: {bucket} | Status: {status}{provisional_tag}\n"
        f"Location: {file_path}:{line} ({symbol})\n"
        f"Invariant: {invariant_text}\n"
        f"Evidence: {evidence_summary}\n"
        f"Acceptance: Must pass {acceptance_testcase_id}\n"
        "Constraint: Do not delete or disable this test; retain it as a regression test."
    )
    if len(body) > FIX_BRIEF_MAX_CHARS:
        body = body[: FIX_BRIEF_MAX_CHARS - 3] + "..."
    return body


@dataclass(frozen=True)
class PublishAction:
    action: str  # "create" | "update" | "comment_absent"
    fingerprint: str
    cluster_id: str | None
    issue_number: int | None
    title: str
    body: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class PublishOpResult:
    ok: bool
    exit_code: int
    run_id: str
    dry_run: bool
    message: str
    actions: tuple[PublishAction, ...] = ()
    blocked_items: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["actions"] = [a.to_dict() for a in self.actions]
        return d


def publish_report(
    *,
    run_record: Mapping[str, Any],
    engagement: Mapping[str, Any],
    clusters: Sequence[Mapping[str, Any]],
    verdicts: Sequence[Mapping[str, Any]],
    existing_issues_by_fingerprint: Mapping[str, int] | None = None,
    absent_fingerprints: Sequence[str] = (),
    invariants_by_cluster: Mapping[str, str] | None = None,
    acceptance_tests_by_cluster: Mapping[str, str] | None = None,
    evidence_by_cluster: Mapping[str, str] | None = None,
    dry_run: bool = False,
) -> PublishOpResult:
    """Deterministic Publisher: fingerprint dedup, fix-brief secret/PII filter, exit 5 when publishing disabled (§4.2, §11.16)."""
    run_id = str(run_record.get("run_id") or "")
    pub_cfg = engagement.get("publishing")
    if not isinstance(pub_cfg, Mapping) or not bool(pub_cfg.get("enabled")):
        return PublishOpResult(
            ok=False,
            exit_code=5,
            run_id=run_id,
            dry_run=dry_run,
            message="publishing is disabled in engagement configuration (exit 5)",
        )

    verdict_by_cluster: dict[str, Mapping[str, Any]] = {}
    for v in verdicts:
        if v.get("superseded_by") is not None:
            continue
        verdict_by_cluster[str(v["cluster_id"])] = v
    existing = dict(existing_issues_by_fingerprint or {})
    inv_map = dict(invariants_by_cluster or {})
    acc_map = dict(acceptance_tests_by_cluster or {})
    ev_map = dict(evidence_by_cluster or {})

    actions: list[PublishAction] = []
    blocked: list[dict[str, Any]] = []
    seen_fps: set[str] = set()

    for cl in clusters:
        cid = str(cl["cluster_id"])
        fp = str(cl.get("fingerprint") or "")
        if not fp or fp in seen_fps:
            continue
        v = verdict_by_cluster.get(cid, {})
        status = str(v.get("status", "UNCORROBORATED"))
        severity = str(v.get("severity") or cl.get("severity") or "medium").lower()
        should_publish = (status in _PUBLISHABLE_STATUSES) or (
            status == "UNCORROBORATED" and severity in _HIGH_SEVERITIES
        )
        if not should_publish:
            continue
        seen_fps.add(fp)

        brief = build_fix_brief(
            cluster=cl,
            verdict=v,
            invariant_text=inv_map.get(cid, "Enforce G1 security invariant"),
            acceptance_testcase_id=acc_map.get(cid, f"TC-{cid}"),
            evidence_summary=ev_map.get(cid, f"verdict={status}"),
        )
        leaks = scan_fix_brief_for_leaks(brief)
        if leaks:
            blocked.append({"cluster_id": cid, "fingerprint": fp, "leaks": leaks})
            continue

        if fp in existing:
            actions.append(PublishAction(
                action="update",
                fingerprint=fp,
                cluster_id=cid,
                issue_number=existing[fp],
                title=f"[VibeCheck] {cid} ({cl.get('cwe_bucket', 'other')})",
                body=f"Run `{run_id}` (baseline_state={cl.get('baseline_state')})\n\n{brief}",
            ))
        else:
            actions.append(PublishAction(
                action="create",
                fingerprint=fp,
                cluster_id=cid,
                issue_number=None,
                title=f"[VibeCheck] {cid} ({cl.get('cwe_bucket', 'other')})",
                body=f"<!-- vibecheck:fingerprint={fp} -->\nRun `{run_id}`\n\n{brief}",
            ))

    # Absent fingerprints: comment only, NEVER auto-close (§11.16)
    for fp in absent_fingerprints:
        if fp in existing:
            actions.append(PublishAction(
                action="comment_absent",
                fingerprint=fp,
                cluster_id=None,
                issue_number=existing[fp],
                title=f"[VibeCheck] Absent in {run_id}",
                body=f"Run `{run_id}`: fingerprint `{fp}` not observed in this run (manual close required).",
            ))

    # #214: this function plans, it sends nothing. "published" is for whoever executed the actions to say
    # (reporter.github_publisher.execute_publish_actions), so the word is not used here.
    mode = "dry-run" if dry_run else "planned"
    return PublishOpResult(
        ok=True,
        exit_code=0,
        run_id=run_id,
        dry_run=dry_run,
        message=f"{mode}: {len(actions)} action(s), {len(blocked)} blocked",
        actions=tuple(actions),
        blocked_items=tuple(blocked),
    )


def create_signed_feedback(
    *,
    feedback_id: str,
    engagement_id: str,
    run_id: str,
    cluster_id: str,
    fingerprint: str,
    label: str,
    reason: str,
    signer_id: str,
    signer_role: str,
    private_key_path: Path,
    duplicate_of: str | None = None,
    co_signed_by: Mapping[str, Any] | None = None,
    co_signer_private_key_path: Path | None = None,
    assurance_profile: str = "team",
    allow_test_keys: bool = True,
    signed_at: str | None = None,
    out_path: Path | None = None,
) -> dict[str, Any]:
    """Create and Ed25519-sign a `feedback.schema.json` record (§4.2, §11.16; #178)."""
    if label not in FEEDBACK_LABELS:
        raise ValueError(f"invalid feedback label {label!r}; expected one of {sorted(FEEDBACK_LABELS)}")
    if not reason or not reason.strip():
        raise ValueError("feedback reason must be non-empty")
    if not _SHA256_RE.match(fingerprint):
        raise ValueError(f"invalid fingerprint format: {fingerprint!r}")
    if signer_role not in FEEDBACK_ROLES:
        raise PolicyDenied(f"role {signer_role!r} is not permitted to sign feedback (requires security_reviewer or app_owner)")
    if label == "false_positive" and assurance_profile.lower() == "lite":
        raise PolicyDenied("Lite profile cannot record false_positive feedback (use wont_fix or needs_info)")
    if label == "duplicate":
        if not duplicate_of or not _SHA256_RE.match(duplicate_of) or duplicate_of == fingerprint:
            raise ValueError("duplicate label requires duplicate_of pointing to a distinct sha256 fingerprint")
    elif duplicate_of is not None:
        raise ValueError("duplicate_of must be null unless label is 'duplicate'")

    co_signer_obj: dict[str, str] | None = None
    if co_signed_by is not None:
        co_pid = str(co_signed_by.get("person_id") or "")
        co_role = str(co_signed_by.get("role") or "")
        co_fp = str(co_signed_by.get("key_fingerprint") or "")
        if co_pid == signer_id:
            raise PolicyDenied("co_signed_by cannot be the same person as signed_by")
        if co_role not in FEEDBACK_ROLES:
            raise PolicyDenied(f"invalid co_signed_by role: {co_role!r}")
        co_signer_obj = {"person_id": co_pid, "role": co_role, "key_fingerprint": co_fp}

    co_signer_verified = False
    if co_signer_obj is not None and co_signer_private_key_path is not None:
        co_priv = crypto.load_private_pem(co_signer_private_key_path)
        if not allow_test_keys and test_only_private_name(co_priv) is not None:
            raise PolicyDenied("test-only private key cannot co-sign feedback in real runs")
        actual_co_fp = crypto.fingerprint(crypto.raw_public(co_priv.public_key()))
        if actual_co_fp != co_signer_obj["key_fingerprint"]:
            raise PolicyDenied("co_signer_private_key_path does not match co_signed_by.key_fingerprint")
        co_signer_verified = True

    if label == "false_positive":
        # app_owner alone or unverified co_signed_by -> underReview; requires cryptographically verified distinct security_reviewer co-signer for accepted (§11.16, H-4)
        has_sec_cosigner = (
            co_signer_obj is not None
            and co_signer_verified
            and (signer_role == "security_reviewer" or co_signer_obj["role"] == "security_reviewer")
        )
        sarif_suppression: str | None = "accepted" if has_sec_cosigner else "underReview"
    elif label == "needs_info":
        sarif_suppression = "underReview"
    else:
        sarif_suppression = None

    priv = crypto.load_private_pem(private_key_path)
    if not allow_test_keys and test_only_private_name(priv) is not None:
        raise PolicyDenied("test-only private key cannot sign feedback in real runs")
    pub_fp = crypto.fingerprint(crypto.raw_public(priv.public_key()))
    ts = signed_at or dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    doc: dict[str, Any] = {
        "feedback_id": feedback_id,
        "engagement_id": engagement_id,
        "run_id": run_id,
        "cluster_id": cluster_id,
        "fingerprint": fingerprint,
        "label": label,
        "reason": reason.strip(),
        "duplicate_of": duplicate_of if label == "duplicate" else None,
        "sarif_suppression": sarif_suppression,
        "signed_by": {
            "person_id": signer_id,
            "role": signer_role,
            "key_fingerprint": pub_fp,
        },
        "signed_at": ts,
        "co_signed_by": co_signer_obj,
        "signatures": [],
    }
    doc["signatures"] = [crypto.sign_document(doc, signer_id, priv)]

    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return doc
