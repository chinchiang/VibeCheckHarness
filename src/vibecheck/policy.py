# SPDX-License-Identifier: Apache-2.0
"""Policy Engine: offline engagement/ROE verification, document signing, and target resolution (docs/08 §4.2, T-08; #150)."""

from __future__ import annotations

import datetime as dt
import fnmatch
import posixpath
import unicodedata
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit
from zoneinfo import ZoneInfo

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import safety
from .config import TOOLKIT_DENYLIST
from .errors import PolicyDenied, ScopeViolation
from .keys import crypto, jsonstrict, yamlstrict
from .keys.canonical import signing_payload
from .keys.registry import (
    MAX_CLOCK_SKEW,
    parse_dt,
    registry_problems,
    signatory_problems,
    signature_ok,
    test_only_keys,
    test_only_private_name,
)
from .models import RecordInvalid, validate_record

ROE_REQUIRED_ROLES: frozenset[str] = frozenset({"test_lead", "management", "infrastructure_owner"})
_DAY_NAMES: tuple[str, ...] = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


@dataclass(frozen=True)
class PolicyResult:
    ok: bool
    problems: tuple[str, ...]
    exit_code: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def norm_host(host: str) -> str:
    """Normalize a hostname (strip trailing dot, lowercase, IDNA ASCII)."""
    h = host.strip().rstrip(".").lower()
    try:
        return h.encode("idna").decode("ascii")
    except UnicodeError:
        return h


def host_excluded(host: str, exclusions: list[str]) -> bool:
    nh = norm_host(host)
    for pat in exclusions:
        if not isinstance(pat, str) or not pat.strip():
            continue
        p = pat.strip().lower().rstrip(".")
        if p.startswith("*."):
            suffix = norm_host(p[2:])
            if nh.endswith("." + suffix):
                return True
        elif nh == norm_host(p):
            return True
    return False


def norm_path(path: str) -> str:
    """Normalize a URL path for scope matching (docs/08 §11.7): percent-decode once, treat `\\` as `/`, strip `;params`, collapse."""
    decoded = unicodedata.normalize("NFKC", unquote(path)).replace("\\", "/")
    parts = [seg.split(";", 1)[0] for seg in decoded.split("/")]
    # One leading slash before normpath: POSIX keeps a leading `//`, and an empty path would become `/.`.
    return posixpath.normpath("/" + "/".join(parts).lstrip("/")).lower()


def path_matches_exclusion(path: str, pattern: str) -> bool:
    """Whether a request path falls under an ROE path exclusion: the port of vchlib.safety.path_may_match for a
    concrete path (roe.schema.json `exclusions.paths`, docs/04 §5; #171, #180).

    Both sides are normalised, then compared segment by segment with fnmatch, so `*`, `?` and `[...]` are wildcards
    inside one segment and never reach across `/`. Only a final segment that is exactly `*` covers any depth below.
    """
    t_segs = [s for s in norm_path(path).split("/") if s]
    p_segs = [s for s in norm_path(pattern).split("/") if s]
    open_tail = bool(p_segs) and p_segs[-1] == "*"
    if open_tail:
        p_segs = p_segs[:-1]
        if len(t_segs) < len(p_segs):
            return False
    elif len(t_segs) != len(p_segs):
        return False
    return all(fnmatch.fnmatchcase(ts, ps) for ts, ps in zip(t_segs, p_segs))


def _in_roe_windows(at_dt: dt.datetime, windows: list[dict[str, Any]]) -> bool:
    if not windows:
        return False
    for win in windows:
        tz_name = win.get("tz")
        raw_start = win.get("start")
        raw_end = win.get("end")
        if not isinstance(tz_name, str) or not isinstance(raw_start, str) or not isinstance(raw_end, str):
            continue
        try:
            local = at_dt.astimezone(ZoneInfo(tz_name))
            sh, sm = (int(x) for x in raw_start.split(":", 1))
            eh, em = (int(x) for x in raw_end.split(":", 1))
        except Exception:  # noqa: BLE001
            continue
        start_m = sh * 60 + sm
        end_m = eh * 60 + em
        if start_m == end_m:
            continue
        cur_m = local.hour * 60 + local.minute
        days = set(win.get("days") or [])
        today = _DAY_NAMES[local.weekday()]
        yesterday = _DAY_NAMES[(local.weekday() - 1) % 7]
        if start_m < end_m:
            if today in days and start_m <= cur_m < end_m:
                return True
        else:
            # Overnight window (e.g. sat 22:00 -> sun 02:00)
            if (today in days and cur_m >= start_m) or (yesterday in days and cur_m < end_m):
                return True
    return False


def sign_document_file(
    doc_path: Path,
    *,
    signer: str,
    key: Ed25519PrivateKey,
    allow_test_keys: bool = False,
) -> dict[str, Any]:
    """Strictly parse a YAML/JSON document and return its detached Ed25519 signature over JCS (`vibecheck sign`)."""
    if not allow_test_keys:
        tname = test_only_private_name(key)
        if tname is not None:
            raise ValueError(f"refusing published TEST ONLY key {tname!r} (--allow-test-keys for tests)")
    text = doc_path.read_text(encoding="utf-8")
    doc = jsonstrict.loads(text) if doc_path.suffix == ".json" else yamlstrict.load(text)
    if not isinstance(doc, dict):
        raise ValueError(f"{doc_path}: document must be a mapping/object")
    return crypto.sign_document(doc, signer, key)


def verify_engagement(
    engagement_path: Path,
    *,
    registry_path: Path,
    toolkit_path: Path,
    at: str | None = None,
    allow_test_keys: bool = False,
) -> PolicyResult:
    """Offline G0a verification of engagement.yaml (`vibecheck engagement verify`; docs/08 §4.2, T-08)."""
    for p in (engagement_path, registry_path, toolkit_path):
        if not p.is_file():
            return PolicyResult(False, (f"file not found: {p}",), 6)

    try:
        toolkit = yamlstrict.load(toolkit_path.read_text(encoding="utf-8"))
        validate_record("toolkit-config", toolkit)
    except (OSError, yamlstrict.StrictYAMLError, RecordInvalid, ValueError) as exc:
        return PolicyResult(False, (f"toolkit.yaml: {exc}",), 3)

    try:
        registry = yamlstrict.load(registry_path.read_text(encoding="utf-8"))
        validate_record("key-registry", registry)
        engagement = yamlstrict.load(engagement_path.read_text(encoding="utf-8"))
        validate_record("engagement", engagement)
    except (OSError, yamlstrict.StrictYAMLError, RecordInvalid, ValueError) as exc:
        return PolicyResult(False, (f"signed document invalid: {exc}",), 4)

    at_dt = parse_dt(at) if at is not None else dt.datetime.now(dt.timezone.utc)
    if at_dt is None:
        return PolicyResult(False, (f"invalid --at timestamp: {at!r}",), 2)

    sig_problems: list[str] = list(registry_problems(registry, toolkit))
    if not allow_test_keys:
        sig_problems.extend(f"test_only_key:{name}" for name in test_only_keys(registry))
    if engagement.get("key_registry_ref") != registry.get("registry_id"):
        sig_problems.append("engagement.key_registry_ref != key-registry.registry_id")

    issued = parse_dt(engagement.get("issued_at"))
    if issued is None or issued > at_dt + MAX_CLOCK_SKEW:
        sig_problems.append("engagement.issued_at is missing or in the future")

    sigs = [s for s in engagement.get("signatures") or [] if isinstance(s, dict)]
    signatories = [s for s in engagement.get("signatories") or [] if isinstance(s, dict)]
    if not sigs:
        sig_problems.append("engagement.yaml has no signatures")
    else:
        payload = signing_payload(engagement)
        reasons, missing = signatory_problems(registry, payload, sigs, signatories, issued)
        sig_problems.extend(missing)
        for sig, why in zip(sigs, reasons):
            sig_problems.extend(why)
            if not signature_ok(registry, payload, sig, at_dt):
                sig_problems.append(f"signature by {sig.get('signer')!r} not valid at {at_dt.isoformat()}")

    validity = engagement.get("validity") or {}
    nb, na = parse_dt(validity.get("not_before")), parse_dt(validity.get("not_after"))
    if nb is None or na is None or not (nb <= at_dt <= na):
        sig_problems.append("engagement outside validity window")

    if sig_problems:
        return PolicyResult(False, tuple(sig_problems), 4)

    policy_problems: list[str] = []
    if engagement.get("telemetry_disabled") is not True:
        policy_problems.append("telemetry_disabled must be true")
    if (engagement.get("code_ownership") or {}).get("attestation") is not True:
        policy_problems.append("code_ownership.attestation must be true")
    if engagement.get("deployment_profile") == "single_host":
        rc = engagement.get("role_consolidation") or {}
        if engagement.get("assurance_profile") != "lite" or rc.get("acknowledged") is not True:
            policy_problems.append("single_host requires assurance_profile=lite and acknowledged role_consolidation")
    tk_to = toolkit.get("gate_timeouts_hours") or {}
    for gate, hrs in (engagement.get("gate_timeouts_hours") or {}).items():
        lim = tk_to.get(gate)
        if lim is None or hrs > lim:
            policy_problems.append(f"gate_timeouts_hours.{gate}={hrs} exceeds toolkit limit {lim}")
    ret = toolkit.get("retention") or {}
    ret_key = "p_days" if engagement.get("data_class") == "P" else "c_days_after_run_end"
    max_ret = ret.get(ret_key)
    rd = engagement.get("retention_days")
    if max_ret is None or not isinstance(rd, int) or not (1 <= rd <= max_ret):
        policy_problems.append(f"retention_days {rd} exceeds toolkit maximum {max_ret}")

    return PolicyResult(not policy_problems, tuple(policy_problems), 0 if not policy_problems else 5)


def verify_roe(
    roe_path: Path,
    *,
    engagement_path: Path,
    registry_path: Path,
    toolkit_path: Path,
    tools_path: Path | None = None,
    licenses_path: Path | None = None,
    at: str | None = None,
    check_window: bool = True,
    allow_test_keys: bool = False,
) -> PolicyResult:
    """Offline G0b verification of roe.yaml (`vibecheck roe verify`; docs/08 §4.2, T-08)."""
    for p in (roe_path, engagement_path, registry_path, toolkit_path):
        if not p.is_file():
            return PolicyResult(False, (f"file not found: {p}",), 6)

    try:
        toolkit = yamlstrict.load(toolkit_path.read_text(encoding="utf-8"))
        validate_record("toolkit-config", toolkit)
        tools_doc = yamlstrict.load(tools_path.read_text(encoding="utf-8")) if tools_path and tools_path.is_file() else None
        lic_doc = yamlstrict.load(licenses_path.read_text(encoding="utf-8")) if licenses_path and licenses_path.is_file() else None
    except (OSError, yamlstrict.StrictYAMLError, RecordInvalid, ValueError) as exc:
        return PolicyResult(False, (f"config invalid: {exc}",), 3)

    try:
        registry = yamlstrict.load(registry_path.read_text(encoding="utf-8"))
        validate_record("key-registry", registry)
        engagement = yamlstrict.load(engagement_path.read_text(encoding="utf-8"))
        validate_record("engagement", engagement)
        roe = yamlstrict.load(roe_path.read_text(encoding="utf-8"))
        validate_record("roe", roe)
    except (OSError, yamlstrict.StrictYAMLError, RecordInvalid, ValueError) as exc:
        return PolicyResult(False, (f"signed document invalid: {exc}",), 4)

    at_dt = parse_dt(at) if at is not None else dt.datetime.now(dt.timezone.utc)
    if at_dt is None:
        return PolicyResult(False, (f"invalid --at timestamp: {at!r}",), 2)

    sig_problems: list[str] = list(registry_problems(registry, toolkit))
    if not allow_test_keys:
        sig_problems.extend(f"test_only_key:{name}" for name in test_only_keys(registry))
    if roe.get("key_registry_ref") != registry.get("registry_id"):
        sig_problems.append("roe.key_registry_ref != key-registry.registry_id")

    issued = parse_dt(roe.get("issued_at"))
    if issued is None or issued > at_dt + MAX_CLOCK_SKEW:
        sig_problems.append("roe.issued_at is missing or in the future")

    # Required signers: ROE signatories + legal_review.attested_by
    signatories = [s for s in roe.get("signatories") or [] if isinstance(s, dict)]
    lr = roe.get("legal_review") or {}
    lr_person = lr.get("attested_by")
    sigs = [s for s in roe.get("signatures") or [] if isinstance(s, dict)]
    payload = signing_payload(roe)

    expected_signers = list(signatories)
    if isinstance(lr_person, str):
        lr_sig = next((s for s in sigs if s.get("signer") == lr_person), None)
        if lr_sig is None:
            sig_problems.append(f"legal_review.attested_by ({lr_person!r}) did not sign the ROE (L-3)")
        else:
            expected_signers.append({
                "person_id": lr_person,
                "role": "legal_reviewer",
                "key_fingerprint": lr_sig.get("key_fingerprint"),
            })

    reasons, missing = signatory_problems(registry, payload, sigs, expected_signers, issued)
    sig_problems.extend(missing)
    for sig, why in zip(sigs, reasons):
        sig_problems.extend(why)
        if not signature_ok(registry, payload, sig, at_dt):
            sig_problems.append(f"ROE signature by {sig.get('signer')!r} not valid at {at_dt.isoformat()}")

    if sig_problems:
        return PolicyResult(False, tuple(sig_problems), 4)

    policy_problems: list[str] = []
    if (roe.get("engagement") or {}).get("id") != engagement.get("engagement_id"):
        policy_problems.append("roe.engagement.id does not match engagement.engagement_id")

    roles = {s.get("role") for s in signatories}
    if not (ROE_REQUIRED_ROLES <= roles):
        policy_problems.append(f"ROE signatories missing required roles {sorted(ROE_REQUIRED_ROLES - roles)}")

    # Validity + time windows (OutsideWindow -> 5)
    validity = roe.get("validity") or {}
    nb, na = parse_dt(validity.get("not_before")), parse_dt(validity.get("not_after"))
    if nb is None or na is None or not (nb <= at_dt <= na):
        policy_problems.append("ROE outside validity window (OutsideWindow)")
    elif check_window and not _in_roe_windows(at_dt, list(validity.get("windows") or [])):
        policy_problems.append(f"time {at_dt.isoformat()} is outside ROE allowed testing windows (OutsideWindow)")

    # Legal review (L-1..L-6)
    test_leads = {s.get("person_id") for s in signatories if s.get("role") == "test_lead"}
    rc = engagement.get("role_consolidation") or {}
    consolidated = rc.get("person_id") if engagement.get("assurance_profile") == "lite" and rc.get("acknowledged") is True else None
    if lr_person in test_leads and lr_person != consolidated:
        policy_problems.append(f"legal_review.attested_by ({lr_person!r}) cannot also be test_lead (L-5)")
    lr_exp = parse_dt(lr.get("expires_at"))
    if lr_exp is None or at_dt > lr_exp:
        policy_problems.append("legal_review has expired (OutsideWindow)")
    scope = lr.get("scope") or {}
    if scope.get("computer_misuse") is not True or scope.get("privacy") is not True:
        policy_problems.append("legal_review.scope must confirm computer_misuse and privacy (L-2)")

    dt_decl = engagement.get("data_transfer") or {}
    raw_jurisdictions = [dt_decl.get("source_jurisdiction")] + [
        t.get("region") for t in (dt_decl.get("transfers") or []) if isinstance(t, dict)
    ]
    needed_jurisdictions: set[str] = {j for j in raw_jurisdictions if isinstance(j, str) and j}
    covered: set[str] = {j for j in (lr.get("jurisdictions") or []) if isinstance(j, str)}
    if not (needed_jurisdictions <= covered):
        policy_problems.append(f"legal_review.jurisdictions missing {sorted(needed_jurisdictions - covered)}")
    if any(isinstance(t, dict) and t.get("region") != dt_decl.get("source_jurisdiction") for t in (dt_decl.get("transfers") or [])):
        if scope.get("cross_border") is not True:
            policy_problems.append("engagement declares cross-border transfer but legal_review.scope.cross_border is not true")

    # Safety classes & TOOLKIT_DENYLIST
    activities = roe.get("activities") or {}
    if "S3" in (activities.get("allowed_safety_classes") or []):
        policy_problems.append("S3 safety class is never allowed in ROE")
    denied = set(activities.get("denied_modes") or [])
    if not (TOOLKIT_DENYLIST <= denied):
        policy_problems.append(f"ROE denied_modes must include TOOLKIT_DENYLIST {sorted(TOOLKIT_DENYLIST - denied)}")

    # L-6: legal-gate component licenses
    if tools_doc is not None and lic_doc is not None:
        lic_by_comp = {c.get("component"): c for c in (lic_doc.get("components") or []) if isinstance(c, dict)}
        for tname in activities.get("allowed_tools") or []:
            tspec = (tools_doc.get("tools") or {}).get(tname)
            if isinstance(tspec, dict):
                lentry = lic_by_comp.get(tspec.get("license_ref"))
                if isinstance(lentry, dict) and lentry.get("status") == "法務閘門" and scope.get("component_licenses") is not True:
                    policy_problems.append(f"tool {tname!r} uses legal-gate component {tspec.get('license_ref')!r} but legal_review.scope.component_licenses is not true (L-6)")

    # Target hosts & DB scope vs exclusions
    excl_hosts = list((roe.get("exclusions") or {}).get("hosts") or [])
    db_hosts: set[str] = set()
    for tgt in roe.get("targets") or []:
        if not isinstance(tgt, dict):
            continue
        if tgt.get("kind") == "http":
            u = urlsplit(str(tgt.get("base_url") or ""))
            if u.scheme not in ("http", "https") or not u.hostname:
                policy_problems.append(f"target {tgt.get('id')!r}: invalid HTTP base_url {tgt.get('base_url')!r}")
            elif host_excluded(u.hostname, excl_hosts):
                policy_problems.append(f"target {tgt.get('id')!r} host {u.hostname!r} is in exclusions.hosts")
        elif tgt.get("kind") == "database":
            ep = str(tgt.get("endpoint") or "")
            host = ep.rsplit(":", 1)[0].strip("[]") if ":" in ep else ""
            if not host:
                policy_problems.append(f"target {tgt.get('id')!r}: invalid database endpoint {ep!r}")
            elif host_excluded(host, excl_hosts):
                policy_problems.append(f"database target {tgt.get('id')!r} host {host!r} is in exclusions.hosts")
            else:
                db_hosts.add(norm_host(host))

    db_acc = roe.get("db_access")
    if isinstance(db_acc, dict):
        ep = str(db_acc.get("endpoint") or "")
        host = ep.rsplit(":", 1)[0].strip("[]") if ":" in ep else ""
        if not host or norm_host(host) not in db_hosts or host_excluded(host, excl_hosts):
            policy_problems.append(f"db_access.endpoint {ep!r} host is not an allowed database target")

    # Tightening-only retention & relay caps
    dh_ret = (roe.get("data_handling") or {}).get("retention_days")
    eng_ret = engagement.get("retention_days")
    if isinstance(dh_ret, int) and isinstance(eng_ret, int) and dh_ret > eng_ret:
        policy_problems.append(f"roe data_handling.retention_days ({dh_ret}) exceeds engagement ({eng_ret})")

    return PolicyResult(not policy_problems, tuple(policy_problems), 0 if not policy_problems else 5)


def resolve_target(roe: dict[str, Any], url: str) -> dict[str, Any]:
    """Resolve an HTTP URL against ROE targets and exclusions; raises ScopeViolation/PolicyDenied if out of scope."""
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ScopeViolation(f"invalid target URL: {url!r}")

    exclusions = roe.get("exclusions") or {}
    excl_hosts = list(exclusions.get("hosts") or [])
    if host_excluded(parsed.hostname, excl_hosts):
        raise ScopeViolation(f"host {parsed.hostname!r} is in ROE exclusions.hosts")

    target_host = norm_host(parsed.hostname)
    target_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    np = norm_path(parsed.path or "/")
    matched: dict[str, Any] | None = None
    for tgt in roe.get("targets") or []:
        if not isinstance(tgt, dict) or tgt.get("kind") != "http":
            continue
        tu = urlsplit(str(tgt.get("base_url") or ""))
        if not tu.hostname or tu.scheme != parsed.scheme or norm_host(tu.hostname) != target_host:
            continue
        tgt_port = tu.port or (443 if tu.scheme == "https" else 80)
        if tgt_port != target_port:
            continue
        base_prefix = norm_path(tu.path or "/")
        if base_prefix != "/" and np != base_prefix and not np.startswith(base_prefix.rstrip("/") + "/"):
            continue
        matched = tgt
        break
    if matched is None:
        raise ScopeViolation(f"URL {url!r} does not match any HTTP target in ROE")

    for pat in exclusions.get("paths") or []:
        if isinstance(pat, str) and path_matches_exclusion(parsed.path or "/", pat):
            raise PolicyDenied(f"path {parsed.path!r} (normalized {np!r}) matches ROE exclusion {pat!r}")
    return matched


# ---------------------------------------------------------------- M4 SafetyClassifier (docs/04 §5; M4-X5; #174, #211)
@dataclass(frozen=True)
class SafetyClassification:
    """Computed safety class (S0–S3), G4 admissibility, and decision trace (docs/04 §5)."""

    level: str
    admissible: bool
    trace: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SafetyClassifier:
    """Runtime entry point of the docs/04 §5 safety class. The computation is vibecheck.safety, the verbatim port of
    tools/vchlib/safety.py (docs/08 §2.4: ported, not rewritten; #211). `tools` is the tool registry as tools.yaml
    writes it: `tools: {<tool>: {modes: {<mode>: {base_class, b4_executable, ...}}}}`."""

    @staticmethod
    def is_admissible(level: str, roe: dict[str, Any]) -> bool:
        """S3 is NEVER admissible into G4; other levels must be in ROE allowed_safety_classes."""
        if level == "S3":
            return False
        allowed = set((roe.get("activities") or {}).get("allowed_safety_classes") or [])
        return level in allowed

    def classify(
        self,
        tc: dict[str, Any],
        roe: dict[str, Any],
        tools: dict[str, Any],
        manifest: dict[str, Any] | None = None,
        proven_reads: set[tuple[str, str]] | None = None,
    ) -> SafetyClassification:
        """Compute the safety class and its trace. The reference computation reads schema-valid documents; a document
        it cannot read (a missing key, a value of the wrong type) is S3, never an exception and never a lower class."""
        try:
            level, trace = safety.compute_safety_class(tc, roe, tools, manifest, proven_reads)
        except (KeyError, TypeError, AttributeError, ValueError, IndexError) as exc:
            return SafetyClassification("S3", False, (f"malformed testcase, ROE or tool registry: {type(exc).__name__}: {exc}",))
        return SafetyClassification(level, self.is_admissible(level, roe), tuple(trace))
