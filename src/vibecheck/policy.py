# SPDX-License-Identifier: Apache-2.0
"""Policy Engine: offline engagement/ROE verification, document signing, and target resolution (docs/08 §4.2, T-08; #150)."""

from __future__ import annotations

import datetime as dt
import fnmatch
import posixpath
import re
import unicodedata
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit
from zoneinfo import ZoneInfo

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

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


# ---------------------------------------------------------------- M4 SafetyClassifier (docs/04 §5; M4-X5; #174)
SAFETY_ORDER: tuple[str, ...] = ("S0", "S1", "S2", "S3")
_SAFE_HTTP_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})
_STATE_CHANGING_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_READ_ONLY_GQL_OPS: frozenset[str] = frozenset({"query", "introspection"})
_ADAPTER_RE = re.compile(r"^[a-z][a-z0-9_]*:[a-z][a-z0-9_]*$")
_SEED_SEG_RE = re.compile(r"^\{seed:([a-z0-9_]+)\}$")
_CREATED_SEG_RE = re.compile(r"^\{created:([a-z][a-z0-9_]*)\}$")


def _safety_hi(a: str, b: str) -> str:
    return a if SAFETY_ORDER.index(a) >= SAFETY_ORDER.index(b) else b


def _is_normalized_template(path: str) -> bool:
    if not path.startswith("/") or "//" in path:
        return False
    if any(c in path for c in "%\\?#"):
        return False
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        return False
    if not unicodedata.is_normalized("NFKC", path):
        return False
    segs = [s for s in path.split("/") if s]
    return all(s not in (".", "..") for s in segs)


def _path_shape(path: str) -> str:
    return re.sub(r"\{[^/}]*\}", "{}", path)


def _shape_matches(path: str, template: str) -> bool:
    p_segs = [s for s in path.split("/") if s]
    t_segs = [s for s in template.split("/") if s]
    if len(p_segs) != len(t_segs):
        return False
    for ps, ts in zip(p_segs, t_segs):
        if "{" in ps:
            if "{" not in ts:
                return False
        elif "{" in ts or ps != ts:
            return False
    return True


def _registry_entry(tools: dict[str, Any], adapter: str) -> dict[str, Any] | None:
    tool, mode = adapter.split(":", 1)
    for t in tools.get("tools") or []:
        if not isinstance(t, dict) or t.get("name") != tool:
            continue
        for m in t.get("modes") or []:
            if isinstance(m, dict) and m.get("name") == mode:
                return m
    return None


@dataclass(frozen=True)
class SafetyClassification:
    """Computed safety class (S0–S3), G4 admissibility, and decision trace (docs/04 §5)."""

    level: str
    admissible: bool
    trace: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SafetyClassifier:
    """Runtime implementation of docs/04 §5 safety-class pseudo-code (M4-X5; #174)."""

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
        """Compute safety class S0–S3 and trace following every branch of docs/04 §5."""
        tb = tc.get("tool_binding") or {}
        acts = roe.get("activities") or {}
        kind = tb.get("kind")
        adapter = tb.get("adapter")

        # 1. MANUAL check
        if kind == "MANUAL" or adapter == "manual":
            if kind == "MANUAL" and adapter == "manual":
                return SafetyClassification("S0", self.is_admissible("S0", roe), ("MANUAL: not executed",))
            return SafetyClassification("S3", False, ("MANUAL kind/adapter mismatch",))

        # 2. Adapter format & registration
        if not isinstance(adapter, str) or not _ADAPTER_RE.match(adapter):
            return SafetyClassification("S3", False, (f"{adapter!r}: not tool:mode",))
        tool_name, _ = adapter.split(":", 1)
        entry = _registry_entry(tools, adapter)
        if entry is None:
            return SafetyClassification("S3", False, (f"{adapter}: not registered in tools.yaml",))
        if not entry.get("b4_executable"):
            return SafetyClassification("S3", False, (f"{adapter}: white-box only (b4_executable false)",))

        # 3. Toolkit denylist & ROE authorization
        if adapter in TOOLKIT_DENYLIST:
            return SafetyClassification("S3", False, (f"{adapter}: toolkit deny-list",))
        if adapter in set(acts.get("denied_modes") or []):
            return SafetyClassification("S3", False, (f"{adapter}: ROE denied_modes",))
        if tool_name not in set(acts.get("allowed_tools") or []):
            return SafetyClassification("S3", False, (f"{tool_name}: not in ROE allowed_tools",))

        # 4. Targets & excluded hosts
        roe_targets = {t["id"]: t for t in (roe.get("targets") or []) if isinstance(t, dict) and "id" in t}
        tc_targets = list(tc.get("target_ids") or [])
        if not tc_targets or any(tid not in roe_targets for tid in tc_targets):
            return SafetyClassification("S3", False, ("target not in ROE",))
        excl_hosts = list((roe.get("exclusions") or {}).get("hosts") or [])
        for tid in tc_targets:
            u = urlsplit(str(roe_targets[tid].get("base_url") or ""))
            if u.scheme not in ("http", "https") or not u.hostname:
                return SafetyClassification("S3", False, (f"{tid}: unparseable target host",))
            if host_excluded(u.hostname, excl_hosts):
                return SafetyClassification("S3", False, (f"{tid}: excluded host",))

        # 5. Request allowlist, normalization, path exclusions, GraphQL, mutation scope
        reqs = list(tc.get("request_allowlist") or [])
        if not reqs:
            return SafetyClassification("S3", False, ("empty request_allowlist",))
        excl_paths = list((roe.get("exclusions") or {}).get("paths") or [])
        gql_by_target: dict[str, set[str]] = {
            tid: set(roe_targets[tid].get("graphql_paths") or []) for tid in tc_targets
        }
        seeds = dict((manifest or {}).get("seeds") or {})
        create_eps = list((manifest or {}).get("create_only_endpoints") or [])
        state_reads = list((manifest or {}).get("state_changing_reads") or [])
        ro_eps = list((manifest or {}).get("read_only_endpoints") or [])
        proven = proven_reads or set()

        def _in_ep_list(ep_list: list[dict[str, Any]], r: dict[str, Any]) -> dict[str, Any] | None:
            for e in ep_list:
                if (
                    isinstance(e, dict)
                    and e.get("target_id") == r.get("target_id")
                    and e.get("method") == r.get("method")
                    and _shape_matches(str(r.get("path", "")), str(e.get("path_template", "")))
                ):
                    return e
            return None

        def _is_mut(r: dict[str, Any]) -> bool:
            op = r.get("graphql_operation")
            if op == "mutation":
                return True
            if op in _READ_ONLY_GQL_OPS and r.get("method") == "POST" and r.get("path") in gql_by_target.get(str(r.get("target_id")), set()):
                return False
            if _in_ep_list(state_reads, r) is not None:
                return True
            if r.get("method") == "POST" and _in_ep_list(ro_eps, r) is not None:
                return False
            if r.get("method") not in _SAFE_HTTP_METHODS:
                return True
            if r.get("method") in ("GET", "HEAD"):
                if _in_ep_list(ro_eps, r) is not None:
                    return False
                shape = _path_shape(str(r.get("path", "")))
                if (str(r.get("method")), shape) in proven or (r.get("method") == "HEAD" and ("GET", shape) in proven):
                    return False
                return True
            return False

        created_steps: set[str] = set()
        for r in reqs:
            r_tid = str(r.get("target_id", ""))
            r_path = str(r.get("path", ""))
            r_meth = str(r.get("method", ""))
            if r_tid not in tc_targets:
                return SafetyClassification("S3", False, (f"{r_tid}: request target not in testcase target_ids",))
            if not _is_normalized_template(r_path):
                return SafetyClassification("S3", False, (f"{r_path!r}: path template not normalised",))
            hits = [p for p in excl_paths if path_matches_exclusion(r_path, p)]
            if hits:
                return SafetyClassification("S3", False, (f"{r_meth} {r_path}: may match ROE exclusion {hits}",))

            is_gql = r.get("graphql_operation") is not None or r_path in gql_by_target.get(r_tid, set())
            if is_gql and r_meth != "POST":
                return SafetyClassification("S3", False, (f"{r_meth} {r_path}: GraphQL only over POST",))
            if r.get("graphql_operation") is not None and not r.get("graphql_document_sha256"):
                return SafetyClassification("S3", False, (f"{r_meth} {r_path}: GraphQL request requires graphql_document_sha256",))

            # Mutation scope check (H-B3 / §11.6)
            ce = _in_ep_list(create_eps, r)
            if ce is not None:
                sid = r.get("step_id")
                if isinstance(sid, str) and sid:
                    created_steps.add(sid)
            elif _is_mut(r):
                segs = [s for s in r_path.split("/") if s]
                seed_refs = [m.group(1) for s in segs if (m := _SEED_SEG_RE.match(s))]
                created_refs = [m.group(1) for s in segs if (m := _CREATED_SEG_RE.match(s))]
                obj_refs = [str(x) for x in (r.get("object_refs") or [])]
                for ref in obj_refs:
                    if m_s := _SEED_SEG_RE.match(ref):
                        seed_refs.append(m_s.group(1))
                    elif m_c := _CREATED_SEG_RE.match(ref):
                        created_refs.append(m_c.group(1))
                if not seed_refs and not created_refs:
                    return SafetyClassification("S3", False, (f"mutation scope: {r_meth} {r_path} has no seed or created binding",))
                for sk in seed_refs:
                    spec = seeds.get(sk)
                    if not isinstance(spec, dict):
                        return SafetyClassification("S3", False, (f"mutation scope: {{seed:{sk}}} not in seed manifest",))
                    if not any(_shape_matches(r_path, str(pt)) for pt in (spec.get("path_templates") or [])):
                        return SafetyClassification("S3", False, (f"mutation scope: {{seed:{sk}}} path mismatch for {r_path}",))
                for ck in created_refs:
                    if ck not in created_steps:
                        return SafetyClassification("S3", False, (f"mutation scope: {{created:{ck}}} has no earlier create step",))

        # 6. Rate limit check
        rl = tc.get("rate_limit") or {}
        roe_rl = roe.get("rate_limits") or {}
        if float(rl.get("requests_per_second", 0)) > float(roe_rl.get("per_host_rps", 0)):
            return SafetyClassification("S3", False, ("requests_per_second > ROE per_host_rps",))

        # 7. Level calculation
        trace: list[str] = []
        base = entry.get("base_class") or "S2"
        level = str(base)
        trace.append(f"{adapter}: base_class {entry.get('base_class')} -> {level}")

        if any(r.get("method") in _STATE_CHANGING_METHODS for r in reqs):
            level = _safety_hi(level, "S1")
            trace.append("state-changing method -> >=S1")
        elif any(_is_mut(r) for r in reqs):
            level = _safety_hi(level, "S1")
            trace.append("mutation on read method -> >=S1")

        for r in reqs:
            ce = _in_ep_list(create_eps, r)
            if ce is not None and ce.get("side_effects", "none") != "none" and ce.get("contained") is not True:
                level = _safety_hi(level, "S2")
                trace.append(f"{r.get('method')} {r.get('path')}: uncontained create side_effects -> >=S2")
                break

        mx = int(rl.get("max_requests") or 0)
        rn = int((tc.get("trials") or {}).get("replay_n") or 0)
        per = rl.get("max_requests_per_trial")
        total_budget = mx + rn * (per if type(per) is int and 0 < per <= mx else mx)
        if total_budget > int(roe_rl.get("s1_request_cap", 0)):
            level = _safety_hi(level, "S2")
            trace.append(f"request_budget={total_budget} > s1_request_cap -> >=S2")

        # 8. LLM proposal is floor only
        proposed = str(tc.get("safety_class_proposed") or "S0")
        final_level = _safety_hi(level, proposed)
        if final_level != level:
            trace.append(f"LLM proposal {proposed} used as floor")
        return SafetyClassification(final_level, self.is_admissible(final_level, roe), tuple(trace))
