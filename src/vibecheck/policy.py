# SPDX-License-Identifier: Apache-2.0
"""Policy Engine: offline engagement/ROE verification, document signing, and target resolution (docs/08 §4.2, T-08; #150)."""

from __future__ import annotations

import datetime as dt
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import unquote, urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import roe_rules, safety, timeutil
from .config import TOOLKIT_DENYLIST
from .errors import PolicyDenied, ScopeViolation
from .keys import crypto, jsonstrict, yamlstrict
from .keys.formats import url_problem
from .keys.canonical import content_hash, signing_payload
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


@dataclass(frozen=True)
class PolicyResult:
    ok: bool
    problems: tuple[str, ...]
    exit_code: int
    skipped: tuple[str, ...] = ()      # checks not applied because an optional document was not given (roe verify)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RoeCheck:
    """What G0b needs from an ROE verification beyond the CLI's PolicyResult (docs/08 section 3; docs/02 section 1.4):
    the gate outcome and where the run goes. Signature and rule failures abort; an ROE that is only not yet valid,
    outside its testing windows, expired, or attested by its own test lead (L-5) suspends the run until it is fixed."""
    result: PolicyResult
    outcome: Literal["VERIFIED", "VERIFY_FAILED", "EXPIRED"] | None    # None: nothing was verified (exit code 2, 3 or 6)
    disposition: Literal["proceed", "suspend", "abort"]
    in_window: bool = False
    roe_sha256: str | None = None
    legal_review: dict[str, bool] | None = None      # L-2, L-4, L-5, L-6: True when the rule holds (None: not reached)
    allowed_tools_effective: tuple[str, ...] = ()    # the ROE's allowed_tools when the run may proceed, else nothing


def _unverified(result: PolicyResult) -> RoeCheck:
    """A check that stopped before the ROE was verified (bad arguments, a missing file, invalid configuration)."""
    return RoeCheck(result, None, "abort")


G0B_REQUIRED: tuple[str, ...] = ("tools.yaml", "licenses.yaml", "seed manifest", "models.yaml")


def window_problems(windows: Any) -> list[str]:
    """What is wrong with `validity.windows` (E-ROE-WINDOW; the rule of vchlib checks_roe): each window needs a known
    time zone, HH:MM start and end that differ, and a non-empty list of valid days."""
    problems: list[str] = []
    for i, win in enumerate(windows or []):
        if not isinstance(win, dict):
            problems.append(f"windows[{i}]: not a mapping (E-ROE-WINDOW)")
            continue
        tz: Any = win.get("tz")
        raw_start: Any = win.get("start")
        raw_end: Any = win.get("end")
        try:
            timeutil.zone(tz)
            start, end = timeutil.hhmm(raw_start), timeutil.hhmm(raw_end)
        except (timeutil.TimeError, TypeError) as exc:
            problems.append(f"windows[{i}]: {exc} (E-ROE-WINDOW)")
            continue
        if start == end:
            problems.append(f"windows[{i}]: start == end (E-ROE-WINDOW)")
        days = win.get("days")
        if not isinstance(days, list) or not days or not all(isinstance(d, str) and d in timeutil.DAYS for d in days):
            problems.append(f"windows[{i}]: bad days (E-ROE-WINDOW)")
    return problems


def _in_roe_windows(at_dt: dt.datetime, windows: list[dict[str, Any]]) -> bool:
    if not windows:
        return False
    usable = [win for win in windows if not window_problems([win])]
    return timeutil.in_any_window(at_dt, usable)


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


def skipped_roe_checks(roe: dict[str, Any], *, tools: Any, licenses: Any, manifest: Any, models: Any) -> tuple[str, ...]:
    """The checks `roe verify` did not apply because an optional document was not given, one line each. A check is
    listed only when the ROE has something for it to look at: the result still reads OK, so the list is what tells
    the operator that, say, the signed seed manifest hash was never compared."""
    activities, relay = roe.get("activities"), roe.get("relay")
    allowed_tools = activities.get("allowed_tools") if isinstance(activities, dict) else None
    relay_models = relay.get("models") if isinstance(relay, dict) else None
    skipped: list[str] = []
    if tools is None:
        skipped.append("E-ROE-TOOLS (allowed_tools and denied_modes are registered in tools.yaml): not checked (no --tools)")
    if (tools is None or licenses is None) and allowed_tools:
        missing = " or ".join(flag for flag, given in (("--tools", tools), ("--licenses", licenses)) if given is None)
        skipped.append(f"L-6 (legal-gate component licenses of the allowed tools): not checked (no {missing})")
    if manifest is None and roe.get("db_access"):
        skipped.append("E-ROE-SEED-MANIFEST, E-ROE-DB, E-SEED-MANIFEST, E-SEED-SENSITIVE (the signed db_access.seed_manifest_sha256 "
                       "and the seed manifest's rules): not checked (no --seed-manifest)")
    if models is None and relay_models:
        skipped.append("E-MODEL-UNKNOWN, E-ROE-RELAY (relay.models are registered and allowed for the data class): not checked (no --models)")
    return tuple(skipped)


def verify_roe(
    roe_path: Path,
    *,
    engagement_path: Path,
    registry_path: Path,
    toolkit_path: Path,
    tools_path: Path | None = None,
    licenses_path: Path | None = None,
    seed_manifest_path: Path | None = None,
    models_path: Path | None = None,
    at: str | None = None,
    check_window: bool = True,
    allow_test_keys: bool = False,
) -> PolicyResult:
    """Offline G0b verification of roe.yaml (`vibecheck roe verify`; docs/08 §4.2, T-08)."""
    return check_roe(
        roe_path, engagement_path=engagement_path, registry_path=registry_path, toolkit_path=toolkit_path,
        tools_path=tools_path, licenses_path=licenses_path, seed_manifest_path=seed_manifest_path, models_path=models_path,
        at=at, check_window=check_window, allow_test_keys=allow_test_keys,
    ).result


def check_roe(
    roe_path: Path,
    *,
    engagement_path: Path,
    registry_path: Path,
    toolkit_path: Path,
    tools_path: Path | None = None,
    licenses_path: Path | None = None,
    seed_manifest_path: Path | None = None,
    models_path: Path | None = None,
    at: str | None = None,
    check_window: bool = True,
    allow_test_keys: bool = False,
    strict: bool = False,
) -> RoeCheck:
    """G0b verification of roe.yaml with the gate outcome (docs/08 section 3). `strict` is how the run's G0b calls it:
    tools.yaml, licenses.yaml, the seed manifest and models.yaml are then required, because a check skipped for want
    of its document is a check the run never made (docs/08 section 11.13)."""
    for p in (roe_path, engagement_path, registry_path, toolkit_path):
        if not p.is_file():
            return _unverified(PolicyResult(False, (f"file not found: {p}",), 6))
    if strict:
        absent = [name for name, given in zip(G0B_REQUIRED, (tools_path, licenses_path, seed_manifest_path, models_path)) if given is None]
        if absent:
            return RoeCheck(PolicyResult(False, tuple(f"required for G0b: {name} not given" for name in absent), 5), "VERIFY_FAILED", "abort")
    # tools.yaml, licenses.yaml, the seed manifest and models.yaml are optional, but a path that was given and is not
    # there is not "not given": the checks that read them (E-ROE-TOOLS, L-6, E-ROE-SEED-MANIFEST, E-MODEL-UNKNOWN, ...)
    # would be skipped without a word
    for optional in (tools_path, licenses_path, seed_manifest_path, models_path):
        if optional is not None and not optional.is_file():
            return _unverified(PolicyResult(False, (f"file not found: {optional}",), 6))

    try:
        toolkit = yamlstrict.load(toolkit_path.read_text(encoding="utf-8"))
        validate_record("toolkit-config", toolkit)
        tools_doc = yamlstrict.load(tools_path.read_text(encoding="utf-8")) if tools_path is not None else None
        lic_doc = yamlstrict.load(licenses_path.read_text(encoding="utf-8")) if licenses_path is not None else None
        manifest = models_doc = None
        if seed_manifest_path is not None:
            manifest = yamlstrict.load(seed_manifest_path.read_text(encoding="utf-8"))
            validate_record("seed-manifest", manifest)
        if models_path is not None:
            models_doc = yamlstrict.load(models_path.read_text(encoding="utf-8"))
            validate_record("model-registry", models_doc)
    except (OSError, yamlstrict.StrictYAMLError, RecordInvalid, ValueError) as exc:
        return _unverified(PolicyResult(False, (f"config invalid: {exc}",), 3))

    try:
        registry = yamlstrict.load(registry_path.read_text(encoding="utf-8"))
        validate_record("key-registry", registry)
        engagement = yamlstrict.load(engagement_path.read_text(encoding="utf-8"))
        validate_record("engagement", engagement)
        roe = yamlstrict.load(roe_path.read_text(encoding="utf-8"))
        validate_record("roe", roe)
    except (OSError, yamlstrict.StrictYAMLError, RecordInvalid, ValueError) as exc:
        return RoeCheck(PolicyResult(False, (f"signed document invalid: {exc}",), 4), "VERIFY_FAILED", "abort")

    at_dt = parse_dt(at) if at is not None else dt.datetime.now(dt.timezone.utc)
    if at_dt is None:
        return _unverified(PolicyResult(False, (f"invalid --at timestamp: {at!r}",), 2))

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

    roe_sha256 = content_hash(roe)
    if sig_problems:
        return RoeCheck(PolicyResult(False, tuple(sig_problems), 4), "VERIFY_FAILED", "abort", roe_sha256=roe_sha256)

    policy_problems: list[str] = []
    # Problems that suspend the run instead of aborting it (docs/02 section 1.4), by kind; every other one aborts.
    waiting: list[str] = []       # not yet valid, or outside the testing windows: the ROE is fine, the time is not
    expired: list[str] = []       # the ROE or its legal review has run out: a new ROE is needed
    self_attested: list[str] = []  # L-5: the ROE has to be corrected and signed again
    if (roe.get("engagement") or {}).get("id") != engagement.get("engagement_id"):
        policy_problems.append("roe.engagement.id does not match engagement.engagement_id")

    roles = {s.get("role") for s in signatories}
    if not (ROE_REQUIRED_ROLES <= roles):
        policy_problems.append(f"ROE signatories missing required roles {sorted(ROE_REQUIRED_ROLES - roles)}")

    # Validity + time windows (OutsideWindow -> 5)
    validity = roe.get("validity") or {}
    policy_problems.extend(f"validity.{problem}" for problem in window_problems(validity.get("windows")))
    nb, na = parse_dt(validity.get("not_before")), parse_dt(validity.get("not_after"))
    if nb is None or na is None or not (nb <= at_dt <= na):
        policy_problems.append("ROE outside validity window (OutsideWindow)")
        if nb is not None and na is not None:
            (expired if at_dt > na else waiting).append(policy_problems[-1])
    elif check_window and not _in_roe_windows(at_dt, list(validity.get("windows") or [])):
        policy_problems.append(f"time {at_dt.isoformat()} is outside ROE allowed testing windows (OutsideWindow)")
        waiting.append(policy_problems[-1])
    in_window = not waiting and not expired and nb is not None and na is not None

    # Legal review (L-1..L-6)
    test_leads = {s.get("person_id") for s in signatories if s.get("role") == "test_lead"}
    rc = engagement.get("role_consolidation") or {}
    consolidated = rc.get("person_id") if engagement.get("assurance_profile") == "lite" and rc.get("acknowledged") is True else None
    if lr_person in test_leads and lr_person != consolidated:
        policy_problems.append(f"legal_review.attested_by ({lr_person!r}) cannot also be test_lead (L-5)")
        self_attested.append(policy_problems[-1])
    lr_exp = parse_dt(lr.get("expires_at"))
    if lr_exp is None or at_dt > lr_exp:
        policy_problems.append("legal_review has expired (OutsideWindow)")
        if lr_exp is not None:
            expired.append(policy_problems[-1])
    scope = lr.get("scope") or {}
    scope_confirmed = scope.get("computer_misuse") is True and scope.get("privacy") is True
    if not scope_confirmed:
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
    unlicensed: list[str] = []
    if tools_doc is not None and lic_doc is not None:
        lic_by_comp = {c.get("component"): c for c in (lic_doc.get("components") or []) if isinstance(c, dict)}
        for tname in activities.get("allowed_tools") or []:
            tspec = (tools_doc.get("tools") or {}).get(tname)
            if isinstance(tspec, dict):
                lentry = lic_by_comp.get(tspec.get("license_ref"))
                if isinstance(lentry, dict) and lentry.get("status") == "法務閘門" and scope.get("component_licenses") is not True:
                    policy_problems.append(f"tool {tname!r} uses legal-gate component {tspec.get('license_ref')!r} but legal_review.scope.component_licenses is not true (L-6)")
                    unlicensed.append(tname)

    # Target hosts & DB scope vs exclusions
    excl_hosts = list((roe.get("exclusions") or {}).get("hosts") or [])
    for pattern in excl_hosts:
        # safety.host_matches never matches such a pattern, so the entry would exclude nothing (#226).
        if isinstance(pattern, str) and safety.ambiguous_ip_host(pattern.strip().removeprefix("*.")):
            policy_problems.append(f"exclusions.hosts entry {pattern!r} is an IPv4 address in hexadecimal or leading-zero form: "
                                   "it matches no host; write the dotted decimal address")
    health_url = (roe.get("stop_conditions") or {}).get("health_url")
    if health_url is not None and (url_issue := url_problem(health_url)) is not None:
        policy_problems.append(f"stop_conditions.health_url {url_issue} (E-ROE-URL)")
    db_hosts: set[str] = set()
    for tgt in roe.get("targets") or []:
        if not isinstance(tgt, dict):
            continue
        if tgt.get("kind") == "http":
            if (url_issue := url_problem(tgt.get("base_url"))) is not None:
                policy_problems.append(f"target {tgt.get('id')!r}: base_url {url_issue} (E-ROE-URL)")
            # safety.host_of: None for a non-http(s) URL, no host, or an IPv4 host in hexadecimal / leading-zero form.
            http_host = safety.host_of(str(tgt.get("base_url") or ""))
            if http_host is None:
                policy_problems.append(f"target {tgt.get('id')!r}: invalid HTTP base_url {tgt.get('base_url')!r}")
            elif safety.host_excluded(http_host, excl_hosts):
                policy_problems.append(f"target {tgt.get('id')!r} host {http_host!r} is in exclusions.hosts")
        elif tgt.get("kind") == "database":
            ep = str(tgt.get("endpoint") or "")
            db_host = safety.endpoint_host(ep)
            if db_host is None:
                policy_problems.append(f"target {tgt.get('id')!r}: invalid database endpoint {ep!r}")
            elif safety.host_excluded(db_host, excl_hosts):
                policy_problems.append(f"database target {tgt.get('id')!r} host {db_host!r} is in exclusions.hosts")
            else:
                db_hosts.add(db_host)

    db_acc = roe.get("db_access")
    if isinstance(db_acc, dict):
        ep = str(db_acc.get("endpoint") or "")
        access_host = safety.endpoint_host(ep)
        if access_host is None or access_host not in db_hosts or safety.host_excluded(access_host, excl_hosts):
            policy_problems.append(f"db_access.endpoint {ep!r} host is not an allowed database target")

    # Tightening-only retention & relay caps
    dh_ret = (roe.get("data_handling") or {}).get("retention_days")
    eng_ret = engagement.get("retention_days")
    if isinstance(dh_ret, int) and isinstance(eng_ret, int) and dh_ret > eng_ret:
        policy_problems.append(f"roe data_handling.retention_days ({dh_ret}) exceeds engagement ({eng_ret})")

    # The reference validator's ROE rules that these documents decide (#232)
    rule_problems = roe_rules.roe_problems(roe, engagement, toolkit, registry, tools_doc, manifest=manifest, models=models_doc)
    policy_problems.extend(rule_problems)

    skipped = skipped_roe_checks(roe, tools=tools_doc, licenses=lic_doc, manifest=manifest, models=models_doc)
    result = PolicyResult(not policy_problems, tuple(policy_problems), 0 if not policy_problems else 5, skipped)

    # Where the run goes. One problem that aborts outweighs any number that suspend; among those, the order is the
    # outcome the gate record carries: L-5 is a failed verification, an expiry is EXPIRED, a wait is still VERIFIED.
    outcome: Literal["VERIFIED", "VERIFY_FAILED", "EXPIRED"]
    disposition: Literal["proceed", "suspend", "abort"]
    if len(policy_problems) > len(waiting) + len(expired) + len(self_attested):
        outcome, disposition = "VERIFY_FAILED", "abort"
    elif self_attested:
        outcome, disposition = "VERIFY_FAILED", "suspend"
    elif expired:
        outcome, disposition = "EXPIRED", "suspend"
    elif waiting:
        outcome, disposition = "VERIFIED", "suspend"
    else:
        outcome, disposition = "VERIFIED", "proceed"
    legal_review = {
        "L-2": scope_confirmed,
        "L-4": not any(problem.endswith("(E-L4)") for problem in rule_problems),
        "L-5": not self_attested,
        "L-6": not unlicensed,
    }
    allowed = activities.get("allowed_tools") or []
    effective = tuple(str(tool) for tool in allowed) if disposition == "proceed" else ()
    return RoeCheck(result, outcome, disposition, in_window, roe_sha256, legal_review, effective)


def resolve_target(roe: dict[str, Any], url: str) -> dict[str, Any]:
    """Resolve an HTTP URL against ROE targets and exclusions; raises ScopeViolation/PolicyDenied if out of scope.

    Hosts and paths are compared with vibecheck.safety, the port of tools/vchlib/safety.py (docs/08 §11.7: one
    normalisation; #226): IP literals compare as addresses, an IPv4 host in hexadecimal or leading-zero form is
    refused, and a path with a control character or outside NFKC form is refused before any comparison.
    """
    try:
        parsed = urlsplit(url)
        hostname, request_port = parsed.hostname, parsed.port
    except ValueError as exc:
        raise ScopeViolation(f"invalid target URL: {url!r}") from exc
    if parsed.scheme not in ("http", "https") or not hostname:
        raise ScopeViolation(f"invalid target URL: {url!r}")
    if safety.ambiguous_ip_host(hostname):
        raise ScopeViolation(f"host {hostname!r} is an IPv4 address in hexadecimal or leading-zero form")

    exclusions = roe.get("exclusions") or {}
    excl_hosts = list(exclusions.get("hosts") or [])
    if safety.host_excluded(hostname, excl_hosts):
        raise ScopeViolation(f"host {hostname!r} is in ROE exclusions.hosts")
    if not safety.path_chars_ok(unquote(parsed.path)):
        raise ScopeViolation(f"path {parsed.path!r} has a control character or is not in NFKC form")

    target_host = safety.norm_host(hostname)
    target_port = request_port or (443 if parsed.scheme == "https" else 80)
    np = safety.normalize_for_match(parsed.path or "/")
    matched: dict[str, Any] | None = None
    for tgt in roe.get("targets") or []:
        if not isinstance(tgt, dict) or tgt.get("kind") != "http":
            continue
        base_url = str(tgt.get("base_url") or "")
        if safety.host_of(base_url) != target_host:
            continue
        tu = urlsplit(base_url)
        if tu.scheme != parsed.scheme:
            continue
        tgt_port = tu.port or (443 if tu.scheme == "https" else 80)
        if tgt_port != target_port:
            continue
        base_prefix = safety.normalize_for_match(tu.path or "/")
        if base_prefix != "/" and np != base_prefix and not np.startswith(base_prefix.rstrip("/") + "/"):
            continue
        matched = tgt
        break
    if matched is None:
        raise ScopeViolation(f"URL {url!r} does not match any HTTP target in ROE")

    for pat in exclusions.get("paths") or []:
        if isinstance(pat, str) and safety.path_may_match(parsed.path or "/", pat):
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
