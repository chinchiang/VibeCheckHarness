# SPDX-License-Identifier: Apache-2.0
"""ROE rules of the reference validator that `vibecheck roe verify` can decide from the documents it loads: the ROE,
the engagement, toolkit.yaml, the key registry and (when given) tools.yaml, the seed manifest and models.yaml
(issue #232; docs/08 section 2.4).

Each function ports one section of tools/vchlib/checks_roe.py (`g_roe`, `incident_rules`, `legal`, `platform_rules`)
and returns problems that end with the reference error code in parentheses. A problem is reported where the reference
check fails; tests/test_issue_232_roe_rules.py compares the two on altered copies of the example ROE.

Not in `roe_problems`, because they need documents a run produces (testcases, the W0 inventory): E-ROE-WHOAMI, the
testcase rule of E-ROE-PLATFORM and E-SEED-SIDE-EFFECT. They are `whoami_problems`, `shared_platform_testcase_problems`
and `seed_side_effect_problems` below, which B3 applies to each testcase before G4 (nodes/b3_artifacts.py
`validate_b3_artifact`, #236). Rules policy.verify_roe already applies (signatures, L-2/L-3/L-5/L-6, S3, the deny-list, URLs, host
exclusions, time windows, the engagement's retention) stay there.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from typing import Any

from . import safety
from .keys.canonical import content_hash
from .keys.registry import parse_dt

INCIDENT_COVERS = frozenset({"data_exposure", "third_party_side_effect", "shared_platform_impact", "staging_outage"})
STOP_HIGHER_IS_STRICTER = frozenset({"rate_limited_429.window_seconds"})
TECHNICAL_PROOFS: dict[str, tuple[str, ...]] = {"http": ("deployed_path", "response_header"), "database": ("db_comment",)}
RELAY_CAPS = ("max_turns", "max_spend_usd_per_job", "max_spend_usd_per_run")
BUILD_IDENTITY_FIELDS: dict[str, tuple[str, ...]] = {"header": ("header_name",), "endpoint": ("path", "json_pointer"), "none": ()}


def _dicts(value: Any) -> list[dict[str, Any]]:
    return [item for item in value or [] if isinstance(item, dict)] if isinstance(value, list) else []


def _section(doc: dict[str, Any], key: str) -> dict[str, Any]:
    value = doc.get(key)
    return value if isinstance(value, dict) else {}


def _number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def registry_persons(registry: dict[str, Any]) -> set[str]:
    """The persons of the key registry: every named entry that is not a z3_executor service identity."""
    entries = [e for e in _dicts(registry.get("entries")) if isinstance(e.get("person_id"), str)]
    services = {e["person_id"] for e in entries if "z3_executor" in (e.get("roles") or [])}
    return {e["person_id"] for e in entries} - services


def profile(engagement: dict[str, Any]) -> str:
    return engagement.get("assurance_profile") or "team"


def platform_of(host: str | None) -> str | None:
    """The shared platform a host is under (safety.SHARED_PLATFORM_SUFFIXES), or None."""
    name = safety.norm_host(host) if host else ""
    for suffix, platform in safety.SHARED_PLATFORM_SUFFIXES.items():
        if name == suffix or name.endswith("." + suffix):
            return platform
    return None


def stop_overrides(overrides: dict[str, Any], defaults: dict[str, Any]) -> Iterator[tuple[str, Any, Any]]:
    """(key, ROE value, toolkit default) of every numeric stop condition the ROE overrides; the fields of an object
    such as rate_limited_429 one by one."""
    for key, value in overrides.items():
        default = defaults.get(key)
        if isinstance(value, dict) and isinstance(default, dict):
            for sub, sub_value in value.items():
                if _number(sub_value) and _number(default.get(sub)):
                    yield f"{key}.{sub}", sub_value, default[sub]
        elif _number(value) and _number(default):
            yield key, value, default


def retention_max(toolkit: dict[str, Any], data_class: Any) -> Any:
    retention = _section(toolkit, "retention")
    return retention.get("c_days_after_run_end") if data_class == "C" else retention.get("p_days") if data_class == "P" else None


def engagement_problems(roe: dict[str, Any], engagement: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    eng = _section(roe, "engagement")
    if eng.get("id") == engagement.get("engagement_id") and eng.get("version") != engagement.get("version"):
        problems.append(f"engagement.version {eng.get('version')!r} does not match engagement.yaml version "
                        f"{engagement.get('version')!r} (E-ROE-ENGAGEMENT)")
    validity, eng_validity = _section(roe, "validity"), _section(engagement, "validity")
    nb, na = parse_dt(validity.get("not_before")), parse_dt(validity.get("not_after"))
    enb, ena = parse_dt(eng_validity.get("not_before")), parse_dt(eng_validity.get("not_after"))
    if nb is None or na is None or not nb < na:
        problems.append("validity.not_before must precede not_after (E-ROE-VALIDITY)")
    if nb is None or na is None or enb is None or ena is None or not (enb <= nb and na <= ena):
        problems.append("ROE validity must lie inside the engagement validity (E-ROE-VALIDITY)")
    return problems


def target_problems(roe: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    listed = _dicts(roe.get("targets"))
    ids = {t.get("id") for t in listed}
    if len(ids) != len(listed):
        problems.append("duplicate target ids (E-ROE-TARGETS)")
    for target in listed:
        tid, kind = target.get("id"), target.get("kind")
        if kind == "http" and not (target.get("base_url") and target.get("endpoint") is None):
            problems.append(f"target {tid!r}: http target needs base_url only (E-ROE-TARGETS)")
        elif kind == "database" and not (target.get("endpoint") and target.get("base_url") is None):
            problems.append(f"target {tid!r}: database target needs endpoint only (E-ROE-TARGETS)")
        for cidr in target.get("edge_ip_ranges") or []:
            problem = safety.edge_range_problem(cidr) if kind == "http" else "only http targets have edge ranges"
            if problem is not None:
                problems.append(f"target {tid!r}: edge_ip_ranges {problem} (E-ROE-EDGE-RANGE)")
        identity = _section(target, "build_identity")
        need = BUILD_IDENTITY_FIELDS.get(str(identity.get("method")), ())
        extra = [k for k in ("header_name", "path", "json_pointer") if k not in need and identity.get(k) is not None]
        missing = [k for k in need if identity.get(k) is None]
        if extra or missing:
            problems.append(f"target {tid!r}: build_identity method {identity.get('method')!r} needs {list(need)} and null "
                            f"{extra or 'others'} (E-ROE-TARGETS)")
    for role in _dicts(roe.get("test_roles")):
        if _section(role, "login").get("target_id") not in ids:
            problems.append(f"test role {role.get('role')!r}: login target not in ROE (E-ROE-TARGETS)")
    return problems


def platform_problems(roe: dict[str, Any], persons: set[str]) -> list[str]:
    """Ownership proofs and shared platforms (the reference `platform_rules`, without its testcase rule)."""
    problems: list[str] = []
    policies = {p.get("platform"): p for p in _dicts(roe.get("platform_policies"))}
    for policy in policies.values():
        if policy.get("accepted_by") not in persons:
            problems.append(f"platform_policies {policy.get('platform')}: accepted_by must be a registry person (E-ROE-PLATFORM)")
    for target in _dicts(roe.get("targets")):
        tid, kind, proof = target.get("id"), target.get("kind"), _section(target, "ownership_proof")
        method = proof.get("method")
        if method == "platform_project":
            if not all(proof.get(k) for k in ("platform", "project_ref", "evidence_ref")):
                problems.append(f"target {tid!r}: platform_project needs platform, project_ref and evidence_ref (E-ROE-PLATFORM)")
        elif not proof.get("token_ref"):
            problems.append(f"target {tid!r}: {method} needs token_ref (E-ROE-TARGETS)")
        if kind == "database":
            if method not in ("db_comment", "platform_project"):
                problems.append(f"target {tid!r}: a database target proves ownership with db_comment or platform_project, "
                                f"not {method} (E-ROE-TARGETS)")
        elif method == "db_comment":
            problems.append(f"target {tid!r}: db_comment is only for database targets (E-ROE-TARGETS)")
        base_url, endpoint = target.get("base_url"), target.get("endpoint")
        host = safety.host_of(base_url) if kind == "http" else safety.endpoint_host(endpoint)
        platform = platform_of(host)
        if platform is None:
            continue
        if not (method == "platform_project" and proof.get("platform") == platform):
            problems.append(f"target {tid!r}: {base_url or endpoint} is on a shared {platform} domain: ownership_proof must be "
                            f"platform_project with platform {platform} (E-ROE-PLATFORM)")
        if platform not in policies:
            problems.append(f"target {tid!r}: no platform_policies entry for {platform} (E-ROE-PLATFORM)")
        technical = proof.get("technical_proof")
        if isinstance(technical, dict) and not (
                technical.get("method") in TECHNICAL_PROOFS.get(str(kind), ()) and technical.get("token_ref")):
            problems.append(f"target {tid!r}: technical_proof needs a token_ref and a method for a {kind} target "
                            f"({list(TECHNICAL_PROOFS.get(str(kind), ()))}) (E-ROE-PLATFORM)")
    return problems



def cname_platform_problem(roe: dict[str, Any], target: dict[str, Any], chain: Sequence[str]) -> str | None:
    """Why a target whose host resolved through `chain` cannot be ok (the reference `cname_platform_problems`; docs/08
    section 11.9), or None: a name of a shared platform in the chain needs platform_project of that platform and the
    platform's accepted platform_policies entry."""
    proof = _section(target, "ownership_proof")
    policies = {p.get("platform") for p in _dicts(roe.get("platform_policies"))}
    for name in chain:
        platform = platform_of(name)
        if platform is None:
            continue
        if not (proof.get("method") == "platform_project" and proof.get("platform") == platform):
            return (f"{target.get('id')}: its host resolves through {name} (a shared {platform} domain): the ROE must declare "
                    f"platform_project with platform {platform} (E-ROE-PLATFORM)")
        if policies.isdisjoint({platform}):
            return (f"{target.get('id')}: its host resolves through {name} (a shared {platform} domain) but the ROE has no "
                    f"platform_policies entry for {platform} (E-ROE-PLATFORM)")
    return None


def whoami_problems(roe: dict[str, Any], testcase: dict[str, Any]) -> list[str]:
    """E-ROE-WHOAMI (the reference `g_roe`, test roles): a ROE test role this testcase uses has a whoami check."""
    used = _section(testcase, "data_needed").get("roles")
    used_roles = {r for r in used if isinstance(r, str)} if isinstance(used, list) else set()
    return [f"test role {role.get('role')} is used by testcase {testcase.get('testcase_id')} but has no whoami check (E-ROE-WHOAMI)"
            for role in _dicts(roe.get("test_roles"))
            if role.get("role") in used_roles and not isinstance(role.get("whoami"), dict)]


def shared_platform_testcase_problems(roe: dict[str, Any], testcase: dict[str, Any], safety_class: str | None) -> list[str]:
    """The testcase rule of E-ROE-PLATFORM (the reference `shared_platform_proof`): a target on a shared-platform domain
    without a technical_proof of ownership may only be tested at S0. `safety_class` is the class B3 computed, not the
    testcase's own safety_class_computed."""
    if safety_class in (None, "S0"):
        return []
    target_ids = testcase.get("target_ids")
    # an LLM-written testcase may hold anything here: an id that is not a string names no target (the classifier has
    # already made such a testcase S3), and must not stop the check with an unhashable item
    named = {t for t in target_ids if isinstance(t, str)} if isinstance(target_ids, list) else set()
    problems: list[str] = []
    for target in _dicts(roe.get("targets")):
        if target.get("id") not in named:
            continue
        kind = target.get("kind")
        host = safety.host_of(target.get("base_url")) if kind == "http" else safety.endpoint_host(target.get("endpoint"))
        if platform_of(host) is None or isinstance(_section(target, "ownership_proof").get("technical_proof"), dict):
            continue
        problems.append(f"{testcase.get('testcase_id')} is {safety_class} on shared-platform target {target.get('id')}, which "
                        "has no technical_proof of ownership: only S0 is allowed there (E-ROE-PLATFORM)")
    return problems


def proven_reads(inventory: dict[str, Any]) -> set[tuple[str, str]]:
    """D5 (the reference `checks_roe.proven_reads`): the (method, path shape) of every W0 GET / HEAD endpoint whose
    writes is false. An endpoint the inventory does not know, or whose writes is true or null, proves nothing; nor does
    one without a path (no request matches it)."""
    out: set[tuple[str, str]] = set()
    for ep in _dicts(inventory.get("endpoints")):
        method, shape = ep.get("method"), safety.path_shape(ep.get("path"))
        if method in safety.READ_PROOF_METHODS and ep.get("writes") is False and isinstance(shape, str):
            out.add((str(method), shape))
    return out


def seed_side_effect_problems(inventory: dict[str, Any], manifest: dict[str, Any]) -> list[str]:
    """E-SEED-SIDE-EFFECT (the reference `seed_manifest_rules`): a W0 endpoint that writes is not read as a read. Every
    GET / HEAD with writes true is in the seed manifest's state_changing_reads, and no endpoint with writes true is in
    its read_only_endpoints (same method and path shape)."""
    def declared(key: str) -> set[tuple[Any, str | None]]:
        return {(e.get("method"), safety.path_shape(e.get("path_template"))) for e in _dicts(manifest.get(key))}

    state_changing, read_only = declared("state_changing_reads"), declared("read_only_endpoints")
    problems: list[str] = []
    for ep in _dicts(inventory.get("endpoints")):
        if ep.get("writes") is not True:
            continue
        key = (ep.get("method"), safety.path_shape(ep.get("path")))
        if key in read_only:
            problems.append(f"{ep.get('method')} {ep.get('path')} writes (W0) but the seed manifest lists it in "
                            "read_only_endpoints: its requests would be classified as reads (S0) (E-SEED-SIDE-EFFECT)")
        if ep.get("method") in ("GET", "HEAD") and key not in state_changing:
            problems.append(f"{ep.get('method')} {ep.get('path')} writes (W0) but is not in the seed manifest's "
                            "state_changing_reads: requests to it would be classified as reads (S0) (E-SEED-SIDE-EFFECT)")
    return problems

def db_access_problems(roe: dict[str, Any]) -> list[str]:
    access = roe.get("db_access")
    if not isinstance(access, dict) or not access:
        return []
    problems: list[str] = []
    targets = {t.get("id"): t for t in _dicts(roe.get("targets"))}
    target = targets.get(access.get("target_id")) or {}
    if not (target.get("kind") == "database" and target.get("endpoint") == access.get("endpoint")):
        problems.append(f"db_access.target_id {access.get('target_id')!r} must be a database target whose endpoint string equals "
                        f"db_access.endpoint {access.get('endpoint')!r} (E-ROE-DB)")
    if access.get("oracle_readonly_attested") is not True:
        problems.append("db_access.oracle_readonly_attested must be true (E-ROE-DB)")
    return problems


def tool_problems(roe: dict[str, Any], tools_doc: dict[str, Any] | None) -> list[str]:
    """E-ROE-TOOLS; skipped without tools.yaml."""
    if tools_doc is None:
        return []
    problems: list[str] = []
    activities, tools = _section(roe, "activities"), _section(tools_doc, "tools")
    for name in activities.get("allowed_tools") or []:
        spec = tools.get(name)
        modes = spec.get("modes") if isinstance(spec, dict) else None
        if not (isinstance(modes, dict) and any(isinstance(m, dict) and m.get("b4_executable") for m in modes.values())):
            problems.append(f"allowed tool {name!r} is not a B4-executable tool in tools.yaml (E-ROE-TOOLS)")
    for mode in activities.get("denied_modes") or []:
        if safety.registry_entry(tools_doc, mode) is None:
            problems.append(f"denied mode {mode!r} is not registered (E-ROE-TOOLS)")
    return problems


def stop_problems(roe: dict[str, Any], toolkit: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    stop = _section(roe, "stop_conditions")
    for key, value, default in stop_overrides(stop, _section(toolkit, "stop_condition_defaults")):
        stricter = value >= default if key in STOP_HIGHER_IS_STRICTER else value <= default
        if not stricter:
            problems.append(f"stop_conditions.{key}={value} is looser than the toolkit default {default} (E-ROE-STOP)")
    if not stop.get("contacts"):
        problems.append("stop_conditions.contacts must not be empty (E-ROE-STOP)")
    return problems


def relay_problems(roe: dict[str, Any], engagement: dict[str, Any], toolkit: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    relay, cap = _section(roe, "relay"), _section(toolkit, "relay")
    if relay.get("mode") == "adaptive" and profile(engagement) != "full":
        problems.append(f"relay mode adaptive is only allowed with assurance_profile full (got {profile(engagement)}) (E-ROE-RELAY-MODE)")
    for key in RELAY_CAPS:
        if key in relay and not (_number(cap.get(key)) and _number(relay[key]) and relay[key] <= cap[key]):
            problems.append(f"relay.{key} exceeds toolkit relay (E-ROE-RELAY)")
    return problems


def relay_model_problems(roe: dict[str, Any], engagement: dict[str, Any], models: dict[str, Any]) -> list[str]:
    """The relay's models are in models.yaml and allowed for the engagement's data class."""
    problems: list[str] = []
    allowed = _section(engagement, "allowed_models").get(str(engagement.get("data_class"))) or []
    for key in _section(roe, "relay").get("models") or []:
        if not isinstance(models.get(key), dict):
            problems.append(f"relay model {key!r} unknown (E-MODEL-UNKNOWN)")
        elif key not in allowed:
            problems.append(f"relay model {key} not allowed for the data class (E-ROE-RELAY)")
    return problems


def seed_manifest_problems(roe: dict[str, Any], engagement: dict[str, Any], manifest: dict[str, Any]) -> list[str]:
    """The seed manifest is the one the ROE names and the infrastructure owner signed, and what it declares fits
    the ROE's targets. The W0 inventory rule (E-SEED-SIDE-EFFECT) needs a run and is not here."""
    problems: list[str] = []
    targets = {t.get("id"): t for t in _dicts(roe.get("targets"))}
    access = roe.get("db_access")
    if isinstance(access, dict) and access:
        if access.get("seed_manifest_ref") != manifest.get("manifest_ref"):
            problems.append("db_access.seed_manifest_ref != seed manifest manifest_ref (E-ROE-DB)")
        if manifest.get("db_target_id") != access.get("target_id"):
            problems.append("seed manifest db_target_id != roe db_access.target_id (E-ROE-DB)")
        if manifest.get("engagement_id") != engagement.get("engagement_id"):
            problems.append("seed manifest engagement_id mismatch (E-ROE-DB)")
        oracle = set(access.get("oracle_tables") or [])
        for query_id, query in (manifest.get("oracle_queries") or {}).items():
            if query.get("table") not in oracle:
                problems.append(f"seed manifest oracle query {query_id}: table {query.get('table')} not in ROE oracle_tables (E-ROE-DB)")
        if manifest and access.get("seed_manifest_sha256") != content_hash(manifest):
            problems.append(f"db_access.seed_manifest_sha256 {access.get('seed_manifest_sha256')} != content hash of the seed manifest "
                            f"{content_hash(manifest)}: the infrastructure owner must sign the manifest the run uses (E-ROE-SEED-MANIFEST)")

    def is_http(target_id: Any) -> bool:
        return (targets.get(target_id) or {}).get("kind") == "http"

    for key in ("state_changing_reads", "read_only_endpoints"):
        for entry in _dicts(manifest.get(key)):
            if not is_http(entry.get("target_id")):
                problems.append(f"seed manifest {key} target {entry.get('target_id')!r} must be an http ROE target (E-SEED-MANIFEST)")
    owners: dict[str, set[str]] = {}
    for name, seed in (manifest.get("seeds") or {}).items():
        for field in (seed.get("sensitive_fields") or []) if isinstance(seed, dict) else []:
            value = str(field.get("value", ""))
            if field.get("kind") in safety.DIGIT_KINDS and len(safety.sensitive_digits(value)) < safety.MIN_DIGITS:
                problems.append(f"seed manifest seeds.{name}.{field.get('field')}: a {field.get('kind')} needs at least "
                                f"{safety.MIN_DIGITS} digits to be matched as a digit sequence (E-SEED-SENSITIVE)")
            owners.setdefault(safety.normalize_sensitive(value), set()).add(name)
    for value, names in owners.items():
        if len(names) != 1:
            problems.append(f"seed manifest sensitive value {value!r} is registered on several seeds {sorted(names)} (E-SEED-SENSITIVE)")
    for endpoint in manifest.get("create_only_endpoints") or []:
        if not is_http(endpoint.get("target_id")):
            problems.append(f"seed manifest create_only_endpoints: {endpoint.get('target_id')} is not an http target of the ROE (E-SEED-MANIFEST)")
        problem = safety.created_resource_problem(endpoint)
        if problem is not None:
            problems.append(f"seed manifest create_only_endpoints {endpoint.get('method')} {endpoint.get('path_template')}: {problem} (E-SEED-MANIFEST)")
    return problems


def data_handling_problems(roe: dict[str, Any], engagement: dict[str, Any], toolkit: dict[str, Any], persons: set[str]) -> list[str]:
    problems: list[str] = []
    handling = _section(roe, "data_handling")
    if handling.get("data_class") != engagement.get("data_class"):
        problems.append("data_handling.data_class != engagement data_class (E-ROE-DATA-CLASS)")
    days, limit = handling.get("retention_days"), retention_max(toolkit, engagement.get("data_class"))
    if limit is not None and not (isinstance(days, int) and _number(limit) and days <= limit):
        problems.append(f"data_handling.retention_days {days} above the toolkit.yaml maximum {limit} (E-RETENTION)")
    for provider in _dicts(roe.get("upstream_llm_providers")):
        if provider.get("terms_confirmed_by") not in persons:
            problems.append("upstream_llm_providers terms_confirmed_by must be a registry person (E-PERSON-UNKNOWN)")
    return problems


def incident_problems(roe: dict[str, Any], persons: set[str]) -> list[str]:
    incident = roe.get("incident_response")
    if not isinstance(incident, dict):
        return ["incident_response is required (E-ROE-INCIDENT)"]
    problems = [f"incident_response contact {p!r} is not a registry person (E-ROE-INCIDENT)"
                for p in incident.get("contacts") or [] if not (isinstance(p, str) and p in persons)]
    if not incident.get("contacts"):
        problems.append("incident_response needs at least one contact (E-ROE-INCIDENT)")
    missing = sorted(INCIDENT_COVERS - {c for c in incident.get("covers") or [] if isinstance(c, str)})
    if missing:
        problems.append(f"incident_response.covers misses {missing} (E-ROE-INCIDENT)")
    return problems


def legal_period_problems(roe: dict[str, Any]) -> list[str]:
    """L-4: the legal review is attested before the ROE starts and does not expire before it ends."""
    review = roe.get("legal_review")
    if not isinstance(review, dict):
        return []
    validity = _section(roe, "validity")
    attested, expires = parse_dt(review.get("attested_at")), parse_dt(review.get("expires_at"))
    nb, na = parse_dt(validity.get("not_before")), parse_dt(validity.get("not_after"))
    problems: list[str] = []
    if attested is None or nb is None or not attested <= nb:
        problems.append("legal_review.attested_at must be on or before ROE not_before (E-L4)")
    if expires is None or na is None or not expires >= na:
        problems.append("legal_review.expires_at must be on or after ROE not_after (E-L4)")
    return problems


def roe_problems(roe: dict[str, Any], engagement: dict[str, Any], toolkit: dict[str, Any], registry: dict[str, Any],
                 tools_doc: dict[str, Any] | None = None, *, manifest: dict[str, Any] | None = None,
                 models: dict[str, Any] | None = None) -> list[str]:
    """Every problem of the rules above, in the order the reference validator checks them. The seed manifest and
    models.yaml are optional: the rules that read one are applied only when it is given.

    Each section is guarded on its own, as the reference validator's doc_guard does: a value of a shape the schema
    does not allow (a mapping where an id belongs, a number where a list belongs) yields one E-INTERNAL problem for
    that section and the other sections still run. `roe verify` validates the schema first, so this is for callers
    that do not."""
    def persons() -> set[str]:
        return registry_persons(registry)

    sections: list[tuple[str, Callable[[], list[str]]]] = [
        ("engagement and validity", lambda: engagement_problems(roe, engagement)),
        ("platform", lambda: platform_problems(roe, persons())),
        ("targets", lambda: target_problems(roe)),
        ("db_access", lambda: db_access_problems(roe)),
        ("activities", lambda: tool_problems(roe, tools_doc)),
        ("stop_conditions", lambda: stop_problems(roe, toolkit)),
        ("relay", lambda: relay_problems(roe, engagement, toolkit)),
        ("data handling", lambda: data_handling_problems(roe, engagement, toolkit, persons())),
        ("incident response", lambda: incident_problems(roe, persons())),
        ("legal review", lambda: legal_period_problems(roe)),
    ]
    if manifest is not None:
        seeds = manifest
        sections.append(("seed manifest", lambda: seed_manifest_problems(roe, engagement, seeds)))
    if models is not None:
        registered = models
        sections.append(("relay models", lambda: relay_model_problems(roe, engagement, registered)))
    problems: list[str] = []
    for name, check in sections:
        try:
            problems.extend(check())
        except Exception as error:  # noqa: BLE001 -- any failure of a section is a problem of the ROE, never a pass
            problems.append(f"roe.yaml ({name}): could not be checked ({type(error).__name__}) (E-INTERNAL)")
    return problems
