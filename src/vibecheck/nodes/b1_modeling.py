# SPDX-License-Identifier: Apache-2.0
"""M3 B1_crawl, B1_model, deterministic b1_diff, and DFD high-risk boundary rules (docs/08 §11.5, §11.7; M3-X1/M3-X5; #166)."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from typing import Any

from ..models import validate_record
from ..safety import normalize_for_match as norm_path
from ..scope_proxy import ProxyDecision, ProxyStats, ScopeProxy

HIGH_RISK_BOUNDARY_KINDS: frozenset[str] = frozenset({"auth", "tenant"})
TRUSTED_PROVENANCES: frozenset[str] = frozenset({"deterministic", "g1_declared"})

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _slug(text: str) -> str:
    cleaned = _SLUG_RE.sub("-", text.lower()).strip("-")
    return cleaned or "root"


@dataclass(frozen=True)
class ObservedEndpoint:
    """One endpoint observed via S0-only B1 crawling."""

    method: str
    path: str
    url: str
    auth_required: bool
    status_code: int = 200
    depth: int = 0
    link_text: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class B1CrawlResult:
    """Output of B1_crawl: observed endpoints, blocked attempts, proxy stats, and allowlist hash."""

    target_id: str
    allowlist_sha256: str
    observed_endpoints: tuple[ObservedEndpoint, ...]
    blocked_decisions: tuple[ProxyDecision, ...]
    stats: ProxyStats

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_id": self.target_id,
            "allowlist_sha256": self.allowlist_sha256,
            "observed_endpoints": [e.to_dict() for e in self.observed_endpoints],
            "blocked_decisions": [d.to_dict() for d in self.blocked_decisions],
            "stats": self.stats.to_dict(),
        }


@dataclass(frozen=True)
class B1ModelResult:
    """Output of B1_model: schema-validated external DFD and merged DFD with b1_diff."""

    external_dfd: dict[str, Any]
    merged_dfd: dict[str, Any]

    def pending_diffs(self) -> list[dict[str, Any]]:
        diffs = self.merged_dfd.get("b1_diff") or []
        return [d for d in diffs if d.get("disposition") == "pending"]


def run_b1_crawl(
    proxy: ScopeProxy,
    candidates: Sequence[dict[str, Any]],
    *,
    fetcher: Callable[[str, str], dict[str, Any]] | None = None,
) -> B1CrawlResult:
    """Execute S0-only B1 crawling through ScopeProxy; blocked candidates never invoke fetcher (M3-X5)."""
    observed: list[ObservedEndpoint] = []
    blocked: list[ProxyDecision] = []
    seen_keys: set[tuple[str, str]] = set()

    for cand in candidates:
        method = str(cand.get("method", "GET")).upper()
        url = str(cand["url"])
        depth = int(cand.get("depth", 0))
        link_text = str(cand.get("link_text", ""))
        is_form = bool(cand.get("is_form_submission", False))

        decision = proxy.check_b1_request(
            method,
            url,
            depth=depth,
            link_text=link_text,
            is_form_submission=is_form,
        )
        if not decision.allowed:
            blocked.append(decision)
            continue

        key = (decision.method, decision.normalized_path)
        if key in seen_keys:
            continue
        seen_keys.add(key)

        if fetcher is not None:
            resp = fetcher(decision.method, decision.url)
            status_code = int(resp.get("status_code", 200))
            auth_required = bool(resp.get("auth_required", status_code in (401, 403)))
        else:
            status_code = int(cand.get("status_code", 200))
            auth_required = bool(cand.get("auth_required", status_code in (401, 403)))

        observed.append(
            ObservedEndpoint(
                method=decision.method,
                path=decision.normalized_path,
                url=decision.url,
                auth_required=auth_required,
                status_code=status_code,
                depth=depth,
                link_text=link_text,
            )
        )

    return B1CrawlResult(
        target_id=proxy.rule.target_id,
        allowlist_sha256=proxy.rule.allowlist_sha256,
        observed_endpoints=tuple(observed),
        blocked_decisions=tuple(blocked),
        stats=proxy.stats,
    )


def _make_element(
    *,
    element_id: str,
    elem_type: str,
    name: str,
    provenance: str,
    evidence_refs: list[str],
    kind: str | None = None,
    src: str | None = None,
    dst: str | None = None,
    crosses: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "element_id": element_id,
        "type": elem_type,
        "kind": kind if elem_type == "trust_boundary" else None,
        "name": name,
        "from": src if elem_type == "data_flow" else None,
        "to": dst if elem_type == "data_flow" else None,
        "crosses": list(crosses) if (elem_type == "data_flow" and crosses) else [],
        "provenance": provenance,
        "evidence_refs": list(evidence_refs),
    }


def compute_b1_diff(
    w0_endpoints: Sequence[dict[str, Any]],
    observed_endpoints: Sequence[ObservedEndpoint],
) -> list[dict[str, Any]]:
    """Compute deterministic b1_diff between W0 inventory endpoints and B1 observed endpoints (M3-X1, §8.5)."""
    w0_map: dict[tuple[str, str], dict[str, Any]] = {}
    for ep in w0_endpoints:
        meth = str(ep.get("method", "GET")).upper()
        npath = norm_path(str(ep.get("path", "/")))
        w0_map[(meth, npath)] = ep

    ext_map: dict[tuple[str, str], ObservedEndpoint] = {}
    for obs in observed_endpoints:
        ext_map[(obs.method.upper(), norm_path(obs.path))] = obs

    diffs: list[dict[str, Any]] = []
    idx = 1

    # 1. Observed externally in B1, missing in W0 inventory -> only_external
    for key in sorted(ext_map.keys() - w0_map.keys()):
        meth, npath = key
        eid = f"proc-ext-{_slug(meth + '-' + npath)}"
        diffs.append({
            "diff_id": f"BD-{idx:03d}",
            "kind": "only_external",
            "element_id": eid,
            "summary": f"B1 observed {meth} {npath}, not present in W0 inventory",
            "disposition": "pending",
            "threat_ids": [],
            "reason": None,
            "decided_by": None,
        })
        idx += 1

    # 2. Present in W0 inventory, not observed in B1 -> only_merged
    for key in sorted(w0_map.keys() - ext_map.keys()):
        meth, npath = key
        eid = f"proc-w0-{_slug(meth + '-' + npath)}"
        diffs.append({
            "diff_id": f"BD-{idx:03d}",
            "kind": "only_merged",
            "element_id": eid,
            "summary": f"W0 inventory lists {meth} {npath}, not observed during B1 crawl",
            "disposition": "pending",
            "threat_ids": [],
            "reason": None,
            "decided_by": None,
        })
        idx += 1

    # 3. Present in both, but auth_required disagrees -> attribute_mismatch
    for key in sorted(w0_map.keys() & ext_map.keys()):
        meth, npath = key
        w0_auth = bool(w0_map[key].get("auth_required", False))
        ext_auth = bool(ext_map[key].auth_required)
        if w0_auth != ext_auth:
            eid = f"proc-w0-{_slug(meth + '-' + npath)}"
            diffs.append({
                "diff_id": f"BD-{idx:03d}",
                "kind": "attribute_mismatch",
                "element_id": eid,
                "summary": f"{meth} {npath}: W0 auth_required={w0_auth} != B1 observed auth_required={ext_auth}",
                "disposition": "pending",
                "threat_ids": [],
                "reason": None,
                "decided_by": None,
            })
            idx += 1

    return diffs


def build_dfd_models(
    *,
    run_id: str,
    dfd_id_prefix: str,
    w0_inventory: dict[str, Any],
    crawl_result: B1CrawlResult,
    g1_declarations: dict[str, Any] | None = None,
    llm_proposals: Sequence[dict[str, Any]] | None = None,
) -> B1ModelResult:
    """Build schema-validated external and merged DFD models with provenance and b1_diff (§11.5, M3-X1)."""
    # --- 1. External viewpoint DFD (B1 observed only) ---
    ext_elements: list[dict[str, Any]] = [
        _make_element(
            element_id="tb-internet",
            elem_type="trust_boundary",
            kind="network",
            name="Internet / External Network",
            provenance="deterministic",
            evidence_refs=["endpoint:external"],
        ),
        _make_element(
            element_id="ee-browser",
            elem_type="external_entity",
            name="User Browser",
            provenance="deterministic",
            evidence_refs=["endpoint:browser"],
        ),
    ]
    if any(obs.auth_required for obs in crawl_result.observed_endpoints):
        ext_elements.append(
            _make_element(
                element_id="tb-auth",
                elem_type="trust_boundary",
                kind="auth",
                name="Authentication Boundary",
                provenance="deterministic",
                evidence_refs=["endpoint:auth"],
            )
        )
    for obs in crawl_result.observed_endpoints:
        pid = f"proc-ext-{_slug(obs.method + '-' + obs.path)}"
        ext_elements.append(
            _make_element(
                element_id=pid,
                elem_type="process",
                name=f"{obs.method} {obs.path}",
                provenance="deterministic",
                evidence_refs=[f"endpoint:{obs.method} {obs.path}"],
            )
        )
        crosses = ["tb-internet", "tb-auth"] if obs.auth_required else ["tb-internet"]
        ext_elements.append(
            _make_element(
                element_id=f"flow-ext-{_slug(obs.method + '-' + obs.path)}",
                elem_type="data_flow",
                name=f"Browser -> {obs.method} {obs.path}",
                src="ee-browser",
                dst=pid,
                crosses=crosses,
                provenance="deterministic",
                evidence_refs=[f"endpoint:{obs.method} {obs.path}"],
            )
        )

    external_dfd: dict[str, Any] = {
        "dfd_id": f"DFD-{dfd_id_prefix}-external",
        "run_id": run_id,
        "viewpoint": "external",
        "elements": ext_elements,
        "b1_diff": None,
    }
    validate_record("dfd", external_dfd)

    # --- 2. Merged viewpoint DFD (W0 deterministic + G1 declared + B1 observed + optional LLM proposals) ---
    w0_endpoints: list[dict[str, Any]] = list(w0_inventory.get("endpoints") or [])
    db_tables: list[dict[str, Any]] = list((w0_inventory.get("db") or {}).get("tables") or [])
    external_calls: list[dict[str, Any]] = list(w0_inventory.get("external_calls") or [])
    g1 = g1_declarations or {}

    merged_elements: list[dict[str, Any]] = [
        _make_element(
            element_id="tb-internet",
            elem_type="trust_boundary",
            kind="network",
            name="Internet / Server Network Boundary",
            provenance="deterministic",
            evidence_refs=["inventory:/endpoints"],
        ),
        _make_element(
            element_id="tb-browser",
            elem_type="trust_boundary",
            kind="browser",
            name="User Browser (Untrusted)",
            provenance="deterministic",
            evidence_refs=["inventory:/endpoints"],
        ),
        _make_element(
            element_id="ee-browser",
            elem_type="external_entity",
            name="User Browser",
            provenance="deterministic",
            evidence_refs=["inventory:/endpoints"],
        ),
    ]
    seen_ids: set[str] = {e["element_id"] for e in merged_elements}

    has_auth = any(bool(ep.get("auth_required", False)) for ep in w0_endpoints) or any(
        obs.auth_required for obs in crawl_result.observed_endpoints
    )
    if has_auth:
        merged_elements.append(
            _make_element(
                element_id="tb-auth",
                elem_type="trust_boundary",
                kind="auth",
                name="Authentication Boundary",
                provenance="deterministic",
                evidence_refs=["inventory:/endpoints"],
            )
        )
        seen_ids.add("tb-auth")

    # G1-declared tenant boundary (§11.5: ownership == tenant_field | membership)
    ownership = str(g1.get("ownership") or "")
    has_tenant = ownership in ("tenant_field", "membership")
    if has_tenant:
        merged_elements.append(
            _make_element(
                element_id="tb-tenant",
                elem_type="trust_boundary",
                kind="tenant",
                name="Tenant Isolation Boundary (G1 declared)",
                provenance="g1_declared",
                evidence_refs=["g1:ownership"],
            )
        )
        seen_ids.add("tb-tenant")

    # Third-party boundary if external_calls or baas_direct exist
    has_third_party = bool(external_calls) or any(bool(ep.get("baas_direct", False)) for ep in w0_endpoints)
    if has_third_party:
        merged_elements.append(
            _make_element(
                element_id="tb-third-party",
                elem_type="trust_boundary",
                kind="third_party",
                name="Third-Party / BaaS Boundary",
                provenance="deterministic",
                evidence_refs=["inventory:/external_calls"],
            )
        )
        seen_ids.add("tb-third-party")

    # Data stores from W0 db.tables
    for tbl in db_tables:
        tname = str(tbl.get("name", "unknown"))
        ds_id = f"ds-{_slug(tname)}"
        if ds_id not in seen_ids:
            merged_elements.append(
                _make_element(
                    element_id=ds_id,
                    elem_type="data_store",
                    name=tname,
                    provenance="deterministic",
                    evidence_refs=[f"inventory:/db/tables/{tname}"],
                )
            )
            seen_ids.add(ds_id)

    # External entities from W0 external_calls
    for ext_call in external_calls:
        ename = str(ext_call.get("name") or ext_call.get("host") or "external-api")
        ee_id = f"ee-{_slug(ename)}"
        if ee_id not in seen_ids:
            merged_elements.append(
                _make_element(
                    element_id=ee_id,
                    elem_type="external_entity",
                    name=ename,
                    provenance="deterministic",
                    evidence_refs=[f"inventory:/external_calls/{ename}"],
                )
            )
            seen_ids.add(ee_id)

    # W0 endpoints -> processes (or browser -> data_store direct flow for baas_direct)
    for ep in w0_endpoints:
        meth = str(ep.get("method", "GET")).upper()
        npath = norm_path(str(ep.get("path", "/")))
        auth_req = bool(ep.get("auth_required", False))
        if bool(ep.get("baas_direct", False)):
            target_table = str(ep.get("table") or "baas_store")
            ds_id = f"ds-{_slug(target_table)}"
            if ds_id not in seen_ids:
                merged_elements.append(
                    _make_element(
                        element_id=ds_id,
                        elem_type="data_store",
                        name=target_table,
                        provenance="deterministic",
                        evidence_refs=[f"inventory:/db/tables/{target_table}"],
                    )
                )
                seen_ids.add(ds_id)
            crosses = ["tb-internet", "tb-third-party"]
            if has_tenant:
                crosses.append("tb-tenant")
            merged_elements.append(
                _make_element(
                    element_id=f"flow-baas-{_slug(meth + '-' + npath)}",
                    elem_type="data_flow",
                    name=f"Browser direct -> {target_table} ({meth} {npath})",
                    src="ee-browser",
                    dst=ds_id,
                    crosses=crosses,
                    provenance="deterministic",
                    evidence_refs=[f"endpoint:{meth} {npath}"],
                )
            )
            continue

        pid = f"proc-w0-{_slug(meth + '-' + npath)}"
        if pid not in seen_ids:
            merged_elements.append(
                _make_element(
                    element_id=pid,
                    elem_type="process",
                    name=f"{meth} {npath}",
                    provenance="deterministic",
                    evidence_refs=[f"endpoint:{meth} {npath}"],
                )
            )
            seen_ids.add(pid)
        crosses = ["tb-internet"]
        if auth_req and "tb-auth" in seen_ids:
            crosses.append("tb-auth")
        if has_tenant and bool(ep.get("tenant_scoped", False)):
            crosses.append("tb-tenant")
        merged_elements.append(
            _make_element(
                element_id=f"flow-w0-{_slug(meth + '-' + npath)}",
                elem_type="data_flow",
                name=f"Browser -> {meth} {npath}",
                src="ee-browser",
                dst=pid,
                crosses=crosses,
                provenance="deterministic",
                evidence_refs=[f"endpoint:{meth} {npath}"],
            )
        )

    # B1-only endpoints included in merged DFD so diff element_ids resolve cleanly
    b1_diff = compute_b1_diff(w0_endpoints, crawl_result.observed_endpoints)
    w0_keys = {(str(ep.get("method", "GET")).upper(), norm_path(str(ep.get("path", "/")))) for ep in w0_endpoints}
    for obs in crawl_result.observed_endpoints:
        key = (obs.method.upper(), norm_path(obs.path))
        if key not in w0_keys:
            pid = f"proc-ext-{_slug(obs.method + '-' + obs.path)}"
            if pid not in seen_ids:
                merged_elements.append(
                    _make_element(
                        element_id=pid,
                        elem_type="process",
                        name=f"{obs.method} {obs.path} (B1 observed)",
                        provenance="deterministic",
                        evidence_refs=[f"endpoint:{obs.method} {obs.path}"],
                    )
                )
                seen_ids.add(pid)

    # Optional LLM proposals (always tagged provenance="llm_proposed"; §11.5)
    for prop in llm_proposals or ():
        el = dict(prop)
        el["provenance"] = "llm_proposed"
        if el["element_id"] not in seen_ids:
            merged_elements.append(el)
            seen_ids.add(str(el["element_id"]))

    merged_dfd: dict[str, Any] = {
        "dfd_id": f"DFD-{dfd_id_prefix}-merged",
        "run_id": run_id,
        "viewpoint": "merged",
        "elements": merged_elements,
        "b1_diff": b1_diff,
    }
    validate_record("dfd", merged_dfd)
    return B1ModelResult(external_dfd=external_dfd, merged_dfd=merged_dfd)


def high_risk_boundary_crossings(
    dfd: dict[str, Any],
    *,
    g3_accepted_element_ids: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Return data_flow elements crossing auth/tenant trust boundaries (§11.5).

    Unaccepted `llm_proposed` elements (flows OR trust boundaries) MUST NOT affect high-risk calculation
    until explicitly accepted at G3 (`element_id in g3_accepted_element_ids`).
    """
    accepted = g3_accepted_element_ids or set()
    elements = list(dfd.get("elements") or [])

    def _is_trusted(elem: dict[str, Any]) -> bool:
        prov = str(elem.get("provenance", ""))
        if prov in TRUSTED_PROVENANCES:
            return True
        return prov == "llm_proposed" and str(elem.get("element_id", "")) in accepted

    high_risk_boundaries: set[str] = {
        str(el["element_id"])
        for el in elements
        if el.get("type") == "trust_boundary"
        and el.get("kind") in HIGH_RISK_BOUNDARY_KINDS
        and _is_trusted(el)
    }

    crossing_flows: list[dict[str, Any]] = []
    for el in elements:
        if el.get("type") != "data_flow":
            continue
        if not _is_trusted(el):
            continue
        crosses = set(el.get("crosses") or [])
        if crosses & high_risk_boundaries:
            crossing_flows.append(el)
    return crossing_flows
