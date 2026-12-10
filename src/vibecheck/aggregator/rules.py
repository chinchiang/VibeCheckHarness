# SPDX-License-Identifier: Apache-2.0
"""Adjudication rules (docs/05 section 4.2). The port of the decision table itself comes later (docs/08 section 2.4).

RULE_VERSION is the version a run records and every verdict must carry; tests/contract/test_vchlib_parity.py keeps it
equal to the reference implementation's constant (tools/vchlib/adjudicate.py), and keeps the ported cluster fingerprint
and rubric tables equal to tools/vchlib/derive.py.
"""

from __future__ import annotations

import re
from typing import Any

from ..keys.canonical import jcs, sha256_ref

RULE_VERSION = "05-v0.18"
_INDEX = re.compile(r"^\d+$")

# docs/08 section 11.17 severity rubric, ported from tools/vchlib/derive.py
RUBRIC_BASE = {"authz": 3, "authn": 3, "injection": 3, "secrets": 3, "llm_specific": 3, "deserialization": 3,
               "ssrf": 2, "path_traversal": 2, "crypto": 2, "config": 2, "other": 1}
RUBRIC_LEVELS = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "info"}


def base_severity(cwe_bucket: str) -> str:
    """The rubric severity of a cluster none of whose other inputs resolve (no inventory, merged DFD or G1 data
    classification in the run yet): the bucket's base score. An unresolved input never lowers the score."""
    return RUBRIC_LEVELS[max(0, min(4, RUBRIC_BASE.get(cwe_bucket, 1)))]


def rubric_inputs(cluster: dict[str, Any], *, inventory: dict[str, Any] | None = None,
                  merged_dfd: dict[str, Any] | None = None, invariants: dict[str, Any] | None = None) -> dict[str, Any]:
    """docs/08 section 11.17: the four rubric inputs of a cluster, resolved from the run's inventory, merged DFD and G1
    data classification; never from a finding. Ported verbatim from tools/vchlib/derive.py (issue #127)."""
    loc = cluster.get("canonical_location") or {}
    inv = inventory or {}
    els = [e for e in (merged_dfd.get("elements") if merged_dfd else []) or [] if isinstance(e, dict)]
    by_id = {e.get("element_id"): e for e in els}
    # 1. the endpoints at the location (inventory), and the DFD processes they belong to
    eps = [e for e in inv.get("endpoints") or [] if isinstance(e, dict)]
    if cluster.get("origin") == "black_box":
        ep = loc.get("endpoint") or {}
        mine = [e for e in eps if e.get("method") == ep.get("method") and e.get("path") == ep.get("path_template")]
    else:
        mine = [e for e in eps if e.get("file") == loc.get("file")]
    refs = {f"endpoint:{e.get('method')} {e.get('path')}" for e in mine} | ({f"code:{loc.get('file')}"} if loc.get("file") else set())
    procs = {e.get("element_id") for e in els if e.get("type") == "process"
             and any(r in refs or any(r.startswith(x + ":") for x in refs) for r in e.get("evidence_refs") or [])}
    # 2. the data stores those processes read or write -> inventory tables -> G1 data classification
    tables: set[Any] = set()
    sym = str(loc.get("symbol") or "")
    if cluster.get("origin") != "black_box" and sym.startswith("public."):
        tables.add(sym.split(".", 1)[1])
    inv_tables = [t for t in (inv.get("db") or {}).get("tables") or [] if isinstance(t, dict)]
    for e in els:
        if e.get("type") == "data_flow" and (e.get("from") in procs or e.get("to") in procs):
            store = by_id.get(e.get("to") if e.get("from") in procs else e.get("from")) or {}
            for r in store.get("evidence_refs") or [] if store.get("type") == "data_store" else []:
                parts = str(r).split("/")
                if (parts[:2] == ["inventory:", "db"] and parts[2:3] == ["tables"] and parts[3:4]
                        and _INDEX.fullmatch(parts[3]) and int(parts[3]) < len(inv_tables)):
                    tables.add(inv_tables[int(parts[3])].get("name"))
    levels: list[Any] = []
    pii = False
    for dc in (invariants or {}).get("data_classification") or []:
        if isinstance(dc, dict) and any(str(f).split(".")[0] in tables for f in dc.get("fields") or []):
            levels.append(dc.get("level"))
            pii = pii or dc.get("pii") is True
    order = ["restricted", "confidential", "internal", "public"]
    data = next((lv for lv in order if lv in levels), None) if levels else None
    # 3. reachability: a flow into the process that crosses a network boundary from outside
    inbound = [e for e in els if e.get("type") == "data_flow" and e.get("to") in procs]
    if any(any((by_id.get(b) or {}).get("kind") == "network" for b in f.get("crosses") or []) for f in inbound):
        reach = "internet"
    elif procs and inbound:
        reach = "internal"
    else:
        reach = "unknown"
    # 4. authentication: any anonymous endpoint -> none; every endpoint authenticated -> any_user
    if not mine:
        auth: str | None = None
    elif any(e.get("auth_required") is not True for e in mine):
        auth = "none"
    else:
        auth = "any_user"
    return {"bucket": cluster.get("cwe_bucket"), "data": data, "pii": pii, "reachability": reach, "auth": auth}


def rubric_severity(cluster: dict[str, Any], *, inventory: dict[str, Any] | None = None,
                    merged_dfd: dict[str, Any] | None = None, invariants: dict[str, Any] | None = None) -> str:
    """docs/08 section 11.17 severity rubric: base score by CWE bucket, +1 restricted/confidential/PII (-1 public),
    -1 internal-only reachability (unknown counts as internet), +1 anonymous (-1 privileged), clamped to 0..4."""
    x = rubric_inputs(cluster, inventory=inventory, merged_dfd=merged_dfd, invariants=invariants)
    score = RUBRIC_BASE.get(x["bucket"], 1)
    if x["data"] in ("restricted", "confidential") or x["pii"]:
        score += 1
    elif x["data"] == "public":
        score -= 1
    if x["reachability"] == "internal":
        score -= 1
    if x["auth"] == "none":
        score += 1
    elif x["auth"] == "privileged":
        score -= 1
    return RUBRIC_LEVELS[max(0, min(4, score))]


def cluster_fingerprint(cluster: dict[str, Any]) -> str:
    """B9: stable cross-run fingerprint, no line numbers. white_box: {cwe_bucket, file, symbol};
    black_box: {cwe_bucket, target_id, method, path_template} of canonical_location.endpoint."""
    loc = cluster.get("canonical_location") or {}
    if cluster.get("origin") == "black_box":
        ep = loc.get("endpoint") or {}
        key = {"cwe_bucket": cluster.get("cwe_bucket"), "target_id": ep.get("target_id"), "method": ep.get("method"),
               "path_template": ep.get("path_template")}
    else:
        key = {"cwe_bucket": cluster.get("cwe_bucket"), "file": loc.get("file"), "symbol": loc.get("symbol")}
    return sha256_ref(jcs(key))
