# SPDX-License-Identifier: Apache-2.0
"""Adjudication rules (docs/05 section 4.2). The port of the decision table itself comes later (docs/08 section 2.4).

RULE_VERSION is the version a run records and every verdict must carry; tests/contract/test_vchlib_parity.py keeps it
equal to the reference implementation's constant (tools/vchlib/adjudicate.py), and keeps the ported cluster fingerprint
and rubric tables equal to tools/vchlib/derive.py.
"""

from __future__ import annotations

from typing import Any

from ..keys.canonical import jcs, sha256_ref

RULE_VERSION = "05-v0.18"

# docs/08 section 11.17 severity rubric, ported from tools/vchlib/derive.py
RUBRIC_BASE = {"authz": 3, "authn": 3, "injection": 3, "secrets": 3, "llm_specific": 3, "deserialization": 3,
               "ssrf": 2, "path_traversal": 2, "crypto": 2, "config": 2, "other": 1}
RUBRIC_LEVELS = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "info"}


def base_severity(cwe_bucket: str) -> str:
    """The rubric severity of a cluster none of whose other inputs resolve (no inventory, merged DFD or G1 data
    classification in the run yet): the bucket's base score. An unresolved input never lowers the score."""
    return RUBRIC_LEVELS[max(0, min(4, RUBRIC_BASE.get(cwe_bucket, 1)))]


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
