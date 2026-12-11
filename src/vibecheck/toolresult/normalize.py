# SPDX-License-Identifier: Apache-2.0
"""Deterministic ToolResult normalization and corroboration classification (docs/08 §11.2; #159).

Pure functions only: W2 reviewers and W3 verifiers NEVER receive ToolResult or SARIF.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from ..keys.canonical import content_hash

ToolKind = Literal["sast", "sca", "secret", "package_existence", "rule_rls", "rule_public_env"]
SarifLevel = Literal["none", "note", "warning", "error"]

_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)

DEFAULT_CWE_BUCKET_MAP: dict[str, str] = {
    "CWE-284": "authz",
    "CWE-285": "authz",
    "CWE-639": "authz",
    "CWE-862": "authz",
    "CWE-863": "authz",
    "CWE-287": "authn_session",
    "CWE-384": "authn_session",
    "CWE-79": "injection",
    "CWE-89": "injection",
    "CWE-78": "injection",
    "CWE-94": "injection",
    "CWE-798": "secrets",
    "CWE-200": "secrets",
    "CWE-918": "ssrf",
    "CWE-22": "file_handling",
    "CWE-327": "crypto",
}

_INLINE_SUPPRESSION_MARKERS: tuple[str, ...] = (
    "nosec",
    "semgrep-ignore",
    "nosemgrep",
    "noqa",
    "vibecheck-ignore",
    "codeql-ignore",
)


class ToolLocation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file: str
    line_start: int
    line_end: int
    symbol: str | None = None
    source_symbol: str | None = None


class PackageRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ecosystem: str
    name: str
    version: str | None = None


class ToolResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_result_id: str
    run_id: str
    adapter: str
    tool_version: str
    kind: ToolKind
    rule_id: str | None = None
    cwe: list[str]
    cwe_bucket: str | None = None
    level: SarifLevel = "warning"
    location: ToolLocation | None = None
    package: PackageRef | None = None
    sarif_ref: str | None = None
    message_ref: str | None = None
    suppressed_in_source: bool = False


@dataclass(frozen=True)
class SymbolSpan:
    file: str
    symbol: str
    line_start: int
    line_end: int


def normalize_repo_path(uri: str, *, denied_prefixes: tuple[str, ...] = ()) -> str | None:
    """Convert a SARIF artifact URI to a repo-relative POSIX path; return None if outside repo or denied."""
    raw = uri.strip()
    if raw.startswith("file://"):
        return None
    raw = raw.replace("\\", "/")
    if raw.startswith("/") or re.match(r"^[A-Za-z]:/", raw):
        return None
    norm = posixpath.normpath(raw)
    if norm == "." or norm == ".." or norm.startswith("../"):
        return None
    for pref in denied_prefixes:
        p = pref.strip("/")
        if p and (norm == p or norm.startswith(p + "/")):
            return None
    return norm


def resolve_innermost_symbol(file_path: str, line: int, symbol_index: list[SymbolSpan]) -> str:
    """Find the innermost enclosing function/method symbol containing `line`, else '<module>' (§11.2)."""
    matches = [
        sp for sp in symbol_index
        if sp.file == file_path and sp.line_start <= line <= sp.line_end
    ]
    if not matches:
        return "<module>"
    matches.sort(key=lambda sp: (sp.line_end - sp.line_start, sp.line_start, sp.symbol))
    return matches[0].symbol


def _extract_cwes(result: dict[str, Any], rule_meta: dict[str, Any]) -> list[str]:
    found: set[str] = set()
    for source in (result.get("properties", {}), rule_meta.get("properties", {})):
        if isinstance(source, dict):
            tags = source.get("tags", [])
            if isinstance(tags, list):
                for tag in tags:
                    if isinstance(tag, str):
                        for m in _CWE_RE.finditer(tag):
                            found.add(f"CWE-{m.group(1)}")
            cwe_field = source.get("cwe")
            if isinstance(cwe_field, list):
                for c in cwe_field:
                    if isinstance(c, str):
                        for m in _CWE_RE.finditer(c):
                            found.add(f"CWE-{m.group(1)}")
    return sorted(found)


def _resolve_bucket(
    adapter: str,
    rule_id: str | None,
    cwes: list[str],
    rule_bucket_map: dict[tuple[str, str], str] | None = None,
) -> str:
    for cwe in cwes:
        if cwe in DEFAULT_CWE_BUCKET_MAP:
            return DEFAULT_CWE_BUCKET_MAP[cwe]
    if rule_bucket_map and rule_id is not None:
        mapped = rule_bucket_map.get((adapter, rule_id))
        if mapped:
            return mapped
    return "other"


def _has_source_suppression(result: dict[str, Any], source_line_text: str | None = None) -> bool:
    supps = result.get("suppressions")
    if isinstance(supps, list) and len(supps) > 0:
        return True
    if source_line_text:
        lowered = source_line_text.lower()
        if any(m in lowered for m in _INLINE_SUPPRESSION_MARKERS):
            return True
    return False


def normalize_sarif_results(
    sarif_log: dict[str, Any],
    *,
    run_id: str,
    adapter: str,
    tool_version: str,
    kind: ToolKind = "sast",
    symbol_index: list[SymbolSpan] | None = None,
    rule_bucket_map: dict[tuple[str, str], str] | None = None,
    denied_prefixes: tuple[str, ...] = (),
    source_lines: dict[tuple[str, int], str] | None = None,
) -> list[ToolResult]:
    """Normalize a SARIF 2.1.0 log into deduplicated ToolResult objects (§11.2)."""
    spans = symbol_index or []
    src_lines = source_lines or {}
    out: list[ToolResult] = []
    seen_dedup: set[tuple[Any, ...]] = set()

    runs = sarif_log.get("runs")
    if not isinstance(runs, list):
        return out

    for run in runs:
        if not isinstance(run, dict):
            continue
        rules_by_id: dict[str, dict[str, Any]] = {}
        driver = ((run.get("tool") or {}).get("driver") or {}) if isinstance(run.get("tool"), dict) else {}
        for r in driver.get("rules") or []:
            if isinstance(r, dict) and isinstance(r.get("id"), str):
                rules_by_id[r["id"]] = r

        for res in run.get("results") or []:
            if not isinstance(res, dict):
                continue
            # Step 2: Only accept kind == "fail" (default in SARIF 2.1.0 when omitted).
            res_kind = res.get("kind", "fail")
            if res_kind != "fail":
                continue

            rule_id = res.get("ruleId") if isinstance(res.get("ruleId"), str) else None
            rule_meta = rules_by_id.get(rule_id, {}) if rule_id else {}
            default_level = ((rule_meta.get("defaultConfiguration") or {}).get("level")) if isinstance(rule_meta, dict) else None
            raw_level = str(res.get("level") or default_level or "warning")
            level: SarifLevel = "warning"
            if raw_level == "none":
                level = "none"
            elif raw_level == "note":
                level = "note"
            elif raw_level == "error":
                level = "error"

            # Step 3 & 4: Location + codeFlows sink/source resolution.
            loc_obj: ToolLocation | None = None
            source_symbol: str | None = None
            code_flows = res.get("codeFlows")
            if isinstance(code_flows, list) and code_flows:
                tflows = (code_flows[0] or {}).get("threadFlows") or []
                if isinstance(tflows, list) and tflows:
                    flocs = (tflows[0] or {}).get("locations") or []
                    if isinstance(flocs, list) and flocs:
                        first_ploc = ((flocs[0] or {}).get("location") or {}).get("physicalLocation") or {}
                        first_uri = ((first_ploc.get("artifactLocation") or {}).get("uri"))
                        first_line = int(((first_ploc.get("region") or {}).get("startLine")) or 1)
                        if isinstance(first_uri, str):
                            first_norm = normalize_repo_path(first_uri, denied_prefixes=denied_prefixes)
                            if first_norm is not None:
                                source_symbol = resolve_innermost_symbol(first_norm, first_line, spans)
                        last_ploc = ((flocs[-1] or {}).get("location") or {}).get("physicalLocation") or {}
                        last_uri = ((last_ploc.get("artifactLocation") or {}).get("uri"))
                        last_reg = last_ploc.get("region") or {}
                        if isinstance(last_uri, str):
                            last_norm = normalize_repo_path(last_uri, denied_prefixes=denied_prefixes)
                            if last_norm is None:
                                continue
                            ls = max(1, int(last_reg.get("startLine", 1)))
                            le = max(ls, int(last_reg.get("endLine", ls)))
                            loc_obj = ToolLocation(
                                file=last_norm,
                                line_start=ls,
                                line_end=le,
                                symbol=resolve_innermost_symbol(last_norm, ls, spans),
                                source_symbol=source_symbol,
                            )

            if loc_obj is None:
                locs = res.get("locations") or []
                if isinstance(locs, list) and locs:
                    ploc = (locs[0] or {}).get("physicalLocation") or {}
                    uri = (ploc.get("artifactLocation") or {}).get("uri")
                    reg = ploc.get("region") or {}
                    if isinstance(uri, str):
                        norm = normalize_repo_path(uri, denied_prefixes=denied_prefixes)
                        if norm is None:
                            continue
                        ls = max(1, int(reg.get("startLine", 1)))
                        le = max(ls, int(reg.get("endLine", ls)))
                        loc_obj = ToolLocation(
                            file=norm,
                            line_start=ls,
                            line_end=le,
                            symbol=resolve_innermost_symbol(norm, ls, spans),
                            source_symbol=source_symbol,
                        )

            if kind in ("sast", "rule_rls", "rule_public_env") and loc_obj is None:
                continue

            # Step 5: CWE & bucket
            cwes = _extract_cwes(res, rule_meta)
            bucket = _resolve_bucket(adapter, rule_id, cwes, rule_bucket_map)

            # Step 6: Record in-source suppression but NEVER drop the finding
            line_text = src_lines.get((loc_obj.file, loc_obj.line_start)) if loc_obj else None
            suppressed = _has_source_suppression(res, line_text)

            # Step 7: Deduplication by (adapter, rule_id, file, symbol, partialFingerprints)
            pfp = res.get("partialFingerprints")
            pfp_key = tuple(sorted((str(k), str(v)) for k, v in pfp.items())) if isinstance(pfp, dict) else ()
            dedup_key = (
                adapter,
                rule_id,
                loc_obj.file if loc_obj else None,
                loc_obj.symbol if loc_obj else None,
                pfp_key,
            )
            if dedup_key in seen_dedup:
                continue
            seen_dedup.add(dedup_key)

            sarif_ref = content_hash(res)
            tid = content_hash({
                "adapter": adapter,
                "rule_id": rule_id,
                "location": loc_obj.model_dump(mode="json") if loc_obj else None,
                "partialFingerprints": dict(pfp_key),
            })
            out.append(ToolResult(
                tool_result_id=tid,
                run_id=run_id,
                adapter=adapter,
                tool_version=tool_version,
                kind=kind,
                rule_id=rule_id,
                cwe=cwes,
                cwe_bucket=bucket,
                level=level,
                location=loc_obj,
                sarif_ref=sarif_ref,
                suppressed_in_source=suppressed,
            ))

    return out


def classify_tool_corroboration(
    result: ToolResult,
    *,
    calibration: dict[str, Any] | None = None,
    default_min_precision: float = 0.90,
) -> Literal["strong", "weak"]:
    """Classify a ToolResult as 'strong' (tool_corroboration) or 'weak' (tool_signal) (§11.2)."""
    if not isinstance(calibration, dict):
        return "weak"
    cal_res = calibration.get("result")
    if not isinstance(cal_res, dict):
        return "weak"
    hp_rules = cal_res.get("high_precision_rules")
    if not isinstance(hp_rules, list) or not hp_rules:
        return "weak"

    thresholds = cal_res.get("thresholds")
    min_prec = default_min_precision
    if isinstance(thresholds, dict):
        hp_min = thresholds.get("high_precision_min")
        if isinstance(hp_min, dict) and isinstance(hp_min.get("value"), (int, float)):
            min_prec = float(hp_min["value"])

    for row in hp_rules:
        if not isinstance(row, dict):
            continue
        if (
            row.get("adapter") == result.adapter
            and row.get("rule_id") == result.rule_id
            and row.get("tool_version") == result.tool_version
            and row.get("cwe_bucket") == result.cwe_bucket
        ):
            lower95 = row.get("precision_lower95")
            if isinstance(lower95, (int, float)) and float(lower95) >= min_prec:
                return "strong"
    return "weak"
