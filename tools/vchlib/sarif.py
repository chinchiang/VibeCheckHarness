# SPDX-License-Identifier: Apache-2.0
"""Offline SARIF 2.1.0 export for normalized MVP-0a tool results."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, replace
from functools import cache
from itertools import chain
from pathlib import Path
from typing import Any
from urllib.parse import quote

from jsonschema import Draft4Validator
from jsonschema.exceptions import ValidationError
from referencing import Registry

from .canonical import CanonicalizationError, jcs, sha256_ref
from .jsonstrict import loads
from .w0_inventory import is_snapshot_relative
from .w1_toolresults import ToolLocation, ToolResult, W1Report

_SCHEMA_URI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
_SCHEMA = (Path(__file__).resolve().parents[2] / "docs/schemas/vendor/sarif-2.1.0-errata01"
           / "sarif-schema-2.1.0.json")
_SCHEMA_HASH = "sha256:c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"
_IDENTIFIER = re.compile(r"sha256:[a-f0-9]{64}")
_ADAPTER = re.compile(r"[a-z][a-z0-9_]*:[a-z][a-z0-9_]*")
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}")
_SEVERITY = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
_REPORT_SCOPE = (
    "本報告僅供靜態檢查及人工複核。正式滲透測試應由合格人員執行，"
    "PCI DSS、ISO 27001、SOC 2 及其他合規證明須依適用要求另行取得。"
    "應用程式是否仍有漏洞，須依測試覆蓋範圍另行評估。"
)
_MESSAGES = {
    ("rules:rls", "vc.rls.not-enabled"): "資料表應啟用資料列層級安全性（RLS），盤點確認目前未啟用。",
    ("rules:rls", "vc.rls.state-unknown"): "資料表應啟用資料列層級安全性（RLS），盤點無法確認啟用狀態。",
    ("rules:public_env", "vc.public-env.sensitive"): "公開前綴的變數名稱符合敏感資訊規則。請核對前端的變數用途。",
    ("rules:public_env", "vc.public-env.service-role"): "前端的公開 Supabase 變數含有 service_role JWT。請核對金鑰用途。",
    ("pkgcheck:exists", "vc.package.not-found"): "本機快照涵蓋此套件版本，但查無套件紀錄。",
}
_KIND_MESSAGES = {
    "rule_rls": "資料表的資料列層級安全性（RLS）需要檢查。",
    "rule_public_env": "公開環境變數符合敏感資訊規則。",
    "secret": "此處符合秘密資訊偵測規則。",
    "sca": "鎖定的套件版本命中本機相依弱點公告。",
    "package_existence": "套件存在性檢查產生發現。",
}


class SarifError(ValueError):
    """The input or rendered SARIF could not be verified."""


@dataclass(frozen=True)
class SarifExport:
    document: dict[str, Any]
    results: tuple[ToolResult, ...]
    artifacts: dict[str, bytes]


@cache
def _validator() -> Draft4Validator:
    try:
        data = _SCHEMA.read_bytes()
        if sha256_ref(data) != _SCHEMA_HASH:
            raise SarifError("SARIF 結構定義與固定版本不符")
        schema = loads(data.decode("utf-8"))
        # This registry has no network retriever. The published schema uses only local references.
        return Draft4Validator(schema, registry=Registry(), format_checker=Draft4Validator.FORMAT_CHECKER)
    except (OSError, UnicodeError):
        raise SarifError("無法讀取本機 SARIF 結構定義") from None


def validate_sarif(document: Any) -> None:
    """Check the published schema and the normative kind/level relationship."""
    try:
        _validator().validate(document)
    except ValidationError:
        raise SarifError("內容不符合 SARIF 2.1.0 結構定義") from None
    sections = chain(document["runs"] or (), document.get("inlineExternalProperties", ()))
    for section in sections:
        for result in section.get("results") or ():
            if result.get("kind", "fail") != "fail" and result.get("level", "none") != "none":
                raise SarifError("SARIF 的 kind 與 level 搭配無效")


def _physical_location(location: ToolLocation) -> dict[str, Any]:
    file = location.file
    if (not is_snapshot_relative(file)
            or type(location.line_start) is not int or type(location.line_end) is not int
            or not 1 <= location.line_start <= location.line_end):
        raise SarifError("SARIF 結果位置無效")
    try:
        uri = quote(file, safe="/")
    except UnicodeError:
        raise SarifError("SARIF 結果位置無效") from None
    return {
        "artifactLocation": {"uri": uri},
        "region": {"startLine": location.line_start, "endLine": location.line_end},
    }


def _render_result(result: ToolResult) -> dict[str, Any]:
    if (not _IDENTIFIER.fullmatch(result.tool_result_id) or not _ADAPTER.fullmatch(result.adapter)
            or not _LABEL.fullmatch(result.rule_id) or not _LABEL.fullmatch(result.tool_version)
            or result.kind not in _KIND_MESSAGES or result.level not in _SEVERITY):
        raise SarifError("工具結果識別或嚴重度無效")
    properties: dict[str, Any] = {
        "vc_origin": "tool",
        "vc_tool_result_id": result.tool_result_id,
        "vc_tool_kind": result.kind,
        "vc_tool_version": result.tool_version,
        "vc_severity": _SEVERITY[result.level],
    }
    if result.package is not None:
        properties["vc_package"] = asdict(result.package)
    rendered: dict[str, Any] = {
        "ruleId": f"vibecheck-tool/{result.adapter}/{result.rule_id}",
        "kind": "fail",
        "level": result.level,
        "message": {"text": _MESSAGES.get((result.adapter, result.rule_id), _KIND_MESSAGES[result.kind])},
        "partialFingerprints": {"vibecheck/tool/v1": result.tool_result_id},
        "properties": properties,
    }
    if result.location is not None:
        location: dict[str, Any] = {"physicalLocation": _physical_location(result.location)}
        if result.location.symbol is not None:
            location["logicalLocations"] = [{"fullyQualifiedName": result.location.symbol}]
        rendered["locations"] = [location]
    return rendered


def _document(rules: list[str], results: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "$schema": _SCHEMA_URI,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "VibeCheck Harness",
                "fullDescription": {"text": _REPORT_SCOPE},
                "rules": [{"id": rule} for rule in rules],
            }},
            "results": results,
        }],
    }


def export_sarif(report: W1Report) -> SarifExport:
    """Return a validated log, bound ToolResults and validated one-result CAS payloads."""
    if report.status not in ("COMPLETED", "COMPLETED_WITH_GAPS"):
        raise SarifError("W1 執行未完成")
    if len({result.run_id for result in report.results}) > 1:
        raise SarifError("工具結果混用了不同執行")
    if len({result.tool_result_id for result in report.results}) != len(report.results):
        raise SarifError("工具結果識別碼重複")

    results = sorted(report.results, key=lambda result: result.tool_result_id)
    rendered = [_render_result(result) for result in results]
    rules = sorted({result["ruleId"] for result in rendered})
    indices = {rule_id: index for index, rule_id in enumerate(rules)}
    document = _document(rules, [{**result, "ruleIndex": indices[result["ruleId"]]} for result in rendered])
    validate_sarif(document)

    bound = []
    artifacts = {}
    for result, item in zip(results, rendered, strict=True):
        single = _document([item["ruleId"]], [{**item, "ruleIndex": 0}])
        validate_sarif(single)
        try:
            payload = jcs(single)
        except CanonicalizationError:
            raise SarifError("SARIF 產物無法正規序列化") from None
        reference = sha256_ref(payload)
        if result.sarif_ref is not None and result.sarif_ref != reference:
            raise SarifError("工具結果的 SARIF 參照與產物不符")
        bound.append(replace(result, sarif_ref=reference))
        artifacts[reference] = payload
    return SarifExport(document, tuple(bound), artifacts)
