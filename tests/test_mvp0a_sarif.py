# SPDX-License-Identifier: Apache-2.0
import hashlib
import json
import os
import shutil
from dataclasses import asdict, replace
from urllib.parse import unquote, urlsplit

import pytest

from test_mvp0a_toolresults import CASES, FIXTURES, run
from vchlib.sarif import SarifError, export_sarif, validate_sarif
from vchlib.w1_dependencies import PackageRef
from vchlib.w1_toolresults import ToolLocation, ToolResult, W1Report


@pytest.mark.skipif(not hasattr(os, "fwalk"), reason="W0 snapshot reader requires POSIX descriptors")
@pytest.mark.parametrize("case_id", tuple(CASES))
def test_a1_results_export_and_trace_back_to_tool_results(case_id):
    case = CASES[case_id]
    report = run(FIXTURES / case["project"], case)
    exported = export_sarif(report)
    validate_sarif(exported.document)
    assert exported.document["version"] == "2.1.0"
    (sarif_run,) = exported.document["runs"]
    expected = case["expected"]["findings"]
    assert len(sarif_run["results"]) == len(exported.results) == len(exported.artifacts) == len(expected)
    by_id = {result.tool_result_id: result for result in exported.results}
    assert by_id.keys() == {result.tool_result_id for result in report.results}

    for sarif_result in sarif_run["results"]:
        properties = sarif_result["properties"]
        result = by_id[properties["vc_tool_result_id"]]
        finding = next(item for item in expected if item["kind"] == result.kind)
        rule_id = f"vibecheck-tool/{finding['check']}/{result.rule_id}"
        assert sarif_result["ruleId"] == rule_id
        assert sarif_run["tool"]["driver"]["rules"][sarif_result["ruleIndex"]]["id"] == rule_id
        assert properties["vc_origin"] == "tool"
        assert properties["vc_severity"] == "medium"
        assert "vc_status" not in properties and "baselineState" not in sarif_result
        assert (sarif_result["kind"], sarif_result["level"]) == ("fail", "warning")
        (location,) = sarif_result["locations"]
        assert location["physicalLocation"]["artifactLocation"]["uri"] == finding["path"]
        assert location["physicalLocation"]["region"]["startLine"] == finding["line"]
        if "package" in finding:
            assert properties["vc_package"] == finding["package"]

        payload = exported.artifacts[result.sarif_ref]
        assert result.sarif_ref == f"sha256:{hashlib.sha256(payload).hexdigest()}"
        single = json.loads(payload)
        validate_sarif(single)
        assert single["runs"][0]["results"] == [{**sarif_result, "ruleIndex": 0}]
        assert "VCH_FIXTURE_ONLY_NONCREDENTIAL_FINDINGS" not in payload.decode()


def minimal_log(*results):
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "audit"}}, "results": list(results)}]}


@pytest.mark.parametrize(("kind", "level"), [("review", "warning"), ("pass", "error"), ("notApplicable", "note")])
def test_kind_and_level_constraint_is_enforced_after_schema_acceptance(kind, level):
    document = minimal_log({"kind": kind, "level": level, "message": {"text": "Synthetic"}})
    with pytest.raises(SarifError, match="kind.*level"):
        validate_sarif(document)


def test_default_kind_and_level_and_empty_log_are_allowed():
    message = {"text": "Synthetic"}
    validate_sarif(minimal_log(
        {"level": "warning", "message": message},
        {"kind": "review", "message": message},
        {"kind": "open", "level": "none", "message": message},
        {"kind": "fail", "level": "note", "message": message},
    ))
    validate_sarif(minimal_log())


def test_schema_rejects_incomplete_result():
    with pytest.raises(SarifError, match="結構定義"):
        validate_sarif(minimal_log({"kind": "fail", "level": "warning"}))


def secret_result(file, *, index=1):
    return ToolResult(
        f"sha256:{index:064x}", "run-example", "w0:secrets", "1.0.0", "secret", "vc.secret.literal",
        (), "secrets", "warning", ToolLocation(file, 2, 3, None), None,
    )


def successful_report(*results):
    return W1Report("COMPLETED", results, (), {}, ())


@pytest.mark.parametrize("path", ["/tmp/target.js", "../private.js", "C:\\private.js", "https://host.invalid/path", "a/./b", "a\nb"])
def test_export_rejects_unsafe_locations_without_leaking_path(path):
    with pytest.raises(SarifError, match="位置無效") as exc:
        export_sarif(successful_report(secret_result(path)))
    assert path not in str(exc.value)


def test_special_characters_are_escaped_once_in_repo_relative_uris():
    path = "目錄/a #?%2E.js"
    result = secret_result(path)
    exported = export_sarif(successful_report(result))
    (entry,) = exported.document["runs"][0]["results"]
    location = entry["locations"][0]["physicalLocation"]
    uri = location["artifactLocation"]["uri"]
    assert not (urlsplit(uri).scheme or urlsplit(uri).netloc or urlsplit(uri).fragment or urlsplit(uri).query)
    assert unquote(uri) == path
    assert "%252E" in uri
    assert location["region"] == {"startLine": 2, "endLine": 3}
    assert entry["partialFingerprints"] == {"vibecheck/tool/v1": result.tool_result_id}


def test_one_rule_descriptor_serves_multiple_results_with_distinct_refs():
    first = secret_result("a.js")
    other = secret_result("b.js", index=2)
    exported = export_sarif(successful_report(other, first))
    (sarif_run,) = exported.document["runs"]
    assert len(sarif_run["tool"]["driver"]["rules"]) == 1
    assert [entry["ruleIndex"] for entry in sarif_run["results"]] == [0, 0]
    assert exported == export_sarif(successful_report(first, other))
    assert len(exported.artifacts) == 2


@pytest.mark.parametrize("problem", ["failed", "duplicate", "mixed_runs", "stale_ref", "bad_line_range"])
def test_export_fails_closed_when_tool_results_cannot_be_published(problem):
    result = secret_result("app.js")
    report = successful_report(result)
    if problem == "failed":
        report = replace(report, status="FAILED", results=())
    elif problem == "duplicate":
        report = replace(report, results=(result, result))
    elif problem == "mixed_runs":
        other = secret_result("other.js", index=2)
        report = replace(report, results=(result, replace(other, run_id="run-other")))
    elif problem == "stale_ref":
        report = successful_report(replace(result, sarif_ref="sha256:" + "f" * 64))
    else:
        report = successful_report(replace(result, location=ToolLocation("app.js", 3, 2, None)))
    with pytest.raises(SarifError):
        export_sarif(report)


@pytest.mark.skipif(not hasattr(os, "fwalk"), reason="W0 snapshot reader requires POSIX descriptors")
def test_relocated_fixture_has_identical_sarif_and_content_refs(tmp_path):
    case = CASES["findings"]
    origin = FIXTURES / case["project"]
    moved = tmp_path / "moved"
    shutil.copytree(origin, moved)
    original = export_sarif(run(origin, case))
    relocated = export_sarif(run(moved, case, run_id="run-relocated"))
    assert original.document == relocated.document
    assert original.artifacts == relocated.artifacts
    assert str(tmp_path) not in json.dumps(relocated.document)
    assert "VCH_FIXTURE_ONLY_NONCREDENTIAL_FINDINGS" not in json.dumps(relocated.document)
    assert "hmac-sha256:" not in json.dumps(relocated.document)


@pytest.mark.skipif(not hasattr(os, "fwalk"), reason="W0 snapshot reader requires POSIX descriptors")
def test_w0_redaction_applies_to_composed_symbols_in_w1_and_sarif(tmp_path):
    case = CASES["findings"]
    root = tmp_path / "project"
    shutil.copytree(FIXTURES / case["project"], root)
    synthetic = "public.shared_notes"
    (root / "redaction-fixture.ts").write_text(f'const TEST_PASSWORD = "{synthetic}";\n', encoding="utf-8")

    report = run(root, case)
    exported = export_sarif(report)
    (finding,) = [item for item in report.results if item.kind == "rule_rls"]
    assert finding.location.file == "supabase/migrations/0001_shared_notes.sql"
    assert finding.location.symbol is None
    assert any(item.kind == "secret" for item in report.results)
    assert any(gap.check == "rules:rls" and gap.reason == "redacted_field" for gap in report.gaps)
    assert synthetic not in json.dumps([asdict(item) for item in report.results])
    assert synthetic not in json.dumps(exported.document)
    assert all(synthetic.encode() not in artifact for artifact in exported.artifacts.values())


@pytest.mark.skipif(not hasattr(os, "fwalk"), reason="W0 snapshot reader requires POSIX descriptors")
def test_secret_results_stay_stable_when_run_redaction_key_changes(tmp_path):
    case = CASES["empty"]
    left_root = tmp_path / "original"
    right_root = tmp_path / "relocated"
    shutil.copytree(FIXTURES / case["project"], left_root)
    (left_root / "server.ts").write_text('const APP_SECRET = "synthetic-only-value";\n', encoding="utf-8")
    shutil.copytree(left_root, right_root)

    first = run(left_root, case, run_id="run-first", hmac_key=b"a" * 32)
    second = run(right_root, case, run_id="run-second", hmac_key=b"b" * 32)
    before, after = export_sarif(first), export_sarif(second)
    left_result, right_result = before.results[0], after.results[0]
    assert left_result.kind == right_result.kind == "secret"
    assert first.secret_evidence[0].value_hmac != second.secret_evidence[0].value_hmac
    assert left_result.tool_result_id == right_result.tool_result_id
    assert left_result.sarif_ref == right_result.sarif_ref
    assert before.document == after.document
    assert before.artifacts == after.artifacts


@pytest.mark.parametrize("with_findings", [False, True])
def test_driver_explains_the_report_scope_in_aggregate_and_single_results(with_findings):
    report = successful_report(secret_result("app.js")) if with_findings else successful_report()
    exported = export_sarif(report)
    for document in (exported.document, *(json.loads(payload) for payload in exported.artifacts.values())):
        driver = document["runs"][0]["tool"]["driver"]
        description = driver.get("fullDescription", {}).get("text", "")
        assert "靜態檢查" in description
        assert "滲透測試" in description and "合規證明" in description
        assert "測試覆蓋" in description and "漏洞" in description


def test_result_messages_are_scoped_to_each_adapter():
    rls = replace(
        secret_result("supabase/migrations/0001.sql"),
        adapter="rules:rls", kind="rule_rls", rule_id="vc.rls.not-enabled",
    )
    sca = replace(
        secret_result("package-lock.json", index=2),
        adapter="sca:offline", kind="sca", rule_id=rls.rule_id, package=PackageRef("synthetic", "1.0.0"),
    )

    exported = export_sarif(successful_report(rls, sca))
    texts = {
        "vibecheck-tool/rules:rls/vc.rls.not-enabled": "資料表應啟用資料列層級安全性（RLS），盤點確認目前未啟用。",
        "vibecheck-tool/sca:offline/vc.rls.not-enabled": "鎖定的套件版本命中本機相依弱點公告。",
    }
    for result in (
        *exported.document["runs"][0]["results"],
        *(json.loads(payload)["runs"][0]["results"][0] for payload in exported.artifacts.values()),
    ):
        assert result["message"]["text"] == texts[result["ruleId"]]


@pytest.mark.parametrize(
    ("kind", "level", "valid"),
    [("review", "warning", False), ("review", "none", True), ("review", None, True), (None, "warning", True)],
)
def test_kind_and_level_constraint_applies_to_inline_external_results(kind, level, valid):
    run_guid = "12465a42-6f1d-4ed2-8e73-b2b2fe867384"
    properties_guid = "db25eed0-0280-4ff0-a5a5-cb1829a06cb4"
    document = minimal_log()
    document["runs"][0].update(
        automationDetails={"guid": run_guid},
        externalPropertyFileReferences={"results": [{
            "guid": properties_guid, "location": {"uri": "sarif:/inlineExternalProperties/0"}, "itemCount": 1,
        }]},
    )
    result = {"message": {"text": "Synthetic inline result"}}
    if kind is not None:
        result["kind"] = kind
    if level is not None:
        result["level"] = level
    document["inlineExternalProperties"] = [{
        "version": "2.1.0", "guid": properties_guid, "runGuid": run_guid, "results": [result],
    }]

    if valid:
        validate_sarif(document)
    else:
        with pytest.raises(SarifError, match="kind.*level"):
            validate_sarif(document)


@pytest.mark.skipif(not hasattr(os, "fwalk"), reason="W0 snapshot reader requires POSIX descriptors")
def test_a_multiline_secret_is_published_as_one_region_across_its_lines(tmp_path):
    case = CASES["empty"]
    root = tmp_path / "project"
    shutil.copytree(FIXTURES / case["project"], root)
    key = ("-----BEGIN PRIVATE KEY-----\nVCHTESTONLYNONCREDENTIALLINEONE\nVCHTESTONLYNONCREDENTIALLINETWO\n"
           "-----END PRIVATE KEY-----")
    (root / "server.ts").write_text(f"const material = `{key}`;\n", encoding="utf-8")
    exported = export_sarif(run(root, case))
    validate_sarif(exported.document)
    regions = [result["locations"][0]["physicalLocation"]["region"] for result in exported.document["runs"][0]["results"]]
    assert [(region["startLine"], region["endLine"]) for region in regions] == [(1, 4)]
    assert "VCHTESTONLYNONCREDENTIALLINEONE" not in json.dumps(exported.document)
