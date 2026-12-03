# SPDX-License-Identifier: Apache-2.0
"""Checks the controlled inputs and expectations shared by the MVP-0a entry points."""

import hashlib
import json
from pathlib import Path

import pytest


FIXTURES = Path(__file__).parent / "fixtures" / "mvp0a"
EXPECTED_FINDINGS = {
    "findings": {"rule_rls", "rule_public_env", "package_existence"},
    "fixed": set(),
    "empty": set(),
    "missing-data": {"rule_rls", "rule_public_env"},
}
CHECK_FOR_KIND = {
    "rule_rls": "rules:rls",
    "rule_public_env": "rules:public_env",
    "package_existence": "pkgcheck:exists",
}


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def cases():
    path = FIXTURES / "cases.json"
    assert path.is_file(), "A1 case catalog is missing"
    return read_json(path)["cases"]


@pytest.mark.parametrize("name", EXPECTED_FINDINGS)
def test_case_lists_all_project_inputs(name):
    catalog = read_json(FIXTURES / "cases.json")
    case = catalog["cases"][name]
    root = case["project"]
    project_files = catalog.get("project_files", {})
    assert root in project_files
    project = FIXTURES / root
    actual = sorted(path.relative_to(project).as_posix() for path in project.rglob("*") if path.is_file())
    assert actual
    assert sorted(project_files[root]) == actual
    assert (FIXTURES / case["build"]).relative_to(project).as_posix() in project_files[root]
    for source in ("package_snapshot", "advisory_snapshot"):
        if case[source] is not None:
            assert (FIXTURES / case[source]).is_file()


def test_readme_command_skips_shared_conftest():
    readme = (FIXTURES / "README.md").read_text(encoding="utf-8")
    command = next(line for line in readme.splitlines() if line.startswith("python -m pytest "))
    assert "--noconftest" in command.split()


def test_readme_distinguishes_tool_result_from_sarif_fields():
    readme = (FIXTURES / "README.md").read_text(encoding="utf-8")
    tool_result = next((line for line in readme.splitlines() if line.startswith("1. **工具結果**")), "")
    sarif = next((line for line in readme.splitlines() if line.startswith("2. **SARIF**")), "")
    assert all(term in tool_result for term in ("`ToolResult.package`", "`ecosystem`", "`name`", "`version`"))
    assert all(term in sarif for term in ("`sarif_ref`", "`vibecheck-tool/<adapter>/<rule_id>`", "`vc_origin: tool`"))
    assert "`ToolResult.package`" not in sarif


@pytest.mark.parametrize("name", EXPECTED_FINDINGS)
def test_case_has_reviewable_expected_artifacts(name):
    case = cases()[name]
    project = FIXTURES / case["project"]
    expected = case["expected"]
    findings = expected["findings"]
    assert {finding["kind"] for finding in findings} == EXPECTED_FINDINGS[name]
    assert len(findings) == len(EXPECTED_FINDINGS[name])
    for finding in findings:
        assert finding.get("check") == CHECK_FOR_KIND[finding["kind"]]
        lines = (project / finding["path"]).read_text(encoding="utf-8").splitlines()
        assert finding["line"] >= 1
        assert finding["subject"] in lines[finding["line"] - 1]
    if name == "missing-data":
        assert expected["status"] == "COMPLETED_WITH_GAPS"
        assert expected["gaps"] == [{"check": "pkgcheck:exists", "reason": "snapshot_missing"}]
        assert case["package_snapshot"] is None
    else:
        assert expected["status"] == "COMPLETED"
        assert expected["gaps"] == []
        assert (FIXTURES / case["package_snapshot"]).is_file()


def test_missing_data_uses_the_same_project_and_advisories_as_findings():
    catalog = cases()
    findings = catalog["findings"]
    missing = catalog["missing-data"]
    for field in ("project", "build", "advisory_snapshot"):
        assert missing[field] == findings[field]
    assert missing["expected"]["findings"] == [
        item for item in findings["expected"]["findings"] if item["kind"] != "package_existence"
    ]


def test_package_finding_identifies_the_locked_package():
    case = cases()["findings"]
    expected = next(item for item in case["expected"]["findings"] if item["kind"] == "package_existence")
    lock = read_json(FIXTURES / case["project"] / "package-lock.json")
    subject = expected["subject"]
    assert expected.get("package") == {
        "ecosystem": "npm",
        "name": subject,
        "version": lock["packages"][f"node_modules/{subject}"]["version"],
    }


def test_empty_project_is_an_independent_negative_control():
    catalog = cases()
    project = (FIXTURES / catalog["empty"]["project"]).resolve()
    for name in ("findings", "fixed"):
        assert project != (FIXTURES / catalog[name]["project"]).resolve()
    assert not any(project.glob("supabase/migrations/*.sql"))
    assert "NEXT_PUBLIC_" not in (project / "app/page.tsx").read_text(encoding="utf-8")


def test_findings_project_leaves_rls_disabled():
    case = cases()["findings"]
    finding = next(item for item in case["expected"]["findings"] if item["kind"] == "rule_rls")
    migration = (FIXTURES / case["project"] / finding["path"]).read_text(encoding="utf-8").upper()
    assert f"CREATE TABLE {finding['subject'].upper()}" in migration
    assert "ENABLE ROW LEVEL SECURITY" not in migration


def test_fixed_project_keeps_the_detection_surfaces():
    project = FIXTURES / cases()["fixed"]["project"]
    migration = (project / "supabase/migrations/0001_shared_notes.sql").read_text(encoding="utf-8")
    source = (project / "app/page.tsx").read_text(encoding="utf-8")
    artifact = (project / "prebuilt/client.js").read_text(encoding="utf-8")
    assert 'client.from("shared_notes")' in source
    assert "ALTER TABLE public.shared_notes ENABLE ROW LEVEL SECURITY;" in migration
    assert "FOR SELECT TO authenticated USING (owner_id = auth.uid());" in migration
    assert "NEXT_PUBLIC_SUPABASE_ANON_KEY" in source and "NEXT_PUBLIC_SUPABASE_ANON_KEY" in artifact
    assert "NEXT_PUBLIC_NOTES_SERVICE_ROLE_KEY" not in source + artifact


@pytest.mark.parametrize("name", ["findings", "fixed", "empty"])
def test_offline_inputs_cover_every_locked_dependency(name):
    case = cases()[name]
    project = FIXTURES / case["project"]
    manifest = read_json(project / "package.json")
    lock = read_json(project / "package-lock.json")
    assert manifest["dependencies"] == lock["packages"][""]["dependencies"]
    packages = read_json(FIXTURES / case["package_snapshot"])
    advisories = read_json(FIXTURES / case["advisory_snapshot"])
    for snapshot in (packages, advisories):
        assert snapshot["ecosystem"] == "npm"
        assert snapshot["version"] and snapshot["source"] == "synthetic-a1"
        for package, version in manifest["dependencies"].items():
            assert lock["packages"][f"node_modules/{package}"]["version"] == version
            assert {"name": package, "version": version} in snapshot["coverage"]
    absent = set(manifest["dependencies"]) - set(packages["packages"])
    assert absent == ({"vch-fixture-unlisted"} if name == "findings" else set())
    for package in set(manifest["dependencies"]) - absent:
        assert manifest["dependencies"][package] in packages["packages"][package]
    for item in advisories["advisories"]:
        assert {"name": item["name"], "version": item["version"]} in advisories["coverage"]
        assert item["version"] != manifest["dependencies"].get(item["name"])


@pytest.mark.parametrize("name", ["findings", "fixed", "empty"])
def test_prebuilt_output_is_pinned_to_its_source(name):
    case = cases()[name]
    project = FIXTURES / case["project"]
    build = read_json(FIXTURES / case["build"])
    assert build["source"] == "app/page.tsx"
    assert build["artifact"] == "prebuilt/client.js"
    assert build["kind"] == "synthetic-prebuilt-fixture"
    for field in ("source", "artifact"):
        data = (project / build[field]).read_bytes()
        assert hashlib.sha256(data).hexdigest() == build[f"{field}_sha256"]
