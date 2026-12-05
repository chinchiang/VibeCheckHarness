# SPDX-License-Identifier: Apache-2.0
import json
import shutil
from pathlib import Path

import pytest

from vchlib.w1_dependencies import check_dependencies

FIXTURES = Path(__file__).parent / "fixtures/mvp0a"
PACKAGES = FIXTURES / "metadata/packages.json"
ADVISORIES = FIXTURES / "metadata/advisories.json"


@pytest.mark.parametrize(("project", "expect_absent"), [("findings", True), ("fixed", False), ("empty", False)])
def test_fixture_existence_is_backed_by_coverage(project, expect_absent):
    report = check_dependencies(
        FIXTURES / "projects" / project, package_snapshot=PACKAGES, advisory_snapshot=ADVISORIES,
    )
    statuses = {(item.package.name, item.package.version): item.status for item in report.existence}
    if expect_absent:
        assert statuses["vch-fixture-unlisted", "1.0.0"] == "absent"
    if project == "fixed":
        assert statuses["vch-fixture-present", "1.0.0"] == "found"
    assert all(status != "unknown" for status in statuses.values())
    assert report.packages.version == "a1-packages-1"
    assert report.packages.source == "synthetic-a1"
    assert report.advisories.version == "a1-advisories-1"
    assert report.matches == ()
    assert report.gaps == ()


def write_json(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


def fixture_project(tmp_path, case="fixed"):
    root = tmp_path / "project"
    shutil.copytree(FIXTURES / "projects" / case, root)
    return root


def test_missing_package_snapshot_preserves_transitive_advisory(tmp_path):
    root = fixture_project(tmp_path)
    lock_path = root / "package-lock.json"
    lock = json.loads(lock_path.read_text())
    lock["packages"]["node_modules/next/node_modules/vch-fixture-present"] = {"version": "0.9.0"}
    lock["packages"]["node_modules/@supabase/supabase-js/node_modules/vch-fixture-present"] = {"version": "0.9.0"}
    write_json(lock_path, lock)

    report = check_dependencies(root, package_snapshot=tmp_path / "removed.json", advisory_snapshot=ADVISORIES)

    assert report.packages is None
    assert all(item.status == "unknown" for item in report.existence)
    assert [(match.package.name, match.package.version, match.advisory_id) for match in report.matches] == [
        ("vch-fixture-present", "0.9.0", "VCH-A1-SYNTHETIC-001"),
    ]
    assert report.matches[0].file == "package-lock.json"
    assert [(gap.check, gap.reason) for gap in report.gaps] == [("pkgcheck:exists", "snapshot_missing")]


def test_outside_coverage_does_not_prove_absence(tmp_path):
    snapshot = tmp_path / "packages.json"
    document = json.loads(PACKAGES.read_text())
    document["coverage"] = []
    write_json(snapshot, document)

    report = check_dependencies(FIXTURES / "projects/findings", package_snapshot=snapshot, advisory_snapshot=ADVISORIES)

    statuses = {item.package.name: item.status for item in report.existence}
    assert statuses["next"] == "found"
    assert statuses["vch-fixture-unlisted"] == "unknown"
    assert [(gap.check, gap.reason, gap.package.name) for gap in report.gaps] == [
        ("pkgcheck:exists", "snapshot_outside_coverage", "vch-fixture-unlisted"),
    ]


@pytest.mark.parametrize("problem", ["stale", "mismatched_range", "missing_entry", "wrong_exact", "alias", "non_registry"])
def test_unsupported_or_unresolved_lock_inputs_leave_a_gap(tmp_path, problem):
    root = fixture_project(tmp_path)
    manifest_path = root / "package.json"
    manifest = json.loads(manifest_path.read_text())
    lock_path = root / "package-lock.json"
    lock = json.loads(lock_path.read_text())
    name = "vch-fixture-present"
    key = f"node_modules/{name}"
    spec = {"stale": "^2.0.0", "mismatched_range": "~2.0.0", "missing_entry": "^1.0.0",
            "wrong_exact": "1.0.0", "alias": "npm:other@1.0.0", "non_registry": "^1.0.0"}[problem]
    manifest["dependencies"][name] = spec
    if problem != "stale":
        lock["packages"][""]["dependencies"][name] = spec
    if problem == "missing_entry":
        del lock["packages"][key]
    if problem == "wrong_exact":
        lock["packages"][key]["version"] = "0.9.0"
    if problem == "non_registry":
        lock["packages"][key]["resolved"] = "https://example.invalid/archive.tgz"
    write_json(manifest_path, manifest)
    write_json(lock_path, lock)

    report = check_dependencies(root, package_snapshot=PACKAGES, advisory_snapshot=ADVISORIES)

    assert any(gap.check == "sca:offline" for gap in report.gaps)
    if problem != "wrong_exact":
        observation = next(item for item in report.existence if item.package.name == name)
        assert observation.status == "unknown"
        assert observation.package.version is None
        assert any(gap.check == "pkgcheck:exists" and gap.reason == "version_unresolved" for gap in report.gaps)


def test_consistent_range_uses_locked_version(tmp_path):
    root = fixture_project(tmp_path)
    name = "vch-fixture-present"
    for file in ("package.json", "package-lock.json"):
        path = root / file
        doc = json.loads(path.read_text())
        (doc if file == "package.json" else doc["packages"][""])["dependencies"][name] = "^1.0.0"
        write_json(path, doc)

    report = check_dependencies(root, package_snapshot=PACKAGES, advisory_snapshot=ADVISORIES)

    assert any(item.package.name == name and item.package.version == "1.0.0" and item.status == "found"
               for item in report.existence)
    assert report.gaps == ()


def test_policy_excluded_lock_preserves_manifest_existence_and_skips_lock(tmp_path):
    root = fixture_project(tmp_path)
    lock_path = root / "package-lock.json"
    lock_path.write_text("not JSON", encoding="utf-8")
    report = check_dependencies(
        root, package_snapshot=PACKAGES, advisory_snapshot=ADVISORIES, excluded_files={"package-lock.json"},
    )

    assert all(item.status == "found" for item in report.existence)
    assert [(gap.check, gap.reason, gap.file) for gap in report.gaps] == [
        ("sca:offline", "lock_excluded", "package-lock.json"),
    ]


def test_corrupt_advisory_snapshot_does_not_discard_existence_findings(tmp_path):
    snapshot = tmp_path / "advisories.json"
    snapshot.write_text('{"coverage": "CANARY", "coverage": null}', encoding="utf-8")
    report = check_dependencies(FIXTURES / "projects/findings", package_snapshot=PACKAGES, advisory_snapshot=snapshot)

    assert any(item.status == "absent" for item in report.existence)
    assert report.advisories is None and report.matches == ()
    assert [(gap.check, gap.reason) for gap in report.gaps] == [("sca:offline", "snapshot_invalid")]
    assert "CANARY" not in repr(report)


def test_uncovered_advisory_version_keeps_covered_advisory_match(tmp_path):
    root = fixture_project(tmp_path)
    path = root / "package-lock.json"
    lock = json.loads(path.read_text())
    lock["packages"]["node_modules/next/node_modules/vch-fixture-present"] = {"version": "0.9.0"}
    lock["packages"]["node_modules/next/node_modules/vch-fixture-unknown"] = {"version": "1.0.0"}
    write_json(path, lock)

    report = check_dependencies(root, package_snapshot=PACKAGES, advisory_snapshot=ADVISORIES)

    assert [match.advisory_id for match in report.matches] == ["VCH-A1-SYNTHETIC-001"]
    assert [(gap.check, gap.reason, gap.package.name) for gap in report.gaps] == [
        ("sca:offline", "snapshot_outside_coverage", "vch-fixture-unknown"),
    ]


def test_npm_shrinkwrap_is_the_selected_lockfile(tmp_path):
    root = fixture_project(tmp_path)
    lock = json.loads((root / "package-lock.json").read_text())
    lock["lockfileVersion"] = 2
    lock["packages"]["node_modules/next/node_modules/vch-fixture-present"] = {"version": "0.9.0"}
    write_json(root / "npm-shrinkwrap.json", lock)

    report = check_dependencies(root, package_snapshot=PACKAGES, advisory_snapshot=ADVISORIES)

    assert report.gaps == ()
    assert [(match.advisory_id, match.file) for match in report.matches] == [
        ("VCH-A1-SYNTHETIC-001", "npm-shrinkwrap.json"),
    ]
