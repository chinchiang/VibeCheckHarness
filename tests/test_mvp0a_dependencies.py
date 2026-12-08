# SPDX-License-Identifier: Apache-2.0
import json
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path

import pytest

from vchlib.w1_dependencies import check_dependencies

ROOT = Path(__file__).resolve().parents[1]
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


# ================================================================ R13: how old the snapshot is
AS_OF = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)


def dated(tmp_path, source, value):
    document = json.loads(source.read_text(encoding="utf-8"))
    document.pop("generated_at", None)
    if value is not None:
        document["generated_at"] = value
    target = tmp_path / source.name
    target.write_text(json.dumps(document), encoding="utf-8")
    return target


def snapshot_gaps(report):
    return sorted((gap.check, gap.reason) for gap in report.gaps if gap.reason in ("snapshot_undated", "snapshot_stale"))


@pytest.mark.parametrize("value, reason", [
    ("2026-12-08T12:00:00Z", None),                      # made at the time of the scan
    ("2026-11-08T12:00:00Z", None),                      # thirty days: the last day that is not stale
    ("2026-11-08T11:59:59Z", "snapshot_stale"),
    ("2025-12-08T12:00:00+08:00", "snapshot_stale"),     # a year old
    (None, "snapshot_undated"),                          # no date: nobody can say how old
    ("2026-12-08T12:00:01Z", "snapshot_undated"),        # after the scan
    ("2026-12-08", "snapshot_undated"),                  # no time
    ("2026-12-08T12:00:00", "snapshot_undated"),         # no offset
    ("2026-13-40T12:00:00Z", "snapshot_undated"),
    (20261208, "snapshot_undated"),
])
def test_an_old_or_undated_snapshot_leaves_a_gap_and_keeps_its_results(tmp_path, value, reason):
    """Snapshots carried no date: a scan against a year-old advisory list read exactly like one against today's
    (2026-12-07 review R13). The age is measured against the time of the scan, never the clock."""
    project = FIXTURES / "projects/findings"
    advisories = json.loads(ADVISORIES.read_text(encoding="utf-8"))
    advisories["advisories"].append({"id": "SYNTHETIC-R13", "name": "next", "version": "0.0.0-fixture"})
    (tmp_path / "base").mkdir()
    listed = tmp_path / "base" / "advisories.json"
    listed.write_text(json.dumps(advisories), encoding="utf-8")
    fresh = check_dependencies(project, package_snapshot=PACKAGES, advisory_snapshot=listed, as_of=AS_OF)
    assert snapshot_gaps(fresh) == [] and fresh.matches and fresh.existence
    for which, check in (("package_snapshot", "pkgcheck:exists"), ("advisory_snapshot", "sca:offline")):
        paths = {"package_snapshot": PACKAGES, "advisory_snapshot": listed}
        paths[which] = dated(tmp_path, paths[which], value)
        try:
            report = check_dependencies(project, **paths, as_of=AS_OF)
        except TypeError as error:                      # a date that cannot be compared must not get this far
            pytest.fail(f"{which} {value!r}: {error}")
        assert snapshot_gaps(report) == ([(check, reason)] if reason else []), (which, value)
        # the data is still used: a gap says how far to trust the results, it does not remove them
        assert (report.matches, report.existence) == (fresh.matches, fresh.existence)
        assert (report.packages, report.advisories) == (fresh.packages, fresh.advisories)


@pytest.mark.skipif(not hasattr(os, "fwalk"), reason="W0 snapshot reader requires POSIX descriptors")
def test_the_scan_time_reaches_the_dependency_check(tmp_path):
    """run_w1 measures the age against the inventory's own time, so the same inputs give the same gaps tomorrow."""
    from test_mvp0a_toolresults import CASES, run

    case = CASES["findings"]
    old = dated(tmp_path, FIXTURES / case["advisory_snapshot"], "2026-10-01T00:00:00Z")
    stale = [(gap.check, gap.reason) for gap in run(FIXTURES / case["project"], {**case, "advisory_snapshot": old}).gaps]
    assert ("sca:offline", "snapshot_stale") in stale
    current = [gap.reason for gap in run(FIXTURES / case["project"], case).gaps]
    assert "snapshot_stale" not in current and "snapshot_undated" not in current


def test_the_page_names_both_snapshot_date_gaps():
    script = (ROOT / "tools/vchlib/mvp0a_assets/app.js").read_text(encoding="utf-8")
    assert "  snapshot_undated: '" in script and "  snapshot_stale: '" in script
