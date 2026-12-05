# SPDX-License-Identifier: Apache-2.0
import base64
import hashlib
import hmac
import json
import os
import shutil
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

import pytest

from vchlib.w0_inventory import InventoryPublicationError, scan_inventory
from vchlib.w1_toolresults import run_w1

pytestmark = pytest.mark.skipif(not hasattr(os, "fwalk"), reason="W0 snapshot reader requires POSIX descriptors")

FIXTURES = Path(__file__).parent / "fixtures/mvp0a"
CASES = json.loads((FIXTURES / "cases.json").read_text(encoding="utf-8"))["cases"]
HMAC_KEY = b"synthetic-w1-tests-not-a-credential"
RUN_ID = "run-w1-fixture"


def run(root, case, *, run_id=RUN_ID, build=True, path_blacklist=(), hmac_key=HMAC_KEY):
    inventory = scan_inventory(
        root, run_id=run_id, repo_commit="1234567", generated_at=datetime(2026, 12, 2, tzinfo=timezone.utc),
        hmac_key=hmac_key, hmac_key_ref="synthetic-tests", path_blacklist=path_blacklist,
        build_provenance="prebuilt/provenance.json" if build else None,
    )
    return run_w1(
        root, run_id=run_id, inventory=inventory,
        package_snapshot=FIXTURES / case["package_snapshot"] if case["package_snapshot"] else None,
        advisory_snapshot=FIXTURES / case["advisory_snapshot"] if case["advisory_snapshot"] else None,
        build_provenance="prebuilt/provenance.json" if build else None,
        hmac_key=hmac_key,
    )


@pytest.mark.parametrize("case_id", tuple(CASES))
def test_a1_expected_observations_are_normalized_from_real_inputs(case_id):
    case = CASES[case_id]
    report = run(FIXTURES / case["project"], case)
    assert report.status == case["expected"]["status"]
    assert [(gap.check, gap.reason) for gap in report.gaps] == [
        (gap["check"], gap["reason"]) for gap in case["expected"]["gaps"]
    ]
    assert len(report.results) == len(case["expected"]["findings"])
    for expected in case["expected"]["findings"]:
        (result,) = [item for item in report.results if item.kind == expected["kind"]]
        assert result.adapter == expected["check"]
        assert result.rule_id and result.tool_version and result.run_id == RUN_ID
        assert (result.location.file, result.location.line_start) == (expected["path"], expected["line"])
        if "package" in expected:
            assert (result.package.ecosystem, result.package.name, result.package.version) == (
                expected["package"]["ecosystem"], expected["package"]["name"], expected["package"]["version"],
            )
        assert result.tool_result_id.startswith("sha256:") and len(result.tool_result_id) == 71


def copy_case(tmp_path, name):
    case = CASES[name]
    root = tmp_path / "project"
    shutil.copytree(FIXTURES / case["project"], root)
    return root, case


def edit_bundle(root, content):
    (root / "prebuilt/client.js").write_text(content, encoding="utf-8")
    provenance = root / "prebuilt/provenance.json"
    document = json.loads(provenance.read_text(encoding="utf-8"))
    document["artifact_sha256"] = hashlib.sha256(content.encode()).hexdigest()
    provenance.write_text(json.dumps(document), encoding="utf-8")


def jwt_role(role):
    payload = base64.urlsafe_b64encode(json.dumps({"role": role}).encode()).decode().rstrip("=")
    return f"e30.{payload}.synthetic"


@pytest.mark.parametrize("role", ["anon", "service_role"])
def test_bundle_role_classifies_allowlisted_name_without_exporting_value(tmp_path, role):
    root, case = copy_case(tmp_path, "fixed")
    value = jwt_role(role)
    edit_bundle(root, f'export const NEXT_PUBLIC_SUPABASE_ANON_KEY = "{value}";\n')
    report = run(root, case)

    assert report.status == "COMPLETED"
    assert value not in repr(asdict(report))
    if role == "anon":
        assert not report.results and not report.secret_evidence
    else:
        assert len(report.results) == len(report.secret_evidence) == 1
        (result,) = report.results
        assert (result.kind, result.rule_id, result.level) == (
            "rule_public_env", "vc.public-env.service-role", "error",
        )
        (evidence,) = report.secret_evidence
        assert (evidence.tool_result_id, evidence.file, evidence.line) == (
            result.tool_result_id, "prebuilt/client.js", 1,
        )
        assert evidence.value_hmac == "hmac-sha256:" + hmac.digest(HMAC_KEY, value.encode(), "sha256").hex()


@pytest.mark.parametrize("detector", ["public_binding", "bundle_w0_entry"])
def test_w1_requires_publishable_inventory_for_every_caller(tmp_path, detector):
    root, case = copy_case(tmp_path, "fixed")
    if detector == "bundle_w0_entry":
        # W0 allows fixed schema labels. W1 checks all inventory fields against verified build values.
        edit_bundle(root, 'export const TEST_PASSWORD = "full";\n')
    else:
        edit_bundle(root, 'export const NEXT_PUBLIC_DEMO_PRIVATE = "zqmark";\n')
        (root / "assetzqmarkclient.ts").touch()

    with pytest.raises(InventoryPublicationError, match="盤點產物含有 W1 偵測到的遮罩資料"):
        run(root, case)


@pytest.mark.parametrize("build", [False, True])
def test_missing_or_tampered_bundle_preserves_source_rules(tmp_path, build):
    root, case = copy_case(tmp_path, "findings")
    (root / "prebuilt/client.js").write_text('const SECRET = "fixture-tamper";\n', encoding="utf-8")
    report = run(root, case, build=build)
    assert report.status == "COMPLETED_WITH_GAPS"
    assert [(gap.check, gap.reason) for gap in report.gaps] == [
        ("rules:public_env", "build_unverified" if build else "build_missing"),
    ]
    source_rules = {"rule_rls", "rule_public_env", "package_existence"}
    if build:
        # The provenance names the file as its artifact, so an unverified copy is held back, not attributed.
        assert {item.kind for item in report.results} == source_rules
        assert not report.secret_evidence
    else:
        # Without provenance nothing marks the file as an artifact; it is scanned as ordinary committed source.
        assert {item.kind for item in report.results} == source_rules | {"secret"}
        (evidence,) = report.secret_evidence
        assert evidence.file == "prebuilt/client.js"


def test_ids_are_stable_across_runs_and_absolute_roots(tmp_path):
    root, case = copy_case(tmp_path, "findings")
    actual = run(root, case, run_id="run-other-directory")
    original = run(FIXTURES / case["project"], case)
    assert [item.tool_result_id for item in actual.results] == [item.tool_result_id for item in original.results]
    assert {item.run_id for item in actual.results} == {"run-other-directory"}
    assert len(original.secret_evidence) == 1
    assert original.secret_evidence[0].tool_result_id == next(
        item.tool_result_id for item in original.results if item.kind == "rule_public_env"
    )


def test_independent_secret_has_its_own_hmac_evidence(tmp_path):
    root, case = copy_case(tmp_path, "empty")
    value = "VCH_TEST_ONLY_NONCREDENTIAL_SERVER"
    (root / "server.ts").write_text(f'const SERVER_PASSWORD = "{value}";\n', encoding="utf-8")
    report = run(root, case)
    (secret,) = report.results
    (evidence,) = report.secret_evidence
    assert secret.kind == "secret" and secret.location.file == "server.ts"
    assert evidence.tool_result_id == secret.tool_result_id
    assert value not in repr(asdict(report))


def test_unavailable_inventory_fails_without_tool_results(tmp_path):
    report = run_w1(
        tmp_path, run_id=RUN_ID, inventory=None, package_snapshot=FIXTURES / "metadata/packages.json",
        advisory_snapshot=FIXTURES / "metadata/advisories.json", build_provenance=None, hmac_key=HMAC_KEY,
    )
    assert report.status == "FAILED" and not report.results
    assert {gap.check for gap in report.gaps} == {
        "rules:rls", "rules:public_env", "w0:secrets", "pkgcheck:exists", "sca:offline",
    }


def test_recorded_source_with_no_resolvable_bundle_role_leaves_gap(tmp_path):
    root, case = copy_case(tmp_path, "fixed")
    edit_bundle(root, 'export const NEXT_PUBLIC_SUPABASE_ANON_KEY = lookupKey();\n')
    report = run(root, case)
    assert report.status == "COMPLETED_WITH_GAPS"
    assert [(gap.check, gap.reason) for gap in report.gaps] == [("rules:public_env", "build_value_unresolved")]
    assert not report.results


def test_redacted_literal_cannot_be_republished_as_package_name(tmp_path):
    root, case = copy_case(tmp_path, "empty")
    canary = "vch-sensitive-synthetic-canary"
    (root / "server.ts").write_text(f'const SERVER_PASSWORD = "{canary}";\n', encoding="utf-8")
    manifest = root / "package.json"
    document = json.loads(manifest.read_text(encoding="utf-8"))
    document["dependencies"][canary] = "1.0.0"
    manifest.write_text(json.dumps(document), encoding="utf-8")

    report = run(root, case)
    assert report.status == "COMPLETED_WITH_GAPS"
    assert canary not in repr(asdict(report))
    assert any(gap.check == "pkgcheck:exists" and gap.reason == "redacted_package" for gap in report.gaps)


def test_modified_manifest_invalidates_dependency_checks_only(tmp_path):
    root, case = copy_case(tmp_path, "findings")
    inventory = scan_inventory(
        root, run_id=RUN_ID, repo_commit="1234567", generated_at=datetime(2026, 12, 2, tzinfo=timezone.utc),
        hmac_key=HMAC_KEY, hmac_key_ref="synthetic-tests",
    )
    manifest = root / "package.json"
    manifest.write_text(manifest.read_text(encoding="utf-8").replace("vch-fixture-unlisted", "post-w0-replacement"), encoding="utf-8")

    report = run_w1(
        root, run_id=RUN_ID, inventory=inventory, package_snapshot=FIXTURES / case["package_snapshot"],
        advisory_snapshot=FIXTURES / case["advisory_snapshot"], build_provenance="prebuilt/provenance.json", hmac_key=HMAC_KEY,
    )
    assert report.status == "COMPLETED_WITH_GAPS"
    assert {(gap.check, gap.reason) for gap in report.gaps} == {
        ("pkgcheck:exists", "manifest_changed"), ("sca:offline", "manifest_changed"),
    }
    assert {item.kind for item in report.results} == {"rule_rls", "rule_public_env"}
    assert "post-w0-replacement" not in repr(asdict(report))


def test_dynamic_bundle_expression_cannot_use_only_its_literal_prefix(tmp_path):
    root, case = copy_case(tmp_path, "fixed")
    value = jwt_role("service_role")
    edit_bundle(root, f'export const NEXT_PUBLIC_SUPABASE_ANON_KEY = "{value}" + suffix;\n')

    report = run(root, case)
    assert report.status == "COMPLETED_WITH_GAPS"
    assert any(gap.reason == "build_value_unresolved" for gap in report.gaps)
    assert not report.results
    assert value not in repr(asdict(report))


def test_sca_preserves_advisory_identity_and_lock_location(tmp_path):
    root, case = copy_case(tmp_path, "fixed")
    path = root / "package-lock.json"
    lock = json.loads(path.read_text(encoding="utf-8"))
    name = "node_modules/next/node_modules/vch-fixture-present"
    lock["packages"][name] = {"version": "0.9.0"}
    path.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
    line = next(i for i, content in enumerate(path.read_text().splitlines(), 1) if f'"{name}"' in content)

    report = run(root, case)
    (result,) = report.results
    assert report.status == "COMPLETED"
    assert (result.adapter, result.kind, result.rule_id) == ("sca:offline", "sca", "VCH-A1-SYNTHETIC-001")
    assert (result.package.name, result.package.version) == ("vch-fixture-present", "0.9.0")
    assert (result.location.file, result.location.line_start) == ("package-lock.json", line)
    assert report.sources["sca:offline"].version == "a1-advisories-1"


def test_rls_unknown_for_baas_table_preserves_report_and_adds_gap(tmp_path):
    root, case = copy_case(tmp_path, "findings")
    migration = root / "supabase/migrations/0001_shared_notes.sql"
    with migration.open("a", encoding="utf-8") as stream:
        stream.write("\nALTER TABLE public.shared_notes FORCE ROW LEVEL SECURITY;\n")

    report = run(root, case)
    assert report.status == "COMPLETED_WITH_GAPS"
    assert any(gap.check == "rules:rls" and gap.reason == "rls_state_unknown" for gap in report.gaps)
    (result,) = [result for result in report.results if result.kind == "rule_rls"]
    assert result.rule_id == "vc.rls.state-unknown"
    assert result.location.symbol == "public.shared_notes"


def test_bundle_excluded_by_policy_leaves_only_name_based_result(tmp_path):
    root, case = copy_case(tmp_path, "findings")
    report = run(root, case, path_blacklist=("prebuilt/client.js",))

    assert report.status == "COMPLETED_WITH_GAPS"
    assert [(gap.check, gap.reason) for gap in report.gaps] == [("rules:public_env", "build_unverified")]
    assert {item.kind for item in report.results} == {"rule_rls", "rule_public_env", "package_existence"}
    assert not report.secret_evidence


def test_redaction_key_from_a_different_scan_fails_closed(tmp_path):
    root, case = copy_case(tmp_path, "findings")
    inventory = scan_inventory(
        root, run_id=RUN_ID, repo_commit="1234567", generated_at=datetime(2026, 12, 2, tzinfo=timezone.utc),
        hmac_key=HMAC_KEY, hmac_key_ref="synthetic-tests",
    )
    report = run_w1(
        root, run_id=RUN_ID, inventory=inventory, package_snapshot=FIXTURES / case["package_snapshot"],
        advisory_snapshot=FIXTURES / case["advisory_snapshot"], build_provenance="prebuilt/provenance.json",
        hmac_key=b"different-synthetic-fixture-hmac-key",
    )
    assert report.status == "FAILED" and not report.results and not report.secret_evidence


def test_distinct_secret_spans_on_one_line_keep_distinct_results(tmp_path):
    root, case = copy_case(tmp_path, "empty")
    (root / "server.ts").write_text(
        'const FIRST_SECRET = "synthetic-only-value", SECOND_SECRET = "synthetic-only-value";\n', encoding="utf-8",
    )
    report = run(root, case)
    results = [item for item in report.results if item.kind == "secret"]
    assert len(results) == 2
    assert len({item.tool_result_id for item in results}) == 2
    assert {item.tool_result_id for item in report.secret_evidence} == {item.tool_result_id for item in results}


@pytest.mark.parametrize("verified_bundle", [False, True], ids=["w0", "verified_bundle"])
def test_redacted_value_cannot_be_used_as_an_advisory_identifier(tmp_path, verified_bundle):
    root, case = copy_case(tmp_path, "fixed")
    if verified_bundle:
        value = jwt_role("service_role")
        edit_bundle(root, f'export const NEXT_PUBLIC_SUPABASE_ANON_KEY = "{value}";\n')
    else:
        value = "SYNTHETIC-ADVISORY-FIXTURE"
        (root / "server.ts").write_text(f'const TEST_SECRET = "{value}";\n', encoding="utf-8")
    snapshot = tmp_path / "advisories.json"
    document = json.loads((FIXTURES / case["advisory_snapshot"]).read_text(encoding="utf-8"))
    document["advisories"].append({"id": value, "name": "next", "version": "0.0.0-fixture"})
    snapshot.write_text(json.dumps(document), encoding="utf-8")

    report = run(root, {**case, "advisory_snapshot": snapshot})
    assert not any(item.kind == "sca" for item in report.results)
    assert any(gap.check == "sca:offline" and gap.reason == "redacted_field" for gap in report.gaps)
    assert value not in repr(asdict(report))


@pytest.mark.parametrize("run_id", ["run-zqmark-fixture", RUN_ID])
def test_short_bundle_value_inside_generated_identifiers_is_not_a_conflict(tmp_path, run_id):
    # run_id, digests and timestamps are generated, not source-derived; a short value occurring there by chance
    # must not withhold publication.
    root, case = copy_case(tmp_path, "fixed")
    edit_bundle(root, 'export const NEXT_PUBLIC_DEMO_PRIVATE = "zqmark";\n')
    try:
        report = run(root, case, run_id=run_id)
    except InventoryPublicationError:
        report = None
    assert report is not None, "a generated identifier was treated as an inventory redaction conflict"
    assert report.status in {"COMPLETED", "COMPLETED_WITH_GAPS"}
    assert "zqmark" not in repr(asdict(report)).replace(run_id, "")


@pytest.mark.parametrize("build", [False, True])
def test_secret_beside_the_bundle_is_reported_like_any_source(tmp_path, build):
    # Only the provenance-named artifact is held back when unverified; a sibling file is ordinary committed source.
    root, case = copy_case(tmp_path, "empty")
    value = "VCH_TEST_ONLY_NONCREDENTIAL_SIBLING"
    (root / "prebuilt/config.js").write_text(f'const SERVER_PASSWORD = "{value}";\n', encoding="utf-8")
    report = run(root, case, build=build)
    secrets = [item for item in report.results if item.kind == "secret"]
    assert [(item.location.file, item.location.line_start) for item in secrets] == [("prebuilt/config.js", 1)]
    (evidence,) = report.secret_evidence
    assert evidence.tool_result_id == secrets[0].tool_result_id
    assert value not in repr(asdict(report))


def test_unverified_provenance_cannot_hold_back_a_non_bundle_source(tmp_path):
    root, case = copy_case(tmp_path, "empty")
    value = "VCH_TEST_ONLY_NONCREDENTIAL_SERVER"
    (root / "server.ts").write_text(f'const SERVER_PASSWORD = "{value}";\n', encoding="utf-8")
    provenance = root / "prebuilt/provenance.json"
    document = json.loads(provenance.read_text(encoding="utf-8"))
    document["artifact"] = "server.ts"
    provenance.write_text(json.dumps(document), encoding="utf-8")
    report = run(root, case)
    assert ("rules:public_env", "build_unverified") in [(gap.check, gap.reason) for gap in report.gaps]
    secrets = [item for item in report.results if item.kind == "secret"]
    assert [item.location.file for item in secrets] == ["server.ts"]


_MULTILINE_KEY = ("-----BEGIN PRIVATE KEY-----\nVCHTESTONLYNONCREDENTIALLINEONE\nVCHTESTONLYNONCREDENTIALLINETWO\n"
                  "-----END PRIVATE KEY-----")


def test_a_multiline_secret_is_one_result_spanning_its_lines(tmp_path):
    root, case = copy_case(tmp_path, "empty")
    (root / "server.ts").write_text(f"const material = `{_MULTILINE_KEY}`;\n", encoding="utf-8")
    report = run(root, case)
    secrets = [item for item in report.results if item.kind == "secret"]
    assert [(item.location.file, item.location.line_start, item.location.line_end) for item in secrets] == [
        ("server.ts", 1, 4),
    ]
    assert [(item.tool_result_id, item.file) for item in report.secret_evidence] == [
        (secrets[0].tool_result_id, "server.ts"),
    ]
    assert "VCHTESTONLYNONCREDENTIALLINEONE" not in repr(asdict(report))


def test_identical_multiline_secrets_stay_distinct_and_keep_stable_ids(tmp_path):
    root, case = copy_case(tmp_path, "empty")
    (root / "server.ts").write_text(f"const a = `{_MULTILINE_KEY}`;\nconst b = `{_MULTILINE_KEY}`;\n", encoding="utf-8")
    report = run(root, case)
    secrets = sorted((item for item in report.results if item.kind == "secret"), key=lambda item: item.location.line_start)
    assert [(item.location.line_start, item.location.line_end) for item in secrets] == [(1, 4), (5, 8)]
    assert len(report.secret_evidence) == 2
    again = run(root, case, run_id="run-w1-fixture-again")
    assert sorted(item.tool_result_id for item in again.results) == sorted(item.tool_result_id for item in report.results)


def test_redaction_lookup_matches_a_whole_multiline_value(tmp_path):
    # Internal check (no public field can carry a newline today): W0 maps a multi-line value to one entry per line,
    # but its HMAC covers the whole value, so the lookup must use the value's own length.
    from vchlib.w1_toolresults import _RedactedValues

    root, case = copy_case(tmp_path, "empty")
    (root / "server.ts").write_text(f"const material = `{_MULTILINE_KEY}`;\n", encoding="utf-8")
    inventory = scan_inventory(
        root, run_id=RUN_ID, repo_commit="1234567", generated_at=datetime(2026, 12, 2, tzinfo=timezone.utc),
        hmac_key=HMAC_KEY, hmac_key_ref="synthetic-tests",
    )
    redacted = _RedactedValues(inventory.redaction_map["entries"], HMAC_KEY, inventory.values)
    assert redacted.matches(f"prefix {_MULTILINE_KEY} suffix") is True
    assert redacted.matches("VCHTESTONLYNONCREDENTIALLINEONE") is False


def test_single_line_secret_keeps_the_identifier_it_had_before_multiline_grouping(tmp_path):
    # Known-good value recorded from 98755c3, before multi-line values were grouped; it must not change.
    root, case = copy_case(tmp_path, "empty")
    (root / "server.ts").write_text('const SERVER_PASSWORD = "VCH_TEST_ONLY_NONCREDENTIAL_SERVER";\n', encoding="utf-8")
    report = run(root, case)
    assert [item.tool_result_id for item in report.results] == [
        "sha256:8b7cb2f2b03ab2325bc91fc710cb11652ad4c883c8c0c27c3cd397ced1576388",
    ]


def _sha(root, path):
    return hashlib.sha256((root / path).read_bytes()).hexdigest()


def _provenance_case(root, case):
    # Each case keeps the digests consistent with its paths, so only the path rule under test can reject it.
    provenance = root / "prebuilt/provenance.json"
    document = json.loads(provenance.read_text(encoding="utf-8"))
    if case == "artifact_is_the_record":
        document["artifact"] = "prebuilt/provenance.json"
    elif case == "artifact_leaves_the_snapshot":
        document["artifact"] = "prebuilt/../prebuilt/client.js"
    elif case == "artifact_is_not_a_script":
        document["artifact"], document["artifact_sha256"] = "app/page.tsx", _sha(root, "app/page.tsx")
        document["source"], document["source_sha256"] = "package.json", _sha(root, "package.json")
    elif case == "source_missing":
        del document["source"]
    elif case == "source_is_the_artifact":
        document["source"], document["source_sha256"] = document["artifact"], document["artifact_sha256"]
    elif case == "source_is_the_record":
        document["source"] = "prebuilt/provenance.json"
    elif case == "record_nested_too_deeply":
        provenance.write_text("[" * 100_000 + "]" * 100_000, encoding="utf-8")
        return
    provenance.write_text(json.dumps(document), encoding="utf-8")


@pytest.mark.parametrize("case", [
    "artifact_is_the_record", "artifact_leaves_the_snapshot", "artifact_is_not_a_script", "source_missing",
    "source_is_the_artifact", "source_is_the_record", "record_nested_too_deeply",
])
def test_an_unverifiable_provenance_leaves_a_build_gap_and_no_bundle_results(tmp_path, case):
    root, case_data = copy_case(tmp_path, "findings")
    _provenance_case(root, case)
    report = run(root, case_data)
    # A rule dropped from the verification would let the record through, and this gap would disappear.
    assert ("rules:public_env", "build_unverified") in [(gap.check, gap.reason) for gap in report.gaps]
