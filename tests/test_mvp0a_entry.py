# SPDX-License-Identifier: Apache-2.0
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_mvp0a_toolresults import edit_bundle, jwt_role
from vchlib.bundle import YAML_KINDS, Bundle, Doc, load_bundle
from vchlib.canonical import content_hash
from vchlib.checks_engagement import g_engagement
from vchlib.context import Ctx
from vchlib.crypto import ANCHOR_SIGNER, b64, fingerprint, raw_public, sign_document
from vchlib.report import Report
from vchlib.sarif import validate_sarif

pytestmark = pytest.mark.skipif(not hasattr(os, "fwalk") or not shutil.which("git"), reason="requires POSIX and Git")
ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/mvp0a"
CASES = json.loads((FIXTURES / "cases.json").read_text(encoding="utf-8"))["cases"]
CONFIG = ("models", "agents", "tools", "licenses", "toolkit", "calibration", "crosswalk")
_SHORT_BUNDLE_VALUE = "zqmark"


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def dated_snapshot(root, relative):
    """A copy of a fixture snapshot made now. These tests scan at the time of the clock, and a snapshot more than 30
    days old leaves a gap (review R13), so the date in the fixture file would fail them a month after it was written."""
    document = json.loads((FIXTURES / relative).read_text(encoding="utf-8"))
    document["generated_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    target = root / "snapshots" / Path(relative).name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(document), encoding="utf-8")
    return target


def prepare(root, case_id, *, expired=False, static_only=False, customize_project=None, signer_dates=None,
            path_blacklist=None, deployment_profile="single_host", mvp0a_scope=True):
    case = CASES[case_id]
    repo = root / "project"
    shutil.copytree(FIXTURES / case["project"], repo)
    if customize_project is not None:
        customize_project(repo)
    git(repo, "init", "-q")
    git(repo, "add", ".")
    git(repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture")
    commit = git(repo, "rev-parse", "HEAD")
    config = root / "approval"
    config.mkdir()
    examples = ROOT / "docs/examples"
    configs = {name: yaml.safe_load((examples / f"{name}.yaml").read_text(encoding="utf-8")) for name in CONFIG}
    lite = examples / "variants/lite/docs/examples/engagement.yaml"
    engagement = yaml.safe_load(lite.read_text(encoding="utf-8"))
    root_key, signer, service_key = (Ed25519PrivateKey.generate() for _ in range(3))
    now = datetime.now(timezone.utc)
    earlier = (now - timedelta(days=1)).isoformat()
    later = (now + timedelta(days=1)).isoformat()

    def entry(person, key, roles):
        public = raw_public(key)
        return {
            "person_id": person, "display_name": person, "roles": roles, "alg": "ed25519",
            "public_key": b64(public), "fingerprint": fingerprint(public), "not_before": earlier, "not_after": later,
            "revoked_at": None, "revocation_reason": None,
        }

    operator = entry("alice", signer, ["app_owner", "management"])
    for field, offset in (signer_dates or {}).items():
        operator[field] = (now + offset).isoformat()
    if operator["revoked_at"] is not None:
        operator["revocation_reason"] = "retired"
    registry = {
        "version": 1, "registry_id": "key-registry.yaml", "issued_at": operator["revoked_at"] or earlier,
        "org_root_public_key": b64(raw_public(root_key)),
        "entries": [operator, entry(ANCHOR_SIGNER, service_key, ["z3_executor"])],
    }
    registry["signatures"] = [sign_document(registry, "org_root", root_key)]
    configs["toolkit"]["org_root_key"]["fingerprint"] = fingerprint(raw_public(root_key))
    configs["toolkit"]["key_registry"].update(location="key-registry.yaml", min_version=1)
    if path_blacklist is not None:
        # Set before the configuration pins are computed, so the signed engagement covers it.
        configs["toolkit"]["path_blacklist"] = list(path_blacklist)
    engagement.update(
        issued_at=earlier, key_registry_ref="key-registry.yaml",
        deployment_profile=deployment_profile, public_package_registry=None,
        validity={"not_before": earlier, "not_after": (now - timedelta(minutes=1)).isoformat() if expired else later},
        config_pins={name: content_hash(document) for name, document in configs.items()},
        mvp0a_scope={"repo_uri": repo.as_uri(), "commit": commit},
    )
    engagement["code_ownership"]["repositories"] = [{"url": repo.as_uri(), "owner": "Fixture"}]
    if deployment_profile is None:
        del engagement["deployment_profile"]
    if not mvp0a_scope:
        del engagement["mvp0a_scope"]
    if static_only:
        assert engagement["data_class"] == "C"
        engagement["allowed_models"]["C"] = []
        engagement["lane_a_model"] = None
        engagement["providers"] = []
        engagement["data_transfer"]["transfers"] = []
        engagement["budgets"].pop("price_assumptions", None)
    for ref in [engagement["code_ownership"]["attested_by"], *engagement["signatories"]]:
        ref["key_fingerprint"] = operator["fingerprint"]
    engagement["signatures"] = [sign_document(engagement, "alice", signer)]
    for name, document in {**configs, "engagement": engagement, "key-registry": registry}.items():
        (config / f"{name}.yaml").write_text(yaml.safe_dump(document, allow_unicode=True), encoding="utf-8")

    command = [
        sys.executable, str(ROOT / "tools/mvp0a_cli.py"), "mvp0a", "scan", "--dir", str(config),
        "--repo", str(repo), "--commit", commit, "--out", str(root / "out"), "--json",
        "--advisory-snapshot", str(dated_snapshot(root, case["advisory_snapshot"])),
        "--build-provenance", "prebuilt/provenance.json",
    ]
    if case["package_snapshot"]:
        command += ["--package-snapshot", str(dated_snapshot(root, case["package_snapshot"]))]
    return command, repo, commit


def invoke(command):
    process = subprocess.run(command, capture_output=True, encoding="utf-8", timeout=40)
    assert process.stdout, process.stderr
    return process.returncode, json.loads(process.stdout)


def test_cli_accepts_signed_static_only_confidential_engagement(tmp_path):
    command, _, _ = prepare(tmp_path, "empty", static_only=True)

    code, status = invoke(command)

    assert code == 0, status
    assert status["g0a"]["decision"] == "VERIFIED"
    assert status["status"] == "COMPLETED" and status["finding_count"] == 0


def test_full_engagement_checks_require_a_model_for_the_same_static_only_configuration(tmp_path):
    prepare(tmp_path, "empty", static_only=True)
    directory = tmp_path / "approval"
    docs = [
        Doc(path.name, YAML_KINDS[path.name], yaml.safe_load(path.read_text(encoding="utf-8")))
        for path in directory.glob("*.yaml")
    ]

    report = Report()
    g_engagement(report, Ctx(Bundle(directory, docs=docs)))

    assert {"E-ENG-LANE-A", "E-ENG-PROVIDER", "E-ENG-TRANSFER"} <= {error.code for error in report.errors}


def test_full_engagement_preserves_diagnostic_order():
    context = Ctx(load_bundle(ROOT))
    engagement = context.engagement
    engagement["lane_a_model"] = "fixture-unlisted-model"
    gate = next(iter(engagement["gate_timeouts_hours"]))
    engagement["gate_timeouts_hours"][gate] = context.toolkit["gate_timeouts_hours"][gate] + 1
    context.models["gpt_flagship"]["pricing"] = None
    (engagement["budgets"].get("price_assumptions") or {}).pop("gpt_flagship", None)
    engagement["publishing"].update(enabled=False, platform="github")
    next(provider for provider in engagement["providers"] if provider["family"] == "openai")["dpa_signed"] = False
    engagement["data_transfer"]["attested_by"] = "fixture-outsider"

    report = Report()
    g_engagement(report, context)

    assert [item.code for item in report.errors] == [
        "E-ENG-LANE-A", "E-ENG-TIMEOUT", "E-ENG-PRICING", "E-ENG-PUBLISH", "E-ENG-PROVIDER", "E-ENG-TRANSFER",
    ]


def add_synthetic_redaction_fixture(repo, *, inventory_overlap, binding="long_value"):
    name, synthetic = {
        "long_value": ("NEXT_PUBLIC_SUPABASE_ANON_KEY", jwt_role("service_role")),
        "short_value": ("NEXT_PUBLIC_DEMO_PRIVATE", _SHORT_BUNDLE_VALUE),
        "bundle_w0_short": ("TEST_PASSWORD", _SHORT_BUNDLE_VALUE),
        "ordinary_w0_short": ("TEST_PASSWORD", _SHORT_BUNDLE_VALUE),
    }[binding]
    declaration = f'export const {name} = "{synthetic}";\n'
    if binding == "ordinary_w0_short":
        (repo / "server.ts").write_text(declaration, encoding="utf-8")
    else:
        edit_bundle(repo, declaration)
    if inventory_overlap:
        (repo / f"asset{synthetic}client.ts").write_text("// synthetic filename fixture\n", encoding="utf-8")


@pytest.mark.parametrize("inventory_overlap", [False, True])
@pytest.mark.parametrize("binding", ["long_value", "short_value", "bundle_w0_short", "ordinary_w0_short"])
def test_cli_validates_inventory_against_detected_values(tmp_path, inventory_overlap, binding):
    command, _, _ = prepare(tmp_path, "fixed", customize_project=lambda repo: add_synthetic_redaction_fixture(
        repo, inventory_overlap=inventory_overlap, binding=binding,
    ))

    code, status = invoke(command)

    if inventory_overlap:
        assert code == 15, status
        assert status == {"status": "FAILED", "reason": "inventory_redaction_conflict", "downloads": []}
        assert not (tmp_path / "out").exists()
    else:
        assert code == 0 and status["finding_count"] == 1, status
        output = tmp_path / "out" / status["run_id"]
        synthetic = jwt_role("service_role") if binding == "long_value" else _SHORT_BUNDLE_VALUE
        assert all(synthetic.encode() not in path.read_bytes() for path in output.rglob("*") if path.is_file())


@pytest.mark.parametrize("source", ["w0", "verified_bundle"])
def test_cli_redacts_short_values_in_dependency_artifacts(tmp_path, source):
    name = f"demo{_SHORT_BUNDLE_VALUE}package"

    def customize_project(repo):
        if source == "w0":
            (repo / "server.ts").write_text(f'const TEST_PASSWORD = "{_SHORT_BUNDLE_VALUE}";\n', encoding="utf-8")
        else:
            add_synthetic_redaction_fixture(repo, inventory_overlap=False, binding="short_value")
        manifest = repo / "package.json"
        data = json.loads(manifest.read_text(encoding="utf-8"))
        data["dependencies"][name] = "1.0.0"
        manifest.write_text(json.dumps(data), encoding="utf-8")

    command, _, _ = prepare(tmp_path, "fixed", customize_project=customize_project)
    for option in ("--package-snapshot", "--advisory-snapshot"):
        index = command.index(option) + 1
        snapshot = json.loads(Path(command[index]).read_text(encoding="utf-8"))
        if option == "--package-snapshot":
            snapshot["coverage"].append({"name": name, "version": "1.0.0"})
        else:
            snapshot["source"] = f"snapshot{_SHORT_BUNDLE_VALUE}source"
            snapshot["advisories"].extend(
                {"id": label, "name": "next", "version": "0.0.0-fixture"}
                for label in (f"advisory{_SHORT_BUNDLE_VALUE}label", "SAFE-FIXTURE-ID")
            )
        path = tmp_path / f"{option[2:]}.json"
        path.write_text(json.dumps(snapshot), encoding="utf-8")
        command[index] = str(path)

    code, status = invoke(command)

    assert code == 0 and status["status"] == "COMPLETED_WITH_GAPS", status
    output = tmp_path / "out" / status["run_id"]
    assert all(_SHORT_BUNDLE_VALUE.encode() not in path.read_bytes() for path in output.rglob("*") if path.is_file())
    report = json.loads((output / "tool-results.json").read_bytes())
    finding = "secret" if source == "w0" else "rule_public_env"
    assert {item["kind"] for item in report["results"]} == {finding, "sca"}
    assert [item["rule_id"] for item in report["results"] if item["kind"] == "sca"] == ["SAFE-FIXTURE-ID"]
    assert "sca:offline" not in report["sources"]
    assert {"redacted_package", "redacted_field"} <= {gap["reason"] for gap in status["gaps"]}
    validate_sarif(json.loads((output / "results.sarif").read_bytes()))


@pytest.mark.parametrize("case_id", tuple(CASES))
def test_cli_publishes_verified_artifacts_from_signed_commit(tmp_path, case_id):
    command, repo, commit = prepare(tmp_path, case_id)
    # Both a tracked modification and an untracked file must stay outside the scan.
    (repo / "app/page.tsx").write_text('const DEV_SECRET = "synthetic-dirty-worktree";\n', encoding="utf-8")
    (repo / "untracked.ts").write_text('const DEV_SECRET = "synthetic-untracked";\n', encoding="utf-8")
    rc, status = invoke(command)
    expected = CASES[case_id]["expected"]
    assert rc == 0, status
    assert status["status"] == expected["status"]
    assert status["repo_commit"] == commit
    assert status["g0a"]["decision"] == "VERIFIED"
    assert status["g0a"]["engagement_ref"].startswith("sha256:")
    assert status["finding_count"] == len(expected["findings"])
    assert [{"check": gap["check"], "reason": gap["reason"]} for gap in status["gaps"]] == expected["gaps"]
    output = tmp_path / "out" / status["run_id"]
    assert json.loads((output / "status.json").read_bytes()) == status
    inventory = json.loads((output / "inventory.json").read_bytes())
    assert not any(item["path"] == "untracked.ts" for item in inventory["files"])
    findings = json.loads((output / "tool-results.json").read_bytes())["results"]
    logs = json.loads((output / "results.sarif").read_bytes())
    assert len(logs["runs"][0]["results"]) == len(findings) == status["finding_count"]
    validate_sarif(logs)
    for finding in findings:
        artifact = (output / "objects" / finding["sarif_ref"].removeprefix("sha256:")).read_bytes()
        validate_sarif(json.loads(artifact))
        assert content_hash(json.loads(artifact)) == finding["sarif_ref"]


@pytest.mark.parametrize("failure", ["signature", "tampered", "scope", "registry", "expired"])
def test_g0a_refusal_leaves_no_output(tmp_path, failure):
    command, repo, _ = prepare(tmp_path, "findings", expired=failure == "expired")
    if failure == "scope":
        command[command.index("--commit") + 1] = "f" * 40
    elif failure != "expired":
        name = "key-registry.yaml" if failure == "registry" else "engagement.yaml"
        path = tmp_path / "approval" / name
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        if failure == "tampered":
            document["purpose"] = "fixture modification after signing"
        else:
            document["signatures"] = []
        path.write_text(yaml.safe_dump(document), encoding="utf-8")
    # An unavailable Git worktree ensures the refusal must precede any Git access.
    (repo / ".git").rename(repo / "unused-git")
    code, status = invoke(command)
    assert code == (5 if failure == "scope" else 4)
    assert status["reason"].startswith("g0a_") and status["downloads"] == []
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize(("signer_dates", "accepted"), [
    pytest.param({"not_before": timedelta(hours=-12)}, False, id="before_key_activation"),
    pytest.param({"not_before": timedelta(days=-2)}, True, id="within_key_validity"),
    pytest.param({"not_after": timedelta(hours=-12)}, False, id="expired_at_verification"),
    pytest.param({"revoked_at": timedelta(hours=-12)}, False, id="revoked_at_verification"),
])
def test_g0a_checks_both_signing_and_verification_time(tmp_path, signer_dates, accepted):
    command, repo, _ = prepare(tmp_path, "empty", static_only=True, signer_dates=signer_dates)
    if not accepted:
        (repo / ".git").rename(repo / "unused-git")

    code, status = invoke(command)

    if accepted:
        assert code == 0 and status["status"] == "COMPLETED"
        assert status["g0a"]["decision"] == "VERIFIED"
    else:
        assert code == 4, status
        assert status == {"status": "FAILED", "reason": "g0a_signature_invalid", "downloads": []}
        assert not (tmp_path / "out").exists()


def test_failed_publication_can_be_retried_without_overwriting_previous_run(tmp_path):
    command, _, _ = prepare(tmp_path, "empty")
    out_arg = command.index("--out") + 1
    valid_directory = command[out_arg]
    conflict = tmp_path / "occupied"
    conflict.write_text("existing", encoding="utf-8")
    command[out_arg] = str(conflict)
    code, failed = invoke(command)
    assert code == 15 and failed["downloads"] == []
    assert conflict.read_text(encoding="utf-8") == "existing"

    command[out_arg] = valid_directory
    first_code, first = invoke(command)
    second_code, second = invoke(command)
    assert first_code == second_code == 0
    assert first["run_id"] != second["run_id"]
    assert {path.name for path in Path(valid_directory).iterdir()} == {first["run_id"], second["run_id"]}


def test_cancellation_after_staging_keeps_reports_private(tmp_path, monkeypatch):
    import threading

    from vchlib import mvp0a

    _, repo, commit = prepare(tmp_path, "findings")
    request = mvp0a.ScanRequest(
        tmp_path / "approval", repo, commit, tmp_path / "out", dated_snapshot(tmp_path, "metadata/packages.json"),
        dated_snapshot(tmp_path, "metadata/advisories.json"), "prebuilt/provenance.json",
    )
    signal = threading.Event()
    write_new = mvp0a._write_new

    def cancel_after_status(path, data):
        write_new(path, data)
        if path.name == "status.json":
            signal.set()

    with monkeypatch.context() as patches:
        patches.setattr(mvp0a, "_write_new", cancel_after_status)
        outcome = mvp0a.scan(request, signal)
    assert outcome.code == 14 and outcome.status["status"] == "ABORTED"
    assert outcome.status["downloads"] == [] and list(request.output.iterdir()) == []
    retry = mvp0a.scan(request)
    assert retry.code == 0 and retry.directory is not None


def test_committed_file_over_the_single_file_limit_becomes_a_gap(tmp_path):
    # 2 MiB is the single-file read limit (docs/mvp0a-local.md); an oversized lockfile or image is common in real
    # projects and must be reported as an unread file, not fail the whole scan.
    size = 2 * 1024 * 1024 + 1

    def add_large_file(repo):
        (repo / "public").mkdir(exist_ok=True)
        (repo / "public/large.txt").write_bytes(b"a" * size)

    command, _, _ = prepare(tmp_path, "empty", customize_project=add_large_file)
    rc, status = invoke(command)
    assert rc == 0, status
    assert status["status"] == "COMPLETED_WITH_GAPS"
    assert {"check": "inventory:snapshot", "reason": "snapshot_files_excluded"} in [
        {"check": gap["check"], "reason": gap["reason"]} for gap in status["gaps"]
    ]
    inventory = json.loads((tmp_path / "out" / status["run_id"] / "inventory.json").read_bytes())
    (entry,) = [item for item in inventory["files"] if item["path"] == "public/large.txt"]
    assert (entry["excluded"], entry["exclude_reason"], entry["bytes"]) == (True, "too_large", size)


def test_committed_name_outside_the_snapshot_charset_becomes_a_gap(tmp_path):
    # ':' and '\\' are legal in Linux filenames but cannot be published as snapshot paths; the file is left out
    # of the snapshot and reported, instead of failing the whole scan.
    def add_unusual_names(repo):
        (repo / "docs").mkdir(exist_ok=True)
        (repo / "docs/2026-01-01T10:00-notes.md").write_text("synthetic notes\n", encoding="utf-8")
        (repo / "logs:archive").mkdir()
        (repo / "logs:archive/old.ts").write_text("export const value = 1;\n", encoding="utf-8")
        (repo / "back\\slash.txt").write_text("synthetic\n", encoding="utf-8")

    command, _, _ = prepare(tmp_path, "empty", customize_project=add_unusual_names)
    rc, status = invoke(command)
    assert rc == 0, status
    assert status["status"] == "COMPLETED_WITH_GAPS"
    assert {"check": "inventory:snapshot", "reason": "snapshot_files_excluded"} in [
        {"check": gap["check"], "reason": gap["reason"]} for gap in status["gaps"]
    ]
    inventory = json.loads((tmp_path / "out" / status["run_id"] / "inventory.json").read_bytes())
    paths = {item["path"] for item in inventory["files"]}
    assert not any(":" in path or "\\" in path for path in paths)
    assert "package.json" in paths


@pytest.mark.parametrize("inside", [False, True])
def test_output_in_the_approval_directory_is_refused(tmp_path, inside):
    command, _, _ = prepare(tmp_path, "empty")
    config = tmp_path / "approval"
    before = sorted(path.name for path in config.iterdir())
    output = config / "runs" if inside else config
    command[command.index("--out") + 1] = str(output)
    rc, status = invoke(command)
    assert (rc, status) == (3, {"status": "FAILED", "reason": "output_inside_approval", "downloads": []})
    assert sorted(path.name for path in config.iterdir()) == before


def test_scan_leaves_the_declared_bundle_out_of_the_source_inventory(tmp_path):
    # --build-provenance must reach W0 as well as W1, or W0 parses the bundle as ordinary source.
    def reference_env_in_bundle(repo):
        bundle = (repo / "prebuilt/client.js").read_text(encoding="utf-8")
        edit_bundle(repo, bundle + "export const inlined = process.env.NEXT_PUBLIC_BUNDLE_FLAG;\n")

    command, _, _ = prepare(tmp_path, "findings", customize_project=reference_env_in_bundle)
    rc, status = invoke(command)
    assert rc == 0, status
    inventory = json.loads((tmp_path / "out" / status["run_id"] / "inventory.json").read_bytes())
    assert "NEXT_PUBLIC_BUNDLE_FLAG" not in {env["name"] for env in inventory["env_vars"]}


@pytest.mark.parametrize(("pattern", "directory"), [
    ("secrets", "secrets"), ("secrets/", "secrets"), ("secrets/**", "secrets"), ("**/secrets/**", "nested/secrets"),
])
def test_a_blacklisted_directory_is_left_out_by_both_the_snapshot_and_the_inventory(tmp_path, pattern, directory):
    # The snapshot must not copy what W0 would skip: if the checkout kept the file the exclusion gap would vanish,
    # and if W0 walked into the directory its secret would be reported.
    canary = "VCH_TEST_ONLY_NONCREDENTIAL_BLACKLISTED"

    def add_blacklisted_directory(repo):
        (repo / directory).mkdir(parents=True)
        (repo / directory / "config.ts").write_text(f'const SERVER_PASSWORD = "{canary}";\n', encoding="utf-8")

    command, _, _ = prepare(tmp_path, "empty", customize_project=add_blacklisted_directory, path_blacklist=[pattern])
    rc, status = invoke(command)
    assert rc == 0, status
    assert [(gap["check"], gap["reason"]) for gap in status["gaps"]] == [("inventory:snapshot", "snapshot_files_excluded")]
    assert status["finding_count"] == 0
    output = tmp_path / "out" / status["run_id"]
    inventory = json.loads((output / "inventory.json").read_bytes())
    assert not [item["path"] for item in inventory["files"] if item["path"].startswith(directory + "/")]
    assert all(canary.encode() not in path.read_bytes() for path in output.rglob("*") if path.is_file())


@pytest.mark.parametrize("deployment_profile", ["three_zone", None])
def test_only_a_single_host_engagement_can_run_the_local_scan(tmp_path, deployment_profile):
    # MVP-0a is the Lite single-host entry. The schema already pins single_host once mvp0a_scope is present, so the
    # entry's own check is what refuses an ordinary engagement (no mvp0a_scope) for another deployment, or one that
    # names none (which means three_zone), before the scope check and before any snapshot is read.
    command, _, _ = prepare(tmp_path, "empty", deployment_profile=deployment_profile, mvp0a_scope=False)
    rc, status = invoke(command)
    assert (rc, status) == (5, {"status": "FAILED", "reason": "g0a_profile_denied", "downloads": []})
    assert not (tmp_path / "out").exists()



@pytest.mark.parametrize("malformed", ["short", "uppercase", "not_hex"])
def test_a_commit_that_is_not_a_full_lowercase_object_id_is_refused(tmp_path, malformed):
    # Only a full 40- or 64-character lowercase hex object id names the approved commit; abbreviations and other
    # spellings are refused before anything is read.
    command, _, commit = prepare(tmp_path, "empty")
    command[command.index("--commit") + 1] = {
        "short": commit[:7], "uppercase": commit.upper(), "not_hex": "g" * len(commit),
    }[malformed]
    rc, status = invoke(command)
    assert (rc, status) == (2, {"status": "FAILED", "reason": "invalid_arguments", "downloads": []})
    assert not (tmp_path / "out").exists()


# The meaning each scan exit code has in docs/08 §4.1, written out here as the independent source of truth.
_SPEC_EXIT_MEANINGS = {
    "OK": "成功", "INTERNAL": "未預期的內部錯誤", "ARGUMENTS": "參數錯誤", "CONFIG": "設定或 schema 不合法",
    "SIGNATURE": "驗章失敗", "POLICY": "政策拒絕", "CONFLICT": "狀態衝突", "DEPENDENCY": "相依服務無法使用",
    "ABORTED": "`ABORTED`", "FAILED": "`FAILED`",
}


def test_scan_exit_codes_match_the_cli_exit_code_table():
    import re

    from vchlib.mvp0a import ExitCode

    spec = (ROOT / "docs/08-implementation-spec.md").read_text(encoding="utf-8")
    section = spec.split("### 4.1 共用選項與結束碼", 1)[1].split("### 4.2", 1)[0]
    rows = {}
    for line in section.splitlines():
        match = re.fullmatch(r"\| (\d+)(?:–(\d+))? \| (.*) \|", line)
        if match:
            for code in range(int(match[1]), int(match[2] or match[1]) + 1):
                rows[code] = (match[3], match[2] is not None)
    assert {member.name for member in ExitCode} == set(_SPEC_EXIT_MEANINGS)
    for member in ExitCode:
        meaning, shared_row = rows[member.value]
        # 11–15 share one row, so a code there must be named next to its own number.
        expected = f"{member.value} {_SPEC_EXIT_MEANINGS[member.name]}" if shared_row else _SPEC_EXIT_MEANINGS[member.name]
        assert expected in meaning, member
