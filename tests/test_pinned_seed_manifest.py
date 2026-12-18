# SPDX-License-Identifier: Apache-2.0
"""The B stage uses the seed manifest G0b pinned, and nothing else (docs/08 section 11.13; issue #238).

The seed manifest decides which requests count as reads, where a test may create objects and which values the leak
detector takes for synthetic; the infrastructure owner signed its hash with the ROE and G0b pinned it in the run
record. runs.artifacts.load_pinned_seed_manifest reads it from that reference, once, and compares the hash of what it
read; B3_validate_artifacts, the seed lifecycle and the PII stop condition take the PinnedSeedManifest it returns and
refuse a plain dict.
"""

import json
import re

import pytest
import yaml
from test_audit_log import ROOT
from test_g0b_gate_writer import LATER, MORNING, MORNING_G0A, MORNING_G0B, SEED, Run, another_seed_manifest, new_bundle

from vibecheck.executor import StopConditionMonitor
from vibecheck.keys.yamlstrict import load as load_yaml
from vibecheck.nodes import SeedLifecycleManager, validate_b3_artifact
from vibecheck.runs import artifacts
from vibecheck.runs.artifacts import ArtifactBlocked, PinnedSeedManifest, load_pinned_seed_manifest
from vibecheck.selftest import runner


def verified(tmp_path):
    """A run whose G0b verified the ROE inside its window: RUNNING, seed manifest pinned."""
    run = Run(new_bundle(tmp_path))
    assert run.g0b()["outcome"] == "VERIFIED" and run.record["status"] == "RUNNING"
    return run


def load(run, refusal=None, **options):
    """The pinned manifest; or, with `refusal`, the message of the ArtifactBlocked that withheld it."""
    try:
        pinned = load_pinned_seed_manifest(run.root, run.record, **{"consumer": "B3", **options})
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        if refusal is not None and isinstance(error, ArtifactBlocked):
            return str(error)
        pytest.fail(f"load_pinned_seed_manifest raised {error!r}")
    assert refusal is None, f"the manifest was handed out, expected: {refusal}"
    return pinned


def blocked(run, why, **options):
    record = json.dumps(run.record, sort_keys=True)
    message = load(run, refusal=why, **options)
    assert why in message and message.startswith("B3 may not consume seed_manifest"), message
    assert json.dumps(run.record, sort_keys=True) == record       # reported, never downgraded


# ------------------------------------------------------------------ what the loader hands out

def test_the_manifest_g0b_pinned_is_loaded(tmp_path):
    run = verified(tmp_path)
    pinned = load(run)

    assert isinstance(pinned, PinnedSeedManifest)
    assert pinned.doc == load_yaml((run.root / SEED).read_text(encoding="utf-8"))
    assert (pinned.path, pinned.sha256) == (SEED, run.seed()["sha256"])


def test_a_run_waiting_at_a_gate_may_use_it(tmp_path):
    run = verified(tmp_path)
    run.record["status"] = "WAITING_GATE"                  # G4 shows what B3 validated
    assert load(run, consumer="G4").sha256 == run.seed()["sha256"]


def test_the_file_is_read_once(tmp_path, monkeypatch):
    # what is handed out is what was hashed: a second read could meet another file
    run = verified(tmp_path)
    reads = []
    monkeypatch.setattr(artifacts.yamlstrict, "load", lambda text: reads.append(text) or load_yaml(text))
    pinned = load(run)
    assert len(reads) == 1 and pinned.doc == load_yaml(reads[0])


# ------------------------------------------------------------------ what it withholds

def test_a_manifest_changed_after_g0b_is_withheld(tmp_path):
    run = verified(tmp_path)
    changed = another_seed_manifest(run)
    blocked(run, f"hashes to {changed}, the run pinned {run.seed()['sha256']}")
    blocked(run, "hashes to", cleanup=True)                # cleaning up is no way around the hash either


def test_a_manifest_that_is_gone_is_withheld(tmp_path):
    run = verified(tmp_path)
    (run.root / SEED).unlink()
    blocked(run, "cannot be read")


def test_a_manifest_that_is_not_yaml_is_withheld(tmp_path):
    run = verified(tmp_path)
    (run.root / SEED).write_text("seeds: [unclosed", encoding="utf-8")
    blocked(run, "cannot be read")


def test_before_g0b_nothing_is_pinned(tmp_path):
    blocked(Run(new_bundle(tmp_path)), "Pending(expected_node='G0b')")


def test_a_white_box_run_has_no_seed_manifest(tmp_path):
    blocked(Run(new_bundle(tmp_path), plan="white_box"), "NotApplicable")


def test_a_failed_g0b_pins_nothing(tmp_path):
    root = new_bundle(tmp_path)
    (root / "docs" / "examples" / "licenses.yaml").unlink()
    run = Run(root)
    assert run.g0b()["outcome"] == "VERIFY_FAILED"
    blocked(run, "Pending(expected_node='G0b')")


def test_a_suspended_run_does_not_use_it(tmp_path):
    run = Run(new_bundle(tmp_path), start=MORNING, g0a=MORNING_G0A)
    assert run.g0b(at=MORNING_G0B)["outcome"] == "VERIFIED" and run.record["status"] == "SUSPENDED"
    assert "sha256" in run.seed()                          # pinned: the ROE verified, outside its testing window
    blocked(run, "the run is SUSPENDED")


def test_a_later_g0b_that_failed_takes_the_b_stage_away(tmp_path):
    run = verified(tmp_path)
    (run.root / "docs" / "examples" / "licenses.yaml").unlink()
    assert run.g0b(at=LATER, gate_record_id="GR-G0b-again")["outcome"] == "VERIFY_FAILED"
    assert "sha256" in run.seed()                          # what the first G0b pinned stays in the record
    blocked(run, "the run is ABORTED")
    run.record["status"] = "RUNNING"                       # and a record that says RUNNING does not bring it back
    blocked(run, "last G0b is not VERIFIED")


def test_cleanup_uses_the_manifest_the_seeds_were_made_from(tmp_path):
    # abort_handler tears the seeds down after the run stopped: with the pinned manifest, whatever the run's status
    run = verified(tmp_path)
    (run.root / "docs" / "examples" / "licenses.yaml").unlink()
    assert run.g0b(at=LATER, gate_record_id="GR-G0b-again")["outcome"] == "VERIFY_FAILED" and run.record["status"] == "ABORTED"
    pinned = load(run, consumer="abort_handler", cleanup=True)
    assert pinned.sha256 == run.seed()["sha256"]
    assert SeedLifecycleManager(run.record["run_id"], pinned).teardown() == "delete_namespace"


def test_cleanup_still_needs_a_pinned_manifest(tmp_path):
    blocked(Run(new_bundle(tmp_path)), "Pending(expected_node='G0b')", cleanup=True)


# ------------------------------------------------------------------ the consumers take the pinned manifest only

SENSITIVE = {"seeds": {"cust": {"sensitive_fields": [{"field": "email", "value": "synth@example.test"}]}}}


def refuses_a_dict(call):
    try:
        call()
    except TypeError as error:
        return "PinnedSeedManifest" in str(error) or "pinned seed manifest" in str(error)
    except Exception as error:  # noqa: BLE001
        pytest.fail(f"expected a TypeError, got {error!r}")
    return False


def test_b3_refuses_a_plain_dict():
    roe, tools, manifest, testcase = runner._b3_selftest_fixture()
    assert refuses_a_dict(lambda: validate_b3_artifact(testcase=testcase, roe=roe, tools=tools, manifest=manifest))


def test_the_seed_lifecycle_refuses_a_plain_dict_and_no_manifest():
    assert refuses_a_dict(lambda: SeedLifecycleManager("run-1", {"seeds": {}}))
    assert refuses_a_dict(lambda: SeedLifecycleManager("run-1", None))


def test_the_pii_stop_condition_refuses_a_plain_dict():
    monitor = StopConditionMonitor()
    assert refuses_a_dict(lambda: monitor.check_response_pii(job_id="j", response_body="synth@example.test", manifest=SENSITIVE))


def test_b3_reads_the_manifest_it_is_given():
    roe, tools, manifest, testcase = runner._b3_selftest_fixture()
    with_seed = validate_b3_artifact(testcase=testcase, roe=roe, tools=tools, manifest=PinnedSeedManifest.unverified_for_test(manifest))
    without = validate_b3_artifact(testcase=testcase, roe=roe, tools=tools, manifest=PinnedSeedManifest.unverified_for_test({"seeds": {}}))
    assert with_seed.ok and with_seed.safety_class == "S1"
    assert not without.ok and without.safety_class == "S3"          # {seed:tenant_a_invoice} is no seed of that manifest


def test_the_pii_stop_condition_reads_the_manifest_it_is_given():
    monitor = StopConditionMonitor()
    body = "contact synth@example.test"
    assert not monitor.check_response_pii(job_id="j", response_body=body, manifest=PinnedSeedManifest.unverified_for_test(SENSITIVE)).triggered
    assert monitor.check_response_pii(job_id="j", response_body=body).triggered


def test_the_seed_lifecycle_runs_on_the_loaded_manifest(tmp_path):
    run = verified(tmp_path)
    manager = SeedLifecycleManager(run.record["run_id"], load(run, consumer="B4_preflight"))
    assert manager.namespace == f"vc-{run.record['run_id']}-"
    assert manager.setup()["tenant_a_invoice"] == "inv-a-0001"       # docs/examples/seed-manifest.yaml


def test_the_example_manifest_is_what_these_tests_assume():
    doc = yaml.safe_load((ROOT / SEED).read_text(encoding="utf-8"))
    assert doc["seeds"]["tenant_a_invoice"]["id"] == "inv-a-0001" and doc["teardown"]["method"] == "delete_namespace"


# ------------------------------------------------------------------ the way around is kept out of the runtime

def test_unverified_manifests_are_made_in_the_selftest_only():
    src = ROOT / "src" / "vibecheck"
    users = sorted(str(path.relative_to(src)).replace("\\", "/") for path in src.rglob("*.py")
                   if re.search(r"\bunverified_for_test\b", path.read_text(encoding="utf-8")))
    assert users == ["runs/artifacts.py", "selftest/runner.py"]      # where it is defined, and the self-test's fixtures
    made = sorted(str(path.relative_to(src)).replace("\\", "/") for path in src.rglob("*.py")
                  if re.search(r"\bPinnedSeedManifest\(", path.read_text(encoding="utf-8")))
    assert made == ["runs/artifacts.py"]                             # constructed by the loader and by nothing else
