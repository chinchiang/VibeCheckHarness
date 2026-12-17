# SPDX-License-Identifier: Apache-2.0
"""policy.check_roe: the ROE verification G0b will call (docs/08 sections 3 and 11.13; docs/02 section 1.4).

verify_roe answers the CLI with a list of problems and an exit code. A run needs two more things from the same
checks: the gate outcome with where the run goes (a signature or rule failure aborts; an ROE that is only waiting for
its window, expired, or attested by its own test lead suspends), and a call that refuses to skip a check because its
document was not given. Nothing calls check_roe from the run graph yet."""
import pathlib

import pytest
import yaml
from test_issue_232_roe_rules import AT, EXAMPLES, VARIANTS, resigned, set_in

import vibecheck.policy as policy

LITE = VARIANTS / "lite" / "docs" / "examples"
OPTIONAL = {"tools_path": EXAMPLES / "tools.yaml", "licenses_path": EXAMPLES / "licenses.yaml",
            "seed_manifest_path": EXAMPLES / "seed-manifest.yaml", "models_path": EXAMPLES / "models.yaml"}
SAME = lambda d: None  # noqa: E731


def check(roe: pathlib.Path, *, at: str = AT, strict: bool = True, **override) -> policy.RoeCheck:
    paths = {"engagement_path": EXAMPLES / "engagement.yaml", "registry_path": EXAMPLES / "key-registry.yaml",
             "toolkit_path": EXAMPLES / "toolkit.yaml", **OPTIONAL, **override}
    try:
        return policy.check_roe(roe, at=at, allow_test_keys=True, strict=strict, **paths)
    except Exception as error:  # a crash must not read as "the mutation was caught by an assertion"
        pytest.fail(f"check_roe raised {error!r}")


def summary(result: policy.RoeCheck) -> tuple:
    return result.outcome, result.disposition, result.result.exit_code


def self_attested(tmp_path: pathlib.Path, change=SAME) -> policy.RoeCheck:
    """The lite example has alice attest her own ROE, which its engagement allows by naming her in role_consolidation.
    Naming someone else leaves L-5 as the only rule broken."""
    engagement = yaml.safe_load((LITE / "engagement.yaml").read_text(encoding="utf-8"))
    engagement["role_consolidation"]["person_id"] = "carol"
    change(engagement)
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(engagement, allow_unicode=True), encoding="utf-8")
    return path


# ------------------------------------------------------------------ the five outcomes

def test_a_valid_roe_inside_its_window_lets_the_run_proceed(tmp_path):
    result = check(resigned(tmp_path, SAME))
    assert summary(result) == ("VERIFIED", "proceed", 0), result.result.problems
    assert result.in_window
    assert result.legal_review == {"L-2": True, "L-4": True, "L-5": True, "L-6": True}
    roe = yaml.safe_load((EXAMPLES / "roe.yaml").read_text(encoding="utf-8"))
    assert result.allowed_tools_effective == tuple(roe["activities"]["allowed_tools"]) and result.allowed_tools_effective
    assert result.roe_sha256 is not None and result.roe_sha256.startswith("sha256:")
    assert result.result.skipped == ()


def test_outside_the_testing_windows_the_roe_is_verified_and_the_run_waits(tmp_path):
    result = check(resigned(tmp_path, SAME), at="2026-10-05T10:00:00+08:00")
    assert summary(result) == ("VERIFIED", "suspend", 5), result.result.problems
    assert not result.in_window and result.allowed_tools_effective == ()


def test_before_not_before_the_roe_is_verified_and_the_run_waits(tmp_path):
    result = check(resigned(tmp_path, set_in("validity", "not_before", value="2026-10-06T00:00:00+08:00")))
    assert summary(result) == ("VERIFIED", "suspend", 5), result.result.problems
    assert not result.in_window


def test_an_roe_past_not_after_is_expired_and_the_run_waits_for_a_new_one(tmp_path):
    result = check(resigned(tmp_path, set_in("validity", "not_after", value="2026-10-04T23:59:59+08:00")))
    assert summary(result) == ("EXPIRED", "suspend", 5), result.result.problems
    assert not result.in_window and result.allowed_tools_effective == ()


def test_an_expired_legal_review_with_an_expired_roe_is_expired(tmp_path):
    def both(d):
        d["validity"]["not_after"] = "2026-10-04T23:59:59+08:00"
        d["legal_review"]["expires_at"] = "2026-10-04T23:59:59+08:00"
    result = check(resigned(tmp_path, both))
    assert summary(result) == ("EXPIRED", "suspend", 5), result.result.problems
    assert len(result.result.problems) == 2


def test_only_l5_fails_the_verification_but_suspends(tmp_path):
    result = check(LITE / "roe.yaml", engagement_path=self_attested(tmp_path), registry_path=LITE / "key-registry.yaml")
    assert summary(result) == ("VERIFY_FAILED", "suspend", 5), result.result.problems
    assert result.legal_review == {"L-2": True, "L-4": True, "L-5": False, "L-6": True}
    assert result.allowed_tools_effective == ()


def test_the_lite_example_itself_proceeds(tmp_path):
    result = check(LITE / "roe.yaml", engagement_path=LITE / "engagement.yaml", registry_path=LITE / "key-registry.yaml")
    assert summary(result) == ("VERIFIED", "proceed", 0), result.result.problems


def test_a_broken_signature_aborts(tmp_path):
    path = resigned(tmp_path, SAME)
    roe = yaml.safe_load(path.read_text(encoding="utf-8"))
    roe["activities"]["allowed_tools"].remove("k6")       # changed after signing
    path.write_text(yaml.safe_dump(roe, allow_unicode=True), encoding="utf-8")
    result = check(path)
    assert summary(result) == ("VERIFY_FAILED", "abort", 4), result.result.problems
    assert result.allowed_tools_effective == () and result.legal_review is None
    assert result.roe_sha256 is not None


def test_a_rule_violation_aborts(tmp_path):
    result = check(resigned(tmp_path, lambda d: d["activities"]["allowed_tools"].append("notatool")))
    assert summary(result) == ("VERIFY_FAILED", "abort", 5), result.result.problems
    assert result.allowed_tools_effective == ()


# ------------------------------------------------------------------ several problems at once

def test_a_rule_violation_outweighs_a_wait(tmp_path):
    path = resigned(tmp_path, lambda d: d["activities"]["allowed_tools"].append("notatool"))
    assert summary(check(path, at="2026-10-05T10:00:00+08:00")) == ("VERIFY_FAILED", "abort", 5)


def test_a_rule_violation_outweighs_an_expiry(tmp_path):
    def change(d):
        d["validity"]["not_after"] = "2026-10-04T23:59:59+08:00"
        d["activities"]["allowed_tools"].append("notatool")
    assert summary(check(resigned(tmp_path, change))) == ("VERIFY_FAILED", "abort", 5)


def test_an_expired_legal_review_inside_the_roe_validity_is_a_rule_violation(tmp_path):
    # L-4 wants the review to outlast the ROE, so this ROE is wrong as written, not merely out of time
    result = check(resigned(tmp_path, set_in("legal_review", "expires_at", value="2026-10-04T23:59:59+08:00")))
    assert summary(result) == ("VERIFY_FAILED", "abort", 5), result.result.problems
    assert result.legal_review is not None and result.legal_review["L-4"] is False


def test_l5_outweighs_a_wait_and_an_expiry(tmp_path):
    lite = {"engagement_path": self_attested(tmp_path), "registry_path": LITE / "key-registry.yaml"}
    assert summary(check(LITE / "roe.yaml", at="2026-10-05T10:00:00+08:00", **lite)) == ("VERIFY_FAILED", "suspend", 5)
    late = check(LITE / "roe.yaml", at="2026-11-02T21:00:00+08:00", **lite)
    assert summary(late) == ("VERIFY_FAILED", "suspend", 5), late.result.problems


def test_an_expiry_outweighs_the_window(tmp_path):
    # past not_after the windows are not looked at; the legal review ends later, so only the ROE has expired
    result = check(resigned(tmp_path, SAME), at="2026-11-02T10:00:00+08:00")
    assert summary(result) == ("EXPIRED", "suspend", 5), result.result.problems


# ------------------------------------------------------------------ strict: nothing is skipped

@pytest.mark.parametrize("missing, name", [("tools_path", "tools.yaml"), ("licenses_path", "licenses.yaml"),
                                           ("seed_manifest_path", "seed manifest"), ("models_path", "models.yaml")])
def test_strict_refuses_a_missing_document(tmp_path, missing, name):
    path = resigned(tmp_path, SAME)
    result = check(path, **{missing: None})
    assert summary(result) == ("VERIFY_FAILED", "abort", 5)
    assert result.result.problems == (f"required for G0b: {name} not given",)
    assert result.result.skipped == () and result.allowed_tools_effective == ()
    lenient = check(path, strict=False, **{missing: None})
    assert summary(lenient) == ("VERIFIED", "proceed", 0) and lenient.result.skipped


def test_strict_names_every_missing_document(tmp_path):
    result = check(resigned(tmp_path, SAME), tools_path=None, models_path=None)
    assert result.result.problems == ("required for G0b: tools.yaml not given", "required for G0b: models.yaml not given")


def test_a_seed_manifest_that_is_not_the_signed_one_aborts(tmp_path):
    manifest = yaml.safe_load((EXAMPLES / "seed-manifest.yaml").read_text(encoding="utf-8"))
    first = next(key for key, value in manifest.items() if isinstance(value, list) and value)
    manifest[first] = manifest[first][:-1]
    other = tmp_path / "seed-manifest.yaml"
    other.write_text(yaml.safe_dump(manifest, allow_unicode=True), encoding="utf-8")
    result = check(resigned(tmp_path, SAME), seed_manifest_path=other)
    assert summary(result) == ("VERIFY_FAILED", "abort", 5), result.result.problems
    assert any(problem.endswith("(E-ROE-SEED-MANIFEST)") for problem in result.result.problems), result.result.problems
    assert result.allowed_tools_effective == ()


def test_an_unlicensed_legal_gate_tool_aborts(tmp_path):
    def change(d):
        d["legal_review"]["scope"]["component_licenses"] = {"value": False, "not_applicable_reason": "no gated component is enabled"}
    licenses = yaml.safe_load((EXAMPLES / "licenses.yaml").read_text(encoding="utf-8"))
    next(c for c in licenses["components"] if c["component"] == "k6")["status"] = "法務閘門"
    gated = tmp_path / "licenses.yaml"
    gated.write_text(yaml.safe_dump(licenses, allow_unicode=True), encoding="utf-8")
    result = check(resigned(tmp_path, change), licenses_path=gated)
    assert summary(result) == ("VERIFY_FAILED", "abort", 5), result.result.problems
    assert result.legal_review is not None and result.legal_review["L-6"] is False
    assert result.allowed_tools_effective == ()
    assert summary(check(resigned(tmp_path, SAME), licenses_path=gated)) == ("VERIFIED", "proceed", 0)


# ------------------------------------------------------------------ nothing verified; the CLI is unchanged

def test_a_check_that_could_not_start_has_no_outcome(tmp_path):
    path = resigned(tmp_path, SAME)
    for result, code in ((check(tmp_path / "absent.yaml"), 6), (check(path, models_path=tmp_path / "absent.yaml"), 6),
                         (check(path, at="yesterday"), 2), (check(path, toolkit_path=EXAMPLES / "roe.yaml"), 3)):
        assert summary(result) == (None, "abort", code), result.result.problems
        assert result.allowed_tools_effective == () and result.legal_review is None and not result.in_window


CHANGES = [SAME, set_in("validity", "not_after", value="2026-10-04T23:59:59+08:00"),
           lambda d: d["activities"]["allowed_tools"].append("notatool"),
           set_in("legal_review", "expires_at", value="2026-10-04T23:59:59+08:00")]


@pytest.mark.parametrize("change", CHANGES)
@pytest.mark.parametrize("at", [AT, "2026-10-05T10:00:00+08:00", "2026-11-02T21:00:00+08:00"])
@pytest.mark.parametrize("given", [OPTIONAL, {}])
def test_verify_roe_returns_the_result_of_the_lenient_check(tmp_path, change, at, given):
    path = resigned(tmp_path, change)
    paths = {"engagement_path": EXAMPLES / "engagement.yaml", "registry_path": EXAMPLES / "key-registry.yaml",
             "toolkit_path": EXAMPLES / "toolkit.yaml", **given}
    assert policy.verify_roe(path, at=at, allow_test_keys=True, **paths) == check(path, at=at, strict=False, **{**dict.fromkeys(OPTIONAL), **given}).result
