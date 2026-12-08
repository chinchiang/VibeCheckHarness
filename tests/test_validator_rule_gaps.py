# SPDX-License-Identifier: Apache-2.0
"""Three rules the documents state and the validator did not fully check (2026-12-07 review, A1-A3).

A1  docs/03 section 5.6: a STOPPED run is resumed by "the ROE's test_lead". The validator asked for the registry role
    test_lead only, and the key registry is the organisation's: a test lead of another engagement could restart a run
    its stop conditions had stopped.
A2  roe.schema: "the validator checks that an override is not looser than the default". Only numbers were compared, so
    the rate_limited_429 object was never looked at; and min_window_requests (how many requests a window needs before
    its ratios are judged) was read as "higher is stricter", the wrong way round.
A3  A report withdrawal is not in any audit log, so its withdrawn_at is self-declared; the signatures were verified at
    that time and nothing else. Somebody whose key had been retired could back-date a withdrawal into the key's validity
    (the engagement and the ROE have check_backdating for this).
A4  Without --real-run a registry that trusts the published TEST ONLY keys raised nothing; with it, E-KR-TEST-ONLY.
A5  docs/06 section 2.1.1 L-2: the legal reviewer's registry key is unrevoked and carries the role. Expiry was not
    looked at, so the role could come from an expired key while another key of the same person signed (L-3)."""
import copy

import pytest

from conftest import doc
from vchlib import crypto
from vchlib.checks import run_all

AUDIT = "audit-event.run-2026-09-23-001.example.jsonl"
WD = "report-withdrawal.example.json"
ROE_LEAD = "is resumed by the ROE's test_lead"


def errors(b, code, where=None):
    return [i for i in run_all(b).errors if i.code == code and (where is None or where in i.where)]


def edit_registry(b, keys, change):
    """Change the key registry and have the organisation root sign it again."""
    registry = doc(b, "key-registry.yaml").data
    change(registry)
    registry["signatures"] = [crypto.sign_document(registry, "org_root", keys["org_root"])]


def entry(registry, person):
    return next(e for e in registry["entries"] if e["person_id"] == person and not e.get("revoked_at"))


# ================================================================ A1: who resumes a STOPPED run
def resume(b, keys, who, from_status="STOPPED"):
    events = doc(b, AUDIT).data
    ev = dict(copy.deepcopy(events[-1]), event_type="run_resume", actor={"kind": "human", "id": who}, signature=None,
              payload={"from_status": from_status, "reason": "test"}, seq=len(events) + 1)
    ev["signature"] = crypto.sign_event(ev, who, keys[who])
    events.append(ev)


def also_a_test_lead(b, keys, person):
    edit_registry(b, keys, lambda r: entry(r, person)["roles"].append("test_lead"))


def test_the_test_lead_of_the_roe_resumes_a_stopped_run(b, keys):
    resume(b, keys, "alice")                                   # roe.yaml signatories: alice is the test_lead
    assert not [i for i in errors(b, "E-AUDIT-ACTOR") if ROE_LEAD in i.msg] and errors(b, "E-SIG-ROLE") == []


def test_a_test_lead_of_the_organisation_who_is_not_the_roe_s_cannot(b, keys):
    """heidi holds the role in the key registry (another engagement's test lead), but did not sign this ROE as one."""
    also_a_test_lead(b, keys, "heidi")
    resume(b, keys, "heidi")
    found = [i.msg for i in errors(b, "E-AUDIT-ACTOR") if ROE_LEAD in i.msg]
    assert found == ["a STOPPED run is resumed by the ROE's test_lead (['alice']), not heidi"]
    assert errors(b, "E-SIG-ROLE") == [] and errors(b, "E-KR-ROOT-SIG") == []          # the registry role alone is satisfied


def test_another_signatory_of_the_roe_is_not_its_test_lead(b, keys):
    """carol signed the ROE as management; the registry role does not make her the ROE's test lead."""
    also_a_test_lead(b, keys, "carol")
    resume(b, keys, "carol")
    assert [i.msg for i in errors(b, "E-AUDIT-ACTOR") if ROE_LEAD in i.msg] == [
        "a STOPPED run is resumed by the ROE's test_lead (['alice']), not carol"]


def test_somebody_without_the_role_is_refused_on_both_counts(b, keys):
    resume(b, keys, "frank")
    assert [i for i in errors(b, "E-AUDIT-ACTOR") if ROE_LEAD in i.msg] and any("test_lead" in i.msg for i in errors(b, "E-SIG-ROLE"))


def test_a_suspended_run_keeps_its_own_rule(b, keys):
    also_a_test_lead(b, keys, "heidi")
    resume(b, keys, "heidi", from_status="SUSPENDED")
    actor = [i.msg for i in errors(b, "E-AUDIT-ACTOR")]
    assert any("SUSPENDED run is resumed by its run_owner or an initiator" in m for m in actor) and not any(ROE_LEAD in m for m in actor)


def test_without_a_roe_the_registry_role_decides(b, keys):
    """A white-box engagement has no ROE, so there is no ROE test lead to name: the registry role is what is left."""
    also_a_test_lead(b, keys, "heidi")
    b.docs[:] = [d for d in b.docs if d.kind != "roe"]
    resume(b, keys, "heidi")
    assert not [i for i in errors(b, "E-AUDIT-ACTOR") if ROE_LEAD in i.msg] and errors(b, "E-SIG-ROLE") == []
    resume(b, keys, "frank")
    assert any("test_lead" in i.msg for i in errors(b, "E-SIG-ROLE"))


# ================================================================ A2: a ROE only tightens the stop conditions
LOWER = ["window_seconds", "min_window_requests", "max_5xx_ratio", "max_consecutive_5xx", "max_p95_latency_ms",
         "baseline_latency_multiplier", "max_conn_error_ratio", "health_fail_count", "health_interval_seconds"]
SUB_LOWER, SUB_HIGHER = ["count", "sustain_minutes"], ["window_seconds"]


def defaults(b):
    return doc(b, "toolkit.yaml").data["stop_condition_defaults"]


def stop_errors(b, **overrides):
    doc(b, "roe.yaml").data["stop_conditions"].update(overrides)
    return [i.msg for i in errors(b, "E-ROE-STOP")]


def looser(key, value, default):
    return [f"stop_conditions.{key}={value} is looser than the toolkit default {default}"]


def test_the_toolkit_gives_a_default_for_every_key_under_test(b):
    assert set(LOWER) <= set(defaults(b)) and set(defaults(b)["rate_limited_429"]) == set(SUB_LOWER + SUB_HIGHER)
    assert stop_errors(b) == []


@pytest.mark.parametrize("key", LOWER)
def test_a_threshold_may_only_go_down(b, key):
    default = defaults(b)[key]
    lower = default / 2 if isinstance(default, float) else default - 1
    higher = default * 2 if isinstance(default, float) else default + 1
    assert stop_errors(b, **{key: default}) == []
    assert stop_errors(b, **{key: lower}) == []
    assert stop_errors(b, **{key: higher}) == looser(key, higher, default)


def test_the_window_needs_no_more_requests_than_the_default(b):
    """The reported case: 20 requests before the 5xx ratio counts; 100000 would mean it never does."""
    assert stop_errors(b, min_window_requests=5) == []
    assert stop_errors(b, min_window_requests=100000) == looser("min_window_requests", 100000, 20)


@pytest.mark.parametrize("sub", SUB_LOWER + SUB_HIGHER)
def test_every_field_of_the_429_rule_is_compared(b, sub):
    default = dict(defaults(b)["rate_limited_429"])
    assert stop_errors(b, rate_limited_429=dict(default)) == []
    down, up = dict(default, **{sub: default[sub] - 1}), dict(default, **{sub: default[sub] + 1})
    strict, loose = (up, down) if sub in SUB_HIGHER else (down, up)
    assert stop_errors(b, rate_limited_429=strict) == []
    assert stop_errors(b, rate_limited_429=loose) == looser(f"rate_limited_429.{sub}", loose[sub], default[sub])


def test_a_429_rule_that_never_fires_is_refused(b):
    assert stop_errors(b, rate_limited_429={"count": 100000, "window_seconds": 60, "sustain_minutes": 5}) == looser(
        "rate_limited_429.count", 100000, 3)
    every = stop_errors(b, rate_limited_429={"count": 9, "window_seconds": 1, "sustain_minutes": 600})
    assert len(every) == 3 and all("rate_limited_429." in m for m in every)


def test_a_key_the_toolkit_has_no_default_for_is_not_compared(b):
    defaults(b).pop("health_fail_count")
    assert stop_errors(b, health_fail_count=99) == []
    assert errors(b, "E-INTERNAL") == []                       # and comparing with nothing must not raise either


def test_true_is_not_a_number(b):
    from vchlib.checks_roe import stop_overrides
    assert list(stop_overrides({"a": True, "b": 2, "c": {"x": True, "y": 3}, "d": "5", "e": {"z": 1}},
                               {"a": 1, "b": 1, "c": {"x": 1, "y": 1}, "d": 1, "e": 1})) == [("b", 2, 1), ("c.y", 3, 1)]


# ================================================================ A3: a withdrawal cannot be back-dated into a key's validity
BEFORE_WITHDRAWAL_CANNOT = "withdrawn_at alone cannot prove it was signed before"


def withdrawal_errors(b):
    return [(i.code, i.msg) for i in run_all(b).errors if i.where.endswith(WD)]


def test_the_example_withdrawal_is_clean(b):
    assert withdrawal_errors(b) == []


def test_a_key_retired_after_the_stated_time_cannot_sign_a_withdrawal(b, keys):
    """withdrawn_at is 2026-10-07 and heidi's key was retired on 2026-11-01: the time on the document is before the
    retirement, and that is exactly what somebody who kept the retired key would write."""
    edit_registry(b, keys, lambda r: entry(r, "heidi").update(revoked_at="2026-11-01T00:00:00+08:00", revocation_reason="retired"))
    found = withdrawal_errors(b)
    assert [code for code, _ in found] == ["E-SIG-BACKDATED"]
    assert "heidi" in found[0][1] and "was revoked at 2026-11-01" in found[0][1] and BEFORE_WITHDRAWAL_CANNOT in found[0][1]


def test_a_key_the_registry_knows_as_expired_cannot_sign_a_withdrawal(b, keys):
    def change(r):
        r["issued_at"] = "2026-12-01T09:00:00+08:00"                      # the registry was issued after the key expired
        entry(r, "heidi")["not_after"] = "2026-11-01T00:00:00+08:00"
    edit_registry(b, keys, change)
    found = withdrawal_errors(b)
    assert [code for code, _ in found] == ["E-SIG-BACKDATED"]
    assert "expired at 2026-11-01" in found[0][1] and BEFORE_WITHDRAWAL_CANNOT in found[0][1]


def test_a_key_that_has_not_expired_yet_signs_a_withdrawal(b, keys):
    def change(r):
        r["issued_at"] = "2026-10-20T09:00:00+08:00"
        entry(r, "heidi")["not_after"] = "2026-11-01T00:00:00+08:00"
    edit_registry(b, keys, change)
    assert withdrawal_errors(b) == []


def test_a_compromised_key_is_reported_as_compromised(b, keys):
    edit_registry(b, keys, lambda r: entry(r, "heidi").update(revoked_at="2026-11-01T00:00:00+08:00", revocation_reason="compromised"))
    assert [code for code, _ in withdrawal_errors(b)] == ["E-SIG-COMPROMISED"]


def test_the_engagement_and_the_roe_still_say_issued_at(b, keys):
    """check_backdating names the document's own time field: issued_at for the documents it already covered."""
    edit_registry(b, keys, lambda r: entry(r, "carol").update(revoked_at="2026-09-19T00:00:00+08:00", revocation_reason="retired"))
    found = [i.msg for i in errors(b, "E-SIG-BACKDATED", "engagement.yaml")]
    assert found and all("issued_at alone cannot prove" in m or "is after the first verification" in m for m in found)


# ================================================================ A4: a registry of TEST ONLY keys says so
def registry_warnings(b, real_run=False):
    return [i.msg for i in run_all(b, real_run=real_run).warnings if i.code == "W-KR-TEST-ONLY"]


def fresh_public_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return crypto.b64(crypto.raw_public(Ed25519PrivateKey.generate()))


def test_a_registry_of_test_only_keys_is_warned_about_once(b):
    found = registry_warnings(b)
    assert len(found) == 1
    assert found[0].startswith("the registry trusts the published TEST ONLY keys ['alice', 'carol', 'dave', ")
    assert "'org_root'" in found[0] and found[0].endswith("--real-run refuses this registry (E-KR-TEST-ONLY)")
    assert [i for i in run_all(b).errors if i.code == "E-KR-TEST-ONLY"] == []


def test_with_real_run_it_is_the_error_and_not_also_the_warning(b):
    report = run_all(b, real_run=True)
    assert len([i for i in report.errors if i.code == "E-KR-TEST-ONLY"]) == 10        # the root and nine entries
    assert [i for i in report.warnings if i.code == "W-KR-TEST-ONLY"] == []


def test_one_test_only_key_left_in_a_registry_is_enough(b):
    registry = doc(b, "key-registry.yaml").data
    registry["org_root_public_key"] = fresh_public_key()
    for e in registry["entries"]:
        if e["person_id"] != "frank":
            e["public_key"] = fresh_public_key()
    assert [m.split(":")[0] for m in registry_warnings(b)] == ["the registry trusts the published TEST ONLY keys ['frank']"]


def test_a_registry_without_test_only_keys_is_not_warned_about(b):
    registry = doc(b, "key-registry.yaml").data
    registry["org_root_public_key"] = fresh_public_key()
    for e in registry["entries"]:
        e["public_key"] = fresh_public_key()
    assert registry_warnings(b) == []


# ================================================================ A5: L-2 counts keys that are valid when the ROE is issued
BEFORE_THE_ROE = ("2026-01-01T00:00:00+08:00", "2026-06-30T23:59:59+08:00")
AFTER_THE_ROE = ("2027-06-01T00:00:00+08:00", "2027-12-31T23:59:59+08:00")
AROUND_THE_ROE = ("2026-01-01T00:00:00+08:00", "2027-12-31T23:59:59+08:00")


def l2(b):
    report = run_all(b)
    return ([i.msg for i in report.errors if i.code == "E-L2"], [i.code for i in report.warnings if i.code == "W-L2-MANAGEMENT"])


def second_key_for_grace(b, keys, roles, validity, signing_key_roles):
    """grace signs the ROE with the key she has; a second key of hers carries `roles` for `validity`."""
    def change(registry):
        mine = entry(registry, "grace")
        other = dict(copy.deepcopy(mine), roles=roles, public_key=fresh_public_key(), not_before=validity[0], not_after=validity[1])
        other["fingerprint"] = crypto.fingerprint(crypto.unb64(other["public_key"]))
        mine["roles"] = signing_key_roles
        registry["entries"].append(other)
    edit_registry(b, keys, change)


def test_the_example_legal_reviewer_passes_l2(b):
    assert l2(b) == ([], [])


@pytest.mark.parametrize("validity", [BEFORE_THE_ROE, AFTER_THE_ROE], ids=["expired", "early"])
def test_the_role_does_not_come_from_a_key_that_is_not_valid_when_the_roe_is_issued(b, keys, validity):
    second_key_for_grace(b, keys, ["legal_reviewer"], validity, signing_key_roles=["security_reviewer"])
    assert l2(b) == (["grace has neither the legal_reviewer nor the management role"], [])


def test_the_role_may_come_from_another_key_that_is_valid(b, keys):
    second_key_for_grace(b, keys, ["legal_reviewer"], AROUND_THE_ROE, signing_key_roles=["security_reviewer"])
    assert l2(b) == ([], [])


def test_management_on_the_valid_key_is_still_the_warning(b, keys):
    second_key_for_grace(b, keys, ["legal_reviewer"], BEFORE_THE_ROE, signing_key_roles=["management"])
    assert l2(b) == ([], ["W-L2-MANAGEMENT"])


def test_a_reviewer_whose_only_key_has_expired_has_no_key_for_l2(b, keys):
    def change(registry):
        entry(registry, "grace").update(not_before=BEFORE_THE_ROE[0], not_after=BEFORE_THE_ROE[1])
    edit_registry(b, keys, change)
    assert l2(b) == (["legal_review.attested_by 'grace' has no unrevoked registry key that is valid when the ROE is issued"], [])


def test_the_last_moment_of_a_key_s_validity_counts(b, keys):
    issued = doc(b, "roe.yaml").data["issued_at"]
    edit_registry(b, keys, lambda registry: entry(registry, "grace").update(not_before=issued, not_after=issued))
    assert l2(b) == ([], [])

