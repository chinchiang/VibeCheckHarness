# SPDX-License-Identifier: Apache-2.0
"""Issue #335: the reference validator reads the whoami of the test roles (session_login; docs/03 section 7.4, docs/08
section 11.8).

Since #313 `run execute-job` runs a job that is sent as test roles when the whoami of each was its own for the batch. No
rule of the validator read the event, so a bundle whose jobs ran as roles nobody had checked was accepted. E-RUN-SESSION
holds the log to what the runtime asks, as E-RUN-OWNERSHIP does for the targets, and E-RUN-WINDOW covers the event.

Each test of a refusal failed before the change (the validator said nothing) and passes after it
(tests/mutations/issue_335_session_events.json)."""
import copy

import pytest

from conftest import doc, rederive
from test_v07_r11_anchor import anchor, append, renumber, signed_resume
from test_v07_r13_external import first_index, insert
from test_v07_r14_validator import FAUDIT, FRUN, MAUDIT, MRUN, ROOT, Z3, errors, msgs
from vchlib.bundle import load_variant
from vchlib.checks import run_all

A, B, U1 = "tenantA_user", "tenantB_user", "U1"


@pytest.fixture
def s():
    return load_variant(ROOT, "suspend")


def login(b):
    log = doc(b, MAUDIT)
    return log, first_index(log, event_type="session_login")


def said(b, keys):
    rederive(b, keys)
    return msgs(b, "E-RUN-SESSION")


def result(event, role, ok, reason):
    """Set what the event says of one role, and its `ok` with it."""
    for r in event["payload"]["results"]:
        if r["role"] == role:
            r.update(ok=ok, reason=reason)
    event["payload"]["ok"] = all(r["ok"] for r in event["payload"]["results"])


def another(log, i, **changes):
    """A second session_login before line i, at the time of the line before it: every role is found its own."""
    insert(log, i, event_type="session_login", node="B4", zone="Z3", actor=Z3, ts=log.data[i - 1]["ts"],
           payload={"batch_id": "ses-again", "ok": True, "results": [{"role": r, "ok": True, "reason": None} for r in (A, B, U1)], **changes})
    return log.data[i]


# ================================================================ the examples
def test_the_examples_log_the_whoami_of_the_roles_their_jobs_are_sent_as(b):
    log, i = login(b)
    job = first_index(log, event_type="sandbox_job_start", node="B4")
    assert i < job and log.data[i]["zone"] == "Z3" and log.data[i]["actor"] == Z3 and errors(b, "E-RUN-SESSION") == []
    regression = load_variant(ROOT, "regression")
    assert first_index(doc(regression, FAUDIT), event_type="session_login") and run_all(regression).errors == []


# ================================================================ before a job that is sent as roles
def test_a_job_needs_the_whoami_of_its_roles(b, keys):
    """Before #335 the bundle was accepted without any session_login."""
    log, i = login(b)
    del log.data[i]
    renumber(log)
    found = said(b, keys)
    assert any(f"{A}: job job-idor-001" in m and "no session_login of the role precedes it" in m for m in found)
    assert any(f"{U1}: job job-llm-001" in m for m in found) and len(found) == 6        # the roles of four jobs


def test_a_whoami_after_the_job_does_not_count(b, keys):
    log, i = login(b)
    event = log.data.pop(i)
    j = first_index(log, event_type="sandbox_job_end", p_job_id="job-idor-001")
    log.data.insert(j + 1, dict(event, ts=log.data[j]["ts"]))
    renumber(log)
    found = said(b, keys)
    assert sum("job job-idor-001" in m and "no session_login" in m for m in found) == 2 and not any("job-list-001" in m for m in found)


def test_the_last_whoami_of_a_role_decides(b, keys):
    log, i = login(b)
    result(log.data[i], A, False, "mismatch")
    found = said(b, keys)
    assert any(f"{A}: job job-idor-001" in m and "the last session_login of the role before it was not ok" in m for m in found)
    assert not any(m.startswith(f"{B}:") for m in found)


def test_a_later_whoami_that_is_ok_lets_the_job_run(b, keys):
    log, i = login(b)
    result(log.data[i], A, False, "unauthorized")
    another(log, i + 1)
    assert said(b, keys) == []


def test_a_later_whoami_that_fails_keeps_the_job_from_running(b, keys):
    log, i = login(b)
    result(another(log, i + 1), B, False, "mismatch")
    found = said(b, keys)
    assert any(f"{B}: job job-idor-001" in m and "was not ok" in m for m in found) and not any(m.startswith(f"{A}:") for m in found)


def test_a_role_no_whoami_names_is_not_checked(b, keys):
    log, i = login(b)
    log.data[i]["payload"]["results"] = [r for r in log.data[i]["payload"]["results"] if r["role"] != U1]
    found = said(b, keys)
    assert [m for m in found if "no session_login" in m] == found and len(found) == 1 and f"{U1}: job job-llm-001" in found[0]


# ================================================================ whose record it is
@pytest.mark.parametrize("change", [{"zone": "Z1"}, {"actor": {"kind": "system", "id": "run-controller"}}])
def test_a_whoami_is_the_record_of_the_z3_executor(b, keys, change):
    log, i = login(b)
    log.data[i].update(change)
    assert any("is the Z3 executor's record of a whoami" in m for m in said(b, keys))


def test_a_whoami_another_zone_logged_does_not_let_a_job_run(b, keys):
    log, i = login(b)
    log.data[i]["zone"] = "Z1"
    assert sum("no session_login of the role precedes it" in m for m in said(b, keys)) == 6


def test_a_whoami_is_anchored(b, keys):
    log, i = login(b)
    append(log, {"event_type": "session_login", "node": "B4", "zone": "Z3", "actor": Z3, "ts": log.data[-1]["ts"],
                 "payload": dict(copy.deepcopy(log.data[i]["payload"]), batch_id="ses-late")})
    renumber(log)
    found = said(b, keys)
    assert len(found) == 1 and "in the unanchored tail" in found[0] and f"seq {len(log.data)}" in errors(b, "E-RUN-SESSION")[0].where


@pytest.mark.parametrize("roles, why", [([A, A], "twice"), ([A, "admin"], "no role of the ROE"), ([], "none")])
def test_a_whoami_names_test_roles_of_the_roe_once(b, keys, roles, why):
    log, i = login(b)
    another(log, i + 1, results=[{"role": r, "ok": True, "reason": None} for r in roles])
    assert any("each is a test role of the ROE in force" in m for m in said(b, keys)), why


@pytest.mark.parametrize("ok, results", [(True, [(A, False, "mismatch")]), (False, [(A, True, None)])])
def test_the_ok_of_a_whoami_is_that_of_its_roles(b, keys, ok, results):
    log, i = login(b)
    another(log, i + 1, ok=ok, results=[{"role": r, "ok": o, "reason": why} for r, o, why in results])
    assert any(f"session_login says ok {ok}" in m for m in said(b, keys))


# ================================================================ a token goes to a target of the engagement
def test_a_whoami_follows_the_ownership_check_of_the_target_the_role_signs_in_at(b, keys):
    log, i = login(b)
    own = first_index(log, event_type="ownership_check")
    event = log.data.pop(i)
    log.data.insert(own, dict(event, ts=log.data[own]["ts"]))
    renumber(log)
    found = said(b, keys)
    assert sorted(m.split(":")[0] for m in found) == ["tgt-staging-api", "tgt-staging-app"]
    assert all("no ownership_check of it precedes" in m for m in found)


def test_a_whoami_is_not_asked_of_a_target_that_failed_its_ownership_check(b, keys):
    log, _ = login(b)
    own = log.data[first_index(log, event_type="ownership_check")]
    for r in own["payload"]["results"]:
        if r["target_id"] == "tgt-staging-app":
            r["ok"] = False
    own["payload"]["ok"] = False
    found = said(b, keys)
    assert len(found) == 1 and found[0].startswith("tgt-staging-app") and "every ownership_check of it before failed" in found[0]


def test_a_whoami_that_is_logged_after_a_later_ownership_check_failed_was_asked_while_the_target_was_ours(b, keys):
    """The runtime finishes a step whose signed results it has (Z3 was down when it was logged): before the fix of this
    test's mutation the validator took the last ownership check before the line, and refused that record."""
    log, i = login(b)
    own = log.data[first_index(log, event_type="ownership_check")]
    insert(log, i, event_type="ownership_check", node="B0", zone="Z3", actor=Z3, ts=log.data[i - 1]["ts"],
           payload={"batch_id": "own-later", "ok": False,
                    "results": [dict(r, ok=False) for r in own["payload"]["results"] if r["target_id"] == "tgt-staging-app"]})
    rederive(b, keys)
    assert [m for m in msgs(b, "E-RUN-SESSION") if "ownership_check" in m] == []


# ================================================================ the window (E-RUN-WINDOW)
def test_a_whoami_is_asked_inside_the_window(b, keys):
    """A whoami is a request to the target. Sunday 09:00 is after the G4 decision and outside every window."""
    log, i = login(b)
    log.data[i]["ts"] = "2026-10-04T09:00:00+08:00"
    renumber(log)
    rederive(b, keys)
    assert any("session_login at 2026-10-04T09:00:00+08:00" in m for m in msgs(b, "E-RUN-WINDOW")) and errors(b, "E-RUN-SESSION") == []


# ================================================================ after a resume
def resumed_job(s, keys, *before_the_job):
    """The suspended follow-up run, resumed, with a job that is sent as two roles; `before_the_job`: events logged between
    the resume and the job."""
    log, run = doc(s, FAUDIT), doc(s, FRUN).data
    i = len(log.data)
    insert(log, i, event_type="session_login", node="B4", zone="Z3", actor=Z3, ts=log.data[i - 1]["ts"],
           payload={"batch_id": "ses-before", "ok": True, "results": [{"role": r, "ok": True, "reason": None} for r in (A, B)]})
    signed_resume(s, keys)
    when = "2026-10-12T20:30:00+08:00"
    run["jobs"] = {"job-idor-002": dict(doc(s, MRUN).data["jobs"]["job-idor-001"], job_id="job-idor-002", status="EXECUTING", result_ref=None)}
    append(log, {"event_type": "gate_decision", "node": "G0b", "ts": "2026-10-12T09:30:00+08:00",
                 "payload": {"gate": "G0b", "gate_record_id": "GR-G0b-0002", "outcome": "VERIFIED", "gate_record_sha256": None}})
    append(log, *({"node": "B4", "zone": "Z3", "actor": Z3, "ts": "2026-10-12T20:25:00+08:00", **e} for e in before_the_job))
    append(log, {"event_type": "sandbox_job_start", "node": "B4", "ts": when, "actor": Z3, "zone": "Z3", "payload": {"job_id": "job-idor-002"}})
    anchor(log, when, node="B4")
    rederive(s, keys)
    return [m for m in msgs(s, "E-RUN-SESSION") if "job job-idor-002" in m]


def again(*rows):
    return {"event_type": "session_login", "payload": {"batch_id": "ses-after", "ok": all(ok for _, ok, _ in rows),
                                                       "results": [{"role": r, "ok": ok, "reason": why} for r, ok, why in rows]}}


def test_a_whoami_from_before_a_resume_does_not_show_the_session_since(s, keys):
    found = resumed_job(s, keys)
    assert len(found) == 2 and all("runs after the resume" in m and "without a new ok session_login" in m for m in found)


def test_a_resume_is_followed_by_the_whoami_of_each_role(s, keys):
    assert resumed_job(s, keys, again((A, True, None), (B, True, None))) == []


def test_after_a_resume_each_role_needs_its_own_whoami(s, keys):
    found = resumed_job(s, keys, again((A, True, None)))
    assert len(found) == 1 and found[0].startswith(f"{B}:") and "without a new ok session_login" in found[0]


# ================================================================ a job that was skipped for its sessions
def skipped(b, reason, job="job-llm-001"):
    doc(b, MRUN).data["jobs"][job].update(status="SKIPPED", skip_reason=reason, result_ref=None)


def of_skip(b, keys):
    return [m for m in said(b, keys) if "was SKIPPED as" in m]


@pytest.mark.parametrize("skip, reason, fits", [
    ("session_unavailable", "mismatch", True), ("session_unavailable", "unauthorized", True),
    ("session_unavailable", "login_unavailable", False), ("login_unavailable", "login_unavailable", True),
    ("login_unavailable", "mismatch", False), ("login_unavailable", "unauthorized", False)])
def test_a_job_skipped_for_its_sessions_has_a_role_whose_whoami_failed_for_that_reason(b, keys, skip, reason, fits):
    log, i = login(b)
    result(log.data[i], U1, False, reason)
    skipped(b, skip)
    found = of_skip(b, keys)
    assert (found == []) is fits and (fits or f"job job-llm-001 was SKIPPED as {skip}" in found[0])


@pytest.mark.parametrize("skip", ["session_unavailable", "login_unavailable"])
def test_a_job_is_not_skipped_for_sessions_that_were_all_the_roles(b, keys, skip):
    """Before #335 a job could be recorded as skipped for a session nobody had found wanting."""
    skipped(b, skip)
    found = of_skip(b, keys)
    assert len(found) == 1 and "no role of its testcase (['U1'])" in found[0]


def test_the_whoami_of_a_role_the_job_is_not_sent_as_does_not_explain_its_skip(b, keys):
    log, i = login(b)
    result(log.data[i], A, False, "mismatch")
    skipped(b, "session_unavailable")
    assert len(of_skip(b, keys)) == 1


def test_a_whoami_after_the_skip_does_not_explain_it(b, keys):
    log, i = login(b)
    insert(log, i + 1, event_type="job_skipped", node="B4", zone="Z3", actor=Z3, ts=log.data[i]["ts"],
           payload={"job_id": "job-llm-001", "testcase_id": "TC-031-01", "reason": "session_unavailable", "detail": "x"})
    result(another(log, i + 2), U1, False, "mismatch")
    skipped(b, "session_unavailable")
    assert len(of_skip(b, keys)) == 1


def test_a_whoami_that_failed_before_a_later_one_was_ok_does_not_explain_a_skip(b, keys):
    log, i = login(b)
    result(log.data[i], U1, False, "mismatch")
    another(log, i + 1)
    skipped(b, "session_unavailable")
    found = of_skip(b, keys)
    assert len(found) == 1 and "('U1', True, None)" in found[0]


def test_a_job_skipped_for_another_reason_needs_no_whoami(b, keys):
    skipped(b, "ownership_failed")
    assert of_skip(b, keys) == []


# ================================================================ the shape of the event (schema)
@pytest.mark.parametrize("change, ok", [
    (lambda p: None, True),
    (lambda p: p.pop("batch_id"), False),
    (lambda p: p.update(batch_id=""), False),
    (lambda p: p.update(results=[]), False),
    (lambda p: p["results"][0].pop("reason"), False),
    (lambda p: p["results"][0].update(reason="expired"), False),
    (lambda p: p["results"][0].update(reason="mismatch"), False),                    # ok, with a reason
    (lambda p: (p["results"][0].update(ok=False), p.update(ok=False)), False),       # not ok, without one
    (lambda p: (p["results"][0].update(ok=False, reason="unauthorized"), p.update(ok=False)), True),
    (lambda p: p["results"][0].update(token="Bearer x"), False),                     # nothing but the role and the outcome
    (lambda p: p["results"][0].update(role=""), False),
])
def test_the_schema_of_a_session_login(b, keys, change, ok):
    log, i = login(b)
    event = another(log, i + 1)
    change(event["payload"])
    rederive(b, keys)
    wrong = [e for e in run_all(b).errors if e.code == "E-SCHEMA" and e.msg.startswith(f"$[{event['seq'] - 1}].payload")]
    assert (wrong == []) is ok
