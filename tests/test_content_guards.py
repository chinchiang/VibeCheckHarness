# SPDX-License-Identifier: Apache-2.0
"""Values of the right JSON type but the wrong content no longer raise in the semantic checks (wrong-type scan,
2026-11-28; the 14 cases left after the quarantine was extended). The input-shape quarantine only hides a document whose
JSON types are wrong: an unknown enum string, an object without its required fields, a time that does not parse and one
schema-valid input (a finding's evidence with `file: null`) still reached a check that raised, so the E-SCHEMA error
came with an E-INTERNAL and that document, or the whole group, was skipped."""
import pytest

from conftest import doc
from vchlib import checks, safety, timeutil
from vchlib.checks import run_all
from vchlib.checks_gates import run_start
from vchlib.context import Ctx

AUDIT = "audit-event.run-2026-09-23-001.example.jsonl"
BOLA, BOLA_RESULT = "testcase.bola-list.example.json", "testresult.bola-list.example.json"
SAFETY = "cannot compute safety class: unknown safety class 'zz'"


def mode(d, tool, name):
    return d.data["tools"][tool]["modes"][name]


# (file to change, change, has E-SCHEMA, [(code, where suffix, text of the message)] reported now)
CASES = {
    # schema-valid: `file` may be null (inventory_fact evidence has none); a code_snippet without a file is not a site
    "finding evidence without a file": ("finding.example.json", lambda d: d.data["evidence"][0].update(file=None), False,
                                        [("E-FINDING-EVIDENCE", "finding.example.json", "evidence[0]: code_snippet needs file")]),
    "testcase control without an id": (BOLA, lambda d: d.data["controls"].__setitem__(0, {"zz": 1}), True,
                                       [("E-RESULT-CONTROLS", BOLA_RESULT, "must cover exactly the testcase controls [None, 'CTL-02']")]),
    "result control without an id": (BOLA_RESULT, lambda d: d.data["controls"].__setitem__(0, {"zz": 1}), True,
                                     [("E-RESULT-CONTROLS", BOLA_RESULT, "controls [None, 'CTL-02'] must cover exactly")]),
    "w4 control without an id": ("w4-testcase.k-015.example.json", lambda d: d.data["controls"].__setitem__(0, {"zz": 1}), True,
                                 [("E-RESULT-CONTROLS", "testresult.w4-k-015.example.json", "[None, 'CTL-02', 'CTL-03']")]),
    "unknown proposed safety class": (BOLA, lambda d: d.data.update(safety_class_proposed="zz"), True,
                                      [("E-TC-SAFETY", BOLA, SAFETY)]),
    "unknown base class (zap)": ("tools.yaml", lambda d: mode(d, "zap", "active").update(base_class="zz"), True,
                                 [("E-TC-SAFETY", "testcase.zap-active.example.json", SAFETY), ("E-TOOLS-CLASS", "tools.yaml", "zap:active")]),
    "unknown base class (playwright)": ("tools.yaml", lambda d: mode(d, "playwright", "api").update(base_class="zz"), True,
                                        [("E-TC-SAFETY", BOLA, SAFETY), ("E-TC-SAFETY", "testcase.idor.example.json", SAFETY)]),
    "unknown base class (promptfoo)": ("tools.yaml", lambda d: mode(d, "promptfoo", "eval").update(base_class="zz"), True,
                                       [("E-TC-SAFETY", "testcase.llm.example.json", SAFETY)]),
    "first audit event with a time that does not parse": (AUDIT, lambda d: d.data[0].update(ts="zz"), True,
                                                          [("E-DATETIME", AUDIT + " seq 1", "not an RFC 3339 date-time")]),
    "calibration threshold that is not an object": ("calibration.yaml", lambda d: d.data["result"].update(thresholds={"zz": 1}), True, []),
    "allowed_models class that is not a list": ("engagement.yaml", lambda d: d.data.update(allowed_models={"zz": 1}), True,
                                                [("E-ENG-LANE-A", "engagement.yaml", "lane_a_model")]),
    "budget phase that is not an object": ("engagement.yaml", lambda d: d.data.update(budgets={"zz": 1}), True,
                                           [("E-ENG-PRICING", "engagement.yaml", "price_assumptions")]),
    "license component without a name": ("licenses.yaml", lambda d: d.data["components"].__setitem__(0, {"zz": 1}), True,
                                         [("E-LIC-MISSING", "requirements.txt", "is not listed in licenses.yaml")]),
    "time window without a zone": ("roe.yaml", lambda d: d.data["validity"]["windows"].__setitem__(0, {"zz": 1}), True,
                                   [("E-ROE-WINDOW", "roe.yaml", "windows[0]: unknown time zone None")]),
}


@pytest.mark.parametrize("name", CASES)
def test_wrong_content_does_not_raise(b, name):
    suffix, change, schema_error, expected = CASES[name]
    assert not run_all(b).errors
    change(doc(b, suffix))
    R = run_all(b)
    internal = [(i.where, i.msg[:120]) for i in R.errors if i.code == "E-INTERNAL"]
    assert not internal, internal
    assert len(R.groups) == len(checks.GROUPS)
    assert "E-INPUT-SHAPE" not in R.codes()                  # right JSON types: the document is not quarantined
    assert any(i.code == "E-SCHEMA" and i.where.endswith(suffix) for i in R.errors) is schema_error
    for code, where, text in expected:
        assert any(i.code == code and i.where.endswith(where) and text in i.msg for i in R.errors), (code, where, text)


# ---------------------------------------------------------------- the single places
def test_an_unknown_safety_class_is_named():
    assert safety.hi("S1", "S2") == "S2" and safety.hi("S3", "S0") == "S3" and safety.hi("S1", "S1") == "S1"
    for a, b in (("zz", "S1"), ("S1", "zz"), (None, "S1")):
        with pytest.raises(ValueError) as exc:
            safety.hi(a, b)
        assert "unknown safety class" in str(exc.value) and repr(a if a not in safety.ORDER else b) in str(exc.value)


@pytest.mark.parametrize("name", [None, 7, ["Asia/Taipei"], "No/Such_Zone", ""])
def test_a_zone_that_is_not_a_zone_is_a_time_error(name):
    try:
        got = timeutil.zone(name)
    except Exception as exc:  # noqa: BLE001 - the test is about which exception
        got = exc
    assert isinstance(got, timeutil.TimeError), repr(got)


def test_a_known_zone_still_loads():
    assert str(timeutil.zone("Asia/Taipei")) == "Asia/Taipei"


@pytest.mark.parametrize("ts", ["zz", "2026-02-30T00:00:00+08:00", "2026-10-01T10:00:00", None, 7])
def test_a_run_without_a_valid_first_time_has_no_start(b, ts):
    log = doc(b, AUDIT)
    run_id = log.data[0]["run_id"]
    assert run_start(Ctx(b), run_id) is not None
    log.data[0]["ts"] = ts
    try:
        got = run_start(Ctx(b), run_id)
    except Exception as exc:  # noqa: BLE001 - the test is that nothing is raised
        got = exc
    assert got is None


def test_evidence_without_a_file_is_not_a_site_of_its_cluster(b):
    """The cluster's canonical file must be the file of a member's evidence: with the file gone the binding is reported,
    not skipped."""
    f = doc(b, "finding.example.json")
    f.data["evidence"][0]["file"] = None
    R = run_all(b)
    binding = [i for i in R.errors if i.code == "E-CLUSTER-BINDING"]
    assert not [i for i in R.errors if i.code == "E-INTERNAL"]
    assert all("None" not in i.msg.split("member evidence file", 1)[-1] for i in binding)


def test_only_the_bad_class_of_allowed_models_is_skipped(b):
    e = doc(b, "engagement.yaml")
    e.data["allowed_models"]["zz"] = 1
    e.data["allowed_models"]["C"] = list(e.data["allowed_models"]["C"]) + ["no_such_model"]
    R = run_all(b)
    assert not [i for i in R.errors if i.code == "E-INTERNAL"]
    assert any(i.code == "E-MODEL-UNKNOWN" and "allowed_models.C: unknown model 'no_such_model'" in i.msg for i in R.errors)


def test_only_the_bad_budget_phase_is_skipped(b):
    e = doc(b, "engagement.yaml")
    e.data["budgets"]["zz"] = 1
    e.data["budgets"]["W"]["max_cost_usd"] = e.data["budgets"]["run_total"]["max_cost_usd"] + 1
    R = run_all(b)
    assert not [i for i in R.errors if i.code == "E-INTERNAL"]
    assert any(i.code == "E-ENG-BUDGET" and "budgets.W.max_cost_usd exceeds run_total" in i.msg for i in R.errors)


def test_only_the_bad_threshold_is_skipped(b):
    cal = doc(b, "calibration.yaml")
    cal.data["result"]["thresholds"]["zz"] = 1
    cal.data["result"]["thresholds"]["theta_confirm"].pop("by_bucket")
    R = run_all(b)
    assert "E-INPUT-SHAPE" not in R.codes()
    assert not [i for i in R.errors if i.code == "E-INTERNAL"]
    assert any(i.code == "E-CAL-THETA" and "theta_confirm: by_bucket is required" in i.msg for i in R.errors)
