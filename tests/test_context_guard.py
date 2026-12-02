# SPDX-License-Identifier: Apache-2.0
"""A wrong-typed value in the key registry or the toolkit configuration must be reported as E-SCHEMA at the field, and the
other groups must still run (wrong-type scan, 2026-11-28). Before the fix the check context could not be built: run_all
stopped with a single `E-INTERNAL context: cannot build the check context: TypeError: unhashable type: 'list'`, before the
schema group ran, so nothing named the file or the field."""
import pytest

from conftest import doc
from vchlib import checks, context
from vchlib.checks import run_all

KEYS, TOOLKIT, RUN = "key-registry.yaml", "toolkit.yaml", "examples/run.example.json"


def entry(d):
    return d.data["entries"][0]


CASES = [
    (KEYS, "entries[0].person_id", lambda d: entry(d).update(person_id=["zz"])),
    (KEYS, "entries[0].person_id", lambda d: entry(d).update(person_id={"zz": 1})),
    (KEYS, "entries[0].fingerprint", lambda d: entry(d).update(fingerprint=["zz"])),
    (KEYS, "entries[0].fingerprint", lambda d: entry(d).update(fingerprint={"zz": 1})),
    (KEYS, "entries[0].roles", lambda d: entry(d).update(roles=7)),
    (TOOLKIT, "automation_accounts[0]", lambda d: d.data["automation_accounts"].__setitem__(0, ["zz"])),
    (TOOLKIT, "automation_accounts[0]", lambda d: d.data["automation_accounts"].__setitem__(0, {"zz": 1})),
    (RUN, "run_id", lambda d: d.data.update(run_id=["zz"])),
]


def build(b):
    """The context, or an assertion failure naming the exception that stopped it."""
    try:
        return context.Ctx(b)
    except Exception as exc:  # noqa: BLE001
        raise AssertionError(f"the check context could not be built: {type(exc).__name__}: {exc}") from None


def roles_of(c, person):
    try:
        return c.roles_of(person)
    except Exception as exc:  # noqa: BLE001
        raise AssertionError(f"roles_of raised {type(exc).__name__}: {exc}") from None


def context_errors(R):
    return [i for i in R.errors if i.code == "E-INTERNAL" and i.where == "context"]


@pytest.mark.parametrize("suffix,field,mutate", CASES)
def test_wrong_type_is_a_schema_error_and_the_checks_still_run(b, suffix, field, mutate):
    mutate(doc(b, suffix))
    R = run_all(b)
    schema = [i for i in R.errors if i.code == "E-SCHEMA" and i.where.endswith(suffix) and field in i.msg]
    assert schema, [(i.code, i.where, i.msg[:80]) for i in R.errors][:10]
    assert not context_errors(R)
    assert len(R.groups) == len(checks.GROUPS)


@pytest.mark.parametrize("suffix,field,mutate", CASES[:7])
def test_context_is_built_from_the_well_typed_entries_only(b, suffix, field, mutate):
    """The lookups keep every well-typed entry and drop only the wrong-typed value."""
    before = build(b)
    mutate(doc(b, suffix))
    after = build(b)
    assert set(after.by_fp) <= set(before.by_fp) and len(before.by_fp) - len(after.by_fp) <= 1
    assert after.persons <= before.persons and len(before.persons) - len(after.persons) <= 1
    assert after.services <= before.services | before.persons
    assert context.REQUIRED_AUTOMATION <= after.automation <= before.automation
    assert len(before.automation) - len(after.automation) <= 1
    assert all(isinstance(x, str) for x in [*after.by_fp, *after.persons, *after.services, *after.automation])
    for p in after.persons | after.services:
        assert isinstance(roles_of(after, p), set)


def test_wrong_typed_values_do_not_empty_the_lookups(b):
    """One bad entry must not cost the others: a filter that dropped everything would hide every person."""
    whole = build(b)
    assert len(whole.by_fp) > 2 and len(whole.persons) > 2 and whole.services and len(whole.runs) >= 1
    entry(doc(b, KEYS)).update(person_id=["zz"], fingerprint=["zz"], roles=7)
    doc(b, TOOLKIT).data["automation_accounts"].extend([["zz"], "nightly-bot", 7])
    c = build(b)
    assert len(c.by_fp) == len(whole.by_fp) - 1
    assert len(c.persons) + len(c.services) == len(whole.persons) + len(whole.services) - 1
    assert c.automation == whole.automation | {"nightly-bot", 7}        # 7 is an E-SCHEMA error, and can be a member
    assert roles_of(c, next(iter(c.persons)))


def test_role_that_cannot_be_a_set_member_is_left_out(b):
    e = entry(doc(b, KEYS))
    want = set(e["roles"])
    e["roles"] = [*e["roles"], ["zz"]]
    assert roles_of(build(b), e["person_id"]) >= want


def test_automation_accounts_of_the_wrong_type_leave_the_required_ones(b):
    doc(b, TOOLKIT).data["automation_accounts"] = "ci-bot-2"          # a string is iterable: its letters are not accounts
    assert build(b).automation == context.REQUIRED_AUTOMATION


def test_run_with_a_wrong_typed_id_is_not_indexed(b):
    whole = build(b)
    doc(b, RUN).data["run_id"] = ["zz"]
    c = build(b)
    assert len(c.runs) == len(whole.runs) - 1 and all(isinstance(k, str) for k in c.runs)


def test_run_without_an_id_is_still_checked(b):
    """Unchanged behaviour: a run that lost its run_id is indexed under None, so the checks keyed by run still report it."""
    doc(b, RUN).data.pop("run_id")
    assert None in build(b).runs
    assert any(i.where == "run None" for i in run_all(b).errors)


def test_schema_group_still_runs_when_the_context_cannot_be_built(b, monkeypatch):
    """Fallback for any other failure: the schema errors are reported before the validator gives up."""
    def boom(*a, **k):
        raise RuntimeError("no context today")
    monkeypatch.setattr(checks, "Ctx", boom)
    entry(doc(b, KEYS)).update(alg=7)
    R = run_all(b)
    ctx = context_errors(R)
    assert len(ctx) == 1 and "RuntimeError: no context today" in ctx[0].msg
    assert "the semantic checks did not run" in ctx[0].msg
    assert any(i.code == "E-SCHEMA" and i.where.endswith(KEYS) and "entries[0].alg" in i.msg for i in R.errors)
    assert [g[0] for g in R.groups] == [checks.GROUPS[0][0]]
    assert R._checks > 0


def test_fallback_validates_the_documents_as_loaded(b, monkeypatch):
    """A document quarantined for its shape (E-INPUT-SHAPE) still gets its E-SCHEMA errors in the fallback."""
    def boom(*a, **k):
        raise RuntimeError("no context today")
    monkeypatch.setattr(checks, "Ctx", boom)
    doc(b, KEYS).data["entries"] = 7
    errs = [i for i in run_all(b).errors if i.where.endswith(KEYS)]
    assert any(i.code == "E-INPUT-SHAPE" for i in errs)
    assert any(i.code == "E-SCHEMA" and "entries: 7 is not of type" in i.msg for i in errs), [i.msg[:80] for i in errs]


def test_fallback_reports_a_failing_schema_group_too(b, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("no context today")
    monkeypatch.setattr(checks, "Ctx", boom)
    monkeypatch.setattr(checks, "GROUPS", [(checks.GROUPS[0][0], boom)] + checks.GROUPS[1:])
    R = run_all(b)
    where = [i.where for i in R.errors if i.code == "E-INTERNAL"]
    assert where == [checks.GROUPS[0][0], "context"]


def test_valid_bundle_is_unaffected(b):
    R = run_all(b)
    assert not R.errors and len(R.groups) == len(checks.GROUPS)
