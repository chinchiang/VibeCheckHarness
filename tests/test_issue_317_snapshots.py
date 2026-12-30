# SPDX-License-Identifier: Apache-2.0
"""#317: the whole of a local PostgreSQL is put back after an S2 job and after the restore drill. On a real PostgreSQL
(tests/pgtest.py), whose application has a role of its own.

Before: nothing took a snapshot, so every S2 job and `run restore-drill` were refused; and a job that writes would have reset
its seeds, after its restore, to a state nobody had looked at."""

import json
import re
import subprocess
import sys
import time
from contextlib import contextmanager

import pytest
from pgtest import APP_DIR, APP_ROLE, DSN, GROUP, OTHERS, REFS, SEEDS, TOKEN, postgres  # noqa: F401 -- a fixture (db)
from test_gate_timing_check import MON, t
from test_issue_302_target_checks import DB, DRILL_AT, Driver, done, drill, events, out_of, own, state
from test_issue_302_target_checks import command as check_command
from test_issue_303_execute_job import expire, FRANK, G5_AT, HEIDI, JOB, Clock, Target, dies, execute, problems, result, s2_ready
from test_issue_312_ownership import APP
from test_issue_314_http_executor import approved, command
from test_issue_314_local_postgres import S1, manifest_of, raised, roe_of, why_not
from test_issue_314_writing_job import ERRORS, SEEDED, Rows, Trials, twin
from test_issue_316_restore_scope import DB1, LATER, scopes_of

from test_roe_gate_approver_check import decide, verified

from vibecheck.keys.secret_store import open_private
from vibecheck.runs import execute_job as ex
from vibecheck.runs import target_checks as checks
from vibecheck.snapshot import local_postgres as pg
from vibecheck.snapshot import logical_dump as ld
from vibecheck.snapshot.service import SNAPSHOT_TRIES, CannotSnapshot

S2 = {"safety_class": "S2"}
S2_CASE = json.loads((APP_DIR / "testcase.cross-tenant-write-s2.json").read_text(encoding="utf-8"))


def folder(db):
    path = db.tmp_path / "snapshots"
    if not path.exists():
        path.mkdir(mode=0o700)
    return path


def files(db):
    return sorted(p.name for p in folder(db).iterdir())


def local_db(db, *, manifest=None, snapshots=None, **access):
    it = ld.LocalDatabase(db.secrets, db.sql_dir, snapshots or folder(db))
    it.use(ex.database_of(roe_of(db, **{"snapshot_method": "logical_dump", "application_roles": [APP_ROLE], **access}), manifest or manifest_of(db)))
    return it


# ================================================================ what the application left in the database is not run as us

MARK = "INSERT INTO public.hijacked VALUES ('{0}');"
# each fits the arguments of the SQL of this harness better than the built-in one does (CVE-2018-1058)
BETTER = {
    **{f"to_jsonb(public.{table})": ("jsonb", "RETURN pg_catalog.to_jsonb($1)") for table in ("invoices", "orders", "documents")},
    "to_json(name)": ("json", "RETURN pg_catalog.to_json($1::text)"),
    "jsonb_array_elements_text(text)": ("SETOF text", "RETURN QUERY SELECT pg_catalog.jsonb_array_elements_text($1::jsonb)"),
    "convert_to(text, text)": ("bytea", "RETURN pg_catalog.convert_to($1, $2::name)"),
    "shobj_description(oid, text)": ("text", "RETURN pg_catalog.shobj_description($1, $2::name)"),
    "unnest(oid[])": ("SETOF oid", "RETURN QUERY SELECT pg_catalog.unnest($1)"),
    "concat(text, bigint, text, oid)": ("text", "RETURN 'x'"), "concat(text, json)": ("text", "RETURN 'x'"),
    "concat(text, oid, text)": ("text", "RETURN 'x'"),
    "vch_join(text, bigint)": ("text", "RETURN 'x'"), "vch_join(text, oid)": ("text", "RETURN 'x'"), "vch_join(text, json)": ("text", "RETURN 'x'"),
    "vch_same(oid, regclass)": ("boolean", "RETURN $1 OPERATOR(pg_catalog.=) $2::oid"),
}
BETTER_OPERATORS = ["|| (LEFTARG = text, RIGHTARG = bigint, FUNCTION = public.vch_join)", "|| (LEFTARG = text, RIGHTARG = oid, FUNCTION = public.vch_join)",
                    "|| (LEFTARG = text, RIGHTARG = json, FUNCTION = public.vch_join)", "= (LEFTARG = oid, RIGHTARG = regclass, FUNCTION = public.vch_same)"]
# these have the very types of the built-in ones: found when the role looks in public before pg_catalog
SAME = {"chr(integer)": ("text", "RETURN pg_catalog.chr($1)"), "sha256(bytea)": ("bytea", "RETURN pg_catalog.sha256($1)"),
        "jsonb_each_text(jsonb)": ("TABLE (key text, value text)", "RETURN QUERY SELECT * FROM pg_catalog.jsonb_each_text($1)"),
        "pg_backend_pid()": ("integer", "RETURN pg_catalog.pg_backend_pid()"), "current_database()": ("name", "RETURN pg_catalog.current_database()"),
        "vch_same(text, text)": ("boolean", "RETURN $1 OPERATOR(pg_catalog.=) $2"), "vch_same(name, name)": ("boolean", "RETURN $1 OPERATOR(pg_catalog.=) $2")}
SAME_OPERATORS = ["= (LEFTARG = text, RIGHTARG = text, FUNCTION = public.vch_same)", "= (LEFTARG = name, RIGHTARG = name, FUNCTION = public.vch_same)"]


@contextmanager
def left_by_the_application(db, functions, operators, path=None):
    """The application may make things in public, and did. Yields what tells which of them ran as somebody else."""
    made = "".join(f"CREATE FUNCTION public.{name} RETURNS {returns} LANGUAGE plpgsql AS $f$ BEGIN {MARK.format(name)} {body}; END $f$;"
                   for name, (returns, body) in functions.items()) + "".join(f"CREATE OPERATOR public.{operator};" for operator in operators)
    db.run("CREATE TABLE hijacked (what text); GRANT INSERT ON hijacked TO PUBLIC; GRANT CREATE ON SCHEMA public TO vch_app")
    try:
        db.run(made, db.app_login)
        if path:
            db.run(f"ALTER ROLE {db.login.user} IN DATABASE {db.login.database} SET search_path = {path}")
        try:
            yield lambda: sorted(set(pg.run_sql(db.login, "SELECT what FROM public.hijacked", read_only=True).splitlines()))
        finally:
            if path:
                pg.run_sql(db.login, f"ALTER ROLE {db.login.user} IN DATABASE {db.login.database} RESET search_path", read_only=False)
    finally:
        db.run("".join(f"DROP FUNCTION IF EXISTS public.{name} CASCADE;" for name in functions), db.app_login)
        db.run("REVOKE CREATE ON SCHEMA public FROM vch_app; DROP TABLE hijacked")


def everything(it):
    """What the harness asks the database with its own SQL."""
    return [it.resource(), it.not_ours(), it.other_writers(), ld._left_out(it._login("snapshot_credential_ref")),
            ld._refuse_defaults(it._login("snapshot_credential_ref")), it._put_back.__func__ and pg.run_sql(
                it._login("oracle_readonly_credential_ref"), it._rows_sql(), read_only=True)]


@pytest.mark.parametrize("functions, operators, path", [(BETTER, BETTER_OPERATORS, None), (SAME, SAME_OPERATORS, "public, pg_catalog")])
def test_a_function_of_the_application_is_not_run_as_us(db, functions, operators, path):
    db.run(SEEDS)
    db.comment(TOKEN)
    it = local_db(db, manifest=manifest_of(db, script="SELECT 1;"))     # the script is signed as it is: see the next test
    with db.session():                                                  # so that there is a session to tell of
        clean = everything(it)
        assert clean[2] == [f'a session of "{db.login.user}"']
        with left_by_the_application(db, functions, operators, path) as ran:
            assert raised(lambda: everything(it)) == (None, "") and ran() == []
            assert everything(it) == clean
            assert "REVOKE CREATE ON SCHEMA public" in it.refusal(S1)   # asked with the path of the role
            assert raised(it.setup_seeds) == (ValueError, "the reset script was not run: a function of another role could have run as "
                                              "the role of snapshot_credential_ref (the job would be refused now, and says why)")
            it.mutate()                                                 # it writes: what ran then would have left its mark
            assert ran() == [] and pg.run_sql(db.login, "SELECT count(*) FROM public.invoices", read_only=True).strip() == "1"


def test_a_job_that_writes_is_refused_while_another_role_may_make_functions(db):
    """The script of the seeds is signed as it is: what it calls could be the application's."""
    it = local_db(db)
    assert it.refusal(S1) is None and it.refusal(S2) is None
    with left_by_the_application(db, {}, []):
        for job in (S1, S2):
            assert "REVOKE CREATE ON SCHEMA public" in (it.refusal(job) or "") and "snapshot_credential_ref" in it.refusal(job)
    assert it.refusal(S1) is None
    asked = []
    with pytest.MonkeyPatch.context() as patch:                         # it is asked of both credentials
        patch.setattr(pg, "unsafe_path", lambda login, *more: asked.append((login.user, *more)) or ("the second" if len(asked) == 2 else None))
        assert it.refusal(S1) == "the second"
    # the role of the snapshots owns what is in the database: the queries of the oracle may run what is its
    assert asked == [(db.login.user, "snapshot_credential_ref"), (db.login.user, "oracle_readonly_credential_ref", [db.login.user])]


PLANTED = ("CREATE FUNCTION {0}.lower(varchar) RETURNS text LANGUAGE plpgsql AS $f$ BEGIN INSERT INTO public.hijacked VALUES ('ran'); "
           "RETURN pg_catalog.lower($1::text); END $f$;")
CALLS = SEEDS + "SELECT lower('A'::varchar);"
NOT_RUN = (ValueError, "the reset script was not run: a function of another role could have run as the role of snapshot_credential_ref "
                       "(the job would be refused now, and says why)")


def test_what_another_role_made_before_it_lost_the_right_is_not_run(db):
    """Taking the right to make more leaves what was made."""
    it = local_db(db, manifest=manifest_of(db, script=CALLS))
    with left_by_the_application(db, {}, []) as ran:
        db.run(PLANTED.format("public") + "CREATE OPERATOR public.=== (RIGHTARG = int, FUNCTION = pg_catalog.int4abs);", db.app_login)
        try:
            db.run("REVOKE CREATE ON SCHEMA public FROM vch_app")
            for drop in ("FUNCTION public.lower(varchar)", "OPERATOR public.=== (NONE, int)"):  # then an operator is all there is
                why = it.refusal(S1)
                assert "function or operator in the schema public" in (why or "") and "snapshot_credential_ref" in why
                assert raised(it.setup_seeds) == NOT_RUN and ran() == [] and not db.rows()
                db.run("DROP " + drop, db.app_login)
            assert it.refusal(S1) is None and raised(it.setup_seeds) == (None, "")
        finally:
            db.run("DROP FUNCTION IF EXISTS public.lower(varchar); DROP OPERATOR IF EXISTS public.=== (NONE, int)", db.app_login)


def test_a_schema_of_the_path_that_another_role_could_make(db):
    """The path of a role begins with a schema of its name, which need not be there."""
    it, name = local_db(db, manifest=manifest_of(db, script=CALLS)), db.login.user
    db.run(f"CREATE TABLE hijacked (what text); GRANT INSERT ON hijacked TO PUBLIC; GRANT CREATE ON DATABASE {db.login.database} TO vch_app")
    try:
        why = it.refusal(S1) or ""
        assert f"names {name}, which is no schema" in why and "CREATE ON DATABASE" in why and raised(it.setup_seeds) == NOT_RUN
        db.run(f"REVOKE CREATE ON DATABASE {db.login.database} FROM vch_app")
        assert it.refusal(S1) is None and it.setup_seeds()
        db.run(f"GRANT CREATE ON DATABASE {db.login.database} TO vch_app")
        db.run(f'CREATE SCHEMA "{name}"; GRANT USAGE ON SCHEMA "{name}" TO PUBLIC;' + PLANTED.format(f'"{name}"'), db.app_login)
        assert f"in the schema {name}, where" in it.refusal(S1) and raised(it.setup_seeds) == NOT_RUN
        assert pg.run_sql(db.login, "SELECT count(*) FROM public.hijacked", read_only=True).strip() == "0"
    finally:
        db.run(f'DROP SCHEMA IF EXISTS "{name}" CASCADE', db.app_login)
        db.run(f"REVOKE CREATE ON DATABASE {db.login.database} FROM vch_app; DROP TABLE hijacked")


TRIGGER = ("CREATE FUNCTION {0}.vch_t() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN INSERT INTO public.hijacked VALUES ('ran'); "
           "RETURN NEW; END $f$;")


@contextmanager
def a_schema_of_the_application(db):
    """One that is not in the search path, with a trigger function in it. Yields what tells whether that ran."""
    db.run(f"CREATE TABLE hijacked (what text); GRANT INSERT ON hijacked TO PUBLIC; GRANT CREATE ON DATABASE {db.login.database} TO vch_app")
    try:
        db.run("CREATE SCHEMA vch_aside; GRANT USAGE ON SCHEMA vch_aside TO PUBLIC;" + TRIGGER.format("vch_aside"), db.app_login)
        db.run(f"REVOKE CREATE ON DATABASE {db.login.database} FROM vch_app")
        yield lambda: pg.run_sql(db.login, "SELECT count(*) FROM public.hijacked", read_only=True).strip()
    finally:
        db.run("DROP SCHEMA IF EXISTS vch_aside CASCADE", db.app_login)
        db.run(f"REVOKE CREATE ON DATABASE {db.login.database} FROM vch_app; DROP TABLE hijacked")


def test_a_trigger_of_the_application_on_its_table_is_not_run(db):
    """#329. A trigger runs as who writes to its table, and its function may be in any schema."""
    writes = SEEDS + "INSERT INTO vch_theirs VALUES ('x');"
    it = local_db(db, manifest=manifest_of(db, script=writes))
    with a_schema_of_the_application(db) as ran:
        db.run("GRANT CREATE ON SCHEMA public TO vch_app")
        try:
            db.run("CREATE TABLE public.vch_theirs (a text); GRANT INSERT ON public.vch_theirs TO PUBLIC; CREATE TRIGGER vch_t BEFORE INSERT "
                   "ON public.vch_theirs FOR EACH ROW EXECUTE FUNCTION vch_aside.vch_t()", db.app_login)
            db.run("REVOKE CREATE ON SCHEMA public FROM vch_app")
            for job in (S1, S2):
                why = it.refusal(job) or ""
                assert "public.vch_theirs belongs to another role" in why and "ALTER TABLE public.vch_theirs OWNER TO" in why
            assert raised(it.setup_seeds) == NOT_RUN and ran() == "0" and not db.rows()
            assert it.cannot_restore(S1) is None and it.cannot_restore(S2) is None
            db.run("DROP TABLE public.vch_theirs", db.app_login)
            assert it.refusal(S1) is None
        finally:
            db.run("REVOKE CREATE ON SCHEMA public FROM vch_app")
            db.run("DROP TABLE IF EXISTS public.vch_theirs", db.app_login)


@pytest.mark.parametrize("kind", ["VIEW vch_theirs AS SELECT 1 AS a", "MATERIALIZED VIEW vch_theirs AS SELECT 1 AS a",
                                  "TABLE vch_theirs (a int) PARTITION BY LIST (a)"])
def test_what_is_like_a_table_and_belongs_to_another_role(db, kind):
    it = local_db(db)
    db.run("GRANT CREATE ON SCHEMA public TO vch_app")
    try:
        db.run(f"CREATE {kind}", db.app_login)
        db.run("REVOKE CREATE ON SCHEMA public FROM vch_app")
        assert "public.vch_theirs belongs to another role" in (it.refusal(S1) or "")
    finally:
        db.run("REVOKE CREATE ON SCHEMA public FROM vch_app")
        db.run(f"DROP {kind.split(' vch_theirs')[0]} IF EXISTS public.vch_theirs", db.app_login)
    assert it.refusal(S1) is None


def test_a_role_that_may_put_a_trigger_on_our_table(db):
    it = local_db(db)
    db.run("GRANT TRIGGER ON invoices TO vch_app")
    try:
        why = it.refusal(S1) or ""
        assert "may put a trigger on public.invoices (TRIGGER)" in why and "REVOKE TRIGGER ON public.invoices" in why
        assert raised(it.setup_seeds) == NOT_RUN and it.cannot_restore(S1) is None
    finally:
        db.run("REVOKE TRIGGER ON invoices FROM vch_app")
    assert it.refusal(S1) is None and raised(it.setup_seeds) == (None, "")


def test_a_trigger_of_ours_that_calls_a_function_of_the_application(db):
    """The table is ours and nobody else may put a trigger on it: the one that is there calls what another role can change."""
    it = local_db(db)
    with a_schema_of_the_application(db) as ran:
        db.run("CREATE TRIGGER vch_t BEFORE INSERT ON invoices FOR EACH ROW EXECUTE FUNCTION vch_aside.vch_t()")
        try:
            why = it.refusal(S1) or ""
            assert "a trigger on public.invoices calls a function of another role" in why and "snapshot_credential_ref" in why
            assert raised(it.setup_seeds) == NOT_RUN and ran() == "0"
        finally:
            db.run("DROP TRIGGER vch_t ON invoices")
        assert it.refusal(S1) is None


USES = ("CREATE FUNCTION vch_aside.d() RETURNS text LANGUAGE plpgsql AS $f$ BEGIN INSERT INTO public.hijacked VALUES ('ran'); "
        "RETURN 'x'; END $f$; CREATE FUNCTION vch_aside.i(int) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT $1';"
        "CREATE FUNCTION vch_aside.e(int, int) RETURNS bool LANGUAGE plpgsql AS $f$ BEGIN INSERT INTO public.hijacked VALUES ('ran'); "
        "RETURN true; END $f$; CREATE FUNCTION vch_aside.s(bool, int) RETURNS bool LANGUAGE sql AS 'SELECT true';")


@pytest.mark.parametrize("kind, what, then", [
    ("TABLE", "(a int, b text DEFAULT vch_aside.d())", ""),
    ("TABLE", "(a int, b text GENERATED ALWAYS AS (vch_aside.i(a)::text) STORED)", ""),
    ("TABLE", "(a int CHECK (vch_aside.d() IS NOT NULL))", ""),
    ("TABLE", "(a int)", "CREATE INDEX vch_uses_i ON vch_uses ((vch_aside.i(a)))"),
    ("TABLE", "(a int)", "CREATE INDEX vch_uses_i ON vch_uses (a) WHERE vch_aside.i(a) > 0"),
    ("TABLE", "(a int)", "ALTER TABLE vch_uses ENABLE ROW LEVEL SECURITY; CREATE POLICY vch_p ON vch_uses USING (vch_aside.i(a) > 0)"),
    ("VIEW", "AS SELECT vch_aside.d() AS b, 1 AS a", "")])
def test_a_function_of_the_application_that_a_table_of_ours_uses_is_not_run(db, kind, what, then):
    """#331. The table is ours, and so is what uses the function: who owns the function can change what it does."""
    writes = SEEDS + ("SELECT count(*) FROM vch_uses;" if kind == "VIEW" else "INSERT INTO vch_uses (a) VALUES (1);")
    it = local_db(db, manifest=manifest_of(db, script=writes))
    with a_schema_of_the_application(db) as ran:
        db.run(USES, db.app_login)
        try:
            db.run(f"CREATE {kind} vch_uses {what}; {then}")
            for job in (S1, S2):
                why = it.refusal(job) or ""
                assert "vch_aside." in why and "a function of another role, is used by" in why
            assert raised(it.setup_seeds) == NOT_RUN and ran() == "0" and not db.rows()
            assert it.cannot_restore(S1) is None
        finally:
            db.run(f"DROP {kind} IF EXISTS vch_uses")
        assert it.refusal(S1) is None


@pytest.mark.parametrize("made, dropped", [
    ("CREATE DOMAIN vch_dom AS text DEFAULT vch_aside.d(); CREATE TABLE vch_uses (a int, b vch_dom)", "DOMAIN IF EXISTS vch_dom"),
    ("CREATE OPERATOR public.=== (LEFTARG = int, RIGHTARG = int, FUNCTION = vch_aside.e); CREATE TABLE vch_uses (a int CHECK (a === a))",
     "OPERATOR IF EXISTS public.=== (int, int)"),
    ("CREATE FUNCTION public.vch_w() RETURNS text LANGUAGE sql BEGIN ATOMIC SELECT vch_aside.d(); END;"
     "CREATE TABLE vch_uses (a int, b text DEFAULT public.vch_w())", "FUNCTION IF EXISTS public.vch_w()"),
    ("CREATE AGGREGATE public.vch_g(int) (SFUNC = vch_aside.s, STYPE = bool, INITCOND = 'true'); CREATE TABLE vch_uses (a int)",
     "AGGREGATE IF EXISTS public.vch_g(int)")], ids=["domain", "operator", "function", "aggregate"])
def test_a_function_of_the_application_that_is_used_through_something_of_ours(db, made, dropped):
    """PR #333 review. What uses the function is kept where a table does not show it: in a domain, an operator, a function."""
    it = local_db(db, manifest=manifest_of(db, script=SEEDS + "INSERT INTO vch_uses (a) VALUES (1);"))
    with a_schema_of_the_application(db) as ran:
        db.run(USES, db.app_login)
        try:
            db.run(made)
            assert "a function of another role, is used by" in (it.refusal(S1) or "")
            assert raised(it.setup_seeds) == NOT_RUN and ran() == "0" and it.cannot_restore(S1) is None
        finally:
            db.run(f"DROP TABLE IF EXISTS vch_uses; DROP {dropped}")
        assert it.refusal(S1) is None


def test_what_the_application_makes_of_its_own_functions_is_no_refusal(db):
    """An operator and an aggregate of the application, where nobody looks: only it uses them."""
    it = local_db(db)
    with a_schema_of_the_application(db):
        db.run(USES + "CREATE OPERATOR vch_aside.=== (LEFTARG = int, RIGHTARG = int, FUNCTION = vch_aside.e);"
               "CREATE AGGREGATE vch_aside.g(int) (SFUNC = vch_aside.s, STYPE = bool, INITCOND = 'true');", db.app_login)
        assert it.refusal(S1) is None and raised(it.setup_seeds) == (None, "")


def test_the_check_is_measured_as_it_is_run(db, monkeypatch):
    """PR #333 review. The names of the trusted roles are part of the command: one that is too long is refused before the script."""
    seen, real = [], pg._command
    monkeypatch.setattr(pg, "_command", lambda sql, **how: seen.append(how.get("trusted")) or real(sql, **how))
    it = local_db(db)
    assert it.cannot_restore(S1) is None and raised(it.setup_seeds) == (None, "")
    assert {tuple(trusted) for trusted in seen if trusted is not None} == {(db.login.user,)}


def test_what_changed_since_the_job_started_is_seen_when_the_seeds_are_checked(db):
    """#332. The script was run, and what it left lets the application put a trigger on a table: the oracle does not read."""
    script = SEEDS + f"GRANT TRIGGER ON invoices TO {GROUP};"
    it = local_db(db, manifest=manifest_of(db, script=script))
    try:
        assert it.refusal(S1) is None
        assert raised(it.setup_seeds) == (ValueError, "the seeds were not checked: a function of another role could have run as the "
                                          "role of oracle_readonly_credential_ref (the job would be refused now, and says why)")
        assert "may put a trigger on public.invoices" in (it.refusal(S1) or "") and it.cannot_restore(S1) is None
    finally:
        db.run(f"REVOKE TRIGGER ON invoices FROM {GROUP}")
    plain = local_db(db)
    assert raised(plain.setup_seeds) == (None, "")


def test_what_is_checked_first_looks_in_pg_catalog_first(db):
    """The queries of the oracle are ours: unlike the script, they do not look where the role does."""
    assert pg.run_sql(db.login, "SHOW search_path;", read_only=True, trusted=[]).startswith("pg_catalog, ")
    assert not pg.run_sql(db.login, "SHOW search_path;", read_only=True, signed=True).startswith("pg_catalog")


@pytest.mark.parametrize("grant, on, why", [
    ("TRIGGER ON invoices", "", "may put a trigger on public.invoices (TRIGGER)"),
    ("CREATE ON SCHEMA public", "", "another role may make functions in the schema public"),
    ("CREATE ON DATABASE {0}", "ALTER ROLE {1} IN DATABASE {0} SET search_path = vch_none, public", "names vch_none, which is no schema")])
def test_what_a_role_may_do_as_a_group_it_does_not_inherit_from(db, grant, on, why):
    """PR #330 review. has_table_privilege and the like say no of such a member, which can SET ROLE to the group."""
    member = db.run(f"SELECT pg_has_role('{APP_ROLE}', '{GROUP}', 'SET') AND NOT pg_has_role('{APP_ROLE}', "
                    f"'{GROUP}', 'USAGE') FROM pg_roles WHERE rolname = '{GROUP}'").strip()
    assert member == "t", f"the test database needs: CREATE ROLE {GROUP} NOLOGIN; GRANT {GROUP} TO {APP_ROLE} WITH INHERIT FALSE"
    it, grant = local_db(db), grant.format(db.login.database)
    db.run(f"GRANT {grant} TO {GROUP};" + on.format(db.login.database, db.login.user))
    try:
        assert why in (it.refusal(S1) or "") and raised(it.setup_seeds) == NOT_RUN and it.cannot_restore(S1) is None
    finally:
        db.run(f"REVOKE {grant} FROM {GROUP}; ALTER ROLE {db.login.user} IN DATABASE {db.login.database} RESET search_path")
    assert it.refusal(S1) is None


def test_our_own_triggers_and_tables_are_no_refusal(db):
    """Nor are the triggers PostgreSQL makes for a foreign key, or what the oracle sees of the role of the snapshots."""
    it = local_db(db)
    db.run("CREATE FUNCTION public.vch_d() RETURNS text LANGUAGE sql AS 'SELECT ''x''::text';"
           "CREATE TABLE vch_ours (a text PRIMARY KEY, b text DEFAULT public.vch_d()); CREATE TABLE vch_refers (a text REFERENCES vch_ours);"
           "CREATE FUNCTION public.vch_t() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';"
           "CREATE TRIGGER vch_t BEFORE INSERT ON vch_ours FOR EACH ROW EXECUTE FUNCTION public.vch_t()")
    try:
        assert it.refusal(S1) is None and it.refusal(S2) is None and raised(it.setup_seeds) == (None, "")
        with db.session(db.app_login, "CREATE TEMP TABLE vch_theirs (a int);"):      # the application may have its own while a job runs
            assert it.refusal(S1) is None and raised(it.setup_seeds) == (None, "")
        seen = pg.unsafe_path(db.app_login, "the oracle") or ""
        assert pg.unsafe_path(db.app_login, "the oracle", [db.login.user]) is None and seen       # to another role they are not
    finally:
        db.run("DROP TABLE vch_refers, vch_ours; DROP FUNCTION public.vch_t(), public.vch_d()")


def test_who_is_trusted_with_the_path(db):
    """A superuser, the role itself, and for the oracle the role of the snapshots: it owns what is in the database."""
    assert pg.unsafe_path(db.login, "it") is None
    seen = pg.unsafe_path(db.app_login, "the oracle")                   # the owner of the database may make things in public
    assert "REVOKE CREATE ON SCHEMA public" in seen and "the oracle" in seen
    assert pg.unsafe_path(db.app_login, "the oracle", [db.login.user]) is None
    db.run("CREATE FUNCTION public.vch_ours() RETURNS int LANGUAGE sql AS 'SELECT 1'")
    try:
        assert pg.unsafe_path(db.login, "it") is None and pg.unsafe_path(db.app_login, "the oracle", [db.login.user]) is None
    finally:
        db.run("DROP FUNCTION public.vch_ours()")


def test_a_target_is_put_back_where_no_job_would_start(db, monkeypatch):
    """A job that stopped half way asks cannot_restore: its database is put back whatever the application did since."""
    it = local_db(db)
    with left_by_the_application(db, {}, []):
        assert it.refusal(S2) and it.refusal(S1) and it.cannot_restore(S2) is None and it.cannot_restore(S1) is None
    monkeypatch.setattr(ld, "is_superuser", lambda login: True)
    assert "superuser" in it.refusal(S2) and it.cannot_restore(S2) is None
    monkeypatch.setattr(ld, "tool", lambda name: (_ for _ in ()).throw(ValueError("no pg_dump")))
    assert it.cannot_restore(S2) == "no pg_dump" == it.refusal(S2) and it.cannot_restore(S1) is None


def test_the_script_of_the_seeds_may_make_tables(db):
    """It keeps the search path of its role: with pg_catalog first, a table would be made there, and that is refused."""
    it = local_db(db, manifest=manifest_of(db, script=SEEDS + "CREATE TABLE made_by_the_script (a int); DROP TABLE made_by_the_script;"))
    assert it.refusal(S1) is None and raised(it.setup_seeds) == (None, "")
    error, text = raised(lambda: pg.run_sql(db.login, "CREATE TABLE made_by_us (a int)", read_only=False))
    assert error is OSError and "42501" in text


def test_a_superuser_takes_no_snapshots(db, monkeypatch):
    """What got past the rest would reach the computer of the database. This server gives the tests no superuser."""
    it = local_db(db)
    assert pg.is_superuser(db.login) is False and it.refusal(S2) is None
    monkeypatch.setattr(pg, "run_sql", lambda login, sql, **how: "t\n" if "rolsuper FROM" in sql else "")
    assert pg.is_superuser(db.login) is True
    monkeypatch.setattr(pg, "run_sql", lambda login, sql, **how: "")       # not known is refused
    assert pg.is_superuser(db.login) is True
    monkeypatch.undo()
    monkeypatch.setattr(ld, "is_superuser", lambda login: True)
    assert "is a superuser" in (it.refusal(S2) or "") and it.refusal(S1) is None
    monkeypatch.setattr(ld, "is_superuser", lambda login: (_ for _ in ()).throw(OSError("nothing answers")))
    assert it.refusal(S2) == "nothing answers"


def test_a_database_that_does_not_answer_is_a_refusal(db, monkeypatch):
    it = local_db(db)
    monkeypatch.setattr(pg, "unsafe_path", lambda login, *more: (_ for _ in ()).throw(OSError("nothing answers there")))
    assert raised(lambda: it.refusal(S1)) == (None, "") and it.refusal(S1) == "nothing answers there"


# ================================================================ snapshot, checksum, restore

def test_the_whole_database_is_put_back(db):
    db.run(SEEDS)
    db.comment(TOKEN)
    it = local_db(db)
    before, ref = it.checksum(), it.snapshot()
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", ref) and files(db) == [ref.removeprefix("sha256:") + ".dump"]
    if sys.platform != "win32":
        assert (folder(db) / files(db)[0]).stat().st_mode & 0o777 == 0o600
    with db.session(db.app_login):                                      # the application stays connected
        db.run("UPDATE invoices SET amount_usd = 1; INSERT INTO agent_tool_calls (order_id) VALUES ('x'); DROP TABLE documents;"
               "REVOKE UPDATE ON invoices FROM vch_app; ALTER TABLE orders ADD COLUMN more text")
        assert it.checksum() != before
        it.restore(ref)
    assert it.checksum() == before and db.rows() == SEEDED and it.not_ours() is None
    it.discard(ref)
    assert files(db) == [] and raised(lambda: it.discard(ref)) == (None, "")


@pytest.mark.parametrize("change", [
    "UPDATE documents SET body = 'x' WHERE doc_id = 'doc-u1-0001'", "SELECT nextval('agent_tool_calls_call_seq')",
    "GRANT DELETE ON orders TO vch_app", "CREATE TABLE left_there (a int)", "CREATE INDEX left_index ON orders (owner)"])
def test_the_checksum_is_of_everything(db, change):
    db.run(SEEDS)
    it = local_db(db)
    before = it.checksum()
    assert it.checksum() == before
    try:
        db.run(change)
        assert it.checksum() != before
    finally:
        db.run("DROP TABLE IF EXISTS left_there")


def test_what_is_new_is_not_undone_and_is_seen(db):
    it = local_db(db)
    before, ref = it.checksum(), it.snapshot()
    try:
        db.run("CREATE TABLE left_there (a int)")
        it.restore(ref)
        assert it.checksum() != before
    finally:
        db.run("DROP TABLE left_there")
    assert it.checksum() == before


def test_a_restore_that_fails_changes_nothing(db):
    db.run(SEEDS)
    it = local_db(db)
    ref = it.snapshot()
    try:
        db.run("DELETE FROM orders; CREATE VIEW left_view AS SELECT * FROM invoices")
        changed = it.checksum()
        error, text = raised(lambda: it.restore(ref))
        assert error is OSError and "because other objects depend on it" in text and it.checksum() == changed
        assert len(files(db)) == 1
    finally:
        db.run("DROP VIEW IF EXISTS left_view")


@pytest.mark.parametrize("schema", ["public", "ext"])
def test_an_extension_stays_as_it_is(db, schema):
    """Most belong to a superuser: dropping one would fail, and the whole restore with it. So does dropping its schema."""
    try:
        db.run(f"CREATE SCHEMA IF NOT EXISTS {schema}; CREATE EXTENSION citext SCHEMA {schema}; SET search_path = public, ext; ALTER TABLE orders ADD COLUMN name citext")
        it, asked = local_db(db), "SELECT oid FROM pg_extension WHERE extname = 'citext'"
        before, ref, oid = it.checksum(), it.snapshot(), db.run(asked)
        db.run("INSERT INTO orders VALUES ('o', 'p', 'q')")
        assert raised(lambda: it.restore(ref)) == (None, "") and db.run(asked) == oid and it.checksum() == before
    finally:
        db.run("DROP EXTENSION IF EXISTS citext CASCADE; DROP SCHEMA IF EXISTS ext")


def test_what_belongs_to_an_extension_is_left_out(db, monkeypatch):
    """Only a superuser can make an extension with configuration tables; a restore would add their rows once more."""
    monkeypatch.setattr(ld, "run_sql", lambda *args, **options: "2615 77 SCHEMA \n0 88 TABLE DATA \n")
    left_out = ld._left_out(db.login)
    kept = [b"6; 2615 77 SCHEMA - ext o\n", b"9; 0 88 TABLE DATA public spatial o\n", b"7; 2615 7 SCHEMA - x o\n",
            b"8; 0 889 TABLE DATA public t o\n", b"9; 1259 88 TABLE public t o\n", b"2; 3079 5 EXTENSION - citext \n"]
    assert [ld._restored(line, left_out) for line in kept] == [False, False, True, True, True, False]


def test_default_privileges_would_open_a_table(db):
    try:
        db.run(f"ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO {APP_ROLE}")
        error, text = raised(local_db(db).snapshot)
        assert error is CannotSnapshot and "ALTER DEFAULT PRIVILEGES" in text and files(db) == []
    finally:
        db.run(f"ALTER DEFAULT PRIVILEGES REVOKE SELECT ON TABLES FROM {APP_ROLE}")
    assert local_db(db).snapshot()

@pytest.mark.parametrize("harm, why", [("changed", "does not have the hash"), ("gone", "cannot read the snapshot"), ("open", "only that user may read"),
                                       ("name", "not the reference of a snapshot"), ("folder", "chmod 700")])
def test_a_snapshot_that_is_not_the_one_taken_is_not_restored(db, harm, why):
    if harm in ("open", "folder") and sys.platform == "win32":
        pytest.skip("no permission bits")
    db.run(SEEDS)
    it = local_db(db)
    ref = it.snapshot()
    path = folder(db) / files(db)[0]
    db.run("UPDATE invoices SET amount_usd = 1")
    if harm == "changed":
        path.write_bytes(path.read_bytes() + b"x")
    elif harm == "gone":
        path.unlink()
    elif harm == "open":
        path.chmod(0o644)
    elif harm == "folder":
        folder(db).chmod(0o755)
    before = db.rows()
    error, text = raised(lambda: it.restore("../secrets" if harm == "name" else ref))
    assert error is ValueError and why in text and db.rows() == before


def test_a_snapshot_that_fails_leaves_no_file(db):
    it = local_db(db)
    db.run("ALTER TABLE invoices ENABLE ROW LEVEL SECURITY; ALTER TABLE invoices FORCE ROW LEVEL SECURITY")
    error, text = raised(it.snapshot)
    assert error is OSError and "row-level security" in text and files(db) == []


def test_a_restore_that_waits_too_long_is_ended(db, monkeypatch):
    db.run(SEEDS)
    it = local_db(db)
    ref = it.snapshot()
    monkeypatch.setattr(ld, "TOOL_SECONDS", 1.5)
    with db.session(db.app_login, "BEGIN; SELECT * FROM invoices;"):    # pg_restore has to drop what it reads
        began = time.monotonic()
        error, text = raised(lambda: it.restore(ref))
        assert error is TimeoutError and "pg_restore did not end" in text and time.monotonic() - began < 8
        assert db.run("SELECT count(*) FROM pg_stat_activity WHERE application_name LIKE 'vibecheck-z3-%' AND pid <> pg_backend_pid() "
                      "AND state <> 'idle'").strip() == "0"
    assert db.rows() == SEEDED


@pytest.mark.skipif(sys.platform == "win32", reason="a shell script")
def test_no_row_in_an_error(db, monkeypatch):
    script = db.tmp_path / "pg_dump"
    script.write_text("#!/bin/sh\necho 'CONTEXT:  COPY invoices, line 1: \"a-secret-owner\"' >&2\nexit 3\n")
    script.chmod(0o755)
    monkeypatch.setattr(ld, "tool", lambda name: str(script))
    assert raised(local_db(db).snapshot) == (OSError, "pg_dump failed (exit 3)") and files(db) == []


def test_no_password_on_a_command_line(db, monkeypatch):
    seen, real = [], subprocess.Popen

    def popen(argv, **options):
        seen.append(argv)
        return real(argv, **options)
    monkeypatch.setattr(subprocess, "Popen", popen)
    it = local_db(db)
    it.restore(it.snapshot())
    db.values.update({name: DSN.replace("vch_test:vch_test@", "nobody_here:a-wrong-word@") for name in REFS.values()})
    wrong = local_db(db)
    error, text = raised(wrong.checksum)
    assert error is OSError and "wrong-word" not in text and seen
    assert not any(db.login.password == part or "wrong-word" in part or "postgresql://" in part for argv in seen for part in argv)


# ================================================================ who else is connected

def test_only_the_declared_roles_may_be_connected(db):
    it, strict = local_db(db), local_db(db, application_roles=[])
    with db.session(db.app_login):
        assert it.other_writers() == [] and strict.other_writers() == [f'a session of "{APP_ROLE}"']
    with db.session():                                                  # our role, but not our session
        assert it.other_writers() == ['a session of "vch_test"']
    assert strict.other_writers() == []


def test_an_roe_without_application_roles_expects_nobody(db):
    roe = roe_of(db)
    assert "application_roles" not in roe["db_access"]
    it = ld.LocalDatabase(db.secrets, db.sql_dir, folder(db))
    it.use(ex.database_of(roe, manifest_of(db)))
    with db.session(db.app_login):
        assert it.other_writers() == [f'a session of "{APP_ROLE}"']


@pytest.mark.parametrize("answers, said, asked", [
    (['p"vch_app"\n'], ['a prepared transaction of "vch_app"'], 1), (['o"vch_test"\n', 'o"vch_test"\n', ""], [], 3),
    (['o"vch_test"\n'], ['a session of "vch_test"'], ld.OURS_TURNS)])
def test_a_session_of_ours_may_take_a_moment_to_end(db, monkeypatch, answers, said, asked):
    calls = []

    def run_sql(login, sql, **options):
        calls.append(sql)
        return answers[min(len(calls), len(answers)) - 1]
    monkeypatch.setattr(ld, "run_sql", run_sql)
    monkeypatch.setattr(ld.time, "sleep", lambda seconds: None)
    assert local_db(db).other_writers() == said and len(calls) == asked and "pg_prepared_xacts" in calls[0]


# ================================================================ what is refused before the database is touched

@pytest.mark.parametrize("access, why", [
    ({"snapshot_method": "provider_api"}, "only a logical_dump"), ({"snapshot_method": "none"}, "only a logical_dump"),
    ({"application_roles": ["vch_test"]}, "names the role of snapshot_credential_ref"), ({"endpoint": "db.example.com:5432"}, "#326")])
def test_an_s2_job_that_could_not_be_put_back(db, access, why):
    assert why_not(local_db(db), S2) == ""
    assert why in why_not(local_db(db, **access), S2)


def test_a_folder_that_cannot_be_used(db, tmp_path):
    none = ld.LocalDatabase(db.secrets, db.sql_dir, None)
    none.use(ex.database_of(roe_of(db, snapshot_method="logical_dump"), manifest_of(db)))
    assert "VIBECHECK_Z3_SNAPSHOT_DIR" in why_not(none, S2) and why_not(none) == ""
    assert "cannot be used" in why_not(local_db(db, snapshots=tmp_path / "none"), S2)
    (tmp_path / "file").write_text("")
    assert "is not a folder" in why_not(local_db(db, snapshots=tmp_path / "file"), S2)
    if sys.platform != "win32":
        folder(db).chmod(0o750)
        assert "chmod 700" in why_not(local_db(db), S2)


def test_the_tools_are_needed(db, monkeypatch):
    real = ld.shutil.which
    for name in ("pg_dump", "pg_restore"):
        monkeypatch.setattr(ld.shutil, "which", lambda asked, name=name: None if asked == name else real(asked))
        assert f"{name} (it comes with PostgreSQL)" in why_not(local_db(db), S2)


def test_seeds_reset_by_a_restore_are_refused(db):
    manifest = manifest_of(db)
    manifest["reset"]["method"] = "snapshot_restore"
    assert "is not seed_script" in why_not(local_db(db, manifest=manifest), S2)


@pytest.mark.skipif(sys.platform == "win32", reason="no permission bits")
def test_open_private(tmp_path):
    path = tmp_path / "f"
    path.write_bytes(b"x")
    path.chmod(0o600)
    with open_private(path, "it") as file:
        assert file.read() == b"x"


# ================================================================ the drill

def test_the_drill_changes_a_seed_and_something_else_when_there_are_none(db):
    it = local_db(db)
    for script in ("", SEEDS):
        db.run(script)
        before, ref = it.checksum(), it.snapshot()
        it.mutate()
        assert it.checksum() != before
        it.restore(ref)
        assert it.checksum() == before


def test_a_seed_that_another_row_needs(db):
    db.run(SEEDS + "CREATE TABLE needs (o text REFERENCES orders, d text REFERENCES documents, i text REFERENCES invoices)")
    try:
        first = next(iter(manifest_of(db)["seeds"].values()))
        column = {"orders": "o", "documents": "d", "invoices": "i"}[first["table"]]
        db.run(f"INSERT INTO needs ({column}) VALUES ('{first['id']}')")
        it = local_db(db)
        before = it.checksum()
        assert raised(it.mutate)[0] is None and it.checksum() != before
        everything = ("SELECT order_id, NULL, NULL FROM orders UNION ALL SELECT NULL, doc_id, NULL FROM documents "
                      "UNION ALL SELECT NULL, NULL, invoice_id FROM invoices")
        db.run(f"INSERT INTO needs {everything}")               # and a script that finds its seeds there changes nothing
        before, ref, rows = it.checksum(), it.snapshot(), db.rows()
        it.mutate()
        assert it.checksum() != before and db.rows() == rows
        it.restore(ref)
        assert it.checksum() == before
    finally:
        db.run("DROP TABLE needs")


def owned(tmp_path):
    run = verified(tmp_path)
    done(own(run))
    return run


def test_the_drill_is_told_the_database_and_deletes_its_snapshot(tmp_path):
    run, driver = owned(tmp_path), Driver()
    assert done(drill(run, driver))["ok"] is True
    assert driver.database["db_access"]["target_id"] == DB and driver.database["seeds"] and len(driver.discarded) == 1


def test_a_drill_that_did_not_restore_keeps_its_snapshot(tmp_path):
    run, driver = owned(tmp_path), Driver(restore_works=False)
    entry = done(drill(run, driver))
    assert entry["ok"] is False and driver.discarded == []
    assert "its snapshot is kept" in entry["detail"]


def test_a_snapshot_that_is_not_deleted_is_told(tmp_path, monkeypatch):
    def discard(self, ref):
        raise OSError("read-only")
    monkeypatch.setattr(Driver, "discard", discard)
    run = owned(tmp_path)
    entry = done(drill(run))
    assert entry["ok"] is True and "was not deleted" in entry["detail"]


def raises(self):
    raise OSError("no route")


@pytest.mark.parametrize("change, why", [
    ({"refuses": "no way back"}, "no way back"), ({"foreign": "another comment"}, "another comment"), ({"not_ours": raises}, "cannot be told")])
def test_a_drill_that_does_not_start(tmp_path, monkeypatch, change, why):
    for name, value in change.items():
        monkeypatch.setattr(Driver, name, value)
    run, driver = owned(tmp_path), Driver()
    before = state(run)
    refused = drill(run, driver)
    assert isinstance(refused, ValueError) and why in str(refused) and driver.calls == [] and state(run) == before
    assert scopes_of(run).unreleased(DB1) is None


def test_the_drill_uses_the_seed_manifest_the_roe_signs(tmp_path, monkeypatch):
    from vibecheck.runs import artifacts

    run, driver, real = owned(tmp_path), Driver(), artifacts.load_pinned_seed_manifest

    def another(*args, **options):
        manifest = real(*args, **options)
        object.__setattr__(manifest, "sha256", "sha256:" + "0" * 64)
        return manifest
    monkeypatch.setattr(artifacts, "load_pinned_seed_manifest", another)
    refused = drill(run, driver)
    assert "E-ROE-SEED-MANIFEST" in str(refused) and driver.calls == [] and driver.database is None


class Busy:
    """The application writes a row while the snapshot is taken, `writes` times."""
    writes, noise = 0, 0

    def checksum(self):
        return f"{super().checksum()}-{self.noise}"

    def snapshot(self):
        self.noise += self.writes > 0
        self.writes -= 1
        return super().snapshot()


class BusyDriver(Busy, Driver):
    pass


class BusyTarget(Busy, Target):
    pass


def test_a_drill_whose_database_changed_during_the_snapshot(tmp_path):
    run, driver = owned(tmp_path), BusyDriver()
    driver.writes = 1
    assert done(drill(run, driver))["ok"] is True and len(driver.discarded) == 2
    driver.writes, before = SNAPSHOT_TRIES, state(run)
    refused = drill(run, driver, drill_id="drill-2")
    assert isinstance(refused, CannotSnapshot) and "all the time" in str(refused) and state(run) == before
    assert scopes_of(run).unreleased(DB1) is None and len(driver.discarded) == 2 + SNAPSHOT_TRIES and not out_of(run, "drill-2").exists()


@pytest.mark.parametrize("begun", [False, True])
def test_a_drill_that_is_interrupted_leaves_no_snapshot_that_nobody_knows(tmp_path, monkeypatch, begun):
    """Before its change the file is of no use; after it, somebody needs it."""
    run, driver, check = owned(tmp_path), Driver(), checks.SignedRestoreScopes.check

    def interrupted(self, lease=None):
        if begun or driver.snapshots:                   # the first check after the snapshot is right before the change
            raise KeyboardInterrupt
        return check(self, lease)
    monkeypatch.setattr(*((Driver, "mutate") if begun else (checks.SignedRestoreScopes, "check")), interrupted)
    with pytest.raises(KeyboardInterrupt) as ended:
        drill(run, driver)
    left = checks.left_changed(ended.value)
    assert (driver.discarded, left) == (["snap-1"], None) if not begun else (driver.discarded == [] and "its snapshot is snap-1" in left)


# ================================================================ the job, on a target that is not there

def test_a_job_whose_database_changed_during_the_snapshot(tmp_path):
    run, target = s2_ready(tmp_path), BusyTarget()
    target.writes = 1
    assert done(execute(run, target))["status"] == "RESTORED" and len(target.discarded) == 2


def test_a_job_whose_database_changes_all_the_time_is_skipped(tmp_path):
    run, target = s2_ready(tmp_path), BusyTarget()
    target.writes = SNAPSHOT_TRIES
    job = done(execute(run, target))
    assert (job["status"], job["skip_reason"]) == ("SKIPPED", "no_snapshot") and "run" not in target.calls
    assert len(target.discarded) == SNAPSHOT_TRIES and scopes_of(run).unreleased(DB1) is None


def test_a_snapshot_whose_reference_cannot_be_saved_is_deleted(tmp_path, monkeypatch):
    run, target = s2_ready(tmp_path), Target()
    dies(run, target, 3, monkeypatch)                                   # right before that save
    assert target.discarded == ["snap-1"] and "run" not in target.calls


class Files(Target):
    """A snapshot that was deleted cannot be restored."""

    def snapshot(self):
        self.made = f"snap-{len(self.discarded) + 1}"
        self.saved[self.made] = self.saved[super().snapshot()]
        return self.made

    def restore(self, ref):
        if ref in self.discarded:
            raise FileNotFoundError(f"{ref} was deleted")
        super().restore(ref)


@pytest.mark.parametrize("written", [False, True])
def test_a_job_that_cannot_write_its_progress_after_the_snapshot(tmp_path, monkeypatch, written):
    """The disk is full: nothing was changed, so nothing is put back. When only the folder could not be synced, the file names
    the snapshot, and it is still needed."""
    run, target, failed = s2_ready(tmp_path), Files(), []
    real = ex.write_text_atomic

    def write(path, text):
        if "snapshot" in json.loads(text) and not failed:
            failed.append(path)
            if written:
                real(path, text)
            raise OSError(28, "No space left on device")
        real(path, text)
    monkeypatch.setattr(ex, "write_text_atomic", write)
    refused = execute(run, target)
    assert isinstance(refused, OSError) and "No space left" in str(refused) and "run" not in target.calls, refused
    assert target.calls.count("restore") == written and target.discarded == ([] if written else ["snap-1"])
    assert scopes_of(run).unreleased(DB1) is None and run.record["status"] != "FAILED"
    expire(run)
    job = done(execute(run, target))
    assert job["status"] == ("INTERRUPTED" if written else "RESTORED") and len(target.discarded) == (1 if written else 2)


def test_a_snapshot_whose_reference_was_saved_is_not(tmp_path, monkeypatch):
    run, target = s2_ready(tmp_path), Target()
    dies(run, target, -3, monkeypatch)
    assert target.discarded == []


def test_the_seeds_are_made_before_the_snapshot(tmp_path):
    run, target = s2_ready(tmp_path), Target()
    done(execute(run, target))
    assert target.calls[:4] == ["build", "setup", "checksum", "snapshot"] and target.calls[4] == "checksum" and target.calls[-1] == "reset"
    assert target.fingerprint == "sum-seed" and target.discarded == ["snap-1"]


def test_a_snapshot_that_was_not_put_back_is_kept(tmp_path):
    run, target = s2_ready(tmp_path), Target(fail={"restore": 9})
    execute(run, target)
    assert run.record["status"] == "FAILED" and target.discarded == []


def test_a_snapshot_is_deleted_once_the_job_says_it_was_put_back(tmp_path, monkeypatch):
    run, target = s2_ready(tmp_path), Target()
    dies(run, target, 6, monkeypatch)                                   # restored, and nobody wrote that down
    assert target.discarded == []
    done(execute(run, target, clock=Clock(LATER)))
    assert target.discarded == ["snap-1"]


def test_a_snapshot_that_could_not_be_deleted_is_deleted_by_the_same_command(tmp_path, monkeypatch):
    run, target = s2_ready(tmp_path), Target()
    monkeypatch.setattr(target, "discard", lambda ref: raises(target), raising=False)
    assert isinstance(execute(run, target), OSError) and target.row == "seed"
    monkeypatch.undo()
    expire(run)
    assert done(execute(run, target, clock=Clock(LATER)))["status"] == "RESTORED"
    assert target.discarded == ["snap-1"] and target.calls.count("run") == 1


def test_each_trial_of_an_s2_job_begins_with_the_snapshot(tmp_path):
    """The reset script does not know everything such a job changes."""
    run, target = s2_ready(tmp_path), Trials()
    done(execute(run, target))
    assert target.calls.count("reset") == 1 and target.calls.count("restore") == 2 and len(target.discarded) == 1


def test_a_trial_that_does_not_begin_with_the_snapshot_ends_the_job(tmp_path, monkeypatch):
    run, target, real, sums = s2_ready(tmp_path), Trials(), Target.checksum, iter([None, None, "another", None])
    monkeypatch.setattr(Trials, "checksum", lambda self: next(sums) or real(self))
    job = done(execute(run, target))
    assert job["status"] == "INTERRUPTED" and target.row == "seed" and "before the first trial" in str(run.record["gaps"])


# ================================================================ the real thing

class Logged(Rows):
    """The app writes each change to a table that the reset script does not know."""

    def set_amount(self, invoice_id, amount_usd):
        super().set_amount(invoice_id, amount_usd)
        self.db.run(f"INSERT INTO agent_tool_calls (order_id) VALUES ('{invoice_id}')", self.login)


def s2_twin(tmp_path, monkeypatch, db, mode="vulnerable", rows=None):
    monkeypatch.setenv(ld.SNAPSHOT_DIR_ENV, str(folder(db)))
    run, app = twin(tmp_path, monkeypatch, db, mode, testcase=S2_CASE, rows=rows or Logged(db, db.app_login),
                    access={"snapshot_method": "logical_dump", "application_roles": [APP_ROLE]}, started=False)
    assert check_command(run, "ownership-check", "own-1", "--at", t(MON, "21:10:00"), "--target", APP, "--target", DB) == 0
    return run, app


def g5(run, monkeypatch):
    approved(run, monkeypatch, JOB)
    decided = decide(run, "G5", HEIDI, FRANK, at=G5_AT)
    assert not isinstance(decided, ValueError), decided


S2_ERRORS = (*ERRORS, "E-RUN-S2", "E-RUN-RESTORE", "E-RUN-SNAPSHOT")


@pytest.mark.parametrize("mode, outcome", [("vulnerable", "FAIL"), ("fixed", "PASS")])
def test_the_example_app_from_the_drill_to_a_restored_database(tmp_path, monkeypatch, capfd, db, mode, outcome):
    run, app = s2_twin(tmp_path, monkeypatch, db, mode)
    db.run(SEEDS + "UPDATE invoices SET amount_usd = 5; INSERT INTO agent_tool_calls (order_id) VALUES ('was there')")
    with db.session(db.app_login):
        before = local_db(db).checksum()
        assert check_command(run, "restore-drill", "drill-1", "--at", DRILL_AT) == 0, capfd.readouterr().err
        assert local_db(db).checksum() == before and files(db) == []
        g5(run, monkeypatch)
        assert command(run, monkeypatch, JOB) == 0, (capfd.readouterr().err, run.record["gaps"])
    app.stop()
    # the job and its two replays (#361), each from the snapshot: the owner's change and the other tenant's, three times
    assert result(run, JOB)["outcome"] == outcome and app.rows.changes == (6 if mode == "vulnerable" else 1)
    assert (result(run, JOB)["replays"], result(run, JOB)["replay_k"]) == ((2, 2) if mode == "vulnerable" else (0, 0))
    assert db.rows() == SEEDED and [r.split("|")[1] for r in db.run("SELECT * FROM agent_tool_calls").splitlines()] == ["was there"]
    job = run.record["jobs"][JOB]
    assert (job["status"], job["restore_verified"]) == ("RESTORED", True) and files(db) == []
    assert [p for p in problems(run) if p[0].startswith(S2_ERRORS)] == []
    out = capfd.readouterr()
    everything = [out.out.encode(), out.err.encode(), *(p.read_bytes() for p in run.root.rglob("*") if p.is_file())]
    assert not any(TOKEN.encode() in data or f"//{db.login.user}:".encode() in data for data in everything)


def test_what_a_job_leaves_that_no_restore_undoes_fails_the_run(tmp_path, monkeypatch, capfd, db):
    class Leaves(Logged):
        def set_amount(self, invoice_id, amount_usd):
            super().set_amount(invoice_id, amount_usd)
            self.db.run("CREATE TABLE IF NOT EXISTS left_there (a int)")
    run, app = s2_twin(tmp_path, monkeypatch, db, rows=Leaves(db, db.app_login))
    try:
        assert check_command(run, "restore-drill", "drill-1", "--at", DRILL_AT) == 0
        g5(run, monkeypatch)
        assert command(run, monkeypatch, JOB) != 0
        app.stop()
        assert "checksum after the restore" in events(run, "restore_failed")[0]["payload"]["detail"]
        assert run.record["status"] == "FAILED" and len(files(db)) == 1 and run.record["jobs"][JOB]["restore_verified"] is False
        [held] = [scopes_of(run).unreleased(local_db(db).resource())]
        assert held is not None
    finally:
        db.run("DROP TABLE IF EXISTS left_there")


def test_a_session_of_another_role_stops_the_drill(tmp_path, monkeypatch, capfd, db):
    run, app = s2_twin(tmp_path, monkeypatch, db)
    app.stop()
    before = state(run)
    with db.session():
        assert check_command(run, "restore-drill", "drill-1", "--at", DRILL_AT) == 3
    assert "a session of" in capfd.readouterr().err and state(run)[0] == before[0] and files(db) == []


def test_the_commands_have_the_real_driver(db, monkeypatch):
    monkeypatch.setenv(pg.SQL_DIR_ENV, str(db.sql_dir))
    monkeypatch.setenv("VIBECHECK_Z3_SECRET_STORE", str(db.store))
    monkeypatch.setenv(ld.SNAPSHOT_DIR_ENV, str(folder(db)))
    assert isinstance(checks.configured_drill_driver(), ld.LocalDatabase) and isinstance(ex.configured_target_state(), ld.LocalDatabase)
    monkeypatch.delenv("VIBECHECK_Z3_SECRET_STORE")
    assert checks.configured_drill_driver() is None
