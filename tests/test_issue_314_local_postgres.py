# SPDX-License-Identifier: Apache-2.0
"""#314: a script puts the seeds of a local PostgreSQL back, and #312: the comment of the database shows whose it is. On a
real PostgreSQL (tests/pgtest.py).

Before: nothing could reset the seeds, so every job that writes was refused, and `db_comment` could not be checked."""

import copy
import re
import socket
import subprocess
import sys
import threading
import time

import pytest
import yaml
from pgtest import COUNT, REFS, ROOT, SEEDS, TOKEN, TOKEN_REF, digest, postgres  # noqa: F401 -- a fixture (db)

from vibecheck.runs.execute_job import database_of
from vibecheck.runs.ownership import TargetVerifier
from vibecheck.runs.target_checks import CannotCheck, OwnershipStep
from vibecheck.snapshot import local_postgres as pg

MANIFEST = yaml.safe_load((ROOT / "docs/examples/seed-manifest.yaml").read_text(encoding="utf-8"))
ROE = yaml.safe_load((ROOT / "docs/examples/roe.yaml").read_text(encoding="utf-8"))
S1 = {"safety_class": "S1"}
TARGET = {"id": "tgt-staging-db", "kind": "database", "ownership_proof": {"method": "db_comment", "token_ref": TOKEN_REF}}


def manifest_of(db, script=None, count=None, params=("seed:tenant_a_invoice", "seed:tenant_b_invoice")):
    doc = copy.deepcopy(MANIFEST)
    doc["reset"]["script_sha256"] = db.script if script is None else db.put(script)
    doc["oracle_queries"]["Q-seed-count"].update(sql_sha256=db.count if count is None else db.put(count), params=list(params))
    return doc


def roe_of(db, **changes):
    roe = copy.deepcopy(ROE)
    roe["db_access"].update({"endpoint": db.endpoint, **changes})
    return roe


def state_of(db, *, roe=None, manifest=None, **options):
    state = pg.LocalPostgresState(db.secrets, db.sql_dir)
    state.use(database_of(roe or roe_of(db), manifest or manifest_of(db, **options)))
    return state


def why_not(state, job=S1):
    """Why the state refuses the job, or "" when it does not. What it raised is no refusal."""
    try:
        return state.refusal(job) or ""
    except Exception as error:  # noqa: BLE001
        return type(error).__name__


def raised(call, *args, **options):
    """What was raised, whatever it is, as (its type, its text)."""
    try:
        call(*args, **options)
    except Exception as error:  # noqa: BLE001
        return type(error), str(error)
    return None, ""


# ================================================================ the seeds

def test_the_seeds_are_made_and_put_back(db):
    state = state_of(db)
    assert state.refusal(S1) is None
    before = state.setup_seeds()
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", before) and db.rows() == ["inv-a-0001|tenant-a|120", "inv-b-0001|tenant-b|9900"]
    db.run("UPDATE invoices SET amount_usd = 1; DELETE FROM orders")
    state.reset_seeds(before)
    assert db.rows() == ["inv-a-0001|tenant-a|120", "inv-b-0001|tenant-b|9900"] and state.setup_seeds() == before


@pytest.mark.parametrize("change", [
    "INSERT INTO agent_tool_calls (order_id) VALUES ('ord-u2-0001')",       # a table of the ROE's, not one of the seeds'
    "INSERT INTO documents VALUES ('vc-1', 'inv-b-0001')",                  # a table of the seeds, not one of the ROE's
    "ALTER TABLE invoices ADD COLUMN paid boolean DEFAULT true",
])
def test_what_the_script_does_not_put_back_is_found(db, change):
    state = state_of(db)
    before = state.setup_seeds()
    db.run(change)
    with pytest.raises(ValueError, match="not those from before the job"):
        state.reset_seeds(before)


def test_the_verify_query_is_part_of_what_is_compared(db):
    state = state_of(db, count="SELECT count(*) FROM invoices -- all of them", params=())
    before = state.setup_seeds()
    db.run("INSERT INTO invoices VALUES ('inv-x', 'tenant-a', 5)")          # no id of a seed in it
    with pytest.raises(ValueError, match="not those from before the job"):
        state.reset_seeds(before)


def test_another_row_is_not_the_runs(db):
    state = state_of(db)
    before = state.setup_seeds()
    db.run("INSERT INTO invoices VALUES ('inv-x', 'tenant-a', 5)")
    state.reset_seeds(before)
    assert "inv-x|tenant-a|5" in db.rows()


def test_a_reset_nobody_compared_is_no_success(db):
    state = state_of(db)
    state.setup_seeds()
    with pytest.raises(ValueError):
        state.reset_seeds(None)


@pytest.mark.parametrize("script, why", [
    (SEEDS + "UPDATE documents SET body = clock_timestamp()::text;", "other rows the second time"),
    (SEEDS + "INSERT INTO agent_tool_calls (order_id) VALUES ('ord-u1-0001');", "other rows the second time"),
    (SEEDS + "DELETE FROM orders WHERE order_id = 'ord-u2-0001';", r"does not make the seeds \['u2_order'\]"),
    # the id is there, and not in the table of the seed
    (SEEDS + "DELETE FROM orders WHERE order_id = 'ord-u2-0001'; UPDATE documents SET body = 'ord-u2-0001';", r"\['u2_order'\]"),
    (SEEDS + "SELECT 1/0;", "SQLSTATE 22012"),
])
def test_a_script_that_cannot_reset_the_seeds(db, script, why):
    with pytest.raises((ValueError, OSError), match=why):
        state_of(db, script=script).setup_seeds()


def test_a_script_that_fails_changes_nothing(db):
    state_of(db).setup_seeds()
    db.run("UPDATE invoices SET amount_usd = 7")
    with pytest.raises(OSError):
        state_of(db, script=SEEDS + "SELECT 1/0;").setup_seeds()
    assert [row.rpartition("|")[2] for row in db.rows()] == ["7", "7"]


def test_quotes_in_names_and_ids(db):
    manifest = manifest_of(db, script=SEEDS + "DROP TABLE IF EXISTS \"o'\"\"x\"; CREATE TABLE \"o'\"\"x\" (\"i'd\" text PRIMARY KEY);"
                           "INSERT INTO \"o'\"\"x\" VALUES ('it''s \\ me');")
    manifest["seeds"]["u1_doc"].update(table="public.o'\"x", id="it's \\ me")
    try:
        assert raised(state_of(db, manifest=manifest).setup_seeds) == (None, "")
    finally:
        db.run("DROP TABLE IF EXISTS \"o'\"\"x\"")


def numbered(db, key, script=""):
    """The seeds, two of which are rows 1 and 2 of a table with numbers as ids; `key`: its columns."""
    manifest = manifest_of(db, script=SEEDS + f"DROP TABLE IF EXISTS vch_n; CREATE TABLE vch_n ({key}); INSERT INTO vch_n VALUES (1, 2);" + script)
    for seed, number in (("u1_doc", "1"), ("u2_order", "2")):
        manifest["seeds"][seed].update(table="vch_n", id=number)
    return raised(state_of(db, manifest=manifest).setup_seeds)


@pytest.mark.parametrize("key, script, why", [
    ("id integer PRIMARY KEY, owner integer", "", r"does not make the seeds \['u2_order'\]"),            # row 1 has a 2 in it
    ("id integer PRIMARY KEY, owner integer", "INSERT INTO vch_n VALUES (2, 1);", None),
    ("owner integer, id integer PRIMARY KEY", "INSERT INTO vch_n VALUES (2, 1);", None),
    ("id integer UNIQUE, owner integer", "", "no primary key of one column"),
    ("id integer, owner integer, PRIMARY KEY (id, owner)", "", "no primary key of one column")],
    ids=["elsewhere", "there", "second_column", "unique", "two_columns"])
def test_a_seed_is_there_when_its_key_is(db, key, script, why):
    try:
        error, text = numbered(db, key, script)
    finally:
        db.run("DROP TABLE IF EXISTS vch_n")
    assert error is None if why is None else error is ValueError and re.search(why, text), text


def test_an_answer_that_is_too_short_is_no_answer(db, monkeypatch):
    state, real = state_of(db, count="SELECT 1 WHERE false", params=()), pg.run_sql
    monkeypatch.setattr(pg, "run_sql", lambda login, sql, **options: real(login, sql, **options).rpartition("invoices|")[0])
    error, text = raised(state.setup_seeds)
    assert error is ValueError and "did not show every result" in text


# ================================================================ what is refused before the database is touched

def changed(doc, *path, value):
    for key in path[:-1]:
        doc = doc[key]
    doc[path[-1]] = value


@pytest.mark.parametrize("path, value, why", [
    (("reset", "method"), "snapshot_restore", "is not seed_script"),
    (("reset", "script_sha256"), None, "no script_sha256"),
    (("reset", "script_sha256"), digest("SELECT 2"), "cannot read the SQL file"),
    (("oracle_queries", "Q-seed-count", "sql_sha256"), digest("SELECT 3"), "cannot read the SQL file"),
    (("reset", "verify_query_id"), "Q-none", "names none of its oracle_queries"),
    (("seeds", "u1_doc", "table"), "a.b.c", "not the name of a table"),
    (("seeds", "u1_doc", "table"), "a.", "not the name of a table"),
    (("seeds", "u1_doc", "id"), "a\0b", "NUL"),
])
def test_a_seed_manifest_that_cannot_be_used(db, path, value, why):
    manifest = manifest_of(db)
    changed(manifest, *path, value=value)
    assert why in why_not(state_of(db, manifest=manifest))


def test_a_script_that_is_not_the_one_that_was_signed(db):
    state = state_of(db)
    (db.sql_dir / (db.script.removeprefix("sha256:") + ".sql")).write_text("SELECT 1")
    assert "does not have that hash" in why_not(state)
    with pytest.raises(ValueError, match="does not have that hash"):        # and at the time it is used
        state.setup_seeds()


@pytest.mark.parametrize("content, why", [(b"SELECT '\xff'", "not UTF-8"), (b"SELECT 1\0", "NUL"), (b" " * (pg.MAX_SQL + 1), "larger than")],
                         ids=["bytes", "nul", "long"])     # an id is in an environment variable, which Windows limits
def test_a_file_that_is_no_sql(db, content, why):
    named = pg.hashlib.sha256(content).hexdigest()
    path = db.sql_dir / f"{named}.sql"
    path.write_bytes(content)
    path.chmod(0o600)
    manifest = manifest_of(db)
    manifest["reset"]["script_sha256"] = "sha256:" + named
    assert why in why_not(state_of(db, manifest=manifest))


def test_a_script_as_long_as_is_allowed(db):
    assert state_of(db, script=SEEDS + "--" + "x" * (pg.MAX_SQL - len(SEEDS.encode()) - 2)).setup_seeds()


def test_a_script_others_can_write(db):
    path = db.sql_dir / (db.script.removeprefix("sha256:") + ".sql")
    path.chmod(0o644)
    assert "only that user may read" in why_not(state_of(db))


@pytest.mark.parametrize("change, why", [
    ({"endpoint": "db.staging.example.com:5432"}, "only a local database"),
    ({"endpoint": "10.0.0.5:5432"}, "only a local database"),
    ({"endpoint": "127.0.0.1:1"}, "the endpoint of the ROE"),
])
def test_an_endpoint_that_is_not_ours(db, change, why):
    assert why in why_not(state_of(db, roe=roe_of(db, **change)))


def test_an_excluded_host(db):
    roe = roe_of(db)
    roe["exclusions"]["hosts"].append(db.login.host)
    assert "exclusions.hosts" in why_not(state_of(db, roe=roe))


@pytest.mark.parametrize("ref", list(REFS.values()))
@pytest.mark.parametrize("value", [
    "s3cret", "postgres://u:s3cret@{e}/d", "postgresql://u:s3cret@{e}", "postgresql://u:s3cret@{e}/", "postgresql://u@{e}/s3cret",
    "postgresql://:s3cret@{e}/d", "postgresql://u:s3cret@{e}/d?host=example.com", "postgresql://u:s3cret@{e}/d#x",
    "postgresql://u:s3cret@example.com:5432/d", "postgresql://u:x@h:s3cret/d", "postgresql://u:s3cret%00@{e}/d",
    "postgresql://u:s3cret%ff@{e}/d", "postgresql://[s3cret/d"])
def test_a_credential_that_is_not_for_this_endpoint(db, ref, value):
    db.values[ref] = value.replace("{e}", db.endpoint)
    said = why_not(state_of(db))
    assert ref in said and "is not postgresql://" in said and "s3cret" not in said


@pytest.mark.parametrize("endpoint", ["localhost", "127.0.0.1", "[::1]"])
@pytest.mark.parametrize("excluded", ["localhost", "127.0.0.1", "::1", "LOCALHOST."])
def test_every_name_of_this_computer_is_excluded_with_one(endpoint, excluded):
    error, text = raised(pg.local_endpoint, f"{endpoint}:5432", [excluded])
    assert error is ValueError and "exclusions.hosts" in text and raised(pg.local_endpoint, f"{endpoint}:5432", ["db.example.com"])[0] is None


def test_the_name_localhost_is_not_looked_up(db):
    db.values.update({ref: db.values[ref].replace("127.0.0.1", "localhost") for ref in REFS.values()})
    state = state_of(db, roe=roe_of(db, endpoint=db.endpoint.replace("127.0.0.1", "localhost")))
    assert state.refusal(S1) is None and state._login("snapshot_credential_ref").host == "127.0.0.1"
    assert pg.local_endpoint("[::1]:5432", ()) == ("::1", 5432)


def test_psql_is_needed(db, monkeypatch):
    monkeypatch.setattr(pg.shutil, "which", lambda name: None)
    assert "psql" in why_not(state_of(db))


@pytest.mark.parametrize("said, why", [
    ("psql (PostgreSQL) 14.11 (Ubuntu 14.11-0ubuntu0.22.04.1)", "psql 14 is too old"), ("psql (PostgreSQL) 9.6.24", "psql 9 is too old"),
    ("psql (PostgreSQL) 15.0", None), ("psql (PostgreSQL) 18beta1", None), ("busybox", "does not say which version")],
    ids=["14", "9", "15", "18", "none"])
def test_psql_has_to_show_every_result(tmp_path, monkeypatch, said, why):
    monkeypatch.setattr(pg.shutil, "which", lambda name: str(tmp_path / "psql"))
    monkeypatch.setattr(pg.subprocess, "run", lambda command, **options: subprocess.CompletedProcess(command, 0, said.encode(), b""))
    error, text = raised(pg.psql)
    assert error is None if why is None else error is ValueError and why in text


def test_a_check_too_long_for_a_command_is_refused_first(db):
    """300 seeds fit. The refusal comes before the script changed anything."""
    manifest = manifest_of(db)
    manifest["seeds"].update({f"s{i}": {"table": "orders", "id": f"{i:036d}"} for i in range(300)})
    roe = roe_of(db, oracle_tables=[f"public.table_{i}" for i in range(10)])
    state = state_of(db, roe=roe, manifest=manifest)
    assert state.refusal(S1) is None and not pg._too_long(pg._command(state._rows_sql(), trusted=["a" * 63]), windows=True)
    manifest["seeds"].update({f"s{i}": {"table": "orders", "id": f"{i:036d}"} for i in range(3000)})
    assert "more than a command of this computer" in why_not(state_of(db, roe=roe, manifest=manifest))


@pytest.mark.parametrize("length, windows, too_long", [(131_071, False, False), (131_072, False, True), (32_761, True, False), (32_762, True, True)],
                         ids=["linux", "linux_over", "windows", "windows_over"])
def test_how_long_a_command_may_be(length, windows, too_long):
    assert pg._too_long(["psql", "x" * length], windows=windows) is too_long and pg._too_long(["psql", "é" * 70_000], windows=False)


# ================================================================ which database it is

def test_the_database_the_credentials_lead_to_has_to_be_ours(db):
    db.comment(TOKEN)
    assert state_of(db).not_ours() is None
    db.comment("the token of somebody else")
    assert "is not the token" in str(state_of(db).not_ours())
    roe = roe_of(db)
    next(t for t in roe["targets"] if t["id"] == "tgt-staging-db")["ownership_proof"]["method"] = "platform_project"
    db.comment(TOKEN)
    assert "db_comment" in str(state_of(db, roe=roe).not_ours())

def test_the_database_is_named_by_what_it_is(db):
    name = state_of(db).resource()
    assert re.fullmatch(r"postgresql:\d+/\d+", name)


def test_two_credentials_for_two_databases(db):
    ref = REFS["snapshot_credential_ref"]
    db.values[ref] = db.values[ref].rpartition("/")[0] + "/postgres"
    with pytest.raises(ValueError, match="different databases"):
        state_of(db).resource()


# ================================================================ psql

@pytest.mark.parametrize("sql", ["\\! touch {f}", "  \\! touch {f}", "SELECT 1; \\! touch {f}", "SELECT 1;\n\\! touch {f}\n", "\\o {f}\nSELECT 1;"])
def test_a_script_runs_no_command_of_psql(db, tmp_path, sql):
    with pytest.raises(OSError, match="SQLSTATE 42601"):
        db.run(sql.replace("{f}", str(tmp_path / "made")))
    assert not (tmp_path / "made").exists()


def test_no_credential_is_on_the_command_line_and_nothing_of_ours_in_its_environment(db, monkeypatch):
    seen, real = [], subprocess.run
    monkeypatch.setenv("PGSERVICE", "elsewhere")
    monkeypatch.setenv("VIBECHECK_Z3_SECRET_STORE", "/x")
    monkeypatch.setattr(pg.subprocess, "run", lambda command, **options: seen.append((command, options["env"])) or real(command, **options))
    raised(db.run, "SELECT 1")
    command, env = seen[0]
    assert "-c" in command and not any(db.login.password in part or db.login.user in part or "postgresql://" in part for part in command)
    assert env["PGPASSWORD"] == db.login.password and not {"PGSERVICE", "VIBECHECK_Z3_SECRET_STORE", "HOME"} & set(env)
    assert "s3cret" not in repr(pg.Login("127.0.0.1", 5432, "u", "s3cret", "d"))


def test_an_error_does_not_quote_a_row(db):
    with pytest.raises(OSError) as error:
        db.run("INSERT INTO invoices VALUES ('s3cret', 'a', 1); INSERT INTO invoices VALUES ('s3cret', 'a', 1)")
    assert "SQLSTATE 23505" in str(error.value) and "s3cret" not in str(error.value)


def test_the_oracle_only_reads(db):
    with pytest.raises(OSError, match="SQLSTATE 25006"):
        pg.run_sql(db.login, "DELETE FROM invoices", read_only=True)


def test_rows_a_policy_hides_are_not_missing_rows(db):
    state = state_of(db, script=SEEDS + "ALTER TABLE invoices ENABLE ROW LEVEL SECURITY; ALTER TABLE invoices FORCE ROW LEVEL SECURITY;")
    error, text = raised(state.setup_seeds)
    assert error is OSError and "SQLSTATE 42501" in text


def test_a_statement_that_takes_too_long(db, monkeypatch):
    monkeypatch.setattr(pg, "STATEMENT_SECONDS", 1)
    with pytest.raises(OSError, match="SQLSTATE 57014"):
        db.run("SELECT pg_sleep(20)")


def test_a_session_that_was_ended_is_gone(db, monkeypatch):
    """The server ends it some time after it was told to; what comes next takes the database to be free of it."""
    left, busy, real = [], "BEGIN; CREATE TEMP TABLE much AS SELECT generate_series(1, 300000) g; SELECT pg_sleep(30)", pg._run
    listed = "; SELECT pg_stat_clear_snapshot(); SELECT count(*) FROM pg_stat_activity WHERE application_name = 'vibecheck-z3-ended';"
    # asked on the connection that ended it, right after: any other one would come too late to see it
    monkeypatch.setattr(pg, "_run", lambda login, sql, *args, **how: left.append(real(login, sql + listed, *args, **how).split()[-1])
                        if "pg_terminate" in sql else real(login, sql, *args, **how))
    for _ in range(12):
        session = subprocess.Popen([pg.psql(), "-X", "-q", "-c", busy], env=pg.session_environment(db.login, "vibecheck-z3-ended"),
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                if db.run("SELECT count(*) FROM pg_stat_activity WHERE application_name = 'vibecheck-z3-ended' AND query LIKE '%pg_sleep(30)'").strip() == "1":
                    break
                time.sleep(0.05)
            pg.end_session(db.login, "vibecheck-z3-ended")
        finally:
            session.wait(timeout=30)
    assert left == ["0"] * 12


@pytest.mark.parametrize("by", ["the server", "us"])
def test_a_database_that_does_not_answer(db, monkeypatch, by):
    """Nothing the script still did is kept. A server that cannot tell that nobody listens (Windows) is told to end it."""
    real = pg._run
    if by == "us":
        monkeypatch.setattr(pg, "_command", lambda sql, made=pg._command, **how: [part.replace("client_connection_check", "no_such") for part in made(sql, **how)])
    else:
        monkeypatch.setattr(pg, "_run", lambda login, sql, *args, **options: "" if "pg_terminate" in sql else real(login, sql, *args, **options))
    monkeypatch.setattr(pg, "PSQL_SECONDS", 1)
    try:
        error = db.run("INSERT INTO invoices VALUES ('late', 'a', 1); SELECT pg_sleep(4)")
    except Exception as raised:  # noqa: BLE001
        error = raised
    assert type(error) is TimeoutError and "late" not in str(error) and error.__cause__ is None and error.__suppress_context__
    monkeypatch.undo()
    db.run("LOCK TABLE invoices")                                           # once the other one is over
    assert not any("late" in row for row in db.rows())


def test_a_credential_the_database_refuses(db):
    ref = REFS["oracle_readonly_credential_ref"]
    db.values[ref] = db.values[ref].replace(f"//{db.login.user}:{db.login.password}@", "//nobody_here:s3cret@")
    error, text = raised(state_of(db).resource)
    assert error is pg.LoginFailed and "s3cret" not in text


def closed_port():
    with socket.create_server(("127.0.0.1", 0)) as server:
        return server.getsockname()[1]


# ================================================================ db_comment

def look(db, tmp_path, *, target=TARGET, endpoint=None, stopped=False, **access):
    if endpoint:
        db.values.update({ref: db.values[ref].replace(db.endpoint, endpoint) for ref in REFS.values()})
    stop = tmp_path / "kill_switch.json"
    if stopped:
        stop.write_text("{}")
    step = OwnershipStep("run-1", roe_of(db, endpoint=endpoint or db.endpoint, **access), stop)
    return TargetVerifier(db.secrets, sys.executable).verify(target, step)


@pytest.mark.parametrize("comment, ok", [(TOKEN, True), (f"  {TOKEN}\n", True), (TOKEN[:-1], False), (TOKEN + "x", False),
                                         (f"x {TOKEN}", False), ("", False), ("é", False)])
def test_the_comment_of_the_database(db, tmp_path, comment, ok):
    db.comment(comment)
    seen = look(db, tmp_path)
    assert seen.ok is ok and TOKEN not in seen.detail and (ok or "not the token" in seen.detail)


def test_a_database_without_a_comment(db, tmp_path):
    assert look(db, tmp_path).ok is False


def test_nothing_answers_at_the_endpoint(db, tmp_path):
    error, text = raised(look, db, tmp_path, endpoint=f"127.0.0.1:{closed_port()}")
    assert error is OSError and "nothing answers" in text                   # a failed check


@pytest.mark.parametrize("options, why", [
    ({"target_id": "tgt-other"}, "for another target"), ({"stopped": True}, "was stopped"),
    ({"endpoint": "db.example.com:5432"}, "only a local database"),
    ({"target": {**TARGET, "ownership_proof": {"method": "db_comment", "token_ref": REFS["snapshot_credential_ref"]}}}, "ownership token"),
])
def test_what_keeps_us_from_checking_is_no_failed_check(db, tmp_path, monkeypatch, options, why):
    monkeypatch.setattr(pg, "run_sql", lambda *args, **options: pytest.fail("the database was asked"))
    with pytest.raises(CannotCheck, match=why):
        look(db, tmp_path, **options)


def test_a_login_that_fails_is_no_failed_check(db, tmp_path):
    ref = REFS["oracle_readonly_credential_ref"]
    db.values[ref] = db.values[ref].rpartition("/")[0] + "/no_such_database"
    error, text = raised(look, db, tmp_path)
    assert error is CannotCheck and "does not accept the credential" in text


def test_a_run_that_is_stopped_while_the_comment_is_read(db, tmp_path, monkeypatch):
    def comment(login):
        (tmp_path / "kill_switch.json").write_text("{}")
        return TOKEN
    monkeypatch.setattr(pg, "database_comment", comment)
    with pytest.raises(CannotCheck, match="was stopped"):
        look(db, tmp_path)


def test_psql_is_needed_for_the_comment(db, tmp_path, monkeypatch):
    monkeypatch.setattr(pg.shutil, "which", lambda name: None)
    with pytest.raises(CannotCheck, match="psql"):
        look(db, tmp_path)


def test_something_else_answers_at_the_endpoint(db, tmp_path):
    with socket.create_server(("127.0.0.1", 0)) as server:
        def hang_up():
            while True:
                try:
                    server.accept()[0].close()
                except OSError:
                    return
        threading.Thread(target=hang_up, daemon=True).start()
        with pytest.raises(CannotCheck, match="not PostgreSQL"):
            look(db, tmp_path, endpoint=f"127.0.0.1:{server.getsockname()[1]}")
