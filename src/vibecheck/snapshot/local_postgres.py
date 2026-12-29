# SPDX-License-Identifier: Apache-2.0
"""The seeds of a local PostgreSQL (docs/08 sections 5.3 and 11.6; #314): what puts them back after a job that writes, and
the comment of the database that proves whose it is (#312).

SQL is run by `psql`, which comes with PostgreSQL. It gets it with `-c`, as one string that begins with SQL: the server reads
all of it, in one transaction unless it says otherwise, and psql none of it, so a script has no `\\!` that runs a shell. No
credential is on a command line, and of an error only the SQLSTATE is told, as its text may quote a row.

The script of the seed manifest and its verify query are files named after their hash (`<64 hex>.sql`) in the folder that
VIBECHECK_Z3_SQL_DIR names. The infrastructure owner signed the hashes with the ROE; a file is compared with its hash each
time it is used.

The application under test may be able to make functions and operators in a schema the SQL looks in: one that fits the arguments
better than the built-in one would be run as the role of the credential (CVE-2018-1058). So the SQL written here is run with
pg_catalog first in the search path and gives each function and operator the exact types of a built-in one, which is then
the one that is found; where it cannot (to_jsonb of a row, concat), the schema is named. The script of the seeds is signed as it is and keeps the path of its role, as it may make tables: a job that writes is
refused while another role may make things in a schema of that path, or has (unsafe_path); the script is not run when that is
so at the moment it would be.

A seed is there when a row of its table has its id as the primary key. What the seeds are is told by a hash of every row that has the id of a seed in one of its columns, in the
tables of the seeds and of db_access.oracle_tables, and of what the verify query answers. A change of another row is not
seen. A script has to leave the same rows each time: one that writes the time of day into them is refused.

Snapshots, and who else is connected, are in snapshot.logical_dump (#317). A database elsewhere waits for the TCP mode of the
Scope Proxy (#326)."""

from __future__ import annotations

import functools
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
from collections.abc import Iterable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from .. import safety
from ..keys.secret_store import SecretStore, ownership_token, read_private

SQL_DIR_ENV = "VIBECHECK_Z3_SQL_DIR"
APPLICATION = "vibecheck-z3"         # how the sessions of this module are named, before a random part
MAX_SQL = 100_000
MAX_ARGUMENT, MAX_WINDOWS_COMMAND = 131_071, 32_766          # bytes of one argument (Linux), characters of all of them
MIN_PSQL = 15                        # the one before it shows the last result of a string only
STATEMENT_SECONDS, PSQL_SECONDS, CONNECT_SECONDS, END_SECONDS = 30, 60.0, 5, 10.0
END_WAITS = 50                                      # tenths of a second that a session is given to be gone
_SHA256 = re.compile(r"sha256:([0-9a-f]{64})")
_SQLSTATE = re.compile(r"^(?:ERROR|FATAL|PANIC): +([0-9A-Z]{5})$", re.MULTILINE)
_LOCAL = {"localhost": "127.0.0.1", "127.0.0.1": "127.0.0.1", "::1": "::1"}       # not looked up: a name could lead elsewhere


class LoginFailed(ValueError):
    """Something answers at the endpoint, and does not let us in: the credential, or not a PostgreSQL we can use."""


@dataclass(frozen=True)
class Login:
    host: str
    port: int
    user: str
    password: str = field(repr=False)
    database: str


def local_endpoint(endpoint: str, excluded_hosts: Iterable[str]) -> tuple[str, int]:
    """The address and the port of `db_access.endpoint`, or ValueError when it is not on this computer."""
    host = safety.endpoint_host(endpoint)
    if host not in _LOCAL:
        raise ValueError(f"{endpoint}: only a local database is supported (#326)")
    if any(safety.host_excluded(name, excluded_hosts) for name in _LOCAL):       # they are all this computer
        raise ValueError(f"{endpoint}: the host is in ROE exclusions.hosts")
    return _LOCAL[host], int(endpoint.rpartition(":")[2])


def login_of(secrets: SecretStore, reference: str, endpoint: str, excluded_hosts: Iterable[str]) -> Login:
    """The credential `reference`: postgresql://user:password@host:port/database, on the endpoint of the ROE. ValueError, which
    names the reference only."""
    host, port = local_endpoint(endpoint, excluded_hosts)
    text = secrets.get(reference)
    try:
        url = urlsplit(text)
        said = url.scheme, safety.endpoint_host(url.netloc.rpartition("@")[2]), url.port, url.query, url.fragment
        user, password, database = (unquote(part or "", errors="strict") for part in (url.username, url.password, url.path[1:]))
    except ValueError:
        raise ValueError(f"{reference} is not postgresql://user:password@host:port/database") from None    # it may quote it
    if said != ("postgresql", safety.endpoint_host(endpoint), port, "", "") or not (user and password and database) \
            or "\0" in user + password + database:
        raise ValueError(f"{reference} is not postgresql://user:password@{endpoint}/database, the endpoint of the ROE")
    return Login(host, port, user, password, database)


def _environment() -> dict[str, str]:
    return {name: os.environ[name] for name in ("PATH", "SYSTEMROOT") if name in os.environ}


@functools.lru_cache
def _version(path: str) -> int:
    try:
        said = subprocess.run([path, "--version"], env=_environment(), stdin=subprocess.DEVNULL, capture_output=True, timeout=END_SECONDS,
                              check=False).stdout
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ValueError(f"psql cannot be run ({type(error).__name__})") from None
    major = re.search(rb"\) (\d+)", said)
    if major is None:
        raise ValueError("psql does not say which version it is")
    return int(major[1])


def psql() -> str:
    found = shutil.which("psql")
    if found is None:
        raise ValueError("psql (the client of PostgreSQL) is not on the PATH")
    if _version(found) < MIN_PSQL:
        raise ValueError(f"psql {_version(found)} is too old: {MIN_PSQL} or later is needed, as an older one does not show every result")
    return found


_FIRST = ("PERFORM pg_catalog.set_config('search_path', pg_catalog.regexp_replace('pg_catalog, ' OPERATOR(pg_catalog.||) "
          "pg_catalog.current_setting('search_path'), ', $', ''), false); ")
UNSAFE_STATE = "VC001"               # the SQLSTATE of a script that was not run, as a function of another role could be


def _guard(trusted: Sequence[str] = (), own_path: bool = True) -> str:
    """Asked on the connection of the script or the queries, right before them: what refusal() saw may have changed since.
    `own_path`: what follows looks where its role does, not in pg_catalog first."""
    back = "PERFORM pg_catalog.set_config('search_path', vch_old, false); " if own_path else ""
    return (f"DECLARE vch_old text := pg_catalog.current_setting('search_path'); vch_why text; BEGIN {_FIRST}SELECT ({_unsafe(trusted)}) "
            f"INTO vch_why; {back}IF vch_why IS NOT NULL THEN RAISE EXCEPTION USING ERRCODE = '{UNSAFE_STATE}'; END IF; ")


def _command(sql: str, *, signed: bool = False, trusted: Sequence[str] | None = None) -> list[str]:
    """The command that runs `sql`, or ValueError when this computer takes none that long. `signed`: it is the script of the
    seed manifest, which keeps the search path of its role; all other SQL looks in pg_catalog first. `trusted`: it reads what
    the application could have changed, and is not run when a function of a role that is not one of these could run."""
    # A string that begins with a backslash would be a command of psql: this one never does. What it begins with has a server
    # end what nobody listens to any more; one that cannot (on Windows, or before version 14) goes on without
    text = (f"DO $vch$ {_guard() if signed else 'BEGIN ' + _FIRST if trusted is None else _guard(trusted, own_path=False)}"
            "BEGIN PERFORM pg_catalog.set_config('client_connection_check_interval', '1s', false); EXCEPTION WHEN OTHERS THEN NULL; END; "
            f"END $vch$;\n{sql}")
    command = [psql(), "-X", "-w", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=sqlstate", "-c", text]
    if _too_long(command, windows=sys.platform == "win32"):
        raise ValueError(f"the SQL has {len(text)} characters, more than a command of this computer may have")
    return command


def _too_long(command: list[str], *, windows: bool) -> bool:
    return len(subprocess.list2cmdline(command)) > MAX_WINDOWS_COMMAND if windows else \
        max(len(part.encode()) for part in command) > MAX_ARGUMENT


def run_sql(login: Login, sql: str, *, read_only: bool, signed: bool = False, trusted: Sequence[str] | None = None) -> str:
    """What `sql` answers, a line for each row; `signed` and `trusted` as for _command. OSError when nothing answers there, or a statement fails (its SQLSTATE);
    LoginFailed; TimeoutError, and what still runs is ended then; ValueError when it cannot be asked (_command)."""
    name = f"{APPLICATION}-{secrets.token_hex(8)}"
    try:
        return _run(login, sql, name, read_only=read_only, seconds=PSQL_SECONDS, signed=signed, trusted=trusted)
    except TimeoutError:
        end_session(login, name)
        raise


def end_session(login: Login, name: str) -> None:
    """End what the server still does for a session of ours that nobody waits for. The server ends it some time after it
    was told to: this waits until it is gone (not for ever), for what comes next takes the database to be free of it."""
    ours = f"pg_catalog.pg_stat_activity WHERE application_name = {_text(name)} AND pid <> pg_catalog.pg_backend_pid()"
    with suppress(OSError, ValueError):
        _run(login, f"DO $end$ BEGIN PERFORM pg_catalog.pg_terminate_backend(pid) FROM {ours}; FOR i IN 1..{END_WAITS} LOOP "
                    f"PERFORM pg_catalog.pg_stat_clear_snapshot(); EXIT WHEN NOT EXISTS (SELECT FROM {ours}); "
                    "PERFORM pg_catalog.pg_sleep(0.1::float8); END LOOP; END $end$;", APPLICATION, read_only=True, seconds=END_SECONDS)


def session_environment(login: Login, name: str, options: Mapping[str, str] | None = None) -> dict[str, str]:
    """What a tool of PostgreSQL needs to connect; the password is nowhere else. `options`: settings of the session."""
    return _environment() | {
        "PGHOST": login.host, "PGPORT": str(login.port), "PGUSER": login.user, "PGPASSWORD": login.password, "PGDATABASE": login.database,
        "PGOPTIONS": " ".join(f"-c {option}={value}" for option, value in (options or {}).items()),
        "PGCONNECT_TIMEOUT": str(CONNECT_SECONDS), "PGCLIENTENCODING": "UTF8", "PGAPPNAME": name, "LC_ALL": "C"}


def _run(login: Login, sql: str, name: str, *, read_only: bool, seconds: float, signed: bool = False,
         trusted: Sequence[str] | None = None) -> str:
    options = {"standard_conforming_strings": "on", "statement_timeout": f"{STATEMENT_SECONDS}s", "lock_timeout": f"{STATEMENT_SECONDS}s",
               "TimeZone": "UTC",
               # rows a policy hides are an error, not rows that are not there
               **({"default_transaction_read_only": "on", "row_security": "off"} if read_only else {})}
    env = session_environment(login, name, options)
    command = _command(sql, signed=signed, trusted=trusted)
    try:
        done = subprocess.run(command, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=seconds, check=False)
    except subprocess.TimeoutExpired:
        raise TimeoutError(f"the database did not answer within {seconds:g} seconds") from None      # it would quote the SQL
    if done.returncode == 2:
        try:
            socket.create_connection((login.host, login.port), timeout=CONNECT_SECONDS).close()
        except OSError as error:
            raise OSError(f"nothing answers at the endpoint of the database ({type(error).__name__})") from None
        raise LoginFailed("the database does not accept the credential (or is not PostgreSQL, or has no such database)")
    if done.returncode != 0:
        state = _SQLSTATE.search(done.stderr.decode("utf-8", "replace"))
        raise OSError(f"the SQL failed ({'SQLSTATE ' + state[1] if state else f'psql exit {done.returncode}'})")
    return done.stdout.decode("utf-8")


def database_comment(login: Login) -> str:
    return run_sql(login, "SELECT coalesce(pg_catalog.shobj_description(oid, 'pg_database'), '') FROM pg_catalog.pg_database "
                   "WHERE datname = pg_catalog.current_database()",
                   read_only=True)


def comment_is(login: Login, token: str) -> bool:
    """The comment of the database is this ownership token."""
    return hmac.compare_digest(database_comment(login).strip().encode(), token.encode())


def _unsafe(trusted: Sequence[str]) -> str:
    """The query for why a function that is not ours could be run by SQL that looks where the role does, or no row: c and a
    schema another role may make things in, o and one where it has made a function or operator already, m and a name of the
    path that is no schema yet while another role may make schemas. A trigger runs as who writes to its table, wherever its
    function is: t and a table (or view) of the database that belongs to another role, which may put one on it; g and one
    another role was granted TRIGGER on; f and one with a trigger whose function is another role's; d and a function of another
    role that something of the database uses (a default, a constraint, an index, a view, a domain, an operator, ...), in whatever
    schema, but for the functions and operators of such a role itself. Roles: those that are no
    superuser (it may anywhere, and is trusted), not this one, and not in `trusted`. What a role may do is what any role it is
    a member of may: it can become that one (SET ROLE) where it does not inherit from it. To be run with pg_catalog first."""
    others = f"NOT r.rolsuper AND r.rolname <> ALL (pg_catalog.array_append(ARRAY[{', '.join(map(_text, trusted))}]::name[], current_user))"
    return ("SELECT why FROM (SELECT 1 AS n, pg_catalog.concat('c', s.nspname) AS why FROM pg_catalog.pg_namespace s, pg_catalog.pg_roles r "
            f"WHERE s.nspname = ANY (pg_catalog.current_schemas(true)) AND r.rolcanlogin AND {others} "
            f"AND {_may(_SCHEMA)} "
            "UNION ALL SELECT 2, pg_catalog.concat('o', s.nspname) FROM pg_catalog.pg_namespace s JOIN (SELECT pronamespace AS s, "
            "proowner AS o FROM pg_catalog.pg_proc UNION ALL SELECT oprnamespace, oprowner FROM pg_catalog.pg_operator) x "
            "ON x.s = s.oid JOIN pg_catalog.pg_roles r ON r.oid = x.o WHERE s.nspname = ANY (pg_catalog.current_schemas(false)) "
            f"AND s.nspname <> 'pg_catalog'::name AND {others} "
            "UNION ALL SELECT 3, pg_catalog.concat('m', e.name) FROM (SELECT CASE WHEN i[1] = '$user'::text THEN current_user::text "
            "ELSE i[1] END AS name FROM pg_catalog.unnest(pg_catalog.string_to_array(pg_catalog.current_setting('search_path'), "
            "','::text)) u(part), LATERAL pg_catalog.parse_ident(u.part) i) e WHERE e.name <> 'pg_temp'::text AND NOT EXISTS (SELECT "
            "FROM pg_catalog.pg_namespace s WHERE s.nspname = e.name::name) AND EXISTS (SELECT FROM pg_catalog.pg_roles r WHERE "
            f"r.rolcanlogin AND {others} AND {_may(_DATABASE)}) "
            f"UNION ALL SELECT 4, pg_catalog.concat('t', s.nspname, '.', c.relname) FROM {_TABLES} JOIN pg_catalog.pg_roles r "
            f"ON r.oid = c.relowner WHERE {others} "
            f"UNION ALL SELECT 5, pg_catalog.concat('g', s.nspname, '.', c.relname) FROM {_TABLES}, pg_catalog.pg_roles r "
            f"WHERE r.rolcanlogin AND {others} AND {_may(_TABLE)} "
            "UNION ALL SELECT 6, pg_catalog.concat('f', s.nspname, '.', c.relname) FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c "
            "ON c.oid = t.tgrelid JOIN pg_catalog.pg_namespace s ON s.oid = c.relnamespace JOIN pg_catalog.pg_proc p ON p.oid = t.tgfoid "
            f"JOIN pg_catalog.pg_roles r ON r.oid = p.proowner WHERE {others} "
            "UNION ALL SELECT 7, pg_catalog.concat('d', s.nspname, '.', p.proname) FROM pg_catalog.pg_depend d JOIN pg_catalog.pg_proc p "
            "ON p.oid = d.refobjid AND d.refclassid = 'pg_catalog.pg_proc'::regclass::oid JOIN pg_catalog.pg_namespace s "
            f"ON s.oid = p.pronamespace JOIN pg_catalog.pg_roles r ON r.oid = p.proowner WHERE {others} AND NOT EXISTS (SELECT FROM "
            "(SELECT 'pg_catalog.pg_proc'::regclass::oid, oid, proowner FROM pg_catalog.pg_proc UNION ALL SELECT "
            "'pg_catalog.pg_operator'::regclass::oid, oid, oprowner FROM pg_catalog.pg_operator) x(kind, oid, owner) "
            f"JOIN pg_catalog.pg_roles r ON r.oid = x.owner WHERE x.kind = d.classid AND x.oid = d.objid AND {others})"
            ") w ORDER BY n, why LIMIT 1")


_SCHEMA, _DATABASE, _TABLE = ("pg_catalog.has_schema_privilege(g.oid, s.oid, 'CREATE')", "pg_catalog.has_database_privilege(g.oid, "
                            "pg_catalog.current_database(), 'CREATE')", "pg_catalog.has_table_privilege(g.oid, c.oid, 'TRIGGER')")


def _may(what: str) -> str:
    """The role r may `what`, which is asked of a role g: as itself, or as a role it is a member of."""
    return f"EXISTS (SELECT FROM pg_catalog.pg_roles g WHERE pg_catalog.pg_has_role(r.oid, g.oid, 'MEMBER') AND {what})"


# the tables, views and the like of the database. Not the temporary ones: only the session that made one can write to it
_TABLES = ("pg_catalog.pg_class c JOIN pg_catalog.pg_namespace s ON s.oid = c.relnamespace AND c.relkind = ANY ('{r,p,v,m,f}'::\"char\"[]) "
           "AND c.relpersistence <> 't'::\"char\"")


_WHY = {"c": "another role may make functions in the schema {0}, where the SQL run with {1} looks: they would run as its role. "
             "Take that from them (REVOKE CREATE ON SCHEMA {0})",
        "o": "a function or operator in the schema {0}, where the SQL run with {1} looks, belongs to another role: it could run as "
             "the role of {1}. Drop what the other roles made there, or give it to that role, and see that they may make no more",
        "m": "the search path of the role of {1} names {0}, which is no schema, and another role may make schemas in the database "
             "(CREATE ON DATABASE): what it would put there would run as the role of {1}",
        "t": "{0} belongs to another role, which may put a trigger on it: that would run as the role of {1} when it writes there. "
             "Give the tables of the database to the role of snapshot_credential_ref (ALTER TABLE {0} OWNER TO ...)",
        "g": "another role may put a trigger on {0} (TRIGGER): that would run as the role of {1} when it writes there. Take that "
             "from them (REVOKE TRIGGER ON {0} FROM ...)",
        "f": "a trigger on {0} calls a function of another role: it runs as the role of {1} when it writes there. Drop the trigger, "
             "or give its function to the role of snapshot_credential_ref",
        "d": "{0}, a function of another role, is used by something of the database that is not that role's (a default, a constraint, "
             "an index, a view, a domain, an operator, ...): it would run as the role of {1}. Give it to the role of snapshot_credential_ref, or drop what uses it"}


def unsafe_path(login: Login, reference: str, trusted: Sequence[str] = ()) -> str | None:
    """Why the script and the queries that are signed as they are could run a function of another role as this one, or None."""
    found = run_sql(login, _unsafe(trusted) + ";", read_only=True).strip()
    return _WHY[found[0]].format(found[1:], reference) if found else None


def is_superuser(login: Login) -> bool:
    return run_sql(login, "SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname = current_user;", read_only=True).strip() != "f"


def _text(value: str) -> str:
    if "\0" in value:
        raise ValueError("a text of the seed manifest has a NUL")
    return "'" + value.replace("'", "''") + "'"


def _table(name: str) -> str:
    """`table` or `schema.table`, quoted."""
    parts = name.split(".")
    if len(parts) > 2 or not all(parts) or "\0" in name:
        raise ValueError(f"{name!r} is not the name of a table")
    return ".".join('"' + part.replace('"', '""') + '"' for part in parts)


def _list(values: Iterable[str]) -> str:
    """A JSON array, as a text of SQL."""
    found = list(values)
    if any("\0" in value for value in found):
        raise ValueError("a text of the seed manifest has a NUL")
    return _text(json.dumps(found, ensure_ascii=False))


def _key(table: str) -> str:
    """The query for the name of the column that is the table's primary key, when it is one column."""
    return ("SELECT a.attname FROM pg_catalog.pg_index i JOIN pg_catalog.pg_attribute a ON a.attrelid = i.indrelid "
            f"AND a.attnum = i.indkey[0] WHERE i.indrelid = {_text(_table(table))}::pg_catalog.regclass::pg_catalog.oid "
            "AND i.indisprimary AND i.indnkeyatts = 1")


def _there(table: str, nth: int) -> str:
    """A line for each id of the nth list of vch.seeds: t or f, whether a row has it as its primary key; k: the table has none
    of one column. The ids are sent once, as a setting: a command may not be long."""
    return (f"SELECT CASE WHEN k.name IS NULL THEN 'k' WHEN EXISTS (SELECT 1 FROM {_table(table)} t WHERE pg_catalog.to_jsonb(t) ->> k.name = s.id) "
            f"THEN 't' ELSE 'f' END FROM jsonb_array_elements_text(pg_catalog.current_setting('vch.seeds')::jsonb -> {nth}) WITH ORDINALITY s(id, n) "
            f"CROSS JOIN (SELECT ({_key(table)})::text) k(name) ORDER BY s.n;")


def _rows(table: str) -> str:
    """How many rows of the table have one of the ids of vch.seeds in a column, and their hash."""
    return (f"SELECT {_text(table)}, count(*), encode(sha256(convert_to(coalesce(string_agg(r, chr(10) ORDER BY r COLLATE \"C\"), ''), "
            f"'UTF8'::name)), 'hex') FROM (SELECT pg_catalog.to_jsonb(t)::text AS r FROM {_table(table)} t WHERE EXISTS (SELECT 1 FROM "
            "jsonb_each_text(pg_catalog.to_jsonb(t)) f WHERE f.value IN (SELECT i.id FROM jsonb_array_elements("
            "current_setting('vch.seeds')::jsonb) l(ids), jsonb_array_elements_text(l.ids) i(id)))) s;")


class LocalPostgresState:
    """The seeds of a local PostgreSQL, which a script puts back. `use` says which; it is asked before the others."""

    def __init__(self, secrets: SecretStore, sql_dir: Path) -> None:
        self._secrets, self._sql_dir = secrets, sql_dir
        self._it: Mapping[str, Any] = {}

    def use(self, database: Mapping[str, Any]) -> None:
        self._it = database

    def refusal(self, job: Mapping[str, Any]) -> str | None:
        """cannot_restore, and why a job cannot start here: what it runs could be a function of another role."""
        why = self.cannot_restore(job)
        if why is None:
            try:
                if self._it.get("oracle_query") is not None:
                    # for a start only: putting the target back does not ask the query, and must not wait for its file
                    _command(self._oracle_sql(), trusted=self._trusted())
                ours = self._login("snapshot_credential_ref")
                oracle = self._login("oracle_readonly_credential_ref")
                why = unsafe_path(ours, "snapshot_credential_ref") or unsafe_path(oracle, "oracle_readonly_credential_ref", [ours.user])
                if why is None and self._it.get("oracle_query") is not None and is_superuser(oracle):
                    # a query of the seed manifest is run as it: one that can write is not what docs/03 section 7.6 means
                    why = "the role of oracle_readonly_credential_ref is a superuser: the oracle query of the testcase is not run as one"
            except (ValueError, OSError) as error:
                return str(error)
        return why

    def cannot_restore(self, job: Mapping[str, Any]) -> str | None:
        if self._it["reset"].get("method") != "seed_script":
            return "reset.method of the seed manifest is not seed_script: seeds are put back by their script here"
        try:
            psql()
            self._login("snapshot_credential_ref")
            self._login("oracle_readonly_credential_ref")
            _command(self._sql(self._it["reset"]["script_sha256"]), signed=True)
            _command(self._rows_sql(), trusted=self._trusted())
        except ValueError as error:
            return str(error)
        return None

    def _login(self, reference: str) -> Login:
        access = self._it["db_access"]
        return login_of(self._secrets, access[reference], access["endpoint"], self._it["excluded_hosts"])

    def _trusted(self) -> list[str]:
        """Whose functions the oracle may run, beside its own: those of the role of the snapshots."""
        return [self._login("snapshot_credential_ref").user]

    def _sql(self, digest: str | None) -> str:
        """The file with this hash, or ValueError."""
        named = _SHA256.fullmatch(digest or "")
        if named is None:
            raise ValueError("the seed manifest has no script_sha256 of its reset script")
        path = self._sql_dir / f"{named[1]}.sql"
        data = read_private(path, "the SQL file", MAX_SQL)
        if hashlib.sha256(data).hexdigest() != named[1]:
            raise ValueError(f"{path}: the content does not have that hash: it is not the one the seed manifest names")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError(f"{path}: the SQL file is not UTF-8") from None
        if "\0" in text:
            raise ValueError(f"{path}: the SQL file has a NUL")
        return text

    def _by_table(self) -> dict[str, list[str]]:
        """The keys of the seeds, by their table."""
        found: dict[str, list[str]] = {}
        for key, seed in self._it["seeds"].items():
            found.setdefault(seed["table"], []).append(key)
        return found

    def _tables(self) -> list[str]:
        return sorted({*self._it["db_access"]["oracle_tables"], *self._by_table()})

    def _rows_sql(self) -> str:
        """A line for each seed (_there), one for each table (_rows), and the answer of the verify query."""
        seeds, query = self._it["seeds"], self._it["verify_query"]
        if query is None:
            raise ValueError("reset.verify_query_id of the seed manifest names none of its oracle_queries")
        by_table = self._by_table()
        there = [_there(table, nth) for nth, table in enumerate(by_table)]
        lists = [[seeds[key]["id"] for key in keys] for keys in by_table.values()]
        _list(sum(lists, []))                                           # a NUL in one of them is refused
        ids = _text(json.dumps(lists, ensure_ascii=False))
        given = f"({', '.join(map(_text, query['params']))})" if query["params"] else ""
        verify = self._sql(query["sql_sha256"]).strip().rstrip(";")
        return "\n".join([f"SET vch.seeds = {ids};", *there, *map(_rows, self._tables()),
                          f"PREPARE vch_verify AS {verify}\n;", f"EXECUTE vch_verify{given};"])

    def resource(self) -> str:
        """The cluster and the database, by the numbers they have whatever their address. ValueError when the two credentials
        of the ROE do not lead to the same one: what is checked would not be what was reset."""
        name = "SELECT pg_catalog.concat('postgresql:', system_identifier, '/', (SELECT oid FROM pg_catalog.pg_database " \
               "WHERE datname = pg_catalog.current_database())) FROM pg_catalog.pg_control_system()"
        seen = {run_sql(self._login(ref), name, read_only=True).strip() for ref in ("snapshot_credential_ref", "oracle_readonly_credential_ref")}
        if len(seen) != 1:
            raise ValueError("the credentials of db_access lead to different databases")
        return seen.pop()

    def not_ours(self) -> str | None:
        proof = self._it["ownership_proof"] or {}
        if proof.get("method") != "db_comment":
            return "only its comment (db_comment) shows whose a database is here"
        if comment_is(self._login("oracle_readonly_credential_ref"), ownership_token(self._secrets, proof["token_ref"])):
            return None
        return "the comment of the database the credentials lead to is not the token of this engagement"

    def _put_back(self) -> str:
        """Run the script; the hash of what the seeds are then."""
        try:
            run_sql(self._login("snapshot_credential_ref"), self._sql(self._it["reset"]["script_sha256"]), read_only=False, signed=True)
        except OSError as error:
            if UNSAFE_STATE in str(error):
                raise ValueError("the reset script was not run: a function of another role could have run as the role of "
                                 "snapshot_credential_ref (the job would be refused now, and says why)") from None
            raise
        try:
            answer = run_sql(self._login("oracle_readonly_credential_ref"), self._rows_sql(), read_only=True,
                             trusted=self._trusted())
        except OSError as error:
            if UNSAFE_STATE in str(error):
                raise ValueError("the seeds were not checked: a function of another role could have run as the role of "
                                 "oracle_readonly_credential_ref (the job would be refused now, and says why)") from None
            raise
        seeds, said = [key for keys in self._by_table().values() for key in keys], answer.splitlines()
        if len(said) < len(seeds) + len(self._tables()):
            raise ValueError("psql did not show every result: what the seeds are is not known")
        no_key = sorted({self._it["seeds"][key]["table"] for key, there in zip(seeds, said, strict=False) if there == "k"})
        if no_key:
            raise ValueError(f"the tables {no_key} have no primary key of one column: whether their seeds are there cannot be told")
        missing = [key for key, there in zip(seeds, said, strict=False) if there != "t"]
        if missing:
            raise ValueError(f"the reset script does not make the seeds {missing}")
        return "sha256:" + hashlib.sha256(answer.encode()).hexdigest()

    def _oracle_sql(self) -> str:
        """The oracle query of the testcase, as one statement with its parameters. PREPARE takes one statement and no more."""
        query = self._it["oracle_query"]
        given = f"({', '.join(map(_text, query['params']))})" if query["params"] else ""
        asked = self._sql(query["sql_sha256"]).strip().rstrip(";")
        return f"PREPARE vch_oracle AS {asked}\n;\nEXECUTE vch_oracle{given};"

    def oracle(self) -> str:
        """The hash of what the oracle query answers now. What it answers stays here: a count is one number, and the rows
        of a row_hash query are hashed as they come."""
        query = self._it["oracle_query"]
        try:
            answer = run_sql(self._login("oracle_readonly_credential_ref"), self._oracle_sql(), read_only=True, trusted=self._trusted())
        except OSError as error:
            if UNSAFE_STATE in str(error):
                raise ValueError("the oracle query was not run: a function of another role could have run as the role of "
                                 "oracle_readonly_credential_ref (the job would be refused now, and says why)") from None
            raise
        if query["returns"] == "count" and not re.fullmatch(r"[0-9]{1,18}", answer.strip()):
            raise ValueError(f"the oracle query {query['id']} returns a count, and did not answer one number")
        return "sha256:" + hashlib.sha256(answer.encode()).hexdigest()

    def setup_seeds(self) -> str:
        first, second = self._put_back(), self._put_back()
        if first != second:
            raise ValueError("the reset script leaves other rows the second time: whether it put the seeds back could not be told")
        return second

    def reset_seeds(self, fingerprint: str | None) -> None:
        if self._put_back() != fingerprint:
            raise ValueError("the rows of the seeds are not those from before the job")
