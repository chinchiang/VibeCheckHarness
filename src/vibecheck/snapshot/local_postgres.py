# SPDX-License-Identifier: Apache-2.0
"""The seeds of a local PostgreSQL (docs/08 sections 5.3 and 11.6; #314): what puts them back after a job that writes, and
the comment of the database that proves whose it is (#312).

SQL is run by `psql`, which comes with PostgreSQL. It gets it with `-c`, as one string that begins with SQL: the server reads
all of it, in one transaction unless it says otherwise, and psql none of it, so a script has no `\\!` that runs a shell. No
credential is on a command line, and of an error only the SQLSTATE is told, as its text may quote a row.

The script of the seed manifest and its verify query are files named after their hash (`<64 hex>.sql`) in the folder that
VIBECHECK_Z3_SQL_DIR names. The infrastructure owner signed the hashes with the ROE; a file is compared with its hash each
time it is used.

What the seeds are is told by a hash (_fingerprint) of every row that has the id of a seed in one of its columns, in the
tables of the seeds and of db_access.oracle_tables, and of what the verify query answers. A change of another row is not
seen. A script has to leave the same rows each time: one that writes the time of day into them is refused.

Not here: snapshots, and who else is connected, which a restore of the whole database needs (#317)."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import socket
import subprocess
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from .. import safety
from ..keys.secret_store import SecretStore, read_private

SQL_DIR_ENV = "VIBECHECK_Z3_SQL_DIR"
MAX_SQL = 100_000                    # Linux takes no argument longer than 128 KiB
STATEMENT_SECONDS, PSQL_SECONDS, CONNECT_SECONDS = 30, 60.0, 5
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
        raise ValueError(f"{endpoint}: only a local database is supported (#317)")
    if safety.host_excluded(host, excluded_hosts):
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


def psql() -> str:
    found = shutil.which("psql")
    if found is None:
        raise ValueError("psql (the client of PostgreSQL) is not on the PATH")
    return found


def run_sql(login: Login, sql: str, *, read_only: bool) -> str:
    """What `sql` answers, a line for each row. OSError when nothing answers there, or a statement fails (its SQLSTATE);
    LoginFailed; TimeoutError. A server that is no longer listened to ends the statement (client_connection_check_interval,
    PostgreSQL 14)."""
    options = {"standard_conforming_strings": "on", "statement_timeout": f"{STATEMENT_SECONDS}s", "lock_timeout": f"{STATEMENT_SECONDS}s",
               "client_connection_check_interval": "1s", "TimeZone": "UTC",
               # rows a policy hides are an error, not rows that are not there
               **({"default_transaction_read_only": "on", "row_security": "off"} if read_only else {})}
    env = {name: os.environ[name] for name in ("PATH", "SYSTEMROOT") if name in os.environ} | {
        "PGHOST": login.host, "PGPORT": str(login.port), "PGUSER": login.user, "PGPASSWORD": login.password, "PGDATABASE": login.database,
        "PGOPTIONS": " ".join(f"-c {name}={value}" for name, value in options.items()), "PGCONNECT_TIMEOUT": str(CONNECT_SECONDS),
        "PGCLIENTENCODING": "UTF8", "PGAPPNAME": "vibecheck-z3", "LC_ALL": "C"}
    # a string that begins with a backslash would be a command of psql: this one never does
    command = [psql(), "-X", "-w", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=sqlstate", "-c", f"SELECT 1 WHERE false;\n{sql}"]
    try:
        done = subprocess.run(command, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=PSQL_SECONDS, check=False)
    except subprocess.TimeoutExpired:
        raise TimeoutError(f"the database did not answer within {PSQL_SECONDS:g} seconds") from None      # it would quote the SQL
    if done.returncode == 2:
        try:
            socket.create_connection((login.host, login.port), timeout=CONNECT_SECONDS).close()
        except OSError as error:
            raise OSError(f"nothing answers at the endpoint of the database ({type(error).__name__})") from None
        raise LoginFailed("the database does not accept the credential (or is not PostgreSQL 14 or later, or the database is not there)")
    if done.returncode != 0:
        state = _SQLSTATE.search(done.stderr.decode("utf-8", "replace"))
        raise OSError(f"the SQL failed ({'SQLSTATE ' + state[1] if state else f'psql exit {done.returncode}'})")
    return done.stdout.decode("utf-8")


def database_comment(login: Login) -> str:
    return run_sql(login, "SELECT coalesce(shobj_description(oid, 'pg_database'), '') FROM pg_database WHERE datname = current_database()",
                   read_only=True)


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


def _with_id(table: str, ids: Iterable[str]) -> str:
    return (f"SELECT to_jsonb(t)::text AS r FROM {_table(table)} t WHERE EXISTS (SELECT 1 FROM jsonb_each_text(to_jsonb(t)) f "
            f"WHERE f.value IN ({', '.join(map(_text, ids))}))")


class LocalPostgresState:
    """TargetState of a local PostgreSQL whose seeds a script puts back. `use` says which; it is asked before the others."""

    def __init__(self, secrets: SecretStore, sql_dir: Path) -> None:
        self._secrets, self._sql_dir = secrets, sql_dir
        self._it: Mapping[str, Any] = {}

    def use(self, database: Mapping[str, Any]) -> None:
        self._it = database

    def refusal(self, job: Mapping[str, Any]) -> str | None:
        if job["safety_class"] == "S2":
            return "an S2 job needs snapshots of the database, which wait for issue #317"
        if self._it["reset"].get("method") != "seed_script":
            return "the seeds are reset by a restore of the database, which waits for issue #317"
        try:
            psql()
            self._login("snapshot_credential_ref")
            self._login("oracle_readonly_credential_ref")
            self._sql(self._it["reset"]["script_sha256"])
            self._rows_sql()
        except ValueError as error:
            return str(error)
        return None

    def _login(self, reference: str) -> Login:
        access = self._it["db_access"]
        return login_of(self._secrets, access[reference], access["endpoint"], self._it["excluded_hosts"])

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

    def _rows_sql(self) -> str:
        """A line for each seed (t or f: it is there), one for each table, and the answer of the verify query."""
        seeds, query = self._it["seeds"], self._it["verify_query"]
        if query is None:
            raise ValueError("reset.verify_query_id of the seed manifest names none of its oracle_queries")
        tables = sorted({*self._it["db_access"]["oracle_tables"], *(seed["table"] for seed in seeds.values())})
        ids = sorted({seed["id"] for seed in seeds.values()})
        there = [f"SELECT EXISTS ({_with_id(seed['table'], [seed['id']])});" for seed in seeds.values()]
        rows = [f"SELECT {_text(table)}, count(*), encode(sha256(convert_to(coalesce(string_agg(r, chr(10) ORDER BY r COLLATE \"C\"), ''), "
                f"'UTF8')), 'hex') FROM ({_with_id(table, ids)}) s;" for table in tables]
        given = f"({', '.join(map(_text, query['params']))})" if query["params"] else ""
        verify = self._sql(query["sql_sha256"]).strip().rstrip(";")
        return "\n".join([*there, *rows, f"PREPARE vch_verify AS {verify}\n;", f"EXECUTE vch_verify{given};"])

    def resource(self) -> str:
        """The cluster and the database, by the numbers they have whatever their address. ValueError when the two credentials
        of the ROE do not lead to the same one: what is checked would not be what was reset."""
        name = "SELECT 'postgresql:' || system_identifier || '/' || (SELECT oid FROM pg_database WHERE datname = current_database()) " \
               "FROM pg_control_system()"
        seen = {run_sql(self._login(ref), name, read_only=True).strip() for ref in ("snapshot_credential_ref", "oracle_readonly_credential_ref")}
        if len(seen) != 1:
            raise ValueError("the credentials of db_access lead to different databases")
        return seen.pop()

    def _put_back(self) -> str:
        """Run the script; the hash of what the seeds are then."""
        run_sql(self._login("snapshot_credential_ref"), self._sql(self._it["reset"]["script_sha256"]), read_only=False)
        answer = run_sql(self._login("oracle_readonly_credential_ref"), self._rows_sql(), read_only=True)
        seeds = list(self._it["seeds"])
        missing = [key for key, there in zip(seeds, answer.splitlines(), strict=False) if there != "t"]
        if missing:
            raise ValueError(f"the reset script does not make the seeds {missing}")
        return "sha256:" + hashlib.sha256(answer.encode()).hexdigest()

    def setup_seeds(self) -> str:
        first, second = self._put_back(), self._put_back()
        if first != second:
            raise ValueError("the reset script leaves other rows the second time: whether it put the seeds back could not be told")
        return second

    def reset_seeds(self, fingerprint: str | None) -> None:
        if self._put_back() != fingerprint:
            raise ValueError("the rows of the seeds are not those from before the job")

    def snapshot(self) -> str:
        raise NotImplementedError("snapshots wait for issue #317")

    def restore(self, snapshot_ref: str) -> None:
        raise NotImplementedError("restores wait for issue #317")

    def checksum(self) -> str:
        raise NotImplementedError("snapshots wait for issue #317")

    def other_writers(self) -> list[str]:
        raise NotImplementedError("who else is connected is asked from issue #317 on")
