# SPDX-License-Identifier: Apache-2.0
"""Snapshots of a local PostgreSQL (docs/03 section 7.6, docs/08 section 11.6; #317): what puts the whole database back after
an S2 job, and after the restore drill that shows beforehand that it can be put back.

A snapshot is what `pg_dump` writes, a file in the folder VIBECHECK_Z3_SNAPSHOT_DIR names that only we can read. It holds all
the data of the database and is not encrypted; it is deleted once the database was seen to be as it was (discard). Its
reference is its hash, compared before it is restored. `pg_restore` puts it back in one transaction: it works, or nothing
is changed. Extensions stay as they are, as only a superuser may drop most of them: with the schemas
they are in and the rows of their configuration tables, which a restore can neither drop nor empty.

The checksum is the hash of the whole database as SQL: definitions, rows, sequences and permissions, so also of what a
restore does not undo, a table that is new since the snapshot. It is the same after a restore, as the rows then lie in
the order they were dumped in.

Who else is connected is asked of the server. The roles of the application under test (ROE db_access.application_roles) are
expected; any other session, and a transaction that is prepared, is somebody whose writes a restore would undo.

What the application may have left in the database is not run as us: see snapshot.local_postgres. A superuser as the role of
the snapshots is refused, as anything that got past that would reach the computer of the database.

No credential is on a command line, and of an error only what quotes no row is told."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from pathlib import Path
from typing import Any, BinaryIO

from ..keys.secret_store import SecretStore, open_private
from .service import CannotSnapshot
from .local_postgres import APPLICATION, LocalPostgresState, Login, _key, _list, _table, _text, end_session, is_superuser, run_sql, session_environment

SNAPSHOT_DIR_ENV = "VIBECHECK_Z3_SNAPSHOT_DIR"
TOOL_SECONDS = 600.0
LOCK_SECONDS = 30
OURS_TURNS, OURS_SECONDS = 10, 0.2          # a session of ours that ended is shown for a moment
_CHUNK = 1024 * 1024
_REF = re.compile(r"sha256:([0-9a-f]{64})")
_EXTENSION = re.compile(rb"\d+; \d+ \d+ (?:EXTENSION - |COMMENT - EXTENSION )")
# what an error may say: names of objects, never a value of a row
_SAFE = re.compile(r"must be owner of [\w ]+|must be superuser[\w ]*|must be able to SET ROLE|permission denied for [\w ]+"
                   r"|because other objects depend on it|canceling statement due to lock timeout|server version mismatch"
                   r"|query would be affected by row-level security policy")


def tool(name: str) -> str:
    found = shutil.which(name)
    if found is None:
        raise ValueError(f"{name} (it comes with PostgreSQL) is not on the PATH")
    return found


def private_folder(path: Path) -> Path:
    """The folder of the snapshots, or ValueError unless it is one that only we can open."""
    try:
        seen = path.lstat()
    except OSError as error:
        raise ValueError(f"{path}: the folder of the snapshots cannot be used: {error.strerror}") from error
    if not stat.S_ISDIR(seen.st_mode):
        raise ValueError(f"{path}: the folder of the snapshots is not a folder")
    if sys.platform != "win32" and (seen.st_uid != os.geteuid() or stat.S_IMODE(seen.st_mode) & 0o077):
        raise ValueError(f"{path}: the folder of the snapshots must belong to the user that runs this, and only that user may "
                         "open it (chmod 700)")
    return path


def _run_tool(login: Login, name: str, arguments: Sequence[str], sink: Callable[[bytes], object]) -> None:
    """Run a tool of PostgreSQL on the database; what it writes goes to `sink`. OSError when it fails, TimeoutError after
    TOOL_SECONDS: what the server still does for it is ended then."""
    session, late = f"{APPLICATION}-{os.urandom(8).hex()}", threading.Event()
    with tempfile.TemporaryFile() as said:
        process = subprocess.Popen([tool(name), "--no-password", *arguments], env=session_environment(login, session),
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=said)
        assert process.stdout is not None

        def end() -> None:
            late.set()
            process.kill()
        timer = threading.Timer(TOOL_SECONDS, end)
        timer.start()
        try:
            while chunk := process.stdout.read(_CHUNK):
                sink(chunk)
            code = process.wait()
        except BaseException:
            process.kill()
            process.wait()
            end_session(login, session)
            raise
        finally:
            timer.cancel()
            process.stdout.close()
        if late.is_set():
            end_session(login, session)
            raise TimeoutError(f"{name} did not end within {TOOL_SECONDS:g} seconds")
        if code != 0:
            said.seek(0)
            known = _SAFE.search(said.read(_CHUNK).decode("utf-8", "replace"))
            raise OSError(f"{name} failed ({known[0] if known else f'exit {code}'})")


def checksum_of(login: Login) -> str:
    """The hash of everything in the database."""
    digest = hashlib.sha256()
    _run_tool(login, "pg_dump", ["--format=plain", f"--lock-wait-timeout={LOCK_SECONDS}s", *_same_key()], digest.update)
    return f"sha256:{digest.hexdigest()}"


def _same_key() -> list[str]:
    """Newer minor versions write a random word into the SQL, for psql; here it has to be the same each time."""
    done = subprocess.run([tool("pg_dump"), "--help"], env={k: os.environ[k] for k in ("PATH", "SYSTEMROOT") if k in os.environ},
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=LOCK_SECONDS, check=False)
    return ["--restrict-key=vibecheck"] if b"--restrict-key" in done.stdout else []


def dump(login: Login, folder: Path) -> str:
    """Write a snapshot into `folder`; its reference. Nothing stays there when that fails."""
    digest = hashlib.sha256()
    handle, name = tempfile.mkstemp(dir=private_folder(folder), suffix=".part")     # mode 0600
    try:
        with os.fdopen(handle, "wb") as out:
            def sink(chunk: bytes) -> None:
                digest.update(chunk)
                out.write(chunk)
            _run_tool(login, "pg_dump", ["--format=custom", f"--lock-wait-timeout={LOCK_SECONDS}s"], sink)
            out.flush()
            os.fsync(out.fileno())
        os.replace(name, folder / f"{digest.hexdigest()}.dump")
    except BaseException:
        with suppress(OSError):
            os.unlink(name)
        raise
    return f"sha256:{digest.hexdigest()}"


def file_of(folder: Path, ref: str) -> Path:
    named = _REF.fullmatch(ref)
    if named is None:
        raise ValueError(f"{ref!r} is not the reference of a snapshot")
    return private_folder(folder) / f"{named[1]}.dump"


def _hash(file: BinaryIO) -> str:
    digest = hashlib.sha256()
    while chunk := file.read(_CHUNK):
        digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


def _refuse_defaults(login: Login) -> None:
    """A dump tells permissions as they differ from those PostgreSQL gives. Tables that are made again would get the defaults
    of the database on top: the application could read what it could not read before."""
    if run_sql(login, "SELECT 1 FROM pg_catalog.pg_default_acl WHERE defaclrole = (SELECT oid FROM pg_catalog.pg_roles "
                      "WHERE rolname = current_user) LIMIT 1;",
               read_only=True).strip():
        raise CannotSnapshot("the role of snapshot_credential_ref has default privileges (ALTER DEFAULT PRIVILEGES): a restore would "
                             "give them to every table it makes again")


def _left_out(login: Login) -> set[bytes]:
    """How the entries begin, after their number, that would touch what belongs to an extension."""
    rows = run_sql(login, "SELECT pg_catalog.concat('2615 ', extnamespace, ' SCHEMA ') FROM pg_catalog.pg_extension UNION "
                          "SELECT pg_catalog.concat('0 ', pg_catalog.unnest(extconfig), ' TABLE DATA ') FROM pg_catalog.pg_extension;",
                   read_only=True)
    return {row.encode() for row in rows.splitlines()}


def _restored(line: bytes, left_out: set[bytes]) -> bool:
    entry = line.partition(b"; ")[2]
    return not _EXTENSION.match(line) and not any(entry.startswith(start) for start in left_out)


def load(login: Login, folder: Path, ref: str) -> None:
    """Put the snapshot back, all of it or nothing."""
    path = file_of(folder, ref)
    with open_private(path, "the snapshot") as file:
        if _hash(file) != ref:
            raise ValueError(f"{path}: the snapshot does not have the hash it was made with: it is not restored")
    entries, left_out = list[bytes](), _left_out(login)
    _run_tool(login, "pg_restore", ["--list", str(path)], entries.append)
    kept = b"".join(line for line in b"".join(entries).splitlines(keepends=True) if _restored(line, left_out))
    handle, name = tempfile.mkstemp(dir=folder, suffix=".list")
    try:
        with os.fdopen(handle, "wb") as out:
            out.write(kept)
        database = login.database.replace("\\", "\\\\").replace("'", "\\'")
        _run_tool(login, "pg_restore", ["--clean", "--if-exists", "--single-transaction", "--exit-on-error", f"--use-list={name}",
                                        f"--dbname=dbname='{database}'", str(path)], lambda chunk: None)
    finally:
        os.unlink(name)


def writers(login: Login, expected: Sequence[str]) -> list[str]:
    """Who else is connected to the database, but the roles in `expected`; and who left a transaction prepared."""
    asked = (f"SELECT pg_catalog.concat(CASE WHEN application_name LIKE '{APPLICATION}-%' THEN 'o' ELSE 's' END, "
             "pg_catalog.to_json(usename)) FROM pg_catalog.pg_stat_activity WHERE datname = pg_catalog.current_database() "
             "AND pid <> pg_catalog.pg_backend_pid() AND usename IS NOT NULL AND NOT usename::text IN "
             f"(SELECT pg_catalog.jsonb_array_elements_text({_list(expected)}));"
             "SELECT pg_catalog.concat('p', pg_catalog.to_json(owner)) FROM pg_catalog.pg_prepared_xacts "
             "WHERE database = pg_catalog.current_database();")
    for turn in range(OURS_TURNS):
        seen = sorted(set(run_sql(login, asked, read_only=True).splitlines()))
        if any(line[0] != "o" for line in seen) or not seen:
            break
        if turn < OURS_TURNS - 1:
            time.sleep(OURS_SECONDS)
    return [f"{'a prepared transaction' if line[0] == 'p' else 'a session'} of {line[1:]}" for line in seen]


class LocalDatabase(LocalPostgresState):
    """TargetState and DrillDriver of a local PostgreSQL. Without a folder for snapshots it only puts back seeds."""

    def __init__(self, secrets: SecretStore, sql_dir: Path, snapshot_dir: Path | None) -> None:
        super().__init__(secrets, sql_dir)
        self._snapshot_dir = snapshot_dir

    @property
    def _folder(self) -> Path:
        if self._snapshot_dir is None:
            raise ValueError(f"{SNAPSHOT_DIR_ENV} names no folder for the snapshots of the database (docs/08 section 5.3)")
        return private_folder(self._snapshot_dir)

    @property
    def _roles(self) -> list[str]:
        return list(self._it["db_access"].get("application_roles") or ())

    def refusal(self, job: Mapping[str, Any]) -> str | None:
        why = super().refusal(job)
        if why is None and job["safety_class"] == "S2":
            try:
                if is_superuser(self._login("snapshot_credential_ref")):
                    return ("the role of snapshot_credential_ref is a superuser: what the application leaves in the database could "
                            "run as it, on the computer of the database too. Use a role that owns the objects of the database")
            except (ValueError, OSError) as error:
                return str(error)
        return why

    def cannot_restore(self, job: Mapping[str, Any]) -> str | None:
        if job["safety_class"] == "S2":
            method = self._it["db_access"].get("snapshot_method")
            if method != "logical_dump":
                return f"db_access.snapshot_method is {method}: only a logical_dump can be made here"
            try:
                tool("pg_dump")
                tool("pg_restore")
                self._folder  # noqa: B018 -- it says why it cannot be used
                if self._login("snapshot_credential_ref").user in self._roles:
                    return "db_access.application_roles names the role of snapshot_credential_ref: whose session one is could not be told"
            except ValueError as error:
                return str(error)
        return super().cannot_restore(job)

    def other_writers(self) -> list[str]:
        return writers(self._login("snapshot_credential_ref"), self._roles)

    def checksum(self) -> str:
        return checksum_of(self._login("snapshot_credential_ref"))

    def snapshot(self) -> str:
        login = self._login("snapshot_credential_ref")
        _refuse_defaults(login)
        return dump(login, self._folder)

    def restore(self, snapshot_ref: str) -> None:
        load(self._login("snapshot_credential_ref"), self._folder, snapshot_ref)

    def discard(self, snapshot_ref: str) -> None:
        file_of(self._folder, snapshot_ref).unlink(missing_ok=True)

    def mutate(self) -> None:
        """Delete a seed. When none is there, or other rows need them all, change the comment of a table: a restore undoes that
        too, and the checksum is sure to show it."""
        login = self._login("snapshot_credential_ref")
        for seed in self._it["seeds"].values():
            table = _table(seed["table"])
            with suppress(OSError):                 # another row may need it: the next one will do
                if run_sql(login, f"DELETE FROM {table} t WHERE pg_catalog.to_jsonb(t) ->> ({_key(seed['table'])})::text = {_text(seed['id'])} "
                           "RETURNING 'deleted';", read_only=False).strip():
                    return
        table = _table(next(iter(self._it["seeds"].values()))["table"])
        run_sql(login, f"COMMENT ON TABLE {table} IS 'changed by the restore drill {os.urandom(8).hex()}';", read_only=False)
