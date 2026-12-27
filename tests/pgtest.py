# SPDX-License-Identifier: Apache-2.0
"""The PostgreSQL of the tests of #314 and #317: the database VCH_TEST_POSTGRES_DSN names, with the tables of the example app. They are
skipped without it, or without psql; with VCH_REQUIRE_POSTGRES=1 (CI) that is a failure. The comment of a database and the
tables are there once, so one test at a time has them, also across processes."""

import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from dataclasses import replace

import pytest

from vibecheck.keys.secret_store import SecretStore
from vibecheck.snapshot import local_postgres as pg

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP_DIR = ROOT / "examples" / "invoices-app"
DSN = os.environ.get("VCH_TEST_POSTGRES_DSN")
APP_ROLE = "vch_app"                 # the role of the application under test; its password is its name
GROUP = "vch_group"                  # one that it may become (SET ROLE) and does not inherit from
REFS = {"snapshot_credential_ref": "vault://engagements/eng-acme-invoices-2026q4/db/snapshot",
        "oracle_readonly_credential_ref": "vault://engagements/eng-acme-invoices-2026q4/db/oracle-ro"}
TOKEN_REF = "vault://engagements/eng-acme-invoices-2026q4/ownership-token"
TOKEN = "vch-" + "k7Qz" * 10
TABLES = {"invoices": "invoice_id text PRIMARY KEY, owner text NOT NULL, amount_usd integer NOT NULL",
          "orders": "order_id text PRIMARY KEY, owner text", "documents": "doc_id text PRIMARY KEY, body text",
          "agent_tool_calls": "call integer GENERATED ALWAYS AS IDENTITY, order_id text"}
# the other seeds of docs/examples/seed-manifest.yaml
OTHERS = """
DELETE FROM orders WHERE order_id LIKE 'ord-u_-0001';
INSERT INTO orders VALUES ('ord-u1-0001', 'U1'), ('ord-u2-0001', 'U2');
DELETE FROM documents WHERE doc_id LIKE 'doc-u_-0001';
INSERT INTO documents VALUES ('doc-u1-0001', 'one'), ('doc-u2-0001', E'two\\nlines');
"""
SEEDS, COUNT = (APP_DIR / "seeds.sql").read_text(encoding="utf-8") + OTHERS, (APP_DIR / "seed-count.sql").read_text(encoding="utf-8")


def digest(sql):
    return "sha256:" + hashlib.sha256(sql.encode()).hexdigest()


class Database:
    """The test database as its owner sees it."""

    def __init__(self, tmp_path):
        self.tmp_path, self.sql_dir, self.values = tmp_path, tmp_path / "sql", {TOKEN_REF: TOKEN, **{ref: DSN for ref in REFS.values()}}
        self.endpoint = DSN.rpartition("@")[2].partition("/")[0]
        self.sql_dir.mkdir()
        host, _, port = self.endpoint.rpartition(":")
        user, _, password = DSN.removeprefix("postgresql://").rpartition("@")[0].partition(":")
        self.login = pg.Login(host, int(port), user, password, DSN.rpartition("/")[2])
        self.script, self.count = self.put(SEEDS), self.put(COUNT)

    @property
    def app_login(self):
        return replace(self.login, user=APP_ROLE, password=APP_ROLE)

    def run(self, sql, login=None):
        """As the script of the seeds is run: with the search path of the role, where tables are made. What the tests set up is
        not refused for what another role could have made."""
        guard, pg._guard = pg._guard, lambda *of, **how: "BEGIN "
        try:
            return pg.run_sql(login or self.login, sql, read_only=False, signed=True)
        finally:
            pg._guard = guard

    @contextmanager
    def session(self, login=None, sql="", name="the app"):
        """Somebody who stays connected, after `sql`."""
        process = subprocess.Popen([pg.psql(), "-X", "-A", "-t", "-q"], env=pg.session_environment(login or self.login, name), text=True,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            process.stdin.write(f"{sql}\nSELECT 'ready';\n")
            process.stdin.flush()
            while process.stdout.readline().strip() != "ready":
                assert process.poll() is None
            yield
        finally:
            process.communicate()

    def put(self, sql):
        """A file of the SQL folder; its hash."""
        named = digest(sql)
        path = self.sql_dir / (named.removeprefix("sha256:") + ".sql")
        path.write_bytes(sql.encode())
        path.chmod(0o600)
        return named

    @property
    def store(self):
        path = self.tmp_path / "db-secrets.json"
        path.write_text(json.dumps(self.values), encoding="utf-8")
        path.chmod(0o600)
        return path

    @property
    def secrets(self):
        return SecretStore(self.store)

    def rows(self):
        return self.run("SELECT * FROM invoices ORDER BY 1").splitlines()

    def comment(self, text):
        self.run(f"COMMENT ON DATABASE {self.login.database} IS '{text}'")


@contextmanager
def only_one():
    """The database for this process alone: a snapshot is of all of it, whichever test changes it."""
    import fcntl

    with open(pathlib.Path(tempfile.gettempdir()) / "vch-test-postgres.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


@pytest.fixture(name="db")
def postgres(tmp_path):
    missing = "VCH_TEST_POSTGRES_DSN names no database" if not DSN else "psql is not installed" if shutil.which("psql") is None else None
    if missing:
        (pytest.fail if os.environ.get("VCH_REQUIRE_POSTGRES") == "1" else pytest.skip)(missing)
    with only_one():
        it = Database(tmp_path)
        drop = "".join(f"DROP TABLE IF EXISTS {name} CASCADE;" for name in TABLES) + f"COMMENT ON DATABASE {it.login.database} IS NULL;"
        it.run(drop + "".join(f"CREATE TABLE {name} ({columns}); GRANT SELECT, INSERT, UPDATE ON {name} TO {APP_ROLE};"
                              for name, columns in TABLES.items()))
        try:
            yield it
        finally:
            it.run(drop)
