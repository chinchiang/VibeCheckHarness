# SPDX-License-Identifier: Apache-2.0
"""Idempotent SQL migration runner for Z1 metadata tables (docs/08 §4.2, §7.2; T-06; #164)."""

from __future__ import annotations

import datetime as dt
import hashlib
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..errors import StoreUnavailable

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
SCHEMA_MIGRATIONS_TABLE = "vch_schema_migrations"

EXPECTED_Z1_TABLES: tuple[str, ...] = (
    "runs",
    "run_audit_anchors",
    "gate_records",
    "gate_spot_checks",
    "blackboard_index",
    "llm_cache",
    "sandbox_jobs",
    "budget_ledger",
    "key_registry_state",
)

# docs/08 §7.2: LangGraph checkpointer tables are owned by LangGraph and must never be modified.
LANGGRAPH_RESERVED_TABLES: tuple[str, ...] = (
    "checkpoints",
    "checkpoint_blobs",
    "checkpoint_writes",
    "checkpoint_migrations",
)

_MIGRATION_FILE_RE = re.compile(r"^(\d{4})_[A-Za-z0-9_]+\.sql$")
_DDL_STATEMENT_RE = re.compile(
    r"\b(?:CREATE|ALTER|DROP|TRUNCATE)\s+(?:TABLE|INDEX)\s+(?:IF\s+(?:NOT\s+)?EXISTS\s+)?([A-Za-z_][A-Za-z0-9_]*)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class MigrationFile:
    """One numbered SQL migration file under store/migrations/."""

    version: str
    filename: str
    path: Path
    sql: str
    sha256: str


@dataclass(frozen=True)
class MigrationResult:
    """Outcome of running `vibecheck db migrate` (exit code 0 on success, 9 on StoreUnavailable)."""

    ok: bool
    exit_code: int
    applied: tuple[str, ...]
    skipped: tuple[str, ...]
    current_version: str | None
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "exit_code": self.exit_code,
            "applied": list(self.applied),
            "skipped": list(self.skipped),
            "current_version": self.current_version,
            "message": self.message,
        }


def discover_migrations(migrations_dir: Path = MIGRATIONS_DIR) -> list[MigrationFile]:
    """Discover and sort NNNN_*.sql migration files in deterministic version order."""
    if not migrations_dir.is_dir():
        raise StoreUnavailable(f"migrations directory not found: {migrations_dir}")
    found: list[MigrationFile] = []
    seen_versions: set[str] = set()
    for path in sorted(migrations_dir.iterdir(), key=lambda p: p.name):
        if not path.is_file() or path.suffix != ".sql":
            continue
        match = _MIGRATION_FILE_RE.match(path.name)
        if not match:
            continue
        version = match.group(1)
        if version in seen_versions:
            raise StoreUnavailable(f"duplicate migration version {version!r} in {migrations_dir}")
        seen_versions.add(version)
        sql = path.read_text(encoding="utf-8")
        digest = "sha256:" + hashlib.sha256(sql.encode("utf-8")).hexdigest()
        found.append(MigrationFile(version=version, filename=path.name, path=path, sql=sql, sha256=digest))
    return found


def assert_no_langgraph_ddl(sql: str, *, filename: str = "<sql>") -> None:
    """Reject any migration DDL that creates, alters, drops, or truncates a LangGraph table (§7.2)."""
    for match in _DDL_STATEMENT_RE.finditer(sql):
        table_name = match.group(1).lower()
        if table_name in LANGGRAPH_RESERVED_TABLES:
            raise StoreUnavailable(
                f"migration {filename} attempts to modify reserved LangGraph table {table_name!r} (docs/08 §7.2)"
            )


def _split_sql_statements(sql: str) -> list[str]:
    """Split a SQL script into individual statements, stripping full-line `--` comments."""
    lines = [line for line in sql.splitlines() if not line.lstrip().startswith("--")]
    cleaned = "\n".join(lines)
    return [stmt.strip() for stmt in cleaned.split(";") if stmt.strip()]


def _ensure_migrations_table(conn: Any) -> None:
    cur = conn.cursor()
    cur.execute(
        f"""
        CREATE TABLE IF NOT EXISTS {SCHEMA_MIGRATIONS_TABLE} (
            version TEXT PRIMARY KEY,
            filename TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            applied_at TEXT NOT NULL
        )
        """
    )
    conn.commit()


def _placeholder_style(conn: Any) -> str:
    return "?" if isinstance(conn, sqlite3.Connection) else "%s"


def apply_migrations_to_connection(
    conn: Any,
    *,
    migrations_dir: Path = MIGRATIONS_DIR,
    at: str | None = None,
) -> MigrationResult:
    """Apply pending SQL migrations idempotently to an open DBAPI 2.0 connection (SQLite or PostgreSQL)."""
    now_iso = at or dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    migrations = discover_migrations(migrations_dir)
    _ensure_migrations_table(conn)

    cur = conn.cursor()
    cur.execute(f"SELECT version, filename, sha256 FROM {SCHEMA_MIGRATIONS_TABLE} ORDER BY version ASC")
    existing: dict[str, tuple[str, str]] = {str(row[0]): (str(row[1]), str(row[2])) for row in cur.fetchall()}

    applied: list[str] = []
    skipped: list[str] = []
    ph = _placeholder_style(conn)

    for mig in migrations:
        assert_no_langgraph_ddl(mig.sql, filename=mig.filename)
        if mig.version in existing:
            prev_name, prev_sha = existing[mig.version]
            if prev_sha != mig.sha256:
                raise StoreUnavailable(
                    f"migration {mig.version} ({mig.filename}) checksum mismatch: "
                    f"recorded {prev_sha} ({prev_name}) != current {mig.sha256}"
                )
            skipped.append(mig.filename)
            continue

        for stmt in _split_sql_statements(mig.sql):
            cur.execute(stmt)
        cur.execute(
            f"INSERT INTO {SCHEMA_MIGRATIONS_TABLE} (version, filename, sha256, applied_at) "
            f"VALUES ({ph}, {ph}, {ph}, {ph})",
            (mig.version, mig.filename, mig.sha256, now_iso),
        )
        conn.commit()
        applied.append(mig.filename)

    current_version = migrations[-1].version if migrations else (max(existing) if existing else None)
    msg = (
        f"applied {len(applied)} migration(s), skipped {len(skipped)} (current={current_version})"
        if applied
        else f"database up to date ({len(skipped)} migration(s) already applied, current={current_version})"
    )
    return MigrationResult(
        ok=True,
        exit_code=0,
        applied=tuple(applied),
        skipped=tuple(skipped),
        current_version=current_version,
        message=msg,
    )


def apply_migrations(
    db_path: Path,
    *,
    migrations_dir: Path = MIGRATIONS_DIR,
    at: str | None = None,
) -> MigrationResult:
    """Open a SQLite database at db_path and apply all pending Z1 SQL migrations idempotently."""
    try:
        if db_path.exists() and db_path.is_dir():
            raise StoreUnavailable(f"database path is a directory, not a file: {db_path}")
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db_path))
        try:
            return apply_migrations_to_connection(conn, migrations_dir=migrations_dir, at=at)
        finally:
            conn.close()
    except StoreUnavailable as exc:
        return MigrationResult(
            ok=False,
            exit_code=9,
            applied=(),
            skipped=(),
            current_version=None,
            message=str(exc),
        )
    except (OSError, sqlite3.Error) as exc:
        return MigrationResult(
            ok=False,
            exit_code=9,
            applied=(),
            skipped=(),
            current_version=None,
            message=f"StoreUnavailable: {exc}",
        )
