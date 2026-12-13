# SPDX-License-Identifier: Apache-2.0
"""Self-contained wheel-safe W0/W1 scanner and MVP-0a fallback backend (Phase 2 C-1/C-2: zero dependency on tools/vchlib)."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import html
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..keys.canonical import content_hash
from ..models import validate_record

_SKIP_DIRS: frozenset[str] = frozenset({".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"})
_LANG_BY_EXT: dict[str, str] = {
    ".py": "python",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".sql": "sql",
    ".json": "json",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".prisma": "prisma",
}
_MANIFEST_ECOSYSTEM: dict[str, str] = {
    "pyproject.toml": "pypi",
    "requirements.txt": "pypi",
    "package.json": "npm",
    "pom.xml": "maven",
    "go.mod": "go",
    "Cargo.toml": "cargo",
}
_CREATE_TABLE_RE = re.compile(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:[\w\"']+\.)?\"?([A-Za-z_][A-Za-z0-9_]*)\"?", re.IGNORECASE)
_ENABLE_RLS_RE = re.compile(r"ALTER\s+TABLE\s+(?:[\w\"']+\.)?\"?([A-Za-z_][A-Za-z0-9_]*)\"?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY", re.IGNORECASE)
_SECRET_LINE_RE = re.compile(r"\b(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")


@dataclass(frozen=True)
class BuiltinW0Output:
    """Wheel-safe W0Output implementation conforming to `vibecheck.runs.w0.W0Output`."""

    inventory: dict[str, Any]
    redaction_map: dict[str, Any]
    target_dir: Path


@dataclass(frozen=True)
class BuiltinToolLocation:
    """Wheel-safe ToolLocation conforming to `vibecheck.runs.w1.ToolLocation`."""

    file: str
    line_start: int
    symbol: str | None = None


@dataclass(frozen=True)
class BuiltinToolResult:
    """Wheel-safe ToolResult conforming to `vibecheck.runs.w1.ToolResult`."""

    adapter: str
    tool_version: str
    rule_id: str
    cwe: tuple[str, ...]
    cwe_bucket: str | None
    location: BuiltinToolLocation | None
    sarif_ref: str | None
    message: str = ""


def _sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _hmac_hex(key: bytes, value: str) -> str:
    return "hmac-sha256:" + hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()


def scan_inventory_builtin(
    target_dir: Path,
    *,
    run_id: str,
    repo_commit: str,
    generated_at: dt.datetime,
    hmac_key: bytes,
    hmac_key_ref: str,
    build_provenance: str | None = None,
) -> BuiltinW0Output:
    """Deterministic wheel-safe W0 inventory + redaction-map scanner (no tools/vchlib dependency)."""
    _ = build_provenance
    root = Path(target_dir).resolve()
    ts_str = generated_at.isoformat(timespec="seconds")

    files_entries: list[dict[str, Any]] = []
    manifests_entries: list[dict[str, Any]] = []
    redaction_entries: list[dict[str, Any]] = []
    tables_found: dict[str, dict[str, Any]] = {}
    rls_enabled_tables: set[str] = set()
    rd_seq = 0

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(root).parts
        if any(p in _SKIP_DIRS for p in rel_parts):
            continue
        rel = path.relative_to(root).as_posix()
        raw = path.read_bytes()
        lang = _LANG_BY_EXT.get(path.suffix.lower())
        files_entries.append({
            "path": rel,
            "sha256": _sha256_bytes(raw),
            "language": lang,
            "bytes": len(raw),
            "excluded": False,
            "exclude_reason": None,
        })
        eco = _MANIFEST_ECOSYSTEM.get(path.name)
        if eco is not None:
            manifests_entries.append({"path": rel, "ecosystem": eco})
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue

        if path.suffix.lower() == ".sql":
            for lineno, line in enumerate(text.splitlines(), start=1):
                for m in _CREATE_TABLE_RE.finditer(line):
                    tname = m.group(1)
                    tables_found.setdefault(tname, {
                        "schema": "public",
                        "name": tname,
                        "rls_enabled": False,
                        "policies": [],
                        "source": {"file": rel, "line": lineno},
                    })
                for m in _ENABLE_RLS_RE.finditer(line):
                    rls_enabled_tables.add(m.group(1))

        for lineno, line in enumerate(text.splitlines(), start=1):
            for m in _SECRET_LINE_RE.finditer(line):
                rd_seq += 1
                redaction_entries.append({
                    "redaction_id": f"RD-{rd_seq:03d}",
                    "file": rel,
                    "line": lineno,
                    "col_start": m.start() + 1,
                    "col_end": m.end() + 1,
                    "kind": "secret",
                    "detector": "betterleaks:scan",
                    "value_hmac": _hmac_hex(hmac_key, m.group(1)),
                    "placeholder": f"<REDACTED:SECRET_{rd_seq}>",
                })

    db_tables: list[dict[str, Any]] = []
    for idx, tname in enumerate(sorted(tables_found), start=1):
        row = dict(tables_found[tname])
        row["table_id"] = f"TBL-{idx:03d}"
        row["rls_enabled"] = tname in rls_enabled_tables
        db_tables.append(row)

    redaction_map: dict[str, Any] = {
        "run_id": run_id,
        "repo_commit": repo_commit,
        "created_at": ts_str,
        "hash_alg": "hmac-sha256",
        "hmac_key_ref": hmac_key_ref,
        "entries": redaction_entries,
    }
    validate_record("redaction-map", redaction_map)
    rm_hash = content_hash(redaction_map)

    inventory: dict[str, Any] = {
        "run_id": run_id,
        "repo_commit": repo_commit,
        "generated_at": ts_str,
        "files": files_entries,
        "manifests": manifests_entries,
        "frameworks": [],
        "endpoints": [],
        "llm_integrations": [],
        "db": {
            "engine": "postgres" if db_tables else None,
            "tables": db_tables,
            "functions": [],
            "storage_buckets": [],
        },
        "auth": {
            "providers": [],
            "middleware": [],
            "roles": [],
        },
        "env_vars": [],
        "blind_spots": [],
        "features": [],
        "redaction_map_ref": rm_hash,
        "sbom_ref": None,
    }
    validate_record("inventory", inventory)
    return BuiltinW0Output(inventory=inventory, redaction_map=redaction_map, target_dir=root)


def scan_w1_builtin(w0_out: BuiltinW0Output) -> tuple[list[BuiltinToolResult], list[Any]]:
    """Deterministic wheel-safe W1 rule scanner over BuiltinW0Output (RLS + hardcoded secrets)."""
    results: list[BuiltinToolResult] = []
    for tbl in (w0_out.inventory.get("db") or {}).get("tables") or []:
        if not tbl.get("rls_enabled"):
            src = tbl.get("source") or {}
            file_path = str(src.get("file") or "schema.sql")
            line = int(src.get("line") or 1)
            ref = "sha256:" + hashlib.sha256(f"rls:{tbl['name']}:{file_path}:{line}".encode("utf-8")).hexdigest()
            results.append(BuiltinToolResult(
                adapter="rules:rls",
                tool_version="1.0.0",
                rule_id="rls-missing",
                cwe=("CWE-862",),
                cwe_bucket="authz",
                location=BuiltinToolLocation(file=file_path, line_start=line, symbol=f"table:{tbl['name']}"),
                sarif_ref=ref,
                message=f"Table {tbl['name']!r} has no ENABLE ROW LEVEL SECURITY statement",
            ))

    for entry in w0_out.redaction_map.get("entries") or []:
        file_path = str(entry.get("file") or "unknown")
        line = int(entry.get("line") or 1)
        ref = "sha256:" + hashlib.sha256(f"secret:{entry['redaction_id']}:{file_path}:{line}".encode("utf-8")).hexdigest()
        results.append(BuiltinToolResult(
            adapter="betterleaks:scan",
            tool_version="1.0.0",
            rule_id="hardcoded-secret",
            cwe=("CWE-798",),
            cwe_bucket="secrets",
            location=BuiltinToolLocation(file=file_path, line_start=line, symbol=f"secret:{entry['redaction_id']}"),
            sarif_ref=ref,
            message=f"Detected secret at {file_path}:{line} ({entry['placeholder']})",
        ))
    return results, []


def run_mvp0a_builtin(
    *,
    repo_dir: Path,
    out_dir: Path,
    commit: str,
    build_provenance: str | None = None,
) -> dict[str, Any]:
    """Wheel-safe offline MVP-0a scan writing status.json, inventory.json, redaction-map.json, and index.html."""
    out_dir.mkdir(parents=True, exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc)
    run_id = f"run-mvp0a-{now.strftime('%Y%m%d%H%M%S')}"
    hmac_key = hashlib.sha256(f"{run_id}:{commit}".encode("utf-8")).digest()
    w0 = scan_inventory_builtin(
        repo_dir,
        run_id=run_id,
        repo_commit=commit,
        generated_at=now,
        hmac_key=hmac_key,
        hmac_key_ref=f"local://{run_id}/hmac",
        build_provenance=build_provenance,
    )
    w1_results, _ = scan_w1_builtin(w0)
    status: dict[str, Any] = {
        "status": "COMPLETED",
        "run_id": run_id,
        "repo_commit": commit,
        "finding_count": len(w1_results),
        "backend": "vibecheck.runs.w0_w1_builtin",
    }
    (out_dir / "status.json").write_text(json.dumps(status, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (out_dir / "inventory.json").write_text(json.dumps(w0.inventory, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (out_dir / "redaction-map.json").write_text(json.dumps(w0.redaction_map, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    rows = "".join(
        f"<li><code>{html.escape(r.rule_id)}</code> ({html.escape(r.adapter)}) — "
        f"{html.escape(r.location.file if r.location else '')}:{r.location.line_start if r.location else 0}</li>"
        for r in w1_results
    )
    index_html = (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>VibeCheck MVP-0a {html.escape(run_id)}</title></head>"
        f"<body><h1>VibeCheck MVP-0a ({html.escape(run_id)})</h1>"
        f"<p>Status: {html.escape(status['status'])} | Findings: {len(w1_results)}</p>"
        f"<ul>{rows}</ul></body></html>\n"
    )
    (out_dir / "index.html").write_text(index_html, encoding="utf-8")
    return status
