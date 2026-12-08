# SPDX-License-Identifier: Apache-2.0
"""Offline MVP-0a inventory for a read-only snapshot selected by the caller.

The caller owns G0a and commit selection. This module performs no subprocess,
network, or output operations. It returns schema-shaped facts and an HMAC map,
without returning the source text used to calculate them.
"""

from __future__ import annotations

import hmac
import os
import re
import stat
import sys
from dataclasses import dataclass, field as dataclass_field
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Sequence

from .canonical import content_hash, sha256_ref
from .jsonstrict import loads
from .w0_next import extract_javascript, is_next_source, is_next_source_directory
from .w0_sql import extract_postgres
from .w0_text import PUBLIC_ENV_SUFFIXES, blank, line_at

FILE_LIMIT = 2 * 1024 * 1024
EXCLUDED_DIRS = frozenset({".git", ".next", "node_modules"})
DEFAULT_BLACKLIST = (".env*", "**/*.pem", "**/*.key", "**/id_rsa*", "playwright/.auth/**", ".github/secrets/**")
# Excluded inputs receive a sentinel because the schema requires a digest.
# Their actual content is never opened. Consumers must check excluded first.
_UNREAD_SHA = sha256_ref(b"")
_LANGUAGES = {
    ".js": "javascript", ".jsx": "javascript", ".cjs": "javascript", ".mjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".sql": "sql", ".json": "json", ".py": "python",
}
_LITERAL_ASSIGNMENT = re.compile(
    r"""(?<![\w$.])['"]?(?P<name>[A-Za-z_][A-Za-z_0-9]*)['"]?\s*(?:=|:)\s*"""
    r"""(?P<quote>['"])(?P<value>(?:\\[^\r\n]|(?!(?P=quote))[^\\\r\n])+)(?P=quote)"""
)
_SENSITIVE_NAME = re.compile(r"(?:PASSWORD|PASSWD|SECRET|PRIVATE_KEY|SERVICE_ROLE|API_?KEY|ACCESS_?TOKEN|AUTH_?TOKEN|TOKEN$|_KEY$)", re.I)
_PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----")
# Values recognised by their own shape, whatever they are assigned to (2026-12-07 review R13). Best effort: a value in
# none of these shapes under a name _SENSITIVE_NAME does not match is still missed.
# scheme://user:PASSWORD@host - the password only. A placeholder (${VAR}, <password>, %s, {{x}}) is not a value.
_CONNECTION_PASSWORD = re.compile(
    r"""(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{1,31}://[^\s:/@'"`<>$%{}]{1,128}:"""
    r"""(?P<value>[^\s:/@'"`<>$%{}]{1,256})@(?=[A-Za-z0-9\[])"""
)
_JWT = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])")
_PREFIXED_TOKEN = re.compile(
    r"(?<![A-Za-z0-9_-])(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,}"
    r"|sk_live_[A-Za-z0-9]{16,}|xox[bap]-[A-Za-z0-9-]{10,})(?![A-Za-z0-9_-])"
)
_VERSION = re.compile(r"[0-9][0-9A-Za-z.+-]{0,79}")


class InventoryError(ValueError):
    """The snapshot could not be inventoried without exposing untrusted data."""


class InventoryPublicationError(InventoryError):
    """The inventory contains a detected value that must be redacted."""


@dataclass(frozen=True)
class RedactedValue:
    """One detected value and the redaction-map entries (one per physical line) that mask it. Never published."""
    redaction_ids: tuple[str, ...]
    length: int


@dataclass(frozen=True)
class InventoryResult:
    inventory: dict[str, Any]
    redaction_map: dict[str, Any]
    _key_check: bytes = dataclass_field(repr=False)
    # The redaction map has one entry per physical line; this groups them back into detected values.
    values: tuple[RedactedValue, ...] = dataclass_field(default=(), repr=False)

    def has_redaction_key(self, key: bytes) -> bool:
        return hmac.compare_digest(self._key_check, _redaction_key_check(key))


def _redaction_key_check(key: bytes) -> bytes:
    return hmac.digest(key, b"VibeCheck Harness W0 redaction key binding", "sha256")


def _blacklisted(path: str, patterns: Sequence[str]) -> bool:
    basename = PurePosixPath(path).name
    return any(
        fnmatchcase(path, pattern) or fnmatchcase(path, pattern.removeprefix("**/"))
        or ("/" not in pattern and fnmatchcase(basename, pattern))
        for pattern in patterns
    )


def blacklisted_directory(directory: str, patterns: Sequence[str]) -> bool:
    """A directory matches with or without its trailing slash, so `secrets`, `secrets/` and `secrets/**` all apply."""
    return _blacklisted(directory, patterns) or _blacklisted(directory + "/", patterns)


def path_is_blacklisted(path: str, patterns: Sequence[str]) -> bool:
    """Whether the file itself or any directory above it is blacklisted, as the inventory walk decides it."""
    parts = path.split("/")
    return _blacklisted(path, patterns) or any(
        blacklisted_directory("/".join(parts[:end]), patterns) for end in range(1, len(parts))
    )


def _walk_error(_error: OSError) -> None:
    raise InventoryError("無法列出盤點快照")


def _read_file(directory_fd: int, name: str) -> bytes:
    if sys.platform == "win32":
        raise InventoryError("盤點需要 POSIX 檔案描述元")
    # The descriptor keeps reads relative to the inspected directory. Reject
    # a replacement symlink or special file even if the preceding stat saw a regular file.
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise InventoryError("盤點期間遇到非一般檔案")
        return stream.read(FILE_LIMIT + 1)


def is_snapshot_relative(path: str) -> bool:
    return not (set(path.split("/")) & {"", ".", ".."} or re.search(r"[\x00-\x1f\x7f\\:]", path))


def declared_artifact(provenance: str, document: str) -> str | None:
    """Return the front-end artifact a provenance record names, whether or not its digests verify.

    The path must be a snapshot-relative script other than the record itself, so an unverifiable record cannot
    single out an arbitrary source file.
    """
    try:
        content = loads(document)
    except (ValueError, RecursionError):
        return None
    artifact = content.get("artifact") if isinstance(content, dict) else None
    if (not isinstance(artifact, str) or artifact == provenance or not is_snapshot_relative(artifact)
            or not artifact.endswith((".js", ".mjs", ".cjs"))):
        return None
    return artifact


def read_snapshot_file(root: Path, path: str, expected_digest: str) -> bytes:
    """Read a file selected by inventory through a no-symlink directory walk."""
    if sys.platform == "win32":
        raise InventoryError("盤點需要 POSIX 檔案描述元")
    if not is_snapshot_relative(path):
        raise InventoryError("盤點來源路徑無效")
    parts = path.split("/")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(root, flags)
    try:
        for directory in parts[:-1]:
            child = os.open(directory, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        data = _read_file(fd, parts[-1])
    finally:
        os.close(fd)
    if len(data) > FILE_LIMIT or sha256_ref(data) != expected_digest:
        raise InventoryError("檔案與盤點快照不一致")
    return data


def _read_snapshot(
    root: Path, patterns: Sequence[str],
) -> tuple[list[dict[str, Any]], dict[str, str], list[dict[str, str]], list[str]]:
    if sys.platform == "win32":
        raise InventoryError("盤點需要 POSIX 檔案描述元")
    files: list[dict[str, Any]] = []
    texts: dict[str, str] = {}
    blind_spots: list[dict[str, str]] = []
    skipped_dirs: list[str] = []
    try:
        for directory, dirs, names, fd in os.fwalk(root, follow_symlinks=False, onerror=_walk_error):
            base = Path(directory).relative_to(root)
            allowed_dirs = []
            for name in sorted(dirs):
                if name in EXCLUDED_DIRS:
                    continue
                subdir = (base / name).as_posix()
                if (blacklisted_directory(subdir, patterns)
                        or not stat.S_ISDIR(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode)):
                    skipped_dirs.append(subdir + "/")
                else:
                    allowed_dirs.append(name)
            dirs[:] = allowed_dirs
            for name in sorted(names):
                path = (base / name).as_posix()
                path.encode("utf-8")
                meta = os.stat(name, dir_fd=fd, follow_symlinks=False)
                digest = _UNREAD_SHA
                reason = None
                if _blacklisted(path, patterns) or not stat.S_ISREG(meta.st_mode):
                    reason = "path_blacklist"
                elif meta.st_size > FILE_LIMIT:
                    reason = "too_large"
                else:
                    data = _read_file(fd, name)
                    if len(data) != meta.st_size:
                        raise InventoryError("盤點快照在讀取時變更")
                    digest = sha256_ref(data)
                    try:
                        if b"\x00" in data:
                            reason = "binary"
                        else:
                            texts[path] = data.decode("utf-8")
                    except UnicodeDecodeError:
                        reason = "binary"
                if reason == "too_large" or (reason == "binary" and PurePosixPath(path).suffix in _LANGUAGES):
                    blind_spots.append({"kind": "other", "description": f"{path}: 無法靜態讀取檔案"})
                files.append({
                    "path": path, "sha256": digest, "bytes": meta.st_size,
                    "language": _LANGUAGES.get(PurePosixPath(path).suffix),
                    "excluded": reason is not None, "exclude_reason": reason,
                })
    except (OSError, UnicodeError):
        raise InventoryError("無法讀取盤點快照") from None
    if not files:
        raise InventoryError("盤點快照沒有可列出的檔案")
    return sorted(files, key=lambda item: item["path"]), texts, blind_spots, skipped_dirs


def _redact(
    texts: dict[str, str], key: bytes,
) -> tuple[dict[str, str], list[dict[str, Any]], set[str], list[RedactedValue]]:
    entries: list[dict[str, Any]] = []
    detected: list[RedactedValue] = []
    values = set()
    masked = {}
    for path, text in sorted(texts.items()):
        matches = []
        public: list[tuple[int, int]] = []          # values assigned to a name that is public by design
        for match in _LITERAL_ASSIGNMENT.finditer(text):
            if match["name"].upper().endswith(PUBLIC_ENV_SUFFIXES):
                public.append(match.span("value"))
            elif _SENSITIVE_NAME.search(match["name"]):
                matches.append((*match.span("value"), "literal"))
        matches.extend((*match.span(), "private-key") for match in _PRIVATE_KEY.finditer(text))
        matches.extend((*match.span("value"), "connection-string") for match in _CONNECTION_PASSWORD.finditer(text))
        # a Supabase anon key is a JWT and ships to the browser: the name says so, as it does for the literal detector
        matches.extend((*match.span(), "jwt") for match in _JWT.finditer(text)
                       if not any(start <= match.start() and match.end() <= stop for start, stop in public))
        matches.extend((*match.span(), "token-prefix") for match in _PREFIXED_TOKEN.finditer(text))
        pieces: list[str] = []
        cursor = 0
        for start, stop, detector in sorted(matches, key=lambda match: (match[0], -match[1])):
            if start < cursor:
                continue
            found = text[start:stop]
            values.add(found)
            pieces.extend((text[cursor:start], blank(found)))
            cursor = stop
            # Map each physical line separately so both columns belong to that line.
            first = len(entries)
            for index, segment in enumerate(found.split("\n")):
                if not segment:
                    continue
                column = start - text.rfind("\n", 0, start) if not index else 1
                identifier = f"RD-{len(entries) + 1:03}"
                entries.append({
                    "redaction_id": identifier, "file": path, "line": line_at(text, start) + index,
                    "col_start": column, "col_end": column + len(segment) - 1,
                    "kind": "secret", "detector": f"w0:{detector}", "placeholder": f"<REDACTED:{identifier}>",
                    "value_hmac": "hmac-sha256:" + hmac.digest(key, found.encode("utf-8"), "sha256").hex(),
                })
            detected.append(RedactedValue(tuple(entry["redaction_id"] for entry in entries[first:]), len(found)))
        pieces.append(text[cursor:])
        masked[path] = "".join(pieces)
    return masked, entries, values, detected


def _read_npm(texts: dict[str, str], blind_spots: list[dict[str, str]]) -> tuple[set[str], dict[str, str]]:
    def object_from(path: str) -> dict[str, Any]:
        if path not in texts:
            return {}
        try:
            value = loads(texts[path])
            if isinstance(value, dict):
                return value
        except (ValueError, RecursionError):
            pass
        blind_spots.append({"kind": "other", "description": f"{path}: 無法解析套件中繼資料"})
        return {}

    manifest = object_from("package.json")
    names: set[str] = set()
    for field in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        declared = manifest.get(field)
        if isinstance(declared, dict):
            names.update(declared)
        elif declared is not None:
            blind_spots.append({"kind": "other", "description": f"package.json: 無法解析 {field}"})
    locked = object_from("package-lock.json")
    records = locked.get("packages", locked.get("dependencies", {}))
    versions: dict[str, str] = {}
    for name in {"next", "@supabase/supabase-js"} & names:
        record = records.get(f"node_modules/{name}", records.get(name)) if isinstance(records, dict) else None
        version = record.get("version") if isinstance(record, dict) else None
        if isinstance(version, str) and _VERSION.fullmatch(version):
            versions[name] = version
    return names, versions


def _exposes_value(source_fields: Iterable[str], secrets: set[str]) -> bool:
    return any(value in field for field in source_fields for value in secrets)


def scan_inventory(
    root: Path, *, run_id: str, repo_commit: str, generated_at: datetime,
    hmac_key: bytes, hmac_key_ref: str, path_blacklist: Sequence[str] = (), build_provenance: str | None = None,
) -> InventoryResult:
    """Read a selected snapshot; return its inventory and redaction map together.

    The artifact named by `build_provenance` is left to W1's bundle check and not parsed as source here.
    """
    if (not re.fullmatch(r"run-[0-9a-z-]+", run_id) or not re.fullmatch(r"[0-9a-f]{7,64}", repo_commit)
            or generated_at.utcoffset() is None or len(hmac_key) < 32 or not re.fullmatch(r"[ -~]+", hmac_key_ref)):
        raise InventoryError("盤點執行資訊或遮罩金鑰無效")
    timestamp = generated_at.astimezone(timezone.utc).isoformat()
    files, original, blind_spots, skipped_dirs = _read_snapshot(root.absolute(), (*DEFAULT_BLACKLIST, *path_blacklist))
    texts, entries, secrets, redacted_values = _redact(original, hmac_key)
    names, versions = _read_npm(texts, blind_spots)
    migration_paths = [
        path for path in (item["path"] for item in files)
        if PurePosixPath(path).parent.as_posix() == "supabase/migrations" and path.endswith(".sql")
    ]
    migrations = {path: texts[path] for path in migration_paths if path in texts}
    has_migrations = bool(migration_paths)
    tables, sql_blind = extract_postgres(migrations)
    if len(migrations) < len(migration_paths):
        sql_blind.append("有 SQL migration 未納入盤點")
        for table in tables:
            table["rls_enabled"] = None
    blind_spots.extend({"kind": "other", "description": issue} for issue in sql_blind)
    artifact = (declared_artifact(build_provenance, original[build_provenance])
                if build_provenance is not None and build_provenance in original else None)
    js = extract_javascript(texts, nextjs="next" in names, bundle=artifact)
    blind_spots.extend(js["blind_spots"])
    if artifact is not None and artifact in texts:
        blind_spots.append({
            "kind": "generated_code", "description": f"{artifact}: 來源紀錄指定的前端產物，交由 W1 檢查，未抽取環境變數、端點與 BaaS 呼叫",
        })
    unread_next_sources = [item for item in files if item["excluded"] and is_next_source(item["path"])]
    unread_next_directories = [path for path in skipped_dirs if is_next_source_directory(path)]
    if "next" in names:
        blind_spots.extend(
            {"kind": "other", "description": f"{item['path']}: 路徑政策排除此 Next.js 來源"}
            for item in unread_next_sources if item["exclude_reason"] == "path_blacklist"
        )
        blind_spots.extend(
            {"kind": "other", "description": f"{path}: 未走訪此 Next.js 來源目錄"}
            for path in unread_next_directories
        )
    if has_migrations or "@supabase/supabase-js" in names:
        blind_spots.extend({"kind": "dashboard_only_setting", "description": item} for item in (
            "平台後台的認證方式", "平台後台的儲存空間公開設定", "未納入 migration 的 policy 與 RLS 設定", "平台後台的 CORS 設定",
        ))
    frameworks = []
    for detected, name, extractor, support in (
        (
            "next" in names, "nextjs", "nextjs",
            "partial" if js["next_partial"] or unread_next_sources or unread_next_directories else "full",
        ),
        ("@supabase/supabase-js" in names, "supabase-js", "baas_client", "partial"),
        (has_migrations, "postgresql", "sql_rls", "partial" if sql_blind else "full"),
    ):
        if detected:
            dependency = {"nextjs": "next", "supabase-js": "@supabase/supabase-js"}.get(name, "")
            frameworks.append({"name": name, "extractor": f"inventory:{extractor}", "version": versions.get(dependency), "support": support})
    redaction_map = {
        "run_id": run_id, "repo_commit": repo_commit, "created_at": timestamp, "hash_alg": "hmac-sha256",
        "hmac_key_ref": hmac_key_ref, "entries": entries,
    }
    inventory = {
        "run_id": run_id, "repo_commit": repo_commit, "generated_at": timestamp, "files": files,
        "manifests": [{"path": path, "ecosystem": "npm"} for path in ("package.json", "package-lock.json") if path in texts],
        "frameworks": frameworks, "endpoints": js["endpoints"], "llm_integrations": [],
        "db": {"engine": "postgresql" if has_migrations else None, "tables": tables, "functions": [], "storage_buckets": []},
        "auth": {"providers": [], "middleware": js["middleware"], "roles": []}, "env_vars": js["env_vars"],
        "blind_spots": blind_spots, "features": ["frontend_bundle"] if js["client_bundle"] else [],
        "redaction_map_ref": content_hash(redaction_map), "sbom_ref": None,
    }
    # Check projected source strings, including derived routes. Relative
    # filenames also cover the source references and blind-spot descriptions.
    source_fields = [item["path"] for item in files]
    source_fields.extend(unread_next_directories if "next" in names else [])
    source_fields.extend(versions.values())
    source_fields.extend(endpoint["path"].removeprefix("table:") for endpoint in js["endpoints"])
    source_fields.extend(variable["name"] for variable in js["env_vars"])
    for table in tables:
        source_fields.append(table["name"])
        if table["schema"] != "public":
            source_fields.append(table["schema"])
        for policy in table["policies"]:
            source_fields.append(policy["name"])
            source_fields.extend(role for role in policy["roles"] if role != "public")
    if _exposes_value(source_fields, secrets) or hmac_key_ref in secrets:
        raise InventoryPublicationError("盤點產物含有已偵測的遮罩資料")
    return InventoryResult(
        inventory=inventory, redaction_map=redaction_map, _key_check=_redaction_key_check(hmac_key),
        values=tuple(redacted_values),
    )
