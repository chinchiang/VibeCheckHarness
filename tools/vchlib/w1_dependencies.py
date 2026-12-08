# SPDX-License-Identifier: Apache-2.0
"""Read-only npm dependency checks for the W1 adapter.

The caller selects the authorized project snapshot and local metadata files.
The report contains adapter observations and gaps for W1 normalization.
"""

from __future__ import annotations

import json
import os
import re
import stat
from bisect import bisect_left
from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal, TypeGuard

from .canonical import sha256_ref
from .jsonstrict import loads

_EXISTS = "pkgcheck:exists"
_SCA = "sca:offline"
_GROUPS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_NAME = re.compile(r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*", re.ASCII)
_VERSION = re.compile(
    r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_RANGE = re.compile(r"([~^])((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))")
_MAX_INPUT = 32 * 1024 * 1024
# A snapshot says when it was made in an optional `generated_at`. Results from old or undated data are still reported,
# with a gap, so that a year-old advisory list does not read like today's (2026-12-07 review R13).
MAX_SNAPSHOT_AGE = timedelta(days=30)
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})")

Status = Literal["found", "absent", "unknown"]


@dataclass(frozen=True)
class PackageRef:
    name: str
    version: str | None
    ecosystem: str = "npm"


@dataclass(frozen=True)
class SnapshotSource:
    version: str
    source: str


@dataclass(frozen=True)
class Existence:
    package: PackageRef
    status: Status
    line: int


@dataclass(frozen=True)
class AdvisoryMatch:
    package: PackageRef
    advisory_id: str
    file: str
    line: int


@dataclass(frozen=True)
class CheckGap:
    check: str
    reason: str
    file: str | None = None
    package: PackageRef | None = None


@dataclass(frozen=True)
class DependencyReport:
    existence: tuple[Existence, ...]
    matches: tuple[AdvisoryMatch, ...]
    gaps: tuple[CheckGap, ...]
    packages: SnapshotSource | None
    advisories: SnapshotSource | None


@dataclass(frozen=True)
class _Snapshot:
    provenance: SnapshotSource
    generated_at: datetime | None
    coverage: frozenset[PackageRef]
    records: dict[PackageRef, tuple[str, ...]]

    def lookup(self, package: PackageRef) -> tuple[str, ...] | None:
        """None means unknown. An empty tuple is a covered negative."""
        if package in self.records:
            return self.records[package]
        return () if package in self.coverage else None


def _read_document(
    path: Path | None, *, expected_digest: str | None = None, key_lines: dict[str, int] | None = None,
    groups: tuple[str, ...] = _GROUPS,
) -> tuple[dict[str, Any] | None, str | None]:
    if path is None:
        return None, "missing"
    try:
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode):
            return None, "unreadable"
        flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0)
                 | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened):
                return None, "unreadable"
            data = stream.read(_MAX_INPUT + 1)
        if len(data) > _MAX_INPUT:
            return None, "too_large"
        if expected_digest is not None and sha256_ref(data) != expected_digest:
            return None, "changed"
        text = data.decode("utf-8")
        document = loads(text)
        if not isinstance(document, dict):
            return None, "invalid"
        if key_lines is not None:
            key_lines.update(_member_locations(text, groups))
        return document, None
    except FileNotFoundError:
        return None, "changed" if expected_digest is not None else "missing"
    except OSError:
        return None, "unreadable"
    except ValueError:
        return None, "invalid"


def _member_locations(text: str, groups: tuple[str, ...]) -> dict[str, int]:
    """Locate direct keys in objects already checked by the strict JSON parser."""
    decoder = json.JSONDecoder()
    space = re.compile(r"[ \t\r\n]*")
    lines = [match.start() for match in re.finditer("\n", text)]

    def skip_space(cursor: int) -> int:
        match = space.match(text, cursor)
        assert match is not None
        return match.end()

    def members(start: int) -> Iterator[tuple[str, int, int]]:
        cursor = start + 1
        while True:
            key_start = skip_space(cursor)
            if text[key_start] == "}":
                break
            key, key_end = decoder.raw_decode(text, key_start)
            value_start = skip_space(skip_space(key_end) + 1)
            _, value_end = decoder.raw_decode(text, value_start)
            yield key, key_start, value_start
            cursor = skip_space(value_end)
            if text[cursor] == "}":
                break
            cursor += 1

    locations: dict[str, int] = {}
    for group, _, value_start in members(skip_space(0)):
        if group in groups and text[value_start] == "{":
            for name, key_start, _ in members(value_start):
                locations.setdefault(name, bisect_left(lines, key_start) + 1)
    return locations


def _valid(value: object, pattern: re.Pattern[str], limit: int = 214) -> TypeGuard[str]:
    return isinstance(value, str) and len(value) <= limit and pattern.fullmatch(value) is not None


def _timestamp(value: object) -> datetime | None:
    """An RFC 3339 time with an offset, or None: a date nobody can place is no date."""
    if not isinstance(value, str) or _TIMESTAMP.fullmatch(value) is None:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _snapshot(path: Path | None, *, advisory: bool) -> tuple[_Snapshot | None, str | None]:
    document, problem = _read_document(path)
    if document is None:
        return None, problem
    version, source = document.get("version"), document.get("source")
    coverage = document.get("coverage")
    if (document.get("ecosystem") != "npm" or not _valid(version, _LABEL)
            or not _valid(source, _LABEL) or not isinstance(coverage, list)):
        return None, "invalid"
    covered: set[PackageRef] = set()
    records: dict[PackageRef, set[str]] = {}
    for entry in coverage:
        if not isinstance(entry, dict) or not _valid(entry.get("name"), _NAME) or not _valid(entry.get("version"), _VERSION):
            return None, "invalid"
        covered.add(PackageRef(entry["name"], entry["version"]))
    if advisory:
        entries = document.get("advisories")
        if not isinstance(entries, list):
            return None, "invalid"
        for entry in entries:
            if (not isinstance(entry, dict) or not _valid(entry.get("id"), _LABEL)
                    or not _valid(entry.get("name"), _NAME) or not _valid(entry.get("version"), _VERSION)):
                return None, "invalid"
            records.setdefault(PackageRef(entry["name"], entry["version"]), set()).add(entry["id"])
    else:
        entries = document.get("packages")
        if not isinstance(entries, dict):
            return None, "invalid"
        for name, versions in entries.items():
            if not _valid(name, _NAME) or not isinstance(versions, list):
                return None, "invalid"
            for item in versions:
                if not _valid(item, _VERSION):
                    return None, "invalid"
                records[PackageRef(name, item)] = {"present"}
    return _Snapshot(SnapshotSource(version, source), _timestamp(document.get("generated_at")), frozenset(covered), {
        package: tuple(sorted(items)) for package, items in records.items()
    }), None


def _declarations(document: dict[str, Any]) -> tuple[dict[str, set[str]], bool]:
    declarations: dict[str, set[str]] = {}
    invalid = False
    for group in _GROUPS:
        entries = document.get(group, {})
        if not isinstance(entries, dict):
            invalid = True
            continue
        for name, spec in entries.items():
            if not _valid(name, _NAME) or not isinstance(spec, str) or len(spec) > 214:
                invalid = True
            else:
                declarations.setdefault(name, set()).add(spec)
    return declarations, invalid


def _locked_version(entry: Any, name: str) -> str | None:
    if not isinstance(entry, dict) or entry.get("link", False) is not False or entry.get("name", name) != name:
        return None
    resolved = entry.get("resolved")
    if resolved is not None and (not isinstance(resolved, str) or not resolved.startswith("https://registry.npmjs.org/")):
        return None
    version = entry.get("version")
    return version if _valid(version, _VERSION) else None


def _satisfies(spec: str, version: str | None) -> bool:
    if version is None:
        return False
    if _valid(spec, _VERSION):
        return version == spec
    core = version.split("+", 1)[0]
    if "-" in core:
        return False
    if spec == "*":
        return True
    match = _RANGE.fullmatch(spec)
    if match is None:
        return False
    operator, lower = match.groups()
    minimum = tuple(map(int, lower.split(".")))
    actual = tuple(map(int, core.split(".")))
    if operator == "~":
        bound = 2
    elif minimum[0]:
        bound = 1
    elif minimum[1]:
        bound = 2
    else:
        bound = 3
    return actual >= minimum and actual[:bound] == minimum[:bound]


def _index_lock(
    entries: dict[str, Any], locations: dict[str, int], lock_path: str, gaps: list[CheckGap],
) -> tuple[dict[str, str], dict[PackageRef, int]]:
    direct: dict[str, str] = {}
    resolved: dict[PackageRef, int] = {}
    for path, entry in entries.items():
        if not path:
            continue
        # Each segment is one package (including an optional scope).
        names = path.removeprefix("node_modules/").split("/node_modules/")
        if path.startswith("node_modules/") and all(_valid(name, _NAME) for name in names):
            name = names[-1]
            version = _locked_version(entry, name)
            if version is not None:
                resolved.setdefault(PackageRef(name, version), locations[path])
                if len(names) == 1:
                    direct[name] = version
                continue
        gaps.append(CheckGap(_SCA, "version_unresolved", lock_path))
    return direct, resolved


def _check_declarations(
    declarations: dict[str, set[str]], lock_declarations: dict[str, set[str]],
    entries: dict[str, Any], direct: dict[str, str], snapshot: _Snapshot | None,
    locations: dict[str, int], manifest_path: str, lock_path: str, lock_available: bool, gaps: list[CheckGap],
) -> list[Existence]:
    existence = []
    for name, specs in sorted(declarations.items()):
        spec = next(iter(specs)) if len(specs) == 1 else ""
        locked_version = direct.get(name)
        validated_lock = specs == lock_declarations.get(name) and _satisfies(spec, locked_version)
        if lock_available and not validated_lock:
            gaps.append(CheckGap(_SCA, "version_unresolved", lock_path, PackageRef(name, None)))
        # An exact declaration can be checked even without a usable lock.
        has_unrecognized_source = f"node_modules/{name}" in entries and locked_version is None
        version = None
        if _valid(spec, _VERSION) and not has_unrecognized_source:
            version = spec
        elif validated_lock:
            version = locked_version
        package = PackageRef(name, version)
        status: Status = "unknown"
        if version is None:
            gaps.append(CheckGap(_EXISTS, "version_unresolved", manifest_path, package))
        elif snapshot is not None:
            records = snapshot.lookup(package)
            if records is None:
                gaps.append(CheckGap(_EXISTS, "snapshot_outside_coverage", manifest_path, package))
            else:
                status = "found" if records else "absent"
        existence.append(Existence(package, status, locations[name]))
    return existence


def check_dependencies(
    root: Path, *, package_snapshot: Path | None, advisory_snapshot: Path | None,
    excluded_files: Collection[str] = (), expected_hashes: Mapping[str, str] | None = None,
    as_of: datetime | None = None,
) -> DependencyReport:
    """Check npm dependencies. Exclusions are the caller's policy-filtered relative filenames. `as_of` is the time of
    the scan; snapshot age is measured against it, never against the clock."""
    packages, package_problem = _snapshot(package_snapshot, advisory=False)
    advisories, advisory_problem = _snapshot(advisory_snapshot, advisory=True)
    gaps: list[CheckGap] = []
    for check, problem, snapshot in ((_EXISTS, package_problem, packages), (_SCA, advisory_problem, advisories)):
        if problem:
            gaps.append(CheckGap(check, f"snapshot_{problem}"))
        elif snapshot is not None:
            made = snapshot.generated_at
            if made is None or (as_of is not None and made > as_of):
                gaps.append(CheckGap(check, "snapshot_undated"))
            elif as_of is not None and as_of - made > MAX_SNAPSHOT_AGE:
                gaps.append(CheckGap(check, "snapshot_stale"))

    def read_project_file(
        path: str, locations: dict[str, int], groups: tuple[str, ...] = _GROUPS,
    ) -> tuple[dict[str, Any] | None, str | None]:
        if path in excluded_files:
            return None, "excluded"
        if expected_hashes is not None and path not in expected_hashes:
            return None, "missing"
        return _read_document(root / path, expected_digest=expected_hashes.get(path) if expected_hashes is not None else None,
                              key_lines=locations, groups=groups)

    manifest_path, lock_path = "package.json", "npm-shrinkwrap.json"
    locations: dict[str, int] = {}
    lock_locations: dict[str, int] = {}
    manifest, manifest_problem = read_project_file(manifest_path, locations)
    lock, lock_problem = read_project_file(lock_path, lock_locations, ("packages",))
    if lock_problem == "missing":
        lock_path = "package-lock.json"
        lock, lock_problem = read_project_file(lock_path, lock_locations, ("packages",))
    candidate = None
    if lock is not None and type(lock.get("lockfileVersion")) is int and lock["lockfileVersion"] in (2, 3):
        candidate = lock.get("packages")
    lock_available = False
    locked: dict[str, Any] = {}
    if isinstance(candidate, dict) and isinstance(candidate.get(""), dict):
        locked = candidate
        lock_available = True
    else:
        gaps.append(CheckGap(_SCA, f"lock_{lock_problem or 'unsupported'}", lock_path))
    lock_root = locked.get("", {})
    lock_declarations, invalid_lock_declarations = _declarations(lock_root)
    if invalid_lock_declarations:
        gaps.append(CheckGap(_SCA, "lock_invalid", lock_path))
    direct, resolved = _index_lock(locked, lock_locations, lock_path, gaps)

    existence = []
    if manifest is None:
        gaps.append(CheckGap(_EXISTS, f"manifest_{manifest_problem}", manifest_path))
        if lock_available:
            gaps.append(CheckGap(_SCA, f"manifest_{manifest_problem}", manifest_path))
    else:
        declarations, invalid = _declarations(manifest)
        if manifest.get("workspaces"):
            for check in (_EXISTS, _SCA):
                gaps.append(CheckGap(check, "workspace_unsupported", manifest_path))
        if invalid:
            gaps.append(CheckGap(_EXISTS, "manifest_invalid", manifest_path))
            if lock_available:
                gaps.append(CheckGap(_SCA, "manifest_invalid", manifest_path))
        if lock_available and lock_declarations.keys() - declarations.keys():
            gaps.append(CheckGap(_SCA, "lock_manifest_mismatch", lock_path))
        existence = _check_declarations(
            declarations, lock_declarations, locked, direct, packages, locations, manifest_path, lock_path, lock_available, gaps,
        )

    matches: list[AdvisoryMatch] = []
    if advisories is not None:
        for package in sorted(resolved, key=lambda item: (item.name, item.version or "")):
            records = advisories.lookup(package)
            if records is None:
                gaps.append(CheckGap(_SCA, "snapshot_outside_coverage", lock_path, package))
            else:
                matches.extend(AdvisoryMatch(package, item, lock_path, resolved[package]) for item in records)
    return DependencyReport(
        tuple(existence), tuple(matches), tuple(dict.fromkeys(gaps)),
        packages.provenance if packages else None, advisories.provenance if advisories else None,
    )
