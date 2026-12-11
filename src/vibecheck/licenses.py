# SPDX-License-Identifier: Apache-2.0
"""Supply-chain license and lockfile check (`vibecheck licenses check`; docs/06 §2.3, docs/08 §4.2, T-01, N-29, M1-X7; #149)."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .keys import yamlstrict
from .models import RecordInvalid, validate_record

FORBIDDEN_VERSIONS: dict[str, frozenset[str]] = {
    "litellm": frozenset({"1.82.7", "1.82.8"}),
}
_REQ_LINE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:(==|>=|<=|~=|!=|>|<)\s*([^\s;#\\]+))?")
_HASH_RE = re.compile(r"--hash=sha256:[0-9a-f]{64}")


def normalize_package_name(name: str) -> str:
    """PEP 503 canonical package name normalization."""
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclass(frozen=True)
class LockedPackage:
    name: str
    normalized: str
    version: str | None
    hashes: tuple[str, ...]


@dataclass(frozen=True)
class LicenseCheckResult:
    ok: bool
    packages_checked: int
    problems: tuple[str, ...]
    exit_code: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_lockfile(path: Path) -> list[LockedPackage]:
    """Parse a requirements.txt or hash-pinned requirements.lock file (supporting `\\` line continuations)."""
    raw_lines = path.read_text(encoding="utf-8").splitlines()
    logical: list[str] = []
    buf = ""
    for line in raw_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            if buf:
                logical.append(buf)
                buf = ""
            continue
        if stripped.endswith("\\"):
            buf = (buf + " " + stripped[:-1]).strip()
        else:
            logical.append((buf + " " + stripped).strip())
            buf = ""
    if buf:
        logical.append(buf)

    packages: list[LockedPackage] = []
    for entry in logical:
        if entry.startswith("-"):
            continue
        m = _REQ_LINE.match(entry)
        if m is None:
            continue
        name = m.group(1)
        op, ver = m.group(2), m.group(3)
        version = ver if op == "==" else ver
        hashes = tuple(_HASH_RE.findall(entry))
        packages.append(LockedPackage(name=name, normalized=normalize_package_name(name), version=version, hashes=hashes))
    return packages


def check_licenses(
    lock_path: Path,
    licenses_path: Path,
    *,
    require_hashes: bool = False,
) -> LicenseCheckResult:
    """Verify every dependency in `lock_path` is listed in `licenses.yaml` and free of forbidden versions (N-29, M1-X7)."""
    if not lock_path.is_file():
        return LicenseCheckResult(False, 0, (f"lockfile not found: {lock_path}",), 6)
    if not licenses_path.is_file():
        return LicenseCheckResult(False, 0, (f"licenses file not found: {licenses_path}",), 6)

    try:
        lic_doc = yamlstrict.load(licenses_path.read_text(encoding="utf-8"))
        validate_record("licenses", lic_doc)
    except (OSError, yamlstrict.StrictYAMLError, RecordInvalid, ValueError) as exc:
        return LicenseCheckResult(False, 0, (f"invalid licenses.yaml: {exc}",), 3)

    comps: dict[str, dict[str, Any]] = {}
    problems: list[str] = []
    for item in lic_doc.get("components") or []:
        if not isinstance(item, dict):
            continue
        comp_name = str(item.get("component", ""))
        norm = normalize_package_name(comp_name)
        if norm in comps:
            problems.append(f"duplicate component in licenses.yaml: {comp_name!r}")
        comps[norm] = item
        if item.get("status") == "法務閘門" and item.get("gate_milestone") is None:
            problems.append(f"{comp_name}: status=法務閘門 requires gate_milestone")

    packages = parse_lockfile(lock_path)
    for pkg in packages:
        banned = FORBIDDEN_VERSIONS.get(pkg.normalized)
        if banned is not None and pkg.version in banned:
            problems.append(f"forbidden compromised package version: {pkg.name}=={pkg.version} (M1-X7)")
        if pkg.normalized not in comps:
            problems.append(f"unregistered dependency {pkg.name!r} is missing from {licenses_path.name} (N-29)")
        if require_hashes and not pkg.hashes:
            problems.append(f"dependency {pkg.name!r} has no --hash=sha256:... digest")

    ok = not problems
    return LicenseCheckResult(ok, len(packages), tuple(problems), 0 if ok else 10)
