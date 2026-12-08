# SPDX-License-Identifier: Apache-2.0
"""Deterministic W1 findings for an approved MVP-0a snapshot."""

from __future__ import annotations

import base64
import binascii
import hmac
import re
from datetime import datetime
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any, Literal

from .canonical import content_hash
from .jsonstrict import loads
from .w0_inventory import (
    InventoryError, InventoryPublicationError, InventoryResult, RedactedValue, declared_artifact,
    is_snapshot_relative, read_snapshot_file,
)
from .w0_text import PUBLIC_ENV_PREFIXES, PUBLIC_ENV_SUFFIXES, js_views, line_at
from .w1_dependencies import CheckGap, PackageRef, SnapshotSource, check_dependencies

_RLS = "rules:rls"
_PUBLIC = "rules:public_env"
_SECRETS = "w0:secrets"
_EXISTS = "pkgcheck:exists"
_SCA = "sca:offline"
# #103: a tool_only cluster lists at least one CWE, and its bucket must be the CWE's (facets.CWE_BUCKETS): a table
# without RLS is missing authorization (CWE-862, authz); a secret-named variable with a public prefix exposes it to
# every client (CWE-200, secrets)
_RLS_CWE = ("CWE-862",)
_PUBLIC_CWE = ("CWE-200",)
_SECRET_CWE = ("CWE-798",)          # #118: a credential written into the source (secrets bucket)
_VERSION = "1.0.0"
_PUBLIC_SENSITIVE = re.compile(r"SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|_(?:KEY|TOKEN)$")
_ARTIFACT_BINDING = re.compile(
    r"""\b(?:const|let|var)\s+([A-Za-z_][A-Za-z_0-9]*)\s*=\s*(['"])([^'"\\\r\n]*)\2(?=\s*(?:;|\Z))"""
)
_SHA256 = re.compile(r"[0-9a-f]{64}")
_JWT = re.compile(r"[A-Za-z0-9_-]+\.([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]*")


@dataclass(frozen=True)
class ToolLocation:
    file: str
    line_start: int
    line_end: int
    symbol: str | None
    source_symbol: str | None = None


@dataclass(frozen=True)
class ToolResult:
    tool_result_id: str
    run_id: str
    adapter: str
    tool_version: str
    kind: Literal["secret", "sca", "package_existence", "rule_rls", "rule_public_env"]
    rule_id: str
    cwe: tuple[str, ...]
    cwe_bucket: str | None
    level: Literal["warning", "error"]
    location: ToolLocation | None
    package: PackageRef | None
    sarif_ref: str | None = None
    message_ref: str | None = None
    suppressed_in_source: bool = False


@dataclass(frozen=True)
class SecretEvidence:
    tool_result_id: str
    file: str
    line: int
    value_hmac: str


@dataclass(frozen=True)
class W1Report:
    status: Literal["COMPLETED", "COMPLETED_WITH_GAPS", "FAILED"]
    results: tuple[ToolResult, ...]
    gaps: tuple[CheckGap, ...]
    sources: dict[str, SnapshotSource]
    secret_evidence: tuple[SecretEvidence, ...]


def _location(file: str, line: int, symbol: str | None = None) -> ToolLocation:
    return ToolLocation(file, line, line, symbol)


# Inventory keys whose values the scanner generates (identifiers, digests, timestamps) rather than reads from the
# snapshot. A short masked value can occur in them by chance, so they are not compared; every other field is.
_GENERATED_INVENTORY_FIELDS = frozenset({
    "run_id", "repo_commit", "generated_at", "redaction_map_ref", "sbom_ref", "sha256",
})


class _RedactedValues:
    def __init__(self, entries: list[dict[str, Any]], key: bytes, values: tuple[RedactedValue, ...] = ()):
        self.key = key
        self.digests: dict[int, set[str]] = {}
        self.bundle_digests: dict[int, set[str]] = {}
        self.checked: dict[PackageRef, bool] = {}
        # Each entry covers one line, but its HMAC covers the whole detected value, so look it up by that length.
        self.lengths = {identifier: value.length for value in values for identifier in value.redaction_ids}
        for entry in entries:
            self._remember_entry(self.digests, entry)

    def _remember_entry(self, digests: dict[int, set[str]], entry: dict[str, Any]) -> None:
        size = self.lengths.get(entry["redaction_id"], entry["col_end"] - entry["col_start"] + 1)
        digests.setdefault(size, set()).add(entry["value_hmac"].removeprefix("hmac-sha256:"))

    def include_verified_bundle_entries(self, artifact: str, entries: list[dict[str, Any]]) -> None:
        for entry in entries:
            if entry["file"] == artifact:
                self._remember_entry(self.bundle_digests, entry)

    def record(self, value: str) -> str:
        digest = hmac.digest(self.key, value.encode("utf-8"), "sha256").hex()
        self.digests.setdefault(len(value), set()).add(digest)
        self.bundle_digests.setdefault(len(value), set()).add(digest)
        self.checked.clear()
        return "hmac-sha256:" + digest

    def contains(self, package: PackageRef) -> bool:
        if package not in self.checked:
            self.checked[package] = self.matches(package.name) or self.matches(package.version)
        return self.checked[package]

    def matches(self, value: str | None) -> bool:
        return value is not None and self._matches(value, self.digests)

    def _matches(self, value: str, by_size: dict[int, set[str]]) -> bool:
        for size, digests in by_size.items():
            for start in range(len(value) - size + 1):
                stop = start + size
                digest = hmac.digest(self.key, value[start:stop].encode("utf-8"), "sha256").hex()
                if digest in digests:
                    return True
        return False

    def inventory_conflicts(self, inventory: dict[str, Any]) -> bool:
        if not self.bundle_digests:
            return False
        pending: list[Any] = [inventory]
        while pending:
            entry = pending.pop()
            if isinstance(entry, str) and self._matches(entry, self.bundle_digests):
                return True
            if isinstance(entry, dict):
                pending.extend(value for key, value in entry.items() if key not in _GENERATED_INVENTORY_FIELDS)
            elif isinstance(entry, list):
                pending.extend(entry)
        return False


class _Normalizer:
    def __init__(self, run_id: str, usable: dict[str, str], redacted: _RedactedValues):
        self.run_id = run_id
        self.usable = usable
        self.redacted = redacted
        self.results: dict[str, ToolResult] = {}
        self.gaps: list[CheckGap] = []
        self.secrets: set[SecretEvidence] = set()

    def add(
        self, adapter: str, kind: Literal["secret", "sca", "package_existence", "rule_rls", "rule_public_env"],
        rule_id: str, *, location: ToolLocation, package: PackageRef | None = None, fingerprint: str = "",
        bucket: str | None = None, cwe: tuple[str, ...] = (), tool_version: str = _VERSION, error: bool = False,
    ) -> str | None:
        if location.file not in self.usable or not is_snapshot_relative(location.file) or location.line_start < 1:
            self.gaps.append(CheckGap(adapter, "source_unavailable"))
            return None
        if self.redacted.matches(location.file) or (adapter == _SCA and self.redacted.matches(rule_id)):
            self.gaps.append(CheckGap(adapter, "redacted_field"))
            return None
        symbol = None if self.redacted.matches(location.symbol) else location.symbol
        source_symbol = None if self.redacted.matches(location.source_symbol) else location.source_symbol
        if (symbol, source_symbol) != (location.symbol, location.source_symbol):
            self.gaps.append(CheckGap(adapter, "redacted_field", location.file))
            location = replace(location, symbol=symbol, source_symbol=source_symbol)
        identity: dict[str, Any] = {
            "adapter": adapter, "rule_id": rule_id, "tool_version": tool_version,
            "fingerprint": fingerprint,
        }
        if package is not None:
            identity["package"] = asdict(package)
        else:
            identity["location"] = asdict(location)
        identifier = content_hash(identity)
        self.results.setdefault(identifier, ToolResult(
            identifier, self.run_id, adapter, tool_version, kind, rule_id, cwe, bucket,
            "error" if error else "warning", location, package,
        ))
        return identifier

    def add_secret(self, identifier: str | None, file: str, line: int, value_hmac: str) -> None:
        if identifier is None or not is_snapshot_relative(file):
            return
        if self.redacted.matches(file):
            self.gaps.append(CheckGap(_SECRETS, "redacted_field"))
        else:
            self.secrets.add(SecretEvidence(identifier, file, line, value_hmac))


def _rls(inventory: dict[str, Any], normal: _Normalizer) -> None:
    direct = {
        endpoint["path"].removeprefix("table:") for endpoint in inventory["endpoints"]
        if endpoint["kind"] == "baas_direct" and endpoint["path"].startswith("table:")
    }
    if any(item["name"] == "postgresql" and item["support"] != "full" for item in inventory["frameworks"]):
        normal.gaps.append(CheckGap(_RLS, "inventory_partial"))
    for table in inventory["db"]["tables"]:
        schema, name = table["schema"], table["name"]
        subject = f"{schema}.{name}"
        expected = subject in direct or (schema == "public" and name in direct) or bool(table["policies"])
        if not expected or table["rls_enabled"] is True:
            continue
        source = table["source"]
        unknown = table["rls_enabled"] is None
        normal.add(
            _RLS, "rule_rls", "vc.rls.state-unknown" if unknown else "vc.rls.not-enabled", bucket="authz", cwe=_RLS_CWE,
            location=_location(source["file"], source["line"], subject),
        )
        if unknown:
            normal.gaps.append(CheckGap(_RLS, "rls_state_unknown", source["file"]))


def _sensitive_public_name(name: str) -> bool:
    return (name.startswith(PUBLIC_ENV_PREFIXES) and not name.endswith(PUBLIC_ENV_SUFFIXES)
            and _PUBLIC_SENSITIVE.search(name) is not None)


def _supabase_public_name(name: str) -> bool:
    return name.endswith(("_SUPABASE_ANON_KEY", "_SUPABASE_PUBLISHABLE_KEY"))


def _service_role(value: str) -> bool:
    # The untrusted claim is used only to flag possible exposure. It grants no authority.
    jwt = _JWT.fullmatch(value)
    if jwt is None:
        return False
    encoded = jwt[1]
    try:
        payload = loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)).decode("utf-8"))
    except (binascii.Error, ValueError):
        return False
    return isinstance(payload, dict) and payload.get("role") == "service_role"


def _verified_bundle(root: Path, provenance: str, usable: dict[str, str]) -> tuple[str, str]:
    text = read_snapshot_file(root, provenance, usable[provenance]).decode("utf-8")
    # The artifact path rules are shared with W0 so both agree on which file is the bundle.
    artifact = declared_artifact(provenance, text)
    if artifact is None:
        raise ValueError("invalid provenance paths")
    document = loads(text)
    source = document.get("source")
    if not isinstance(source, str) or source in (artifact, provenance):
        raise ValueError("invalid provenance paths")
    for key, file in (("source_sha256", source), ("artifact_sha256", artifact)):
        digest = document.get(key)
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest) or usable.get(file) != "sha256:" + digest:
            raise ValueError("provenance digest mismatch")
    artifact_bytes = read_snapshot_file(root, artifact, usable[artifact])
    return artifact, artifact_bytes.decode("utf-8")


def _declared_artifact(root: Path, provenance: str | None, usable: dict[str, str]) -> str | None:
    """Return the artifact path a provenance record names, whether or not its digests verify."""
    if provenance is None:
        return None
    try:
        document = read_snapshot_file(root, provenance, usable[provenance]).decode("utf-8")
    except (KeyError, OSError, InventoryError, ValueError):
        return None
    return declared_artifact(provenance, document)


@dataclass(frozen=True)
class _BundleHit:
    name: str
    line: int
    column: int
    service_role: bool
    value_hmac: str


def _bundle_hits(text: str, redacted: _RedactedValues) -> tuple[set[str], list[_BundleHit]]:
    resolved = set()
    hits = []
    uncommented, code, _ = js_views(text)
    for match in _ARTIFACT_BINDING.finditer(uncommented):
        name, value = match[1], match[3]
        if code[match.start()].isspace() or not name.startswith(PUBLIC_ENV_PREFIXES) or not value:
            continue
        resolved.add(name)
        service = _supabase_public_name(name) and _service_role(value)
        if not service and not _sensitive_public_name(name):
            continue
        start = match.start(3)
        hits.append(_BundleHit(name, line_at(text, start), start - text.rfind("\n", 0, start), service, redacted.record(value)))
    return resolved, hits


def _public_env(
    root: Path, inventory: dict[str, Any], build_provenance: str | None, normal: _Normalizer,
) -> tuple[str | None, dict[tuple[int, int], str]]:
    file = None
    resolved: set[str] = set()
    hits: list[_BundleHit] = []
    if build_provenance is not None:
        try:
            file, text = _verified_bundle(root, build_provenance, normal.usable)
        except (KeyError, OSError, InventoryError, ValueError):
            normal.gaps.append(CheckGap(_PUBLIC, "build_unverified"))
        else:
            resolved, hits = _bundle_hits(text, normal.redacted)

    found: dict[str, str] = {}
    references: dict[str, ToolLocation] = {}
    for env in inventory["env_vars"]:
        if not env["public_prefix"] or not env["referenced_in"]:
            continue
        name = env["name"]
        source = env["referenced_in"][0]
        location = _location(source["file"], source["line"], name)
        references[name] = location
        if _sensitive_public_name(name):
            identifier = normal.add(_PUBLIC, "rule_public_env", "vc.public-env.sensitive", bucket="secrets", cwe=_PUBLIC_CWE,
                                    location=location)
            if identifier is not None:
                found[name] = identifier
    bundle_expected = (bool(references) or "frontend_bundle" in inventory["features"]
                       or any(framework["name"] == "nextjs" for framework in inventory["frameworks"]))
    if file is None:
        if build_provenance is None and bundle_expected:
            normal.gaps.append(CheckGap(_PUBLIC, "build_missing"))
        return None, {}

    by_span: dict[tuple[int, int], str] = {}
    unresolved = {name for name in references.keys() - resolved if _supabase_public_name(name)}
    for hit in hits:
        identifier = found.get(hit.name)
        if identifier is None:
            identifier = normal.add(
                _PUBLIC, "rule_public_env", "vc.public-env.service-role" if hit.service_role else "vc.public-env.sensitive",
                bucket="secrets", cwe=_PUBLIC_CWE, location=references.get(hit.name, _location(file, hit.line, hit.name)),
                error=hit.service_role,
            )
        normal.add_secret(identifier, file, hit.line, hit.value_hmac)
        if identifier is not None:
            found[hit.name] = identifier
            by_span[hit.line, hit.column] = identifier
    if unresolved:
        normal.gaps.append(CheckGap(_PUBLIC, "build_value_unresolved", file))
    return file, by_span


def _detected_values(entries: list[dict[str, Any]], values: tuple[RedactedValue, ...]) -> list[list[dict[str, Any]]]:
    """Group the per-line redaction entries back into one list per detected value."""
    by_id = {entry["redaction_id"]: entry for entry in entries}
    grouped = [[by_id[identifier] for identifier in value.redaction_ids] for value in values]
    covered = {identifier for value in values for identifier in value.redaction_ids}
    # An entry outside every group stays its own value, as before grouping existed.
    grouped.extend([entry] for entry in entries if entry["redaction_id"] not in covered)
    return [group for group in grouped if group]


def _secrets(
    entries: list[dict[str, Any]], values: tuple[RedactedValue, ...], artifact: str | None, declared: str | None,
    public_spans: dict[tuple[int, int], str], normal: _Normalizer,
) -> None:
    for group in _detected_values(entries, values):
        first, last = group[0], group[-1]
        if first["kind"] != "secret":
            continue
        file, line = first["file"], first["line"]
        if file == declared and file != artifact:
            # An artifact whose provenance does not verify is not attributed; the build gap already covers it.
            continue
        identifier = public_spans.get((line, first["col_start"])) if file == artifact else None
        if identifier is None:
            # The detector and source span identify the finding. The value HMAC belongs to this run's evidence.
            # A single-line value keeps its original fingerprint so existing result identifiers do not change.
            if last is first:
                fingerprint, location = f"{first['col_start']}:{first['col_end']}", _location(file, line)
            else:
                fingerprint = f"{line}:{first['col_start']}-{last['line']}:{last['col_end']}"
                location = ToolLocation(file, line, last["line"], None)
            identifier = normal.add(
                _SECRETS, "secret", f"vc.secret.{first['detector'].removeprefix('w0:')}",
                fingerprint=fingerprint, bucket="secrets", cwe=_SECRET_CWE, location=location,
            )
        normal.add_secret(identifier, file, line, first["value_hmac"])


def run_w1(
    root: Path, *, inventory: InventoryResult | None, package_snapshot: Path | None,
    advisory_snapshot: Path | None, build_provenance: str | None, hmac_key: bytes,
) -> W1Report:
    """Run offline checks on W0 and reject inventory that conflicts with bundle redaction."""
    if (inventory is None or content_hash(inventory.redaction_map) != inventory.inventory["redaction_map_ref"]
            or not inventory.has_redaction_key(hmac_key)):
        return W1Report("FAILED", (), tuple(
            CheckGap(check, "inventory_unavailable") for check in (_RLS, _PUBLIC, _SECRETS, _EXISTS, _SCA)
        ), {}, ())

    facts = inventory.inventory
    usable = {item["path"]: item["sha256"] for item in facts["files"] if not item["excluded"]}
    entries = inventory.redaction_map["entries"]
    redacted = _RedactedValues(entries, hmac_key, inventory.values)
    normal = _Normalizer(facts["run_id"], usable, redacted)
    artifact, public_spans = _public_env(root, facts, build_provenance, normal)
    if artifact is not None:
        redacted.include_verified_bundle_entries(artifact, entries)
    if redacted.inventory_conflicts(facts):
        raise InventoryPublicationError("盤點產物含有 W1 偵測到的遮罩資料")
    _rls(facts, normal)
    _secrets(entries, inventory.values, artifact, _declared_artifact(root, build_provenance, usable), public_spans, normal)

    dependencies = check_dependencies(
        root, package_snapshot=package_snapshot, advisory_snapshot=advisory_snapshot,
        excluded_files={item["path"] for item in facts["files"] if item["excluded"]}, expected_hashes=usable,
        as_of=datetime.fromisoformat(facts["generated_at"].replace("Z", "+00:00")),
    )
    for gap in dependencies.gaps:
        if gap.package is not None and redacted.contains(gap.package):
            normal.gaps.append(CheckGap(gap.check, "redacted_package", gap.file))
        else:
            normal.gaps.append(gap)
    sources = {}
    if dependencies.packages is not None:
        sources[_EXISTS] = dependencies.packages
        for item in dependencies.existence:
            if item.status == "absent":
                if redacted.contains(item.package):
                    normal.gaps.append(CheckGap(_EXISTS, "redacted_package", "package.json"))
                    continue
                normal.add(
                    _EXISTS, "package_existence", "vc.package.not-found", package=item.package,
                    location=_location("package.json", item.line),
                )
    if dependencies.advisories is not None:
        sources[_SCA] = dependencies.advisories
        for match in dependencies.matches:
            if redacted.contains(match.package):
                normal.gaps.append(CheckGap(_SCA, "redacted_package", match.file))
                continue
            normal.add(_SCA, "sca", match.advisory_id, package=match.package, location=_location(match.file, match.line))

    for adapter, source in tuple(sources.items()):
        if redacted.matches(source.version) or redacted.matches(source.source):
            del sources[adapter]
            normal.gaps.append(CheckGap(adapter, "redacted_field"))
    gaps = (replace(gap, file=None) if redacted.matches(gap.file) else gap for gap in normal.gaps)

    return W1Report(
        "COMPLETED_WITH_GAPS" if normal.gaps else "COMPLETED",
        tuple(normal.results[key] for key in sorted(normal.results)),
        tuple(dict.fromkeys(gaps)), sources,
        tuple(sorted(normal.secrets, key=lambda item: (item.tool_result_id, item.file, item.line, item.value_hmac))),
    )
