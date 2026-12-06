# SPDX-License-Identifier: Apache-2.0
"""Shared offline scan and publication for the MVP-0a local entries."""

from __future__ import annotations

import hashlib
import os
import re
from enum import IntEnum
import secrets
import shutil
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from functools import cache
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from typing import Any, NamedTuple
from uuid import uuid4

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from . import yamlstrict
from .bundle import SIGNED_YAML, YAML_KINDS, Bundle, Doc
from .canonical import content_hash, jcs, sha256_ref, signing_payload
from .checks_engagement import CONFIG_PIN_KINDS, SINGLE_HOST, consolidation_person, deployment, g_engagement
from .checks_integrity import g_key_registry
from .checks_signatures import verify_signature
from .context import Ctx
from .jsonstrict import loads
from .report import ABORTED, COMPLETED_WITH_GAPS, FAILED, Report, format_checker
from .sarif import SarifError, export_sarif
from .w0_inventory import (
    DEFAULT_BLACKLIST, EXCLUDED_DIRS, FILE_LIMIT, InventoryError, InventoryPublicationError, is_snapshot_relative,
    path_is_blacklisted, scan_inventory,
)
from .w1_dependencies import CheckGap
from .w1_toolresults import run_w1

_SCHEMA_DIR = Path(__file__).resolve().parents[2] / "docs/schemas"
# A full lowercase SHA-1 or SHA-256 Git object id: the approved commit, and every tree and blob read from it.
_OBJECT_ID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_CONFIG_NAMES = tuple(name for name, kind in YAML_KINDS.items() if kind in {
    *CONFIG_PIN_KINDS.values(), "engagement", "key-registry",
})
_DOWNLOADS = ("inventory.json", "tool-results.json", "results.sarif", "status.json")
_MAX_INPUT = 2 * 1024 * 1024
_MAX_SNAPSHOT = 64 * 1024 * 1024
_MAX_ENTRIES = 10_000


class _TreeEntry(NamedTuple):
    """A committed tree entry; `mode` is its Git mode, or None when the name cannot be published as a snapshot path."""

    mode: str | None
    oid: str
    path: str

    @property
    def publishable(self) -> bool:
        return self.mode is not None


class ExitCode(IntEnum):
    """The docs/08 section 4.1 exit codes the MVP-0a scan and web entries return."""
    OK = 0
    INTERNAL = 1
    ARGUMENTS = 2
    CONFIG = 3
    SIGNATURE = 4
    POLICY = 5
    CONFLICT = 7
    DEPENDENCY = 9
    ABORTED = 14
    FAILED = 15


class ScanFailure(Exception):
    def __init__(self, code: int, reason: str):
        super().__init__(reason)
        self.code = code
        self.reason = reason


@dataclass(frozen=True)
class ScanRequest:
    config: Path
    repository: Path
    commit: str
    output: Path
    package_snapshot: Path | None = None
    advisory_snapshot: Path | None = None
    build_provenance: str | None = None


@dataclass(frozen=True)
class Approval:
    repository: Path
    engagement_ref: str
    registry_ref: str
    checked_at: str
    path_blacklist: tuple[str, ...]


@dataclass(frozen=True)
class ScanOutcome:
    code: int
    status: dict[str, Any]
    directory: Path | None = None
    downloads: dict[str, bytes] = field(default_factory=dict, repr=False)


@cache
def _validators() -> dict[str, Draft202012Validator]:
    schemas = {path.name.removesuffix(".schema.json"): loads(path.read_text(encoding="utf-8"))
               for path in _SCHEMA_DIR.glob("*.schema.json")}
    registry = Registry().with_resources((schema["$id"], Resource.from_contents(schema)) for schema in schemas.values())
    return {kind: Draft202012Validator(schema, registry=registry, format_checker=format_checker()) for kind, schema in schemas.items()}


def _config_document(directory: Path, name: str) -> Doc:
    code = 4 if name in SIGNED_YAML else 3
    try:
        path = directory / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size > _MAX_INPUT:
            raise ScanFailure(code, "g0a_config_unavailable")
        content = yamlstrict.load(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, yamlstrict.StrictYAMLError):
        raise ScanFailure(code, "g0a_config_unavailable") from None
    kind = YAML_KINDS[name]
    if not _validators()[kind].is_valid(content):
        raise ScanFailure(code, "g0a_schema_invalid")
    return Doc(name, kind, content)


def _within(inner: Path, outer: Path) -> bool:
    return inner == outer or outer in inner.parents


def check_approval(request: ScanRequest) -> Approval:
    """Verify the current signed scope against the operator's local trust configuration."""
    if not _OBJECT_ID.fullmatch(request.commit) or (request.build_provenance is not None
                                                and not is_snapshot_relative(request.build_provenance)):
        raise ScanFailure(ExitCode.ARGUMENTS, "invalid_arguments")
    try:
        config = request.config.resolve(strict=True)
        repo = request.repository.resolve(strict=True)
    except OSError:
        raise ScanFailure(ExitCode.CONFIG, "invalid_input_directory") from None
    if not config.is_dir() or not repo.is_dir() or _within(config, repo):
        raise ScanFailure(ExitCode.CONFIG, "invalid_input_directory")

    context = Ctx(Bundle(config, docs=[_config_document(config, name) for name in _CONFIG_NAMES]), real_run=True)
    keys = Report()
    g_key_registry(keys, context)
    if keys.errors or context.toolkit["key_registry"]["location"] != "key-registry.yaml":
        raise ScanFailure(ExitCode.SIGNATURE, "g0a_registry_invalid")

    engagement = context.engagement
    now = datetime.now(timezone.utc)
    validity = engagement["validity"]
    start, end = (datetime.fromisoformat(validity[key]) for key in ("not_before", "not_after"))
    issued_at = datetime.fromisoformat(engagement["issued_at"])
    registry_issued_at = datetime.fromisoformat(context.registry["issued_at"])
    if not start <= now <= end or issued_at > now or registry_issued_at > now:
        raise ScanFailure(ExitCode.SIGNATURE, "g0a_expired_or_future")

    person = consolidation_person(context)
    if person is None or deployment(context) != SINGLE_HOST:
        raise ScanFailure(ExitCode.POLICY, "g0a_profile_denied")

    signatures = engagement["signatures"]
    signers = engagement["signatories"]
    if person not in context.persons or len(signatures) != 1 or signatures[0]["signer"] != person or len({
        (entry["person_id"], entry["key_fingerprint"]) for entry in signers
    }) != 1:
        raise ScanFailure(ExitCode.SIGNATURE, "g0a_signature_invalid")
    signature = signatures[0]
    signature_checks = Report()
    payload = signing_payload(engagement)
    for entry in signers:
        if (entry["person_id"], entry["key_fingerprint"]) != (person, signature["key_fingerprint"]):
            raise ScanFailure(ExitCode.SIGNATURE, "g0a_signature_invalid")
        # The signed timestamp and this run's verification time must both be valid for the key.
        for checked_at in (issued_at, now):
            if verify_signature(signature_checks, context, "engagement.yaml", payload, signature, checked_at, entry["role"]) is None:
                raise ScanFailure(ExitCode.SIGNATURE, "g0a_signature_invalid")
    if signature_checks.errors:
        raise ScanFailure(ExitCode.SIGNATURE, "g0a_signature_invalid")

    policy = Report()
    g_engagement(policy, context, static_scan=True)
    attester = engagement["code_ownership"]["attested_by"]
    if (policy.errors or engagement["run_owner"] != person or set(engagement["gate_approvers"].get("G0a", [])) != {person}
            or attester["person_id"] != person or attester["key_fingerprint"] != signature["key_fingerprint"]):
        raise ScanFailure(ExitCode.POLICY, "g0a_policy_denied")
    scope = engagement.get("mvp0a_scope")
    if (scope != {"repo_uri": repo.as_uri(), "commit": request.commit}
            or repo.as_uri() not in {row["url"] for row in engagement["code_ownership"]["repositories"]}):
        raise ScanFailure(ExitCode.POLICY, "g0a_scope_denied")
    return Approval(repo, content_hash(engagement), content_hash(context.registry), now.isoformat(),
                    tuple(context.toolkit["path_blacklist"]))


def _git(repo: Path, *args: str) -> bytes:
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_ALLOW_PROTOCOL="", GIT_TERMINAL_PROMPT="0", GIT_NO_LAZY_FETCH="1",
               GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    try:
        result = subprocess.run(
            ["git", "--no-replace-objects", "-C", str(repo), *args], env=env,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=20,
        )
    except FileNotFoundError:
        raise ScanFailure(ExitCode.DEPENDENCY, "git_unavailable") from None
    except (OSError, subprocess.SubprocessError):
        raise ScanFailure(ExitCode.FAILED, "git_snapshot_unavailable") from None
    return result.stdout


def _checkpoint(cancel: Event) -> None:
    if cancel.is_set():
        raise ScanFailure(ExitCode.ABORTED, "scan_cancelled")


def _git_object(repo: Path, kind: str, oid: str, limit: int) -> bytes:
    if not _OBJECT_ID.fullmatch(oid):
        raise ScanFailure(ExitCode.FAILED, "snapshot_integrity_failed")
    length = int(_git(repo, "cat-file", "-s", oid))
    if not 0 <= length <= limit:
        raise ScanFailure(ExitCode.FAILED, "snapshot_limit")
    data = _git(repo, "cat-file", kind, oid)
    algorithm = "sha1" if len(oid) == 40 else "sha256"
    digest = hashlib.new(algorithm, f"{kind} {len(data)}\0".encode("ascii") + data).hexdigest()
    if len(data) != length or digest != oid:
        raise ScanFailure(ExitCode.FAILED, "snapshot_integrity_failed")
    return data


def _tree_files(repo: Path, commit: str, cancel: Event) -> Iterator[_TreeEntry]:
    header = _git_object(repo, "commit", commit, FILE_LIMIT).split(b"\n", 1)[0]
    try:
        item, oid = header.decode("ascii").split(" ", 1)
    except ValueError:
        raise ScanFailure(ExitCode.FAILED, "snapshot_integrity_failed") from None
    if item != "tree" or len(oid) != len(commit):
        raise ScanFailure(ExitCode.FAILED, "snapshot_integrity_failed")
    pending = [("", oid)]
    count = 0
    width = len(commit) // 2
    while pending:
        parent, oid = pending.pop()
        _checkpoint(cancel)
        node = _git_object(repo, "tree", oid, _MAX_INPUT)
        cursor = 0
        while cursor < len(node):
            start = node.find(b" ", cursor)
            stop = node.find(b"\0", start + 1)
            if start < 0 or stop < 0 or stop + 1 + width > len(node):
                raise ScanFailure(ExitCode.FAILED, "snapshot_integrity_failed")
            child = node[stop + 1:stop + 1 + width].hex()
            try:
                mode = node[cursor:start].decode("ascii")
                name = node[start + 1:stop].decode("utf-8")
            except UnicodeError:
                raise ScanFailure(ExitCode.FAILED, "snapshot_path_invalid") from None
            cursor = stop + 1 + width
            count += 1
            if count > _MAX_ENTRIES:
                raise ScanFailure(ExitCode.FAILED, "snapshot_limit")
            if "/" in name or name in {"", ".", ".."}:
                raise ScanFailure(ExitCode.FAILED, "snapshot_path_invalid")
            if name in EXCLUDED_DIRS:
                continue
            path = parent + name
            if not is_snapshot_relative(name):
                # Legal in Git but not a publishable snapshot path (control characters, ':' or '\\').
                yield _TreeEntry(None, child, path)
                continue
            if mode == "40000":
                pending.append((path + "/", child))
            elif mode in {"100644", "100755", "120000", "160000"}:
                yield _TreeEntry(mode, child, path)
            else:
                raise ScanFailure(ExitCode.FAILED, "snapshot_integrity_failed")


def _checkout(approval: Approval, commit: str, snapshot: Path, cancel: Event) -> bool:
    repo = approval.repository
    if _git(repo, "rev-parse", "--show-toplevel").rstrip(b"\n") != os.fsencode(repo):
        raise ScanFailure(ExitCode.POLICY, "git_project_root_required")
    if _git(repo, "cat-file", "-t", commit).strip() != b"commit":
        raise ScanFailure(ExitCode.POLICY, "git_commit_required")
    total = 0
    omitted = False
    patterns = (*DEFAULT_BLACKLIST, *approval.path_blacklist)
    for entry in _tree_files(repo, commit, cancel):
        _checkpoint(cancel)
        if not entry.publishable:
            omitted = True
            continue
        mode, sha, path = entry
        excluded = path_is_blacklisted(path, patterns)
        destination = snapshot / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        if excluded or mode not in {"100644", "100755"}:
            # Only the pathname is materialized so W0 records it as an excluded file.
            destination.symlink_to(".vch-excluded")
            omitted = True
            continue
        if not _OBJECT_ID.fullmatch(sha):
            raise ScanFailure(ExitCode.FAILED, "snapshot_integrity_failed")
        length = int(_git(repo, "cat-file", "-s", sha))
        if length > FILE_LIMIT:
            # A sparse file of the recorded size, never read, lets W0 report it as too_large.
            with destination.open("xb") as handle:
                handle.truncate(length)
            omitted = True
            continue
        data = _git_object(repo, "blob", sha, min(FILE_LIMIT, _MAX_SNAPSHOT - total))
        total += len(data)
        destination.write_bytes(data)
    return omitted


@contextmanager
def _run_lock(directory: Path) -> Iterator[None]:
    if sys.platform == "win32":
        raise ScanFailure(ExitCode.DEPENDENCY, "runtime_unavailable")
    import fcntl

    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ScanFailure(ExitCode.CONFLICT, "run_busy") from None
        yield
    finally:
        os.close(fd)


def _write_new(path: Path, data: bytes) -> None:
    # The output tree is private and success becomes visible in one rename.
    with path.open("xb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def _publish(request: ScanRequest, approval: Approval, cancel: Event) -> ScanOutcome:
    state = request.output.resolve()
    if _within(state, approval.repository):
        raise ScanFailure(ExitCode.CONFIG, "output_inside_project")
    if _within(state, request.config.resolve(strict=True)):
        raise ScanFailure(ExitCode.CONFIG, "output_inside_approval")
    _checkpoint(cancel)
    run_id = "run-" + uuid4().hex
    with TemporaryDirectory(prefix="vch-mvp0a-snapshot-") as working:
        snapshot = Path(working)
        omitted = _checkout(approval, request.commit, snapshot, cancel)
        _checkpoint(cancel)
        key = secrets.token_bytes(32)
        inventory = scan_inventory(
            snapshot, run_id=run_id, repo_commit=request.commit, generated_at=datetime.now(timezone.utc),
            hmac_key=key, hmac_key_ref=run_id, path_blacklist=approval.path_blacklist,
            build_provenance=request.build_provenance,
        )
        if not (_validators()["inventory"].is_valid(inventory.inventory)
                and _validators()["redaction-map"].is_valid(inventory.redaction_map)):
            raise ScanFailure(ExitCode.FAILED, "inventory_validation_failed")
        _checkpoint(cancel)
        report = run_w1(
            snapshot, run_id=run_id, inventory=inventory, package_snapshot=request.package_snapshot,
            advisory_snapshot=request.advisory_snapshot, build_provenance=request.build_provenance, hmac_key=key,
        )
    if omitted and report.status != FAILED:
        report = replace(report, status=COMPLETED_WITH_GAPS,
                         gaps=(*report.gaps, CheckGap("inventory:snapshot", "snapshot_files_excluded")))
    exported = export_sarif(report)
    summary = {
        "status": report.status, "run_id": run_id, "repo_commit": request.commit, "finding_count": len(exported.results),
        "gaps": [asdict(gap) for gap in report.gaps], "downloads": list(_DOWNLOADS),
        "g0a": {"decision": "VERIFIED", "checked_at": approval.checked_at, "engagement_ref": approval.engagement_ref,
                "registry_ref": approval.registry_ref},
    }
    tool_results = asdict(replace(report, results=exported.results))
    payloads = {"inventory.json": jcs(inventory.inventory), "tool-results.json": jcs(tool_results),
                "results.sarif": jcs(exported.document), "status.json": jcs(summary)}
    _checkpoint(cancel)
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".pending-", dir=state) as temp:
        staging = Path(temp) / run_id
        staging.mkdir(mode=0o700)
        for name, payload in payloads.items():
            _write_new(staging / name, payload)
        if exported.artifacts:
            objects = staging / "objects"
            objects.mkdir(mode=0o700)
            for ref, payload in exported.artifacts.items():
                if sha256_ref(payload) != ref:
                    raise ScanFailure(ExitCode.FAILED, "sarif_integrity_failed")
                _write_new(objects / ref.removeprefix("sha256:"), payload)
        destination = state / run_id
        with _run_lock(state):
            _checkpoint(cancel)
            if os.path.lexists(destination):
                raise ScanFailure(ExitCode.CONFLICT, "run_id_conflict")
            staging.rename(destination)
    return ScanOutcome(ExitCode.OK, summary, destination, payloads)


def scan(request: ScanRequest, cancel: Event | None = None) -> ScanOutcome:
    """Recheck G0a before materializing the selected commit and publishing validated artifacts."""
    try:
        if not hasattr(os, "fwalk") or shutil.which("git") is None:
            raise ScanFailure(ExitCode.DEPENDENCY, "runtime_unavailable")
        approval = check_approval(request)
        with _run_lock(request.config.resolve(strict=True)):
            # Revalidate under the execution lock so a preview or previous run never grants access.
            approval = check_approval(request)
            return _publish(request, approval, cancel if cancel is not None else Event())
    except KeyboardInterrupt:
        failure = ScanFailure(ExitCode.ABORTED, "scan_cancelled")
    except ScanFailure as exc:
        failure = exc
    except InventoryPublicationError:
        failure = ScanFailure(ExitCode.FAILED, "inventory_redaction_conflict")
    except (InventoryError, SarifError, OSError, UnicodeError):
        failure = ScanFailure(ExitCode.FAILED, "scan_or_publication_failed")
    except Exception:
        failure = ScanFailure(ExitCode.INTERNAL, "internal_error")
    return ScanOutcome(
        failure.code, {"status": ABORTED if failure.code == ExitCode.ABORTED else FAILED,
                       "reason": failure.reason, "downloads": []},
    )
