# SPDX-License-Identifier: Apache-2.0
"""Engagement-isolated ContentStore (CAS) with lifecycle references and AEAD encryption (docs/08 §2.3, §7.3, §7.5; BL-29; #146).

Layout under `<cas_root>/<engagement_id>/`:
  sha256/<h[0:2]>/<h[2:4]>/<h>                        AEAD ciphertext envelope (wrapped DEK + nonce + ciphertext)
  refs/<h[0:2]>/<h[2:4]>/<h>/<run_id>.<ref_id>.json   Per-run lifecycle reference, carrying a MAC
  refs.key                                             Reference MAC key, wrapped by the engagement KEK

Security invariants:
  - Strict engagement isolation: every engagement has its own root directory and its own derived KEK; cross-engagement
    reads cannot see another engagement's objects or decrypt its envelopes.
  - Hash is NOT authorization: `get(ref, run_id)` requires an active (non-revoked, non-expired) lifecycle reference
    belonging to `run_id`, otherwise raises `ReferenceExpired`.
  - Integrity verification: `get()` authenticates the AEAD tag (with `engagement_id:ref` as AAD) and recomputes the
    plaintext SHA-256; any mismatch or corruption raises `IntegrityError`.
  - References are authenticated: each reference carries an HMAC-SHA256 over its fields and the content hash it
    belongs to, under a key only the engagement KEK can unwrap. A reference that was forged, edited on disk or copied
    from another object raises `IntegrityError` on read and is left untouched by `gc()`. Not covered: putting back an
    older genuine copy of the same reference (for example one from before `revoke`), which needs a monotonic record
    outside this directory.
  - Independent references: putting the same content a second time keeps the ciphertext and adds a new lifecycle
    reference with its own `data_class`, `retention_days`, and `legal_hold`.
"""

from __future__ import annotations

import base64
import contextlib
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import tempfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..keys import jsonstrict
from ..keys.registry import parse_dt
from ..runs.atomic import write_text_atomic

ArtifactRef = str
DataClass = Literal["P", "C"]

_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SHA256_REF = re.compile(r"^sha256:([0-9a-f]{64})$")
_NONCE_BYTES = 12
_KEY_BYTES = 32
_REF_KEY_FILE = "refs.key"
_REF_MAC_CONTEXT = b"vibecheck-cas-ref-v1\n"


class CasError(Exception):
    """Base error for ContentStore operations."""


class NotFound(CasError):
    """Object does not exist in this engagement's CAS (or its KEK was destroyed)."""


class ReferenceExpired(CasError):
    """Hash is not authorization: `run_id` has no active (non-revoked, non-expired) lifecycle reference."""


class IntegrityError(CasError):
    """Ciphertext authentication failed or recomputed plaintext SHA-256 does not match the ref."""


@dataclass(frozen=True)
class GcReport:
    references_deleted: int
    contents_deleted: int
    skipped_legal_hold: int
    invalid_references: int = 0


class KekProvider(Protocol):
    def wrap(self, engagement_id: str, dek: bytes) -> bytes: ...
    def unwrap(self, engagement_id: str, wrapped: bytes) -> bytes: ...


class ContentStore(Protocol):
    def put(
        self,
        data: bytes,
        media_type: str,
        data_class: DataClass,
        retention_days: int,
        run_id: str,
        producer_node: str,
        legal_hold: bool = False,
    ) -> ArtifactRef: ...

    def get(self, ref: ArtifactRef, run_id: str) -> bytes: ...
    def exists(self, ref: ArtifactRef) -> bool: ...
    def revoke(self, ref: ArtifactRef, run_id: str) -> None: ...
    def set_legal_hold(self, ref: ArtifactRef, run_id: str, on: bool) -> None: ...
    def gc(self, now: str) -> GcReport: ...


def _check_safe_id(value: str, label: str) -> str:
    if not isinstance(value, str) or not _SAFE_ID.fullmatch(value) or ".." in value:
        raise ValueError(f"invalid {label}: {value!r}")
    return value


def _parse_ref(ref: ArtifactRef) -> str:
    if not isinstance(ref, str):
        raise ValueError(f"invalid ArtifactRef: {ref!r}")
    m = _SHA256_REF.fullmatch(ref)
    if m is None:
        raise ValueError(f"invalid ArtifactRef (expected sha256:<64 hex>): {ref!r}")
    return m.group(1)


def _iso_now(now: str | None) -> dt.datetime:
    if now is None:
        return dt.datetime.now(dt.timezone.utc)
    parsed = parse_dt(now)
    if parsed is None:
        raise ValueError(f"invalid RFC 3339 timestamp: {now!r}")
    return parsed


def _format_iso(ts: dt.datetime) -> str:
    return ts.astimezone(dt.timezone.utc).isoformat(timespec="seconds")


def _write_bytes_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


class LocalKekProvider:
    """Local KEK provider deriving an independent AES-256-GCM KEK per engagement_id.

    When `tombstone_dir` is given, `destroy(engagement_id)` persists a durable tombstone file so
    reconstructing a new provider with the same master key still refuses to unwrap destroyed KEKs (C3).
    """

    def __init__(self, master_key: bytes, *, tombstone_dir: Path | None = None) -> None:
        if len(master_key) < _KEY_BYTES:
            raise ValueError(f"master_key must be at least {_KEY_BYTES} bytes")
        self._master_key = bytes(master_key)
        self._destroyed: set[str] = set()
        self._tombstone_dir = Path(tombstone_dir) if tombstone_dir is not None else None

    def _tombstone_path(self, engagement_id: str) -> Path | None:
        if self._tombstone_dir is None:
            return None
        digest = hashlib.sha256(engagement_id.encode("utf-8")).hexdigest()
        return self._tombstone_dir / f"{digest}.destroyed"

    def _is_destroyed(self, engagement_id: str) -> bool:
        if engagement_id in self._destroyed:
            return True
        tp = self._tombstone_path(engagement_id)
        return tp is not None and tp.is_file()

    def _kek_for(self, engagement_id: str) -> bytes:
        if engagement_id in self._destroyed:
            raise NotFound(f"KEK for engagement {engagement_id!r} has been destroyed")
        tp = self._tombstone_path(engagement_id)
        if tp is not None and tp.is_file():
            raise NotFound(f"KEK for engagement {engagement_id!r} has been destroyed")
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=_KEY_BYTES,
            salt=b"vibecheck-cas-kek-v1",
            info=engagement_id.encode("utf-8"),
        )
        return hkdf.derive(self._master_key)

    def destroy(self, engagement_id: str) -> None:
        """Destroy an engagement's KEK so its stored ciphertext can never be unwrapped again."""
        self._destroyed.add(engagement_id)
        tp = self._tombstone_path(engagement_id)
        if tp is not None:
            payload = json.dumps({"engagement_id": engagement_id, "destroyed": True}, sort_keys=True).encode("utf-8")
            _write_bytes_atomic(tp, payload)

    def wrap(self, engagement_id: str, dek: bytes) -> bytes:
        nonce = secrets.token_bytes(_NONCE_BYTES)
        ct = AESGCM(self._kek_for(engagement_id)).encrypt(nonce, dek, engagement_id.encode("utf-8"))
        return nonce + ct

    def unwrap(self, engagement_id: str, wrapped: bytes) -> bytes:
        kek = self._kek_for(engagement_id)
        if len(wrapped) <= _NONCE_BYTES:
            raise IntegrityError("wrapped DEK is truncated")
        nonce, ct = wrapped[:_NONCE_BYTES], wrapped[_NONCE_BYTES:]
        try:
            return AESGCM(kek).decrypt(nonce, ct, engagement_id.encode("utf-8"))
        except InvalidTag as exc:
            raise IntegrityError(f"failed to unwrap DEK for engagement {engagement_id!r}") from exc


class FilesystemContentStore:
    """Engagement-scoped filesystem CAS implementing docs/08 §7.3 & §7.5."""

    def __init__(
        self,
        cas_root: Path,
        *,
        engagement_id: str,
        kek_provider: KekProvider,
        clock: Callable[[], dt.datetime] | None = None,
        authorized_run_id: str | None = None,
    ) -> None:
        self._engagement_id = _check_safe_id(engagement_id, "engagement_id")
        self._root = cas_root / self._engagement_id
        self._kek = kek_provider
        self._clock: Callable[[], dt.datetime] = clock or (lambda: dt.datetime.now(dt.timezone.utc))
        self._authorized_run_id = _check_safe_id(authorized_run_id, "authorized_run_id") if authorized_run_id is not None else None

    @contextlib.contextmanager
    def _engagement_lock(self) -> Iterator[None]:
        """Engagement-level cross-platform file lock serializing put/get/revoke/gc (C4)."""
        self._root.mkdir(parents=True, exist_ok=True)
        lock_path = self._root / ".cas.lock"
        fh = lock_path.open("a+b")
        try:
            if sys.platform == "win32":  # pragma: no cover
                import msvcrt
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
            else:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            yield
        finally:
            try:
                if sys.platform == "win32":  # pragma: no cover
                    import msvcrt
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            finally:
                fh.close()

    def _resolve_now(self, now: str | None) -> dt.datetime:
        if now is None:
            return self._clock()
        return _iso_now(now)

    def _check_caller_run(self, run_id: str) -> str:
        safe_run = _check_safe_id(run_id, "run_id")
        if self._authorized_run_id is not None and safe_run != self._authorized_run_id:
            raise ReferenceExpired(f"caller is not authorized for run {safe_run!r}")
        return safe_run

    @property
    def engagement_id(self) -> str:
        return self._engagement_id

    @property
    def root(self) -> Path:
        return self._root

    def _object_path(self, hex_digest: str) -> Path:
        return self._root / "sha256" / hex_digest[:2] / hex_digest[2:4] / hex_digest

    def _refs_dir(self, hex_digest: str) -> Path:
        return self._root / "refs" / hex_digest[:2] / hex_digest[2:4] / hex_digest

    def _aad(self, ref: ArtifactRef) -> bytes:
        return f"{self._engagement_id}:{ref}".encode("utf-8")

    def _ref_key(self, *, create: bool = False) -> bytes:
        """The reference MAC key of this engagement. It is made once, before the first reference is written; when it
        is missing or does not unwrap while references exist, they cannot be trusted and nothing is regenerated."""
        path = self._root / _REF_KEY_FILE
        if not path.is_file():
            if not create or (self._root / "refs").exists():
                raise IntegrityError(f"CAS reference key of engagement {self._engagement_id!r} is missing")
            wrapped = self._kek.wrap(self._engagement_id, secrets.token_bytes(_KEY_BYTES))
            path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(base64.b64encode(wrapped))
                    handle.flush()
                    os.fsync(handle.fileno())
                try:
                    os.link(tmp_name, path)          # fails if another writer made the key first; theirs is kept
                except FileExistsError:
                    pass
            finally:
                Path(tmp_name).unlink(missing_ok=True)
        try:
            wrapped = base64.b64decode(path.read_bytes(), validate=True)
        except (OSError, ValueError) as exc:
            raise IntegrityError(f"CAS reference key of engagement {self._engagement_id!r} is unreadable") from exc
        key = self._kek.unwrap(self._engagement_id, wrapped)
        if len(key) != _KEY_BYTES:
            raise IntegrityError(f"CAS reference key of engagement {self._engagement_id!r} has the wrong length")
        return key

    @staticmethod
    def _ref_mac(key: bytes, hex_digest: str, doc: dict[str, object]) -> str:
        body = {k: v for k, v in doc.items() if k != "mac"}
        canonical = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(key, _REF_MAC_CONTEXT + hex_digest.encode("ascii") + b"\n" + canonical, hashlib.sha256).hexdigest()

    def _ref_verifies(self, key: bytes, hex_digest: str, doc: dict[str, object]) -> bool:
        mac = doc.get("mac")
        return isinstance(mac, str) and hmac.compare_digest(mac, self._ref_mac(key, hex_digest, doc))

    def _write_ref(self, path: Path, key: bytes, hex_digest: str, doc: dict[str, object]) -> None:
        signed = {k: v for k, v in doc.items() if k != "mac"}
        signed["mac"] = self._ref_mac(key, hex_digest, signed)
        write_text_atomic(path, json.dumps(signed, ensure_ascii=False, indent=2) + "\n")

    def put(
        self,
        data: bytes,
        media_type: str,
        data_class: DataClass,
        retention_days: int,
        run_id: str,
        producer_node: str,
        legal_hold: bool = False,
        *,
        now: str | None = None,
    ) -> ArtifactRef:
        with self._engagement_lock():
            return self._put_locked(
                data, media_type, data_class, retention_days, run_id, producer_node, legal_hold, now=now,
            )

    def _put_locked(
        self,
        data: bytes,
        media_type: str,
        data_class: DataClass,
        retention_days: int,
        run_id: str,
        producer_node: str,
        legal_hold: bool = False,
        *,
        now: str | None = None,
    ) -> ArtifactRef:
        if data_class not in ("P", "C"):
            raise ValueError(f"data_class must be 'P' or 'C', got {data_class!r}")
        if type(retention_days) is not int or retention_days < 1:
            raise ValueError(f"retention_days must be an integer >= 1, got {retention_days!r}")
        safe_run = self._check_caller_run(run_id)
        if not media_type or not producer_node:
            raise ValueError("media_type and producer_node must be non-empty")

        ref_key = self._ref_key(create=True)
        hex_digest = hashlib.sha256(data).hexdigest()
        ref = f"sha256:{hex_digest}"
        obj_path = self._object_path(hex_digest)
        if not obj_path.is_file():
            dek = secrets.token_bytes(_KEY_BYTES)
            nonce = secrets.token_bytes(_NONCE_BYTES)
            ciphertext = AESGCM(dek).encrypt(nonce, data, self._aad(ref))
            wrapped_dek = self._kek.wrap(self._engagement_id, dek)
            envelope = json.dumps({
                "v": 1,
                "alg": "aes-256-gcm",
                "wrapped_dek": base64.b64encode(wrapped_dek).decode("ascii"),
                "nonce": base64.b64encode(nonce).decode("ascii"),
                "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
            }, separators=(",", ":")).encode("utf-8")
            _write_bytes_atomic(obj_path, envelope)

        now_dt = self._resolve_now(now)
        now_iso = _format_iso(now_dt)
        ref_id = secrets.token_hex(8)
        ref_doc: dict[str, object] = {
            "ref_id": ref_id,
            "engagement_id": self._engagement_id,
            "run_id": safe_run,
            "producer_node": producer_node,
            "media_type": media_type,
            "data_class": data_class,
            "retention_starts_at": now_iso,
            "retention_days": retention_days,
            "legal_hold": bool(legal_hold),
            "created_at": now_iso,
            "revoked_at": None,
        }
        ref_path = self._refs_dir(hex_digest) / f"{safe_run}.{ref_id}.json"
        ref_path.parent.mkdir(parents=True, exist_ok=True)
        self._write_ref(ref_path, ref_key, hex_digest, ref_doc)
        return ref

    def exists(self, ref: ArtifactRef) -> bool:
        hex_digest = _parse_ref(ref)
        return self._object_path(hex_digest).is_file()

    def _iter_run_refs(self, hex_digest: str, run_id: str) -> list[tuple[Path, dict[str, object]]]:
        rdir = self._refs_dir(hex_digest)
        if not rdir.is_dir():
            return []
        key = self._ref_key()
        found: list[tuple[Path, dict[str, object]]] = []
        for path in sorted(rdir.glob(f"{run_id}.*.json")):
            try:
                doc = jsonstrict.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise IntegrityError(f"corrupt CAS reference {path.name}: {exc}") from exc
            if not isinstance(doc, dict) or not self._ref_verifies(key, hex_digest, doc):
                raise IntegrityError(f"CAS reference {path.name} is not authentic (forged, edited or moved)")
            if doc.get("run_id") == run_id and doc.get("engagement_id") == self._engagement_id:
                found.append((path, doc))
        return found

    @staticmethod
    def _is_ref_active(doc: dict[str, object], now_dt: dt.datetime) -> bool:
        if doc.get("revoked_at") is not None:
            return False
        starts = parse_dt(doc.get("retention_starts_at"))
        days = doc.get("retention_days")
        if starts is None or type(days) is not int:
            return False
        return now_dt < starts + dt.timedelta(days=days)

    def get(self, ref: ArtifactRef, run_id: str, *, now: str | None = None) -> bytes:
        with self._engagement_lock():
            return self._get_locked(ref, run_id, now=now)

    def _get_locked(self, ref: ArtifactRef, run_id: str, *, now: str | None = None) -> bytes:
        hex_digest = _parse_ref(ref)
        safe_run = self._check_caller_run(run_id)
        obj_path = self._object_path(hex_digest)
        if not obj_path.is_file():
            raise NotFound(f"CAS object {ref} not found in engagement {self._engagement_id!r}")

        now_dt = self._resolve_now(now)
        run_refs = self._iter_run_refs(hex_digest, safe_run)
        if not any(self._is_ref_active(doc, now_dt) for _, doc in run_refs):
            raise ReferenceExpired(f"run {safe_run!r} has no active lifecycle reference for {ref}")

        try:
            env = jsonstrict.loads(obj_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise IntegrityError(f"CAS object {ref} envelope is corrupt: {exc}") from exc
        if not isinstance(env, dict) or env.get("alg") != "aes-256-gcm":
            raise IntegrityError(f"CAS object {ref} has invalid envelope")
        try:
            wrapped_dek = base64.b64decode(str(env["wrapped_dek"]), validate=True)
            nonce = base64.b64decode(str(env["nonce"]), validate=True)
            ciphertext = base64.b64decode(str(env["ciphertext"]), validate=True)
        except (KeyError, ValueError) as exc:
            raise IntegrityError(f"CAS object {ref} has malformed base64 fields") from exc

        dek = self._kek.unwrap(self._engagement_id, wrapped_dek)
        try:
            plaintext = AESGCM(dek).decrypt(nonce, ciphertext, self._aad(ref))
        except InvalidTag as exc:
            raise IntegrityError(f"CAS object {ref} failed AEAD authentication (tampered ciphertext)") from exc

        actual_ref = "sha256:" + hashlib.sha256(plaintext).hexdigest()
        if actual_ref != ref:
            raise IntegrityError(f"CAS object {ref} hash mismatch after decryption (got {actual_ref})")
        return plaintext

    def revoke(self, ref: ArtifactRef, run_id: str, *, now: str | None = None) -> None:
        with self._engagement_lock():
            hex_digest = _parse_ref(ref)
            safe_run = self._check_caller_run(run_id)
            now_iso = _format_iso(self._resolve_now(now))
            for path, doc in self._iter_run_refs(hex_digest, safe_run):
                if doc.get("revoked_at") is None:
                    updated = dict(doc)
                    updated["revoked_at"] = now_iso
                    self._write_ref(path, self._ref_key(), hex_digest, updated)

    def set_legal_hold(self, ref: ArtifactRef, run_id: str, on: bool) -> None:
        with self._engagement_lock():
            hex_digest = _parse_ref(ref)
            safe_run = self._check_caller_run(run_id)
            for path, doc in self._iter_run_refs(hex_digest, safe_run):
                updated = dict(doc)
                updated["legal_hold"] = bool(on)
                self._write_ref(path, self._ref_key(), hex_digest, updated)

    def gc(self, now: str | None = None) -> GcReport:
        with self._engagement_lock():
            return self._gc_locked(now)

    def _gc_locked(self, now: str | None = None) -> GcReport:
        now_dt = self._resolve_now(now)
        refs_root = self._root / "refs"
        refs_deleted = 0
        contents_deleted = 0
        skipped_hold = 0
        invalid_refs = 0

        if not refs_root.is_dir():
            return GcReport(0, 0, 0, 0)

        key = self._ref_key()
        obj_dirs: set[tuple[str, Path]] = set()
        for ref_path in sorted(refs_root.rglob("*.json")):
            hex_digest = ref_path.parent.name
            obj_dirs.add((hex_digest, ref_path.parent))
            try:
                doc = jsonstrict.loads(ref_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                invalid_refs += 1
                continue
            if not isinstance(doc, dict) or not self._ref_verifies(key, hex_digest, doc):
                invalid_refs += 1
                continue                    # not authentic: never a reason to delete; the content stays
            if doc.get("legal_hold") is True:
                skipped_hold += 1
                continue
            if not self._is_ref_active(doc, now_dt):
                ref_path.unlink(missing_ok=True)
                refs_deleted += 1

        for hex_digest, rdir in sorted(obj_dirs):
            remaining = list(rdir.glob("*.json"))
            if not remaining:
                obj_path = self._object_path(hex_digest)
                if obj_path.is_file():
                    obj_path.unlink()
                    contents_deleted += 1

        return GcReport(
            references_deleted=refs_deleted,
            contents_deleted=contents_deleted,
            skipped_legal_hold=skipped_hold,
            invalid_references=invalid_refs,
        )
