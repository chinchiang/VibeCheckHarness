# SPDX-License-Identifier: Apache-2.0
"""Engagement-isolated ContentStore (CAS) with lifecycle references and AEAD encryption (docs/08 §2.3, §7.3, §7.5; BL-29; #146).

Layout under `<cas_root>/<engagement_id>/`:
  sha256/<h[0:2]>/<h[2:4]>/<h>                        AEAD ciphertext envelope (wrapped DEK + nonce + ciphertext)
  refs/<h[0:2]>/<h[2:4]>/<h>/<run_id>.<ref_id>.json   Per-run lifecycle reference, carrying a MAC
  refs.key                                             Reference MAC key, wrapped by the engagement KEK
  .lock                                                Engagement lock held by put, gc, revoke and set_legal_hold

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
  - Writers are serialized per engagement: `put`, `gc`, `revoke` and `set_legal_hold` hold `.lock`, so `gc` cannot
    collect content between a `put` seeing it and writing its reference. `get` takes no lock. A lock that stays held
    raises `StoreBusy`.
  - Independent references: putting the same content a second time keeps the ciphertext and adds a new lifecycle
    reference with its own `data_class`, `retention_days`, and `legal_hold`.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..audit.writer import _try_lock, _unlock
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


class StoreBusy(CasError):
    """Another writer held the engagement lock for the whole timeout."""


class IntegrityError(CasError):
    """Ciphertext authentication failed or recomputed plaintext SHA-256 does not match the ref."""


@dataclass(frozen=True)
class GcReport:
    references_deleted: int
    contents_deleted: int
    skipped_legal_hold: int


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
    """In-memory KEK provider deriving an independent AES-256-GCM KEK per engagement_id from one master key.

    For tests and the `fast` line only: `destroy` is remembered by this object alone, so a provider rebuilt from the
    same master key unwraps again. Use `FileKekProvider` (or a KMS) where destruction has to last."""

    def __init__(self, master_key: bytes) -> None:
        if len(master_key) < _KEY_BYTES:
            raise ValueError(f"master_key must be at least {_KEY_BYTES} bytes")
        self._master_key = bytes(master_key)
        self._destroyed: set[str] = set()

    def _kek_for(self, engagement_id: str) -> bytes:
        if engagement_id in self._destroyed:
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


class FileKekProvider:
    """KEK provider that keeps one random KEK per engagement in `key_dir`, wrapped by the master key, and whose
    `destroy` lasts: the KEK file is deleted and a tombstone stops it from ever being made again (issue #156, C3).

      <key_dir>/<engagement_id>.kek         nonce + AES-256-GCM(master-derived key, KEK), base64
      <key_dir>/<engagement_id>.destroyed   tombstone

    Limit: restoring `key_dir` from a backup taken before the destroy brings the KEK back; destruction that survives
    that needs a KMS (docs/08 section 10, U-05)."""

    def __init__(self, key_dir: Path, master_key: bytes) -> None:
        if len(master_key) < _KEY_BYTES:
            raise ValueError(f"master_key must be at least {_KEY_BYTES} bytes")
        self._dir = key_dir
        self._master_key = bytes(master_key)

    def _wrapping_key(self, engagement_id: str) -> bytes:
        hkdf = HKDF(algorithm=hashes.SHA256(), length=_KEY_BYTES, salt=b"vibecheck-cas-kek-file-v1",
                    info=engagement_id.encode("utf-8"))
        return hkdf.derive(self._master_key)

    def _kek_for(self, engagement_id: str, *, create: bool) -> bytes:
        _check_safe_id(engagement_id, "engagement_id")
        path = self._dir / f"{engagement_id}.kek"
        tombstone = self._dir / f"{engagement_id}.destroyed"
        aad = b"kek:" + engagement_id.encode("utf-8")
        if tombstone.exists():
            raise NotFound(f"KEK for engagement {engagement_id!r} has been destroyed")
        if not path.is_file():
            if not create:
                raise NotFound(f"no KEK for engagement {engagement_id!r}")
            nonce = secrets.token_bytes(_NONCE_BYTES)
            blob = nonce + AESGCM(self._wrapping_key(engagement_id)).encrypt(nonce, secrets.token_bytes(_KEY_BYTES), aad)
            self._dir.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(self._dir))
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(base64.b64encode(blob))
                    handle.flush()
                    os.fsync(handle.fileno())
                try:
                    os.link(tmp_name, path)          # another writer may have made the KEK first; theirs is kept
                except FileExistsError:
                    pass
            finally:
                Path(tmp_name).unlink(missing_ok=True)
            if tombstone.exists():                   # destroyed while it was being made
                path.unlink(missing_ok=True)
                raise NotFound(f"KEK for engagement {engagement_id!r} has been destroyed")
        try:
            blob = base64.b64decode(path.read_bytes(), validate=True)
        except FileNotFoundError as exc:
            raise NotFound(f"KEK for engagement {engagement_id!r} has been destroyed") from exc
        except (OSError, ValueError) as exc:
            raise IntegrityError(f"KEK file of engagement {engagement_id!r} is unreadable") from exc
        try:
            return AESGCM(self._wrapping_key(engagement_id)).decrypt(blob[:_NONCE_BYTES], blob[_NONCE_BYTES:], aad)
        except (InvalidTag, ValueError) as exc:
            raise IntegrityError(f"KEK file of engagement {engagement_id!r} was not wrapped by this master key") from exc

    def destroy(self, engagement_id: str) -> None:
        """Delete the engagement's KEK for good: tombstone first, so no reader or writer can recreate it."""
        _check_safe_id(engagement_id, "engagement_id")
        self._dir.mkdir(parents=True, exist_ok=True)
        write_text_atomic(self._dir / f"{engagement_id}.destroyed", "destroyed\n")
        (self._dir / f"{engagement_id}.kek").unlink(missing_ok=True)

    def wrap(self, engagement_id: str, dek: bytes) -> bytes:
        nonce = secrets.token_bytes(_NONCE_BYTES)
        ct = AESGCM(self._kek_for(engagement_id, create=True)).encrypt(nonce, dek, engagement_id.encode("utf-8"))
        return nonce + ct

    def unwrap(self, engagement_id: str, wrapped: bytes) -> bytes:
        kek = self._kek_for(engagement_id, create=False)
        if len(wrapped) <= _NONCE_BYTES:
            raise IntegrityError("wrapped DEK is truncated")
        try:
            return AESGCM(kek).decrypt(wrapped[:_NONCE_BYTES], wrapped[_NONCE_BYTES:], engagement_id.encode("utf-8"))
        except InvalidTag as exc:
            raise IntegrityError(f"failed to unwrap DEK for engagement {engagement_id!r}") from exc


class FilesystemContentStore:
    """Engagement-scoped filesystem CAS implementing docs/08 §7.3 & §7.5."""

    def __init__(self, cas_root: Path, *, engagement_id: str, kek_provider: KekProvider, lock_timeout_s: float = 10.0) -> None:
        self._engagement_id = _check_safe_id(engagement_id, "engagement_id")
        self._root = cas_root / self._engagement_id
        self._kek = kek_provider
        self._lock_timeout_s = lock_timeout_s

    @contextmanager
    def locked(self) -> Iterator[None]:
        """Hold the engagement's writer lock. Not re-entrant: a second holder, even in this process, waits."""
        self._root.mkdir(parents=True, exist_ok=True)
        try:
            handle = (self._root / ".lock").open("a+b")
        except OSError as exc:
            raise StoreBusy(f"cannot open the CAS lock of engagement {self._engagement_id!r}: {exc}") from exc
        try:
            deadline = time.monotonic() + self._lock_timeout_s
            while True:
                try:
                    _try_lock(handle)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise StoreBusy(f"CAS of engagement {self._engagement_id!r} has been locked by another "
                                        f"writer for {self._lock_timeout_s} s") from None
                    time.sleep(0.02)
            try:
                yield
            finally:
                _unlock(handle)
        finally:
            handle.close()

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
        with self.locked():
            return self._put(data, media_type, data_class, retention_days, run_id, producer_node, legal_hold, now)

    def _put(self, data: bytes, media_type: str, data_class: DataClass, retention_days: int, run_id: str,
             producer_node: str, legal_hold: bool, now: str | None) -> ArtifactRef:
        if data_class not in ("P", "C"):
            raise ValueError(f"data_class must be 'P' or 'C', got {data_class!r}")
        if type(retention_days) is not int or retention_days < 1:
            raise ValueError(f"retention_days must be an integer >= 1, got {retention_days!r}")
        safe_run = _check_safe_id(run_id, "run_id")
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

        now_dt = _iso_now(now)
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
        hex_digest = _parse_ref(ref)
        safe_run = _check_safe_id(run_id, "run_id")
        obj_path = self._object_path(hex_digest)
        if not obj_path.is_file():
            raise NotFound(f"CAS object {ref} not found in engagement {self._engagement_id!r}")

        now_dt = _iso_now(now)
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
        with self.locked():
            self._revoke(ref, run_id, now)

    def _revoke(self, ref: ArtifactRef, run_id: str, now: str | None) -> None:
        hex_digest = _parse_ref(ref)
        safe_run = _check_safe_id(run_id, "run_id")
        now_iso = _format_iso(_iso_now(now))
        for path, doc in self._iter_run_refs(hex_digest, safe_run):
            if doc.get("revoked_at") is None:
                updated = dict(doc)
                updated["revoked_at"] = now_iso
                self._write_ref(path, self._ref_key(), hex_digest, updated)

    def set_legal_hold(self, ref: ArtifactRef, run_id: str, on: bool) -> None:
        with self.locked():
            self._set_legal_hold(ref, run_id, on)

    def _set_legal_hold(self, ref: ArtifactRef, run_id: str, on: bool) -> None:
        hex_digest = _parse_ref(ref)
        safe_run = _check_safe_id(run_id, "run_id")
        for path, doc in self._iter_run_refs(hex_digest, safe_run):
            updated = dict(doc)
            updated["legal_hold"] = bool(on)
            self._write_ref(path, self._ref_key(), hex_digest, updated)

    def gc(self, now: str) -> GcReport:
        with self.locked():
            return self._gc(now)

    def _gc(self, now: str) -> GcReport:
        now_dt = _iso_now(now)
        refs_root = self._root / "refs"
        refs_deleted = 0
        contents_deleted = 0
        skipped_hold = 0

        if not refs_root.is_dir():
            return GcReport(0, 0, 0)

        key = self._ref_key()
        obj_dirs: set[tuple[str, Path]] = set()
        for ref_path in sorted(refs_root.rglob("*.json")):
            hex_digest = ref_path.parent.name
            obj_dirs.add((hex_digest, ref_path.parent))
            try:
                doc = jsonstrict.loads(ref_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(doc, dict) or not self._ref_verifies(key, hex_digest, doc):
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
        )
