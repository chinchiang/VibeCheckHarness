# SPDX-License-Identifier: Apache-2.0
"""The audit log verified before it is trusted: before a gate is taken from it (#262) and before Z3 is asked to
countersign a run_end over it (#277, #281).

Who can write the state directory can write a line and an anchor with no valid countersignature (N-15 / LG-05). The
key registry is trusted as G0a trusts it (its root pin and signature, version and location against the toolkit; no
TEST ONLY key unless allowed): a registry nobody verified would let any key countersign. The log is read once, and
what is used is what was verified: its bytes (`verified_bytes`) or the hash it ends with (`tail_of`), which
AuditWriter.anchor_after checks again under its lock (`verified_tail`), so that a line put in after the check is not
sent to Z3.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..errors import IntegrityError
from ..keys.registry import registry_problems, test_only_keys
from .countersign import sha256_text
from .verify import verify_audit_log


def untrusted_registry(run_id: str, registry: dict[str, Any], toolkit: dict[str, Any], *, allow_test_keys: bool) -> None:
    """IntegrityError when the key registry is not trusted as G0a trusts it (#262): its root pin and signature, version
    and location against the toolkit, and no TEST ONLY key unless allowed."""
    untrusted = registry_problems(registry, toolkit) + (
        [] if allow_test_keys else [f"test_only_key:{name}" for name in test_only_keys(registry)])
    if untrusted:
        raise IntegrityError(f"run {run_id}: the key registry cannot be trusted ({', '.join(untrusted)}), and nothing "
                             "is taken from the audit log or sent to Z3")


def verified_bytes(path: Path, *, run_id: str, engagement_id: str, registry: dict[str, Any], toolkit: dict[str, Any],
                   allow_test_keys: bool) -> bytes:
    """The bytes of the run's audit log, read once and verified: its hash chain, schema, anchor counters, and the
    signatures and Z3 countersignatures against the key registry, every line of this run and engagement."""
    untrusted_registry(run_id, registry, toolkit, allow_test_keys=allow_test_keys)
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        raise IntegrityError(f"run {run_id}: the audit log cannot be read: {exc}") from exc
    result = verify_audit_log(Path(path), registry=registry, data=data,
                              run_record={"run_id": run_id, "engagement_id": engagement_id})
    if not result.ok:
        raise IntegrityError(f"run {run_id}: the audit log does not verify, and nothing is taken from it or "
                             "sent to Z3: " + "; ".join(result.problems[:3]))
    return data


def tail_of(run_id: str, data: bytes) -> str:
    """The hash the next line of a log of these bytes chains to, as the audit writer computes it (AuditWriter._tail)."""
    text = data.decode("utf-8")
    return sha256_text(text[:-1].split("\n")[-1].rstrip("\r")) if text else sha256_text(run_id)


def verified_tail(path: Path, *, run_id: str, engagement_id: str, registry: dict[str, Any], toolkit: dict[str, Any],
                  allow_test_keys: bool) -> str:
    """Verify the log (verified_bytes), and return the hash it ends with: give it to anchor_after as `verified_tail`."""
    return tail_of(run_id, verified_bytes(path, run_id=run_id, engagement_id=engagement_id, registry=registry,
                                          toolkit=toolkit, allow_test_keys=allow_test_keys))
