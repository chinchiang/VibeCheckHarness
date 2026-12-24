# SPDX-License-Identifier: Apache-2.0
"""A person releases a database that a job or a restore drill left held (docs/03 section 5.8; #316).

A lease that ran out is not released: the database may still be changed. The job that held it puts it back when its
command is run again. Where that cannot be (the restore keeps failing, a drill died half way), the owner of the database
sees to its state and says so: a statement signed by an infrastructure_owner of the key registry, kept in the ledger's
row. It is not an audit event: the run has usually ended FAILED, and its log takes no more lines.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..executor.restore_scope import SignedRestoreScopes
from ..keys import crypto, yamlstrict
from ..keys.canonical import jcs
from ..keys.registry import parse_dt, registry_problems, signature_ok
from .manifest import config_dir_of, config_path
from .target_checks import _refuse_test_key

RELEASE_DOMAIN = "vibecheck/restore_scope_release/v1"
RELEASE_ROLE = "infrastructure_owner"


def who_released(detail: str) -> str:
    """The person and the reason of a statement kept in the ledger."""
    statement = json.loads(detail)["statement"]
    return f"{statement['signer']} ({statement['reason']})"


def release_scope(root: Path, record: dict[str, Any], scopes: SignedRestoreScopes, *, resource: str, reason: str, person_id: str,
                  key: Ed25519PrivateKey, z3_key: Ed25519PrivateKey, at: str, allow_test_keys: bool = False) -> dict[str, Any]:
    """Release `resource`, which a step of the run holds with a lease that ran out; returns the signed statement.
    ValueError, and nothing written, when it is refused; RestoreScopeHeld while the lease is live."""
    _refuse_test_key(z3_key, allow_test_keys)
    _refuse_test_key(key, allow_test_keys, "the signer's key")
    if not reason.strip():
        raise ValueError("a release needs its reason: what the state of the database is, and how that is known")
    last, rid = scopes.unreleased(resource), record["run_id"]
    if last is None:
        raise ValueError(f"{resource} is not held in this job ledger: there is nothing to release")
    if last.run_id != rid:
        raise ValueError(f"{resource} is held by {last.step_id} of run {last.run_id}, not of run {rid}: name that run")
    base = config_path(root, config_dir_of(record))
    registry, toolkit = (yamlstrict.load((base / name).read_text(encoding="utf-8")) for name in ("key-registry.yaml", "toolkit.yaml"))
    problems = registry_problems(registry, toolkit)
    if problems:
        raise ValueError(f"the key registry cannot be trusted: {problems}")
    statement = {"domain": RELEASE_DOMAIN, "resource": resource, "run_id": rid, "step_id": last.step_id,
                 "fencing_token": last.fencing_token, "reason": reason, "signer": person_id, "at": at}
    payload = jcs(statement)
    signature = {"signer": person_id, "key_fingerprint": crypto.fingerprint(crypto.raw_public(key)), "alg": crypto.ALG,
                 "value": crypto.sign_bytes(key, payload)}
    if not signature_ok(registry, payload, signature, parse_dt(at), need_role=RELEASE_ROLE):
        raise ValueError(f"the key given for {person_id} is not one the registry holds for them as {RELEASE_ROLE}, valid at {at}")
    signed = {"statement": statement, "signature": signature}
    scopes.override(last.lease, json.dumps(signed, ensure_ascii=False, sort_keys=True))
    return signed
