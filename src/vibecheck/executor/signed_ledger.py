# SPDX-License-Identifier: Apache-2.0
"""Z3 JobLedger wrapper signing every JobLedgerEntry row with the z3_executor Ed25519 key (docs/08 §2.3, §7.2; #170)."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ..errors import SignatureInvalid
from ..keys import crypto
from ..keys.canonical import jcs
from .ledger import JobAlreadyExecuted, JobLease, JobLedgerEntry, SqliteJobLedger, StaleLease

JOB_LEDGER_DOMAIN = "vibecheck/job_ledger/v1"

_SIG_SCHEMA = """
CREATE TABLE IF NOT EXISTS job_ledger_signatures (
    seq INTEGER PRIMARY KEY,
    signer_fingerprint TEXT NOT NULL,
    signature TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS job_ledger_signatures_no_update BEFORE UPDATE ON job_ledger_signatures
    BEGIN SELECT RAISE(ABORT, 'job_ledger_signatures is append-only'); END;
CREATE TRIGGER IF NOT EXISTS job_ledger_signatures_no_delete BEFORE DELETE ON job_ledger_signatures
    BEGIN SELECT RAISE(ABORT, 'job_ledger_signatures is append-only'); END;
"""


def _entry_payload(seq: int, entry: JobLedgerEntry) -> dict[str, Any]:
    return {
        "seq": seq,
        "run_id": entry.run_id,
        "job_id": entry.job_id,
        "g5_gate_record_id": entry.g5_gate_record_id,
        "started_at": entry.started_at,
        "finished_at": entry.finished_at,
        "result_ref": entry.result_ref,
        "holder": entry.holder,
        "fencing_token": entry.fencing_token,
        "lease_expires_at": entry.lease_expires_at,
    }


@dataclass(frozen=True)
class SignedJobLedgerRow:
    """One signed append-only row from job_ledger."""

    seq: int
    entry: JobLedgerEntry
    signer_fingerprint: str
    signature: str


class SignedJobLedger:
    """Wraps SqliteJobLedger so every appended row is signed by z3_executor and verifiable against its public key."""

    def __init__(
        self,
        path: Path,
        *,
        lease_seconds: int,
        z3_key: Ed25519PrivateKey,
    ) -> None:
        self._path = path
        self._ledger = SqliteJobLedger(path, lease_seconds=lease_seconds)
        self._z3_key = z3_key
        self._pub_key = z3_key.public_key()
        self._fingerprint = crypto.fingerprint(crypto.raw_public(self._pub_key))
        with closing(self._connect()) as db:
            db.executescript(_SIG_SCHEMA)

    @property
    def path(self) -> Path:
        return self._path

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._pub_key

    @property
    def signer_fingerprint(self) -> str:
        return self._fingerprint

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._path, isolation_level=None, timeout=30)

    def _sign_latest_row(self, run_id: str, job_id: str) -> SignedJobLedgerRow:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT seq, run_id, job_id, g5_gate_record_id, started_at, finished_at, result_ref,"
                " holder, fencing_token, lease_expires_at"
                " FROM job_ledger WHERE run_id = ? AND job_id = ? ORDER BY seq DESC LIMIT 1",
                (run_id, job_id),
            ).fetchone()
            assert row is not None
            seq = int(row[0])
            entry = JobLedgerEntry(*row[1:])
            payload_bytes = jcs({"domain": JOB_LEDGER_DOMAIN, **_entry_payload(seq, entry)})
            sig = crypto.sign_bytes(self._z3_key, payload_bytes)
            db.execute(
                "INSERT INTO job_ledger_signatures (seq, signer_fingerprint, signature) VALUES (?, ?, ?)",
                (seq, self._fingerprint, sig),
            )
            return SignedJobLedgerRow(seq=seq, entry=entry, signer_fingerprint=self._fingerprint, signature=sig)

    def claim(self, run_id: str, job_id: str, holder: str, g5_gate_record_id: str | None) -> JobLease:
        lease = self._ledger.claim(run_id, job_id, holder, g5_gate_record_id)
        self._sign_latest_row(run_id, job_id)
        return lease

    def renew(self, lease: JobLease) -> JobLease:
        renewed = self._ledger.renew(lease)
        self._sign_latest_row(lease.run_id, lease.job_id)
        return renewed

    def complete(self, lease: JobLease, result_ref: str) -> SignedJobLedgerRow:
        self._ledger.complete(lease, result_ref)
        return self._sign_latest_row(lease.run_id, lease.job_id)

    def check(self, lease: JobLease) -> None:
        self._ledger.check(lease)

    def lookup(self, run_id: str, job_id: str) -> JobLedgerEntry | None:
        return self._ledger.lookup(run_id, job_id)

    def verify_all(self, *, public_key: Ed25519PublicKey | None = None) -> int:
        """Verify Ed25519 signatures on every row in job_ledger; raise SignatureInvalid if any row is unsigned or tampered."""
        pub = public_key or self._pub_key
        raw_pub = crypto.raw_public(pub)
        raw_pub_b64 = crypto.b64(raw_pub)
        expected_fp = crypto.fingerprint(raw_pub)
        count = 0
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT j.seq, j.run_id, j.job_id, j.g5_gate_record_id, j.started_at, j.finished_at,"
                " j.result_ref, j.holder, j.fencing_token, j.lease_expires_at,"
                " s.signer_fingerprint, s.signature"
                " FROM job_ledger j LEFT JOIN job_ledger_signatures s ON j.seq = s.seq"
                " ORDER BY j.seq ASC"
            ).fetchall()
        for row in rows:
            seq = int(row[0])
            entry = JobLedgerEntry(*row[1:10])
            signer_fp = row[10]
            sig = row[11]
            if signer_fp is None or sig is None:
                raise SignatureInvalid(f"job_ledger row seq={seq} is missing z3_executor signature")
            if signer_fp != expected_fp:
                raise SignatureInvalid(
                    f"job_ledger row seq={seq} signer_fingerprint {signer_fp!r} != expected {expected_fp!r}"
                )
            payload_bytes = jcs({"domain": JOB_LEDGER_DOMAIN, **_entry_payload(seq, entry)})
            if not crypto.verify_bytes(raw_pub_b64, payload_bytes, str(sig)):
                raise SignatureInvalid(f"job_ledger row seq={seq} failed z3_executor Ed25519 verification")
            count += 1
        return count


__all__ = [
    "JOB_LEDGER_DOMAIN",
    "JobAlreadyExecuted",
    "JobLease",
    "JobLedgerEntry",
    "SignedJobLedger",
    "SignedJobLedgerRow",
    "StaleLease",
]
