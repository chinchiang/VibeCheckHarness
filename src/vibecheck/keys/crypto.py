# SPDX-License-Identifier: Apache-2.0
# Ported unchanged from tools/vchlib/crypto.py (docs/08 section 2.4); tests/contract/test_vchlib_parity.py keeps them equal.
"""Ed25519 detached signatures over canonical JSON (decisions D11).

Fingerprint format [H]: "ed25519:SHA256:" + unpadded standard base64 of sha256(raw
32-byte public key). It resembles, but is NOT byte-compatible with, OpenSSH
fingerprints (OpenSSH hashes the SSH wire encoding of the key).
"""
from __future__ import annotations

import base64
import hashlib
import pathlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .canonical import jcs, signing_payload

ALG = "ed25519"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


# Public halves of the private keys published in tests/fixtures/TEST_ONLY_private_keys (base64 raw Ed25519 -> name).
# Anyone can sign with them, so `--real-run` refuses a registry that trusts one (E-KR-TEST-ONLY, docs/06 section 1.6).
# tests/test_validator_url_and_real_run_regressions.py checks this table against the fixtures directory.
TEST_ONLY_PUBLIC_KEYS = {
    "/bw1qZLEQ9BHy7WpsvCwvgwe3BD7H1x5VU/wgrs2PU4=": "alice",
    "8GxcVzu3GihM5KSY3MWwjmetv6MoT9r/eKuOrDR9DVo=": "carol",
    "iAp2qfW6kdPet9HAmZTkWRFZlXjTs+822aUnZ6cIQho=": "dave",
    "8+Fqgko2gh8pIjZn9WS64ul9EL3sIQFQXboR1uT3L8Q=": "erin",
    "PBZo/tvlZln6CaK1FNk2G/iJwinxFTojO905LHKPO+4=": "erin_old",
    "Xp3hSgL959BRVR/D8NbDlJ0KZ5QB4mT+miVSXMWYkiI=": "frank",
    "7R6pV+FatuAyRI8DUOI+kMfWQMVzobicYM7JTiqjCRY=": "grace",
    "xmU6747eeztSXpTebopZhX/0EKV5k4OTGB0Vghx0auA=": "heidi",
    "z+t55vCMGk7Z3OWrKl7SMIAelWBOB8GmjWJHQkjZWjM=": "org_root",
    "fsyrENMpQKkJ2Xr98gonu+0eL7B7/1MTH+4G+WxDRA8=": "z3_executor",
}


def test_only_key_name(encoded: str) -> str | None:
    """Identify a published key by its decoded bytes, including noncanonical Base64 encodings."""
    try:
        return TEST_ONLY_PUBLIC_KEYS.get(b64(unb64(encoded)))
    except (ValueError, TypeError, UnicodeError):
        return None


def fingerprint(raw_public_key: bytes) -> str:
    digest = hashlib.sha256(raw_public_key).digest()
    return "ed25519:SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def raw_public(key: Ed25519PrivateKey | Ed25519PublicKey) -> bytes:
    pub = key.public_key() if isinstance(key, Ed25519PrivateKey) else key
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class KeyPassphraseRequired(ValueError):
    """The PEM is encrypted and no passphrase was given."""


def is_encrypted_pem(data: bytes) -> bool:
    """PKCS#8 ("BEGIN ENCRYPTED PRIVATE KEY") or the legacy OpenSSL header ("Proc-Type: 4,ENCRYPTED")."""
    return b"-----BEGIN ENCRYPTED PRIVATE KEY-----" in data or b"Proc-Type: 4,ENCRYPTED" in data


def load_private_pem(path: pathlib.Path, password: bytes | None = None) -> Ed25519PrivateKey:
    """Load an Ed25519 private key. `password` opens an encrypted PEM; it is ignored for an unencrypted one, so a caller
    that always asks for a passphrase can pass it either way."""
    data = path.read_bytes()
    encrypted = is_encrypted_pem(data)
    if encrypted and not password:
        raise KeyPassphraseRequired(f"{path}: the private key is encrypted and needs a passphrase")
    try:
        key = serialization.load_pem_private_key(data, password=password if encrypted else None)
    except ValueError as exc:
        raise ValueError(f"{path}: not a readable private key" + (" (wrong passphrase?)" if encrypted else "")) from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"{path}: not an Ed25519 private key")
    return key


def new_private_pem() -> bytes:
    return Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def sign_bytes(key: Ed25519PrivateKey, data: bytes) -> str:
    return b64(key.sign(data))


def verify_bytes(raw_public_key_b64: str, data: bytes, signature_b64: str) -> bool:
    try:
        pub = Ed25519PublicKey.from_public_bytes(unb64(raw_public_key_b64))
        pub.verify(unb64(signature_b64), data)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def sign_document(doc: dict, signer: str, key: Ed25519PrivateKey) -> dict:
    """Return the signature object for `doc` (the `signatures` field is ignored)."""
    return {"signer": signer, "key_fingerprint": fingerprint(raw_public(key)), "alg": ALG,
            "value": sign_bytes(key, signing_payload(doc))}


def verify_document(doc: dict, sig: dict, raw_public_key_b64: str) -> bool:
    return sig.get("alg") == ALG and verify_bytes(raw_public_key_b64, signing_payload(doc), sig.get("value", ""))


def event_payload(event: dict) -> bytes:
    """Bytes covered by an audit event signature: JCS of the event without `signature`."""
    return jcs({k: v for k, v in event.items() if k != "signature"})


def sign_event(event: dict, signer: str, key: Ed25519PrivateKey) -> dict:
    return {"signer": signer, "key_fingerprint": fingerprint(raw_public(key)), "alg": ALG,
            "value": sign_bytes(key, event_payload(event))}


def verify_event(event: dict, raw_public_key_b64: str) -> bool:
    sig = event.get("signature") or {}
    return sig.get("alg") == ALG and verify_bytes(raw_public_key_b64, event_payload(event), sig.get("value", ""))


ANCHOR_SIGNER = "z3-executor"


ANCHOR_DOMAIN = "vibecheck/audit_anchor/v2"


def anchor_payload(event: dict) -> bytes:
    """Bytes the Z3 executor countersigns on an audit_anchor: JCS of {domain, run_id, seq, prev_hash, event_sha256}.

    prev_hash pins every earlier line, so rewriting the chain also needs the Z3 key (v0.4). v0.5 (review
    2026-10-25 T-9): event_sha256 = sha256(JCS(the anchor event without payload.z3_countersignature)) also pins
    the anchor's own ts, actor and payload, and the domain tag keeps an anchor signature from being replayed as
    one of the Z3 key's other signatures (ownership results, job ledger entries), which carry their own tags."""
    body = {k: v for k, v in event.items()}
    if isinstance(body.get("payload"), dict):
        body["payload"] = {k: v for k, v in body["payload"].items() if k != "z3_countersignature"}
    digest = "sha256:" + hashlib.sha256(jcs(body)).hexdigest()
    return jcs({"domain": ANCHOR_DOMAIN, "run_id": event.get("run_id"), "seq": event.get("seq"),
                "prev_hash": event.get("prev_hash"), "event_sha256": digest})


def countersign_anchor(event: dict, key: Ed25519PrivateKey) -> dict:
    return {"signer": ANCHOR_SIGNER, "key_fingerprint": fingerprint(raw_public(key)), "alg": ALG,
            "value": sign_bytes(key, anchor_payload(event))}
