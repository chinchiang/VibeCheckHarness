# SPDX-License-Identifier: Apache-2.0
"""Separate-process Z3 anchor countersigner transport over stdin/stdout (docs/08 section 11.19; BL-36; #146).

In single_host Lite deployments, the Z3 private key is kept out of the Run Controller process: `SubprocessCountersigner`
spawns a short-lived child process (`python -m vibecheck.audit.subprocess_z3`) that loads the Z3 key, verifies the audit
chain against its persisted state file via `LocalCountersigner`, and returns the countersigned response on stdout.

Contract (docs/08 section 2.3 & 11.19):
  - `AnchorRejected` (chain_mismatch / counter_regression / unknown_run / malformed_request) is never retried.
  - `Z3Unavailable` (timeout, child crash, I/O error, state lock unavailable) is retried up to `max_retries` times;
    idempotency on `(run_id, seq, hash(draft without ts))` ensures retries never consume an extra `anchor_counter`.
  - Passphrases are read from `VIBECHECK_KEY_PASSPHRASE` in the child environment, never from CLI arguments.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, TypeVar

from ..keys import crypto, jsonstrict
from ..keys.registry import test_only_private_name
from .countersign import (
    REJECTIONS,
    AnchorRejected,
    CountersignRequest,
    CountersignResponse,
    LocalCountersigner,
    Z3Unavailable,
    complete,
)

PASSPHRASE_ENV = "VIBECHECK_KEY_PASSPHRASE"


T = TypeVar("T")

def _encode_request(request: CountersignRequest) -> str:
    return json.dumps({
        "engagement_id": request.engagement_id,
        "run_id": request.run_id,
        "seq": request.seq,
        "draft_anchor_event": request.draft_anchor_event,
        "lines_since_last_anchor": list(request.lines_since_last_anchor),
    }, ensure_ascii=False, separators=(",", ":"))


def _decode_request(raw: str) -> CountersignRequest:
    try:
        data = jsonstrict.loads(raw)
    except ValueError as exc:
        raise AnchorRejected("malformed_request", f"invalid JSON request: {exc}") from exc
    if not isinstance(data, dict):
        raise AnchorRejected("malformed_request", "request must be a JSON object")
    lines = data.get("lines_since_last_anchor")
    if not isinstance(lines, list):
        raise AnchorRejected("malformed_request", "lines_since_last_anchor must be a list")
    return CountersignRequest(
        engagement_id=data.get("engagement_id"),  # type: ignore[arg-type]
        run_id=data.get("run_id"),  # type: ignore[arg-type]
        seq=data.get("seq"),  # type: ignore[arg-type]
        draft_anchor_event=data.get("draft_anchor_event"),  # type: ignore[arg-type]
        lines_since_last_anchor=lines,
    )


def _encode_signed_time(engagement_id: str, run_id: str, request: str) -> str:
    return json.dumps({"op": "signed_time", "engagement_id": engagement_id, "run_id": run_id, "request": request},
                      ensure_ascii=False, separators=(",", ":"))


def _decode_signed_time(raw: str) -> tuple[str, str, str] | None:
    """The (engagement_id, run_id, request) of a signed_time query (#290); None for a countersign request, which has
    no "op"."""
    try:
        data = jsonstrict.loads(raw)
    except ValueError:
        return None
    if not isinstance(data, dict) or "op" not in data:
        return None
    fields = tuple(data.get(name) for name in ("engagement_id", "run_id", "request"))
    if data["op"] != "signed_time" or not all(isinstance(field, str) for field in fields):
        raise AnchorRejected("malformed_request", "not a signed_time query: op, engagement_id, run_id and request")
    return fields  # type: ignore[return-value]


def _check_key_file_protection(key_path: Path) -> str | None:
    """Enforce encrypted PEM and 0600 permissions on POSIX for non-test Z3 keys (Z2)."""
    try:
        raw = key_path.read_bytes()
    except OSError as exc:
        return f"cannot read Z3 key: {exc}"
    if not crypto.is_encrypted_pem(raw):
        return "refusing unencrypted Z3 private key (pass --allow-test-keys for tests only)"
    if os.name == "posix":
        mode = key_path.stat().st_mode & 0o777
        if mode & 0o077:
            return f"refusing Z3 private key with permissions {oct(mode)} wider than 0600"
    return None


def handle_stdio_request(
    raw_input: str,
    *,
    state_path: Path,
    key_path: Path,
    passphrase: bytes | None = None,
    allow_test_keys: bool = False,
    timeout_s: float = 10.0,
) -> dict[str, Any]:
    """Process one JSON countersign request and return the wire-format response dict."""
    try:
        z3_key = crypto.load_private_pem(key_path, passphrase)
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": "unavailable", "detail": f"cannot load Z3 key: {exc}"}

    if not allow_test_keys:
        tname = test_only_private_name(z3_key)
        if tname is not None:
            return {"ok": False, "error": "unavailable", "detail": f"refusing published TEST ONLY key {tname!r}"}
        prot_err = _check_key_file_protection(key_path)
        if prot_err is not None:
            return {"ok": False, "error": "unavailable", "detail": prot_err}

    try:
        query = _decode_signed_time(raw_input)
        if query is not None:
            return {"ok": True, "ts": LocalCountersigner(state_path, z3_key).signed_time(*query, timeout_s=timeout_s)}
        request = _decode_request(raw_input)
        response = LocalCountersigner(state_path, z3_key).countersign(request, timeout_s=timeout_s)
    except AnchorRejected as exc:
        return {"ok": False, "error": "rejected", "reason": exc.reason, "detail": exc.detail}
    except Z3Unavailable as exc:
        return {"ok": False, "error": "unavailable", "detail": str(exc)}

    return {
        "ok": True,
        "anchor_counter": response.anchor_counter,
        "countersignature": response.countersignature,
        "ts": response.ts,
    }


def _decode_response(raw: str) -> CountersignResponse:
    try:
        data = jsonstrict.loads(raw)
    except ValueError as exc:
        raise Z3Unavailable(f"countersigner returned invalid JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("ok"), bool):
        raise Z3Unavailable("countersigner returned malformed response envelope")
    if data["ok"]:
        counter = data.get("anchor_counter")
        sig = data.get("countersignature")
        ts = data.get("ts")
        if type(counter) is not int or not isinstance(sig, dict) or not isinstance(ts, str):
            raise Z3Unavailable("countersigner returned incomplete success response")
        return CountersignResponse(anchor_counter=counter, countersignature=sig, ts=ts)
    if data.get("error") == "rejected":
        reason = data.get("reason")
        detail = str(data.get("detail", ""))
        if reason in REJECTIONS:
            raise AnchorRejected(reason, detail)
        raise Z3Unavailable(f"countersigner returned unknown rejection reason: {reason!r}")
    raise Z3Unavailable(str(data.get("detail") or "countersigner unavailable"))


class SubprocessCountersigner:
    """AnchorCountersigner client that isolates the Z3 private key inside a child process over stdin/stdout."""

    def __init__(
        self,
        state_path: Path,
        key_path: Path,
        *,
        max_retries: int = 2,
        retry_delay_s: float = 0.05,
        allow_test_keys: bool = False,
        z3_public_key: str | None = None,
        env: dict[str, str] | None = None,
        command: list[str] | None = None,
    ) -> None:
        if max_retries < 0:
            raise ValueError("max_retries must be >= 0")
        self._state_path = state_path
        self._key_path = key_path
        self._max_retries = max_retries
        self._retry_delay_s = retry_delay_s
        self._allow_test_keys = allow_test_keys
        self._z3_public_key = z3_public_key
        self._env = env
        self._command = command

    def _build_command(self) -> list[str]:
        if self._command is not None:
            return list(self._command)
        cmd = [
            sys.executable,
            "-m",
            "vibecheck.audit.subprocess_z3",
            "--state",
            str(self._state_path),
            "--key",
            str(self._key_path),
        ]
        if self._allow_test_keys:
            cmd.append("--allow-test-keys")
        return cmd

    def countersign(self, request: CountersignRequest, timeout_s: float = 10.0) -> CountersignResponse:
        def answer(stdout: str) -> CountersignResponse:
            resp = _decode_response(stdout)
            if self._z3_public_key is not None:
                expected_fp = crypto.fingerprint(crypto.unb64(self._z3_public_key))
                completed = complete(request.draft_anchor_event, resp)
                sig_val = resp.countersignature.get("value")
                sig_fp = resp.countersignature.get("key_fingerprint")
                if (
                    sig_fp != expected_fp
                    or not isinstance(sig_val, str)
                    or not crypto.verify_bytes(self._z3_public_key, crypto.anchor_payload(completed), sig_val)
                ):
                    raise Z3Unavailable("countersigner response failed Z3 public key signature verification (Z4)")
            return resp

        return self._exchange(_encode_request(request), timeout_s, answer)

    def signed_time(self, engagement_id: str, run_id: str, request: str, timeout_s: float = 10.0) -> str | None:
        """LocalCountersigner.signed_time in the child process (#290)."""
        def answer(stdout: str) -> str | None:
            try:
                data = jsonstrict.loads(stdout)
            except ValueError as exc:
                raise Z3Unavailable(f"countersigner returned invalid JSON: {exc}") from exc
            if isinstance(data, dict) and data.get("ok") is True and (data.get("ts") is None or isinstance(data.get("ts"), str)):
                return data.get("ts")
            detail = data.get("detail") if isinstance(data, dict) else None
            raise Z3Unavailable(f"countersigner did not answer the signed_time query: {detail or 'malformed response'}")

        return self._exchange(_encode_signed_time(engagement_id, run_id, request), timeout_s, answer)

    def _exchange(self, payload: str, timeout_s: float, answer: Callable[[str], T]) -> T:
        """Send `payload` to a new child process and read its answer, with the retries; AnchorRejected passes through."""
        cmd = self._build_command()
        child_env = dict(os.environ)
        pkg_parent = str(Path(__file__).resolve().parents[2])
        existing_pp = child_env.get("PYTHONPATH", "")
        if pkg_parent not in existing_pp.split(os.pathsep):
            child_env["PYTHONPATH"] = f"{pkg_parent}{os.pathsep}{existing_pp}" if existing_pp else pkg_parent
        if self._env is not None:
            child_env.update(self._env)

        last_err: Z3Unavailable | None = None
        for attempt in range(self._max_retries + 1):
            try:
                proc = subprocess.run(
                    cmd,
                    input=payload,
                    capture_output=True,
                    text=True,
                    timeout=timeout_s,
                    env=child_env,
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                last_err = Z3Unavailable(f"Z3 countersigner timed out after {timeout_s}s")
                last_err.__cause__ = exc
            except OSError as exc:
                last_err = Z3Unavailable(f"failed to launch Z3 countersigner: {exc}")
                last_err.__cause__ = exc
            else:
                if proc.returncode != 0 and not proc.stdout.strip():
                    last_err = Z3Unavailable(
                        f"Z3 countersigner exited with code {proc.returncode}: {proc.stderr.strip()}"
                    )
                else:
                    try:
                        return answer(proc.stdout)
                    except AnchorRejected:
                        raise
                    except Z3Unavailable as exc:
                        last_err = exc

            if attempt < self._max_retries and self._retry_delay_s > 0:
                time.sleep(self._retry_delay_s)

        assert last_err is not None
        raise last_err

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vibecheck-z3-countersign", description="Z3 stdin/stdout anchor countersigner")
    parser.add_argument("--state", type=Path, required=True, help="path to the countersigner state JSON file")
    parser.add_argument("--key", type=Path, required=True, help="path to the Z3 Ed25519 private key PEM")
    parser.add_argument("--timeout", type=float, default=10.0, help="state lock timeout in seconds")
    parser.add_argument("--allow-test-keys", action="store_true", help="accept published TEST ONLY keys (tests only)")
    args = parser.parse_args(argv)

    raw_pass = os.getenv(PASSPHRASE_ENV)
    passphrase = raw_pass.encode("utf-8") if raw_pass else None
    raw_input = sys.stdin.read()
    resp = handle_stdio_request(
        raw_input,
        state_path=args.state,
        key_path=args.key,
        passphrase=passphrase,
        allow_test_keys=args.allow_test_keys,
        timeout_s=args.timeout,
    )
    sys.stdout.write(json.dumps(resp, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
