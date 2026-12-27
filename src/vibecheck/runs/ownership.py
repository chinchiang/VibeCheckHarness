# SPDX-License-Identifier: Apache-2.0
"""The ownership check of a target (docs/02 B0, docs/08 section 8.3; #312). Here: `well_known_path`, for a local target over
http, and `db_comment`, for a local PostgreSQL. A target with another method cannot be checked until that is there.

A database has the token of the engagement as its comment (COMMENT ON DATABASE), which is read with the read-only credential
of the oracle (snapshot.local_postgres). An http target serves it at /.well-known/vibecheck-<engagement id>.txt. It is asked
through a Scope Proxy of its own that lets this one request out: the pinned address, the ROE's exclusions, the redirects and
the stop file are its business (section 11.7). A check is no job, so the lease that proxy asks for is in a ledger of its own,
which goes with it. What a target answers is never told: a detail names the target, the path and the status only."""

from __future__ import annotations

import hmac
import json
import tempfile
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .. import safety
from ..errors import SandboxInfraError, ScopeViolation
from ..executor.dispatch import SendPermit
from ..executor.ledger import SqliteJobLedger
from ..keys.secret_store import SecretStore, ownership_token
from ..scope_proxy import client
from ..scope_proxy.job_proxy import Endpoint, JobProxies, JobTraffic, ProxyNotStarted, local_address
from ..snapshot import local_postgres
from .target_checks import CannotCheck, OwnershipObservation, OwnershipStep

ANSWER_SECONDS = 10.0
MAX_TOKEN_FILE = 4096
_JOB = "ownership"
_OPEN_SECONDS = 120                     # for how long the proxy of a check lets anything out: it has to start first


def well_known_path(roe: Mapping[str, Any]) -> str:
    return f"/.well-known/vibecheck-{roe['engagement']['id']}.txt"


class TargetVerifier:
    """OwnershipVerifier. `python`: the one that has mitmproxy."""

    def __init__(self, secrets: SecretStore, python: str) -> None:
        self._secrets, self._python = secrets, python

    def problem(self, target: dict[str, Any], step: OwnershipStep) -> str | None:
        method = target["ownership_proof"]["method"]
        if method not in ("well_known_path", "db_comment"):
            return f"{method} cannot be checked yet (#312)"
        try:
            self._token(target)
            if method == "db_comment":
                self._login(target, step)
                local_postgres.psql()
                return _stopped(step)
            local_address(target["id"], step.roe)
        except (ValueError, ScopeViolation) as error:
            return str(error)
        path = well_known_path(step.roe)
        if any(safety.path_may_match(path, pattern) for pattern in (step.roe.get("exclusions") or {}).get("paths") or ()):
            return f"the ROE has {path} in exclusions.paths"
        return _stopped(step)

    def _token(self, target: dict[str, Any]) -> str:
        return ownership_token(self._secrets, target["ownership_proof"]["token_ref"])

    def _login(self, target: dict[str, Any], step: OwnershipStep) -> local_postgres.Login:
        access = step.roe.get("db_access") or {}
        if access.get("target_id") != target["id"]:
            raise ValueError("its comment is read with the credential of db_access, which is for another target")
        return local_postgres.login_of(self._secrets, access["oracle_readonly_credential_ref"], access["endpoint"],
                                       (step.roe.get("exclusions") or {}).get("hosts") or ())

    def _comment(self, target: dict[str, Any], step: OwnershipStep) -> OwnershipObservation:
        try:
            ours: bool | OSError = local_postgres.comment_is(self._login(target, step), self._token(target))
        except ValueError as error:                             # LoginFailed too: it is not the database's fault
            raise CannotCheck(str(error)) from error
        except OSError as error:
            ours = error
        stopped = _stopped(step)
        if stopped is not None:
            raise CannotCheck(stopped)
        if isinstance(ours, OSError):
            raise ours
        if not ours:
            return OwnershipObservation(False, detail="the comment of the database is not the token of this engagement")
        return OwnershipObservation(True, detail="the comment of the database is the token")

    def verify(self, target: dict[str, Any], step: OwnershipStep) -> OwnershipObservation:
        problem = self.problem(target, step)
        if problem is not None:
            raise CannotCheck(problem)
        if target["ownership_proof"]["method"] == "db_comment":
            return self._comment(target, step)
        token, path = self._token(target), well_known_path(step.roe)
        status, body, refused = self._read(target, path, step)
        if refused:
            problem = f"the Scope Proxy refused the answer ({refused})"
        elif status != 200:
            problem = f"the answer is {status}, not 200"
        elif len(body) > MAX_TOKEN_FILE or not hmac.compare_digest(body.strip(), token.encode()):
            problem = "the answer is not the token of this engagement"
        else:
            return OwnershipObservation(True, detail=f"{path} holds the token")
        return OwnershipObservation(False, detail=f"{path}: {problem}")

    def _read(self, target: dict[str, Any], path: str, step: OwnershipStep, headers: Sequence[tuple[str, str]] = (),
              limit: int = MAX_TOKEN_FILE) -> tuple[int, bytes, str | None]:
        """What the target answered, and the rule by which the proxy refused that answer. CannotCheck when the request did not
        get out, or the run was stopped meanwhile. `headers`: those of a test role (runs.sessions), which are told to nobody."""
        with tempfile.TemporaryDirectory(prefix="vch-ownership-") as tmp:
            proxies = JobProxies(Path(tmp) / "log", python=self._python)
            end = _open(proxies, Path(tmp) / "ledger.sqlite", target, path, step)
            answer: tuple[int, bytes] | OSError
            try:
                answer = _get(end, target["base_url"].rstrip("/") + path, headers, limit)
            except OSError as error:
                answer = error
            finally:
                traffic = proxies.close_job(step.run_id, _JOB)
            stopped = _stopped(step)
            if stopped is not None:
                raise CannotCheck(stopped)
            if traffic.stopped_early and not isinstance(answer, TimeoutError):
                raise CannotCheck("the Scope Proxy ended by itself")
            refused = _refusal(traffic)
            if isinstance(answer, OSError):
                raise answer
            return *answer, refused

    read = _read


def _stopped(step: OwnershipStep) -> str | None:
    return f"the run was stopped ({step.stop_file.name} is set)" if step.stop_file.exists() else None


def _open(proxies: JobProxies, ledger: Path, target: dict[str, Any], path: str, step: OwnershipStep) -> Endpoint:
    try:
        lease = SqliteJobLedger(ledger, lease_seconds=_OPEN_SECONDS).claim(step.run_id, _JOB, "z3-executor", None)
        return proxies.open_job(
            step.run_id, _JOB, {"request_allowlist": [client.read_entry(target["id"], path)], "rate_limit": {"max_requests": 1}}, step.roe,
            expires_at=(datetime.now(UTC) + timedelta(seconds=_OPEN_SECONDS)).isoformat(),
            permit=SendPermit(str(ledger), lease, str(step.stop_file)), proven_reads={("GET", path)})
    except Exception as error:
        if isinstance(error, SandboxInfraError) and not isinstance(error, ProxyNotStarted):
            raise                                               # the target cannot be resolved, or nothing answers there
        raise CannotCheck(str(error)) from error


def _get(end: Endpoint, url: str, headers: Sequence[tuple[str, str]] = (), limit: int = MAX_TOKEN_FILE) -> tuple[int, bytes]:
    answer = client.fetch(end, "GET", url, seconds=ANSWER_SECONDS, limit=limit, headers=headers)
    return answer.status, answer.body


def _refusal(traffic: JobTraffic) -> str | None:
    try:
        return client.refusal([json.loads(line) for line in traffic.request_log.read_text(encoding="utf-8").splitlines()])
    except client.NotSent as error:
        raise CannotCheck(str(error)) from None
