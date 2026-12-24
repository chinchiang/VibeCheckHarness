# SPDX-License-Identifier: Apache-2.0
"""The ownership check of a target (docs/02 B0, docs/08 section 8.3; #312). Here: `well_known_path`, for a local target over
http. A target with another method cannot be checked until that is there.

The target serves the token of the engagement at /.well-known/vibecheck-<engagement id>.txt. It is asked through a Scope
Proxy of its own that lets this one request out: the pinned address, the ROE's exclusions, the redirects and the stop file
are its business (section 11.7). A check is no job, so the lease that proxy asks for is in a ledger of its own, which goes
with it. What a target answers is never told: a detail names the target, the path and the status only."""

from __future__ import annotations

import hmac
import http.client
import json
import re
import tempfile
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .. import safety
from ..errors import SandboxInfraError, ScopeViolation
from ..executor.dispatch import SendPermit
from ..executor.ledger import SqliteJobLedger
from ..keys.secret_store import SecretStore
from ..scope_proxy.job_proxy import Endpoint, JobProxies, JobTraffic, ProxyNotStarted, local_address
from .target_checks import CannotCheck, OwnershipObservation, OwnershipStep

ANSWER_SECONDS = 10.0
MAX_TOKEN_FILE = 4096
_JOB = "ownership"
_OPEN_SECONDS = 120                     # for how long the proxy of a check lets anything out: it has to start first
_TOKEN = re.compile(r"[A-Za-z0-9_-]{32,512}")


def well_known_path(roe: Mapping[str, Any]) -> str:
    return f"/.well-known/vibecheck-{roe['engagement']['id']}.txt"


class TargetVerifier:
    """OwnershipVerifier. `python`: the one that has mitmproxy."""

    def __init__(self, secrets: SecretStore, python: str) -> None:
        self._secrets, self._python = secrets, python

    def problem(self, target: dict[str, Any], step: OwnershipStep) -> str | None:
        method = target["ownership_proof"]["method"]
        if method != "well_known_path":
            return f"{method} cannot be checked yet (#312)"
        try:
            self._token(target)
            local_address(target["id"], step.roe)
        except (ValueError, ScopeViolation) as error:
            return str(error)
        path = well_known_path(step.roe)
        if any(safety.path_may_match(path, pattern) for pattern in (step.roe.get("exclusions") or {}).get("paths") or ()):
            return f"the ROE has {path} in exclusions.paths"
        return _stopped(step)

    def _token(self, target: dict[str, Any]) -> str:
        token = self._secrets.get(target["ownership_proof"]["token_ref"])
        if not _TOKEN.fullmatch(token):
            raise ValueError("the ownership token must be 32 to 512 letters, digits, '-' and '_'")
        return token

    def verify(self, target: dict[str, Any], step: OwnershipStep) -> OwnershipObservation:
        problem = self.problem(target, step)
        if problem is not None:
            raise CannotCheck(problem)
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

    def _read(self, target: dict[str, Any], path: str, step: OwnershipStep) -> tuple[int, bytes, str | None]:
        """What the target answered, and the rule by which the proxy refused that answer. CannotCheck when the request did not
        get out, or the run was stopped meanwhile."""
        with tempfile.TemporaryDirectory(prefix="vch-ownership-") as tmp:
            proxies = JobProxies(Path(tmp) / "log", python=self._python)
            end = _open(proxies, Path(tmp) / "ledger.sqlite", target, path, step)
            answer: tuple[int, bytes] | OSError
            try:
                answer = _get(end, target["base_url"].rstrip("/") + path)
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


def _stopped(step: OwnershipStep) -> str | None:
    return f"the run was stopped ({step.stop_file.name} is set)" if step.stop_file.exists() else None


def _open(proxies: JobProxies, ledger: Path, target: dict[str, Any], path: str, step: OwnershipStep) -> Endpoint:
    entry = {"target_id": target["id"], "method": "GET", "path": path, "step_id": None, "graphql_operation": None, "object_refs": [],
             "server_action": None}
    try:
        lease = SqliteJobLedger(ledger, lease_seconds=_OPEN_SECONDS).claim(step.run_id, _JOB, "z3-executor", None)
        return proxies.open_job(
            step.run_id, _JOB, {"request_allowlist": [entry], "rate_limit": {"max_requests": 1}}, step.roe,
            expires_at=(datetime.now(UTC) + timedelta(seconds=_OPEN_SECONDS)).isoformat(),
            permit=SendPermit(str(ledger), lease, str(step.stop_file)), proven_reads={("GET", path)})
    except Exception as error:
        if isinstance(error, SandboxInfraError) and not isinstance(error, ProxyNotStarted):
            raise                                               # the target cannot be resolved, or nothing answers there
        raise CannotCheck(str(error)) from error


def _get(end: Endpoint, url: str) -> tuple[int, bytes]:
    """The proxy answers once it has the whole answer of the target, so the time limit is one for all of it."""
    proxy = urlsplit(end.url)
    connection = http.client.HTTPConnection(str(proxy.hostname), proxy.port, timeout=ANSWER_SECONDS)
    try:
        connection.request("GET", url, headers={"Host": urlsplit(url).netloc, "Proxy-Authorization": end.authorization,
                                                "Accept-Encoding": "identity"})
        answer = connection.getresponse()
        return answer.status, answer.read(MAX_TOKEN_FILE + 1)
    except TimeoutError:
        raise TimeoutError(f"no answer within {ANSWER_SECONDS:g} seconds") from None
    except http.client.HTTPException as error:
        raise OSError(f"no answer that can be read ({type(error).__name__})") from None     # its text may be the answer's
    finally:
        connection.close()


def _refusal(traffic: JobTraffic) -> str | None:
    """Only the lines of our own request count: any program of this host can reach the port of the proxy."""
    lines = [json.loads(line) for line in traffic.request_log.read_text(encoding="utf-8").splitlines()]
    ours = next((line["id"] for line in lines if line["event"] == "sent"), None)
    refused = [(line["id"], str(line["rule"])) for line in lines if line["event"] == "refused"]
    if ours is None:
        raise CannotCheck(f"the Scope Proxy did not let the request out ({', '.join(sorted({rule for _, rule in refused})) or 'no reason'})")
    return next((rule for who, rule in refused if who == ours), None)
