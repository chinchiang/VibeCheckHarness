# SPDX-License-Identifier: Apache-2.0
"""The sessions of the ROE's test roles (docs/03 section 7.4, docs/08 section 11.8; #313). Here: `api_token`, for a local
account without MFA or CAPTCHA. A role that signs in another way has no session until that is there (login_unavailable).

The token of a role is in the secret store of Z3 under its `credential_ref`, and is sent as `Authorization: Bearer`, to the
target the role signs in at and to no other. It is read when it is used and kept nowhere, so there is no session to revoke:
it holds for as long as the target lets it. What the whoami of the role must answer (`expect_value_from_role` names it) is
in the store too, under `<credential_ref>#<name>`.

A whoami is one GET through a Scope Proxy of its own, as the ownership check of a target is (runs.ownership). An answer
that is not the role's is asked for once more. The requests of one checker keep the rate of the ROE (rate_limits.per_host_rps),
whichever role they are for. Neither a token nor what a target answered is told: a result names the role
and one of the reasons below."""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Mapping
from typing import Any

from .. import safety
from ..errors import ScopeViolation
from ..executor import http_program as programs
from ..keys.secret_store import SecretStore
from ..scope_proxy.job_proxy import local_address
from .ownership import TargetVerifier, _stopped
from .target_checks import CannotCheck, OwnershipStep, SessionObservation

MAX_WHOAMI = 64 * 1024
_NAP = 1.0                                                   # how long a wait goes on without a look at the stop file
MISMATCH, UNAUTHORIZED, LOGIN_UNAVAILABLE = "mismatch", "unauthorized", "login_unavailable"
_TOKEN = re.compile(r"[!-~]{1,4096}")
_SENDABLE = re.compile(r"/[!-\"$->@-~]*")                    # no space, no # and no query
_SUPPORTED = {"method": "api_token", "idp": "local", "mfa": "none", "captcha_bypass": "not_needed"}


def role_of(roe: Mapping[str, Any], name: str) -> dict[str, Any] | None:
    return next((dict(r) for r in roe.get("test_roles") or [] if r.get("role") == name), None)


def unavailable(role: Mapping[str, Any]) -> str | None:
    """Why nothing here can sign in as the role, or None."""
    login = role["login"]
    other = sorted(f"{key}: {login.get(key)}" for key, value in _SUPPORTED.items() if login.get(key) != value)
    return f"only api_token of a local account without MFA or CAPTCHA can sign in ({', '.join(other)})" if other else None


class ApiTokenSessions:
    """SessionChecker, and what gives the executor the headers of a role. `python`: the one that has mitmproxy."""

    def __init__(self, secrets: SecretStore, python: str, *, sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._secrets, self._reader, self._sleep, self._clock = secrets, TargetVerifier(secrets, python), sleep, clock
        self._free = clock()                  # when the ROE's rate allows the next whoami

    def _wait(self, step: OwnershipStep) -> None:
        """Until the ROE's rate allows a request. CannotCheck when the run is stopped meanwhile."""
        while (left := self._free - self._clock()) > 0:
            stopped = _stopped(step)
            if stopped is not None:
                raise CannotCheck(stopped)
            self._sleep(min(left, _NAP))
        self._free = self._clock() + 1 / step.roe["rate_limits"]["per_host_rps"]

    def _token(self, role: Mapping[str, Any]) -> str:
        token = self._secrets.get(role["credential_ref"])
        if not _TOKEN.fullmatch(token):
            raise ValueError(f"the token of {role['role']} cannot be sent in a header: 1 to 4096 visible ASCII characters, no space")
        return token

    def token_problem(self, role: Mapping[str, Any]) -> str | None:
        """Why the role has no headers, or None. Nothing is sent."""
        try:
            self._token(role)
        except ValueError as error:
            return str(error)
        return unavailable(role)

    def headers(self, role: Mapping[str, Any]) -> tuple[tuple[str, str], ...]:
        """What signs a request in as the role. Only for a request to the target the role signs in at."""
        return (("Authorization", f"Bearer {self._token(role)}"),)

    def _expected(self, role: Mapping[str, Any]) -> str:
        return self._secrets.get(f"{role['credential_ref']}#{role['whoami']['expect_value_from_role']}")

    def problem(self, role: dict[str, Any], step: OwnershipStep) -> str | None:
        """Why the whoami of the role cannot be asked, as far as that is known without touching the target."""
        if unavailable(role) is not None:
            return None                                         # nothing is asked: the result says login_unavailable
        who = role.get("whoami")
        if not isinstance(who, dict):
            return "the ROE has no whoami for it"
        try:
            self._token(role)
            self._expected(role)
            local_address(role["login"]["target_id"], step.roe)
        except (ValueError, ScopeViolation) as error:
            return str(error)
        path = who["path"]
        if not _SENDABLE.fullmatch(path):
            return f"its whoami path {path!r} cannot be sent: ASCII without a space, a # or a query"
        if any(safety.path_may_match(path, pattern) for pattern in (step.roe.get("exclusions") or {}).get("paths") or ()):
            return f"the ROE has {path} in exclusions.paths"
        return _stopped(step)

    def whoami(self, role: dict[str, Any], step: OwnershipStep) -> SessionObservation:
        problem = self.problem(role, step)
        if problem is not None:
            raise CannotCheck(problem)
        if unavailable(role) is not None:
            return SessionObservation(False, LOGIN_UNAVAILABLE)
        reason = self._ask(role, step)
        if reason is not None:                                  # an api_token is not signed in again: the same is asked once more
            reason = self._ask(role, step)
        return SessionObservation(reason is None, reason)

    def _ask(self, role: dict[str, Any], step: OwnershipStep) -> str | None:
        """None when the whoami answers what the role is; else why not. CannotCheck when there is no answer to judge."""
        who, target_id = role["whoami"], role["login"]["target_id"]
        target = next(t for t in step.roe["targets"] if t["id"] == target_id)
        self._wait(step)
        try:
            status, body, refused = self._reader.read(target, who["path"], step, self.headers(role), MAX_WHOAMI)
        except OSError as error:
            raise CannotCheck(f"the whoami of {role['role']} was not answered ({type(error).__name__})") from None
        if refused:
            raise CannotCheck(f"the Scope Proxy refused the answer to the whoami of {role['role']} ({refused})")
        if status in (401, 403):
            return UNAUTHORIZED
        if status >= 500 or status == 429:
            raise CannotCheck(f"the whoami of {role['role']} answers {status}")
        if status != 200 or len(body) > MAX_WHOAMI:
            return MISMATCH
        try:
            found, value = programs._at(programs._json(body.decode("utf-8")), who["expect_json_pointer"])
        except (UnicodeDecodeError, programs.NotReadable):
            return MISMATCH
        same = found and not isinstance(value, bool) and isinstance(value, str | int) and str(value) == self._expected(role)
        return None if same else MISMATCH
