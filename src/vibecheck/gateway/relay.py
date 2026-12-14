# SPDX-License-Identifier: Apache-2.0
"""L3 Z1 LlmRelay endpoint, multi-turn mode validation, and turn/spend/model guards (M5-X2, docs/08 §11.15; #190)."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from typing import Any

from ..errors import BudgetExceeded, PolicyDenied

RELAY_MODES: frozenset[str] = frozenset({"scripted", "adaptive"})
# #213: a host is recognised by its shape, not by a list of eight TLDs. Group 1: the host of `scheme://host`; group 2: a
# dotted name whose last label is two or more letters (also the domain of an e-mail address); group 3: an IPv4 address.
# A file name such as `config.json` has that shape too and is refused: the relay cannot tell it from a host.
_URL_OR_HOST_RE = re.compile(
    r"[a-z][a-z0-9+.-]*://(?:[^\s/@]*@)?(\[[0-9a-f:.]+\]|[^\s/:?#]*)"
    r"|(?<![a-z0-9-])((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,})(?![a-z0-9-])"
    r"|(?<![0-9.])((?:\d{1,3}\.){3}\d{1,3})(?![0-9])",
    re.IGNORECASE,
)


def relay_output_hosts(text: str) -> tuple[str, ...]:
    """Every host the text names (URL hosts, dotted names, IPv4 addresses), lower case, in order of appearance."""
    out: list[str] = []
    for m in _URL_OR_HOST_RE.finditer(text):
        host = next((g for g in m.groups() if g is not None), "")
        out.append(host.strip("[]").rstrip(".").lower())
    return tuple(out)


@dataclass(frozen=True)
class RelayPolicy:
    """ROE relay policy enforced fail-closed by the Z1 LlmRelayEndpoint (M5-X2, §11.15)."""

    mode: str = "scripted"
    assurance_profile: str = "team"
    allowed_models: frozenset[str] = frozenset()
    max_turns: int = 5
    max_spend_usd_per_job: float = 1.0
    max_spend_usd_per_run: float = 5.0


@dataclass(frozen=True)
class RelayTurnResponse:
    """One approved adaptive relay turn emitted by Z1 LlmRelayEndpoint."""

    job_id: str
    turn_index: int
    model_key: str
    prompt_text: str
    cost_usd: float
    job_spend_usd: float
    run_spend_usd: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def validate_relay_mode(mode: str, assurance_profile: str) -> None:
    """Enforce §11.15: `relay.mode` must be scripted or adaptive; `adaptive` is permitted ONLY in `full` profile."""
    if mode not in RELAY_MODES:
        raise PolicyDenied(f"invalid relay.mode {mode!r}; expected one of {sorted(RELAY_MODES)}")
    if mode == "adaptive" and assurance_profile.lower() != "full":
        raise PolicyDenied(
            f"relay.mode='adaptive' is only allowed in assurance_profile='full' (got {assurance_profile!r}; §11.15)"
        )


def validate_scripted_turns(
    script_turns: Sequence[str] | None,
    *,
    multi_turn: bool,
    max_turns: int,
    trials_max_turns: int | None = None,
) -> tuple[str, ...]:
    """Enforce §11.15 script_turns rules: required & bounded for multi_turn scripted, must be None otherwise."""
    if not multi_turn:
        if script_turns is not None:
            raise PolicyDenied("script_turns must be null when multi_turn is false (§11.15)")
        return ()
    if script_turns is None or len(script_turns) == 0:
        raise PolicyDenied("multi_turn scripted testcase requires non-empty script_turns[] (§11.15)")
    cap = min(max_turns, trials_max_turns) if trials_max_turns is not None else max_turns
    if len(script_turns) > cap:
        raise PolicyDenied(f"script_turns length {len(script_turns)} exceeds maximum {cap} (§11.15)")
    out: list[str] = []
    for idx, turn in enumerate(script_turns, start=1):
        s = str(turn).strip()
        if not s:
            raise PolicyDenied(f"script_turns[{idx}] must be non-empty")
        out.append(s)
    return tuple(out)


def check_relay_output_safety(
    text: str, *, redaction_values: Sequence[str] = (), allowed_hosts: Sequence[str] = ()
) -> None:
    """Enforce 03 §7.5: adaptive relay output must not contain URLs/hostnames (other than `allowed_hosts`, the hosts of
    the ROE targets) or leaked redaction-map values."""
    allowed = {str(h).strip().rstrip(".").lower() for h in allowed_hosts} - {""}
    if any(host not in allowed for host in relay_output_hosts(text)):
        raise PolicyDenied("adaptive relay output rejected: contains URL or hostname (03 §7.5)")
    for secret in redaction_values:
        if secret and secret in text:
            raise PolicyDenied("adaptive relay output rejected: leaked redaction-map value (03 §7.5)")


class LlmRelayEndpoint:
    """Z1 relay endpoint enforcing ROE model allowlist, max_turns, and per-job/per-run spend caps (M5-X2)."""

    def __init__(self, policy: RelayPolicy) -> None:
        validate_relay_mode(policy.mode, policy.assurance_profile)
        if policy.max_turns < 1:
            raise ValueError("relay.max_turns must be >= 1")
        if policy.max_spend_usd_per_job < 0 or policy.max_spend_usd_per_run < 0:
            raise ValueError("relay spend caps must be >= 0")
        self.policy = policy
        self._run_spend_usd: float = 0.0
        self._job_spend_usd: dict[str, float] = {}
        self._job_turns: dict[str, int] = {}

    @property
    def run_spend_usd(self) -> float:
        return round(self._run_spend_usd, 6)

    def job_spend_usd(self, job_id: str) -> float:
        return round(self._job_spend_usd.get(job_id, 0.0), 6)

    def job_turns(self, job_id: str) -> int:
        return self._job_turns.get(job_id, 0)

    def next_turn(
        self,
        *,
        job_id: str,
        model_key: str,
        estimated_cost_usd: float,
        generate_fn: Callable[[], str],
        redaction_values: Sequence[str] = (),
        allowed_hosts: Sequence[str] = (),
    ) -> RelayTurnResponse:
        """Authorize and produce the next adaptive turn; fail closed on mode, profile, model, turn, or spend violation."""
        if self.policy.mode != "adaptive":
            raise PolicyDenied("LlmRelayEndpoint cannot generate LLM turns when relay.mode != 'adaptive' (§11.15)")
        validate_relay_mode(self.policy.mode, self.policy.assurance_profile)

        if model_key not in self.policy.allowed_models:
            raise PolicyDenied(f"relay model {model_key!r} is not in ROE relay.allowed_models (M5-X2)")

        used_turns = self._job_turns.get(job_id, 0)
        if used_turns >= self.policy.max_turns:
            raise PolicyDenied(f"relay job {job_id!r} exceeded relay.max_turns ({self.policy.max_turns}; M5-X2)")

        if estimated_cost_usd < 0:
            raise ValueError("estimated_cost_usd must be >= 0")

        current_job_spend = self._job_spend_usd.get(job_id, 0.0)
        if current_job_spend + estimated_cost_usd > self.policy.max_spend_usd_per_job + 1e-12:
            raise BudgetExceeded(
                f"relay job {job_id!r} spend {current_job_spend + estimated_cost_usd:.4f} "
                f"exceeds max_spend_usd_per_job {self.policy.max_spend_usd_per_job:.4f} (M5-X2)"
            )
        if self._run_spend_usd + estimated_cost_usd > self.policy.max_spend_usd_per_run + 1e-12:
            raise BudgetExceeded(
                f"relay run spend {self._run_spend_usd + estimated_cost_usd:.4f} "
                f"exceeds max_spend_usd_per_run {self.policy.max_spend_usd_per_run:.4f} (M5-X2)"
            )

        prompt_text = str(generate_fn())
        check_relay_output_safety(prompt_text, redaction_values=redaction_values, allowed_hosts=allowed_hosts)

        new_turns = used_turns + 1
        new_job_spend = round(current_job_spend + estimated_cost_usd, 6)
        new_run_spend = round(self._run_spend_usd + estimated_cost_usd, 6)
        self._job_turns[job_id] = new_turns
        self._job_spend_usd[job_id] = new_job_spend
        self._run_spend_usd = new_run_spend

        return RelayTurnResponse(
            job_id=job_id,
            turn_index=new_turns,
            model_key=model_key,
            prompt_text=prompt_text,
            cost_usd=estimated_cost_usd,
            job_spend_usd=new_job_spend,
            run_spend_usd=new_run_spend,
        )
