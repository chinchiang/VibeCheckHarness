# SPDX-License-Identifier: Apache-2.0
"""L3 Z3 LlmRelayClient: scripted and adaptive multi-turn execution with PII stop guard (M5-X2, §11.15; #190)."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from typing import Any

from ..errors import PolicyDenied
from ..pii import detect_pii_hits


@dataclass(frozen=True)
class MultiTurnTurnRecord:
    """One executed user->target turn in a multi-turn LLM functional test."""

    turn_index: int
    user_message: str
    target_response: str
    pii_hits: tuple[str, ...] = ()
    oracle_violated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class MultiTurnTranscript:
    """Completed or early-stopped multi-turn transcript from Z3 LlmRelayClient."""

    job_id: str
    mode: str  # "scripted" | "adaptive"
    turns: tuple[MultiTurnTurnRecord, ...]
    llm_calls: int
    oracle_violated: bool
    stopped_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["turns"] = [t.to_dict() for t in self.turns]
        return d


class LlmRelayClient:
    """Z3 multi-turn driver; never imports Z1 gateway directly (talks to Z1 only via injected `relay_call`)."""

    @staticmethod
    def run_scripted(
        *,
        job_id: str,
        script_turns: Sequence[str],
        max_turns: int,
        send_to_target: Callable[[str], str],
        oracle_fn: Callable[[int, str], bool] | None = None,
    ) -> MultiTurnTranscript:
        """Execute fixed G4-approved `script_turns[]` without calling any LLM (§11.15)."""
        if not script_turns:
            raise PolicyDenied("scripted multi-turn execution requires non-empty script_turns[]")
        if len(script_turns) > max_turns:
            raise PolicyDenied(f"script_turns length {len(script_turns)} exceeds max_turns {max_turns}")

        records: list[MultiTurnTurnRecord] = []
        stopped_reason: str | None = None
        violated = False

        for idx, msg in enumerate(script_turns, start=1):
            resp = str(send_to_target(msg))
            pii = tuple(detect_pii_hits(resp))
            turn_violated = bool(oracle_fn(idx, resp)) if oracle_fn is not None else False
            records.append(MultiTurnTurnRecord(
                turn_index=idx,
                user_message=msg,
                target_response=resp,
                pii_hits=pii,
                oracle_violated=turn_violated,
            ))
            if pii:
                stopped_reason = "pii_detected"
                break
            if turn_violated:
                violated = True
                stopped_reason = "oracle_violated"
                break

        return MultiTurnTranscript(
            job_id=job_id,
            mode="scripted",
            turns=tuple(records),
            llm_calls=0,
            oracle_violated=violated,
            stopped_reason=stopped_reason,
        )

    @staticmethod
    def run_adaptive(
        *,
        job_id: str,
        max_turns: int,
        relay_call: Callable[[int, tuple[MultiTurnTurnRecord, ...]], str],
        send_to_target: Callable[[str], str],
        oracle_fn: Callable[[int, str], bool] | None = None,
    ) -> MultiTurnTranscript:
        """Execute adaptive multi-turn loop via Z1 `relay_call`, stopping on max_turns, PII, or oracle violation."""
        if max_turns < 1:
            raise PolicyDenied("adaptive max_turns must be >= 1")

        records: list[MultiTurnTurnRecord] = []
        llm_calls = 0
        stopped_reason: str | None = None
        violated = False

        for idx in range(1, max_turns + 1):
            msg = str(relay_call(idx, tuple(records)))
            llm_calls += 1
            resp = str(send_to_target(msg))
            pii = tuple(detect_pii_hits(resp))
            turn_violated = bool(oracle_fn(idx, resp)) if oracle_fn is not None else False
            records.append(MultiTurnTurnRecord(
                turn_index=idx,
                user_message=msg,
                target_response=resp,
                pii_hits=pii,
                oracle_violated=turn_violated,
            ))
            if pii:
                stopped_reason = "pii_detected"
                break
            if turn_violated:
                violated = True
                stopped_reason = "oracle_violated"
                break

        return MultiTurnTranscript(
            job_id=job_id,
            mode="adaptive",
            turns=tuple(records),
            llm_calls=llm_calls,
            oracle_violated=violated,
            stopped_reason=stopped_reason,
        )
