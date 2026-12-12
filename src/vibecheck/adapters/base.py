# SPDX-License-Identifier: Apache-2.0
"""L2 ToolAdapter protocol and registry with legal-gate exclusion for k6:threshold (docs/08 §1.2, M4-X9; #175)."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Protocol

from ..errors import PolicyDenied

# docs/07 §3 M4 前 (M4-X9): k6 is AGPL legal-gated and MUST NOT be registered at startup.
LEGAL_GATE_UNREGISTERED: frozenset[str] = frozenset({"k6:threshold"})


@dataclass(frozen=True)
class RenderedJob:
    """Offline-rendered black-box tool invocation bound to testcase allowlist and proxy."""

    adapter_id: str
    command: tuple[str, ...]
    config_text: str
    config_sha256: str
    env: dict[str, str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ParsedFinding:
    """Normalized finding parsed from a black-box tool output."""

    adapter_id: str
    rule_id: str
    method: str
    path: str
    status: str  # "FAIL" | "PASS" | "INFO"
    cwe_ids: tuple[str, ...]
    evidence_summary: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ToolAdapter(Protocol):
    """L2 black-box tool adapter contract (docs/04 §4.3)."""

    adapter_id: str

    def render(
        self,
        testcase: dict[str, Any],
        *,
        base_url: str,
        proxy_url: str | None = None,
    ) -> RenderedJob: ...

    def parse(self, raw_output: str) -> list[ParsedFinding]: ...


class AdapterRegistry:
    """Registry of B4-executable tool adapters enforcing legal-gate exclusions (M4-X9)."""

    def __init__(self) -> None:
        self._adapters: dict[str, ToolAdapter] = {}

    def register(self, adapter: ToolAdapter) -> None:
        if adapter.adapter_id in LEGAL_GATE_UNREGISTERED:
            raise PolicyDenied(
                f"adapter {adapter.adapter_id!r} is blocked by legal gate and must not be registered (M4-X9)"
            )
        self._adapters[adapter.adapter_id] = adapter

    def get(self, adapter_id: str) -> ToolAdapter | None:
        return self._adapters.get(adapter_id)

    def registered_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._adapters))
