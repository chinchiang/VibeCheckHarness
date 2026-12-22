# SPDX-License-Identifier: Apache-2.0
"""Shared read-only lookups over one bundle (`Ctx`), moved out of checks.py so that modules the checks depend on can
take a `Ctx` without importing checks (architecture refactor PR-A, no behaviour change)."""
from __future__ import annotations

import re

from . import derive
from .bundle import Bundle


REQUIRED_AUTOMATION = {"run-controller", "scheduler", "ci-bot"}


def _key(value) -> bool:
    """Whether a document value can be a set member or a dict key: of the JSON types, a list and a mapping cannot."""
    return not isinstance(value, (list, dict))


def _roles(entry: dict) -> list:
    """The roles of a key registry entry; anything but a list is an E-SCHEMA error and counts as no role."""
    roles = entry.get("roles")
    return [r for r in roles if _key(r)] if isinstance(roles, list) else []


class Ctx:
    """Shared lookups for the checks."""

    # set by checks.run_all to the bundle as loaded, before quarantine; read with getattr(c, "original", c.b), so a
    # Ctx built directly in a test has no such attribute (annotation only: nothing is assigned here)
    original: Bundle

    def __init__(self, b: Bundle, real_run: bool = False):
        self.b = b
        self.real_run = real_run      # --real-run: placeholder models reachable from agents are errors
        self.ix = derive.Index(b)
        self.toolkit = b.data("toolkit-config") or {}
        self.registry = b.data("key-registry") or {}
        self.engagement = b.data("engagement") or {}
        self.roe = self.ix.roe or {}           # roe.yaml; the ROE a record was decided under is roe_of (#252)
        self.tools = b.data("tool-registry") or {}
        self.licenses = b.data("licenses") or {}
        self.models = b.data("model-registry") or {}
        self.agents = b.data("agent-registry") or {}
        self.manifest = b.data("seed-manifest") or {}
        self.invariants = b.data("invariants") or {}
        self.calibration = b.data("calibration") or {}
        self.crosswalk = b.data("crosswalk") or {}
        self.entries = [e for e in self.registry.get("entries", []) if isinstance(e, dict)]
        # a list or a mapping where an identifier belongs is an E-SCHEMA error; such a value cannot be a key, so the
        # lookups leave it out: building the context never raises and every group still runs
        self.by_fp = {e.get("fingerprint"): e for e in self.entries if _key(e.get("fingerprint"))}
        named = [e for e in self.entries if _key(e.get("person_id"))]
        # v0.5 (review 2026-10-25 T-4): a z3_executor key is a service identity, not a person: it can countersign
        # anchors but can never be an initiator, approver, human audit actor or any other person reference
        self.services = {e.get("person_id") for e in named if "z3_executor" in _roles(e)}
        self.persons = {e.get("person_id") for e in named} - self.services
        accounts = self.toolkit.get("automation_accounts", [])
        self.automation = {a for a in (accounts if isinstance(accounts, list) else []) if _key(a)} | REQUIRED_AUTOMATION
        # v0.5 (review 2026-10-25 V-5): the first document wins, like Index.first; duplicates are E-ID-DUP
        self.runs: dict = {}
        for d in self.ix.docs("run"):
            if _key(d.data.get("run_id")):
                self.runs.setdefault(d.data.get("run_id"), d.data)
        # run_id -> audit Doc whose text the strict loader rejected (data None)
        self.broken_audit: dict = {}
        for d in b.docs:
            if d.kind == "audit-event" and d.load_error:
                m = re.search(r'"run_id"\s*:\s*"([^"]+)"', d.text or "") or re.match(r"audit-event\.(.+?)\.example\.jsonl$", d.name)
                if m:
                    self.broken_audit.setdefault(m.group(1), d)
        self.broken_audit_runs = set(self.broken_audit)

    def roe_of(self, rec: dict) -> dict:
        """The ROE the gate record `rec` was decided under (derive.Index.roe_of, #252); {} when there is none."""
        return self.ix.roe_of(rec) or {}

    def roe_at(self, run_id, at) -> dict:
        """The ROE in force for run `run_id` at `at` (derive.Index.roe_at, #252); {} when there is none."""
        return self.ix.roe_at(run_id, at) or {}

    def roles_of(self, person) -> set[str]:
        return {r for e in self.entries if e.get("person_id") == person for r in _roles(e)}

    def docs(self, kind):
        return self.ix.docs(kind)

    def record(self, rid):
        d = self.ix.first("gate-record", gate_record_id=rid)
        return d.data if d else None

    def model(self, key):
        m = self.models.get(key)
        return m if isinstance(m, dict) else None


__all__ = ["Ctx", "REQUIRED_AUTOMATION"]
