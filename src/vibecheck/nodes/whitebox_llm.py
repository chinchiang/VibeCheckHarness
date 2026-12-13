# SPDX-License-Identifier: Apache-2.0
"""M2 Multi-family White-Box LLM Nodes: W0.5, W2, W3, Commander, and GB budget guard (M2-X2/X4/X6/X11/X12; #161)."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any

from ..agents import (
    PROMPT_TEMPLATE_HASHES,
    W05_INVARIANTS_SCHEMA,
    W05_SYSTEM_PROMPT,
    W2_REVIEWER_SCHEMA,
    W2_SYSTEM_PROMPT,
    W3_SYSTEM_PROMPT,
    W3_VERIFIER_SCHEMA,
    CommanderPlan,
    build_commander_plan,
    compute_commander_value_add,
)
from ..aggregator import Inputs, adjudicate
from ..cluster import FindingInput, cluster_findings_and_tools
from ..errors import (
    BudgetExceeded,
    PolicyDenied,
    ProviderRefused,
    ProviderUnavailable,
    SchemaRepairExhausted,
)
from ..gateway import CompletionRequest, ModelGateway
from ..gateway.client import DataClass
from ..toolresult import ToolResult, classify_tool_corroboration


@dataclass(frozen=True)
class AgentBinding:
    agent_id: str
    role: str  # "reviewer" | "verifier" | "invariants_drafter"
    model_key: str
    family: str
    lineage: str
    weight: float = 0.0  # 0.0 before calibration (M2-X10)


class BudgetGuard:
    """Enforces fail-closed USD cap, 80% threshold event, and 100% GB_budget_gate transition (M2-X6)."""

    def __init__(self, max_cost_usd: float | None, *, threshold_ratio: float = 0.80) -> None:
        if max_cost_usd is None or float(max_cost_usd) <= 0.0:
            raise PolicyDenied("BudgetGuard fail-closed: max_cost_usd must be > 0")
        self.max_cost_usd = float(max_cost_usd)
        self.threshold_ratio = float(threshold_ratio)
        self.spent_usd: float = 0.0
        self.threshold_emitted: bool = False
        self.events: list[dict[str, Any]] = []

    def check_before_call(self, estimated_cost_usd: float) -> bool:
        """Return True if call fits under cap; False if GB_budget_gate must trigger."""
        if self.spent_usd >= self.max_cost_usd or (self.spent_usd + estimated_cost_usd) > self.max_cost_usd:
            self.events.append({
                "event_type": "budget_exhausted",
                "spent_usd": round(self.spent_usd, 6),
                "max_cost_usd": self.max_cost_usd,
                "next_gate": "GB",
            })
            return False
        return True

    def record(self, cost_usd: float) -> None:
        self.spent_usd += max(0.0, float(cost_usd))
        if not self.threshold_emitted and self.spent_usd >= self.max_cost_usd * self.threshold_ratio:
            self.threshold_emitted = True
            self.events.append({
                "event_type": "budget_threshold",
                "ratio": self.threshold_ratio,
                "spent_usd": round(self.spent_usd, 6),
                "max_cost_usd": self.max_cost_usd,
            })


@dataclass
class WhiteboxLlmResult:
    run_status: str  # "COMPLETED" | "WAITING_GATE"
    pending_gate: str | None = None
    invariants: list[dict[str, Any]] = field(default_factory=list)
    commander_plan: dict[str, Any] | None = None
    commander_value_add: dict[str, Any] | None = None
    findings: list[dict[str, Any]] = field(default_factory=list)
    clusters: list[dict[str, Any]] = field(default_factory=list)
    verdicts: list[dict[str, Any]] = field(default_factory=list)
    seed_threats: list[dict[str, Any]] = field(default_factory=list)
    missing_votes: list[dict[str, Any]] = field(default_factory=list)
    budget_events: list[dict[str, Any]] = field(default_factory=list)
    spent_usd: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def run_w05_invariants(
    *,
    gateway: ModelGateway,
    budget_guard: BudgetGuard,
    engagement_id: str,
    run_id: str,
    data_class: DataClass,
    redaction_map_ref: str,
    inventory_summary: dict[str, Any],
    drafter: AgentBinding,
    estimated_call_cost_usd: float = 0.05,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
    """Run W0.5 security invariant drafting through ModelGateway (schema-validated, M2-X11)."""
    missing: list[dict[str, Any]] = []
    if not budget_guard.check_before_call(estimated_call_cost_usd):
        return [], missing, True
    try:
        res = gateway.complete(CompletionRequest(
            engagement_id=engagement_id,
            run_id=run_id,
            node="W0.5",
            model_key=drafter.model_key,
            data_class=data_class,
            redaction_map_ref=redaction_map_ref,
            prompt_template_sha256=PROMPT_TEMPLATE_HASHES["W0.5"],
            messages=(
                {"role": "system", "content": W05_SYSTEM_PROMPT},
                {"role": "user", "content": json.dumps(inventory_summary, sort_keys=True)},
            ),
            output_schema=W05_INVARIANTS_SCHEMA,
            estimated_cost_usd=estimated_call_cost_usd,
        ))
        budget_guard.record(res.cost_usd)
        invs = list(res.parsed.get("invariants", []))
        return invs, missing, False
    except BudgetExceeded:
        budget_guard.events.append({"event_type": "budget_exhausted", "node": "W0.5", "next_gate": "GB"})
        return [], missing, True
    except (SchemaRepairExhausted, ProviderUnavailable, ProviderRefused) as exc:
        missing.append({"node": "W0.5", "agent_id": drafter.agent_id, "reason": type(exc).__name__, "detail": str(exc)})
        return [], missing, False


def run_w2_multi_family_review(
    *,
    gateway: ModelGateway,
    budget_guard: BudgetGuard,
    engagement_id: str,
    run_id: str,
    data_class: DataClass,
    redaction_map_ref: str,
    slices: list[dict[str, Any]],
    reviewers: list[AgentBinding],
    estimated_call_cost_usd: float = 0.10,
) -> tuple[list[FindingInput], list[dict[str, Any]], bool]:
    """Run W2 multi-family independent review: blind across reviewers, zero ToolResult input (05 §3)."""
    findings: list[FindingInput] = []
    missing: list[dict[str, Any]] = []
    finding_seq = 1

    for sl in slices:
        # Build isolated blind payload containing ONLY slice metadata (never W1 ToolResults or peer findings).
        blind_payload = {
            "slice_id": sl["slice_id"],
            "entry_points": sl.get("entry_points", []),
            "facets": sl.get("facets", []),
            "files": sl.get("files", []),
        }
        msg_content = json.dumps(blind_payload, ensure_ascii=False, sort_keys=True)
        for rev in reviewers:
            if not budget_guard.check_before_call(estimated_call_cost_usd):
                return findings, missing, True
            try:
                res = gateway.complete(CompletionRequest(
                    engagement_id=engagement_id,
                    run_id=run_id,
                    node=f"W2:{rev.agent_id}",
                    model_key=rev.model_key,
                    data_class=data_class,
                    redaction_map_ref=redaction_map_ref,
                    prompt_template_sha256=PROMPT_TEMPLATE_HASHES["W2"],
                    messages=(
                        {"role": "system", "content": W2_SYSTEM_PROMPT},
                        {"role": "user", "content": msg_content},
                    ),
                    output_schema=W2_REVIEWER_SCHEMA,
                    estimated_cost_usd=estimated_call_cost_usd,
                ))
                budget_guard.record(res.cost_usd)
                for raw_f in res.parsed.get("findings", []):
                    findings.append(FindingInput(
                        finding_id=f"F-{finding_seq:03d}",
                        family=rev.family,
                        lineage=rev.lineage,
                        file=str(raw_f["file"]),
                        symbol=str(raw_f["symbol"]),
                        line_start=int(raw_f["line_start"]),
                        line_end=int(raw_f["line_end"]),
                        cwe_bucket=str(raw_f["cwe_bucket"]),
                    ))
                    finding_seq += 1
            except BudgetExceeded:
                budget_guard.events.append({"event_type": "budget_exhausted", "node": f"W2:{rev.agent_id}", "next_gate": "GB"})
                return findings, missing, True
            except (SchemaRepairExhausted, ProviderUnavailable, ProviderRefused) as exc:
                missing.append({
                    "node": "W2",
                    "slice_id": sl["slice_id"],
                    "agent_id": rev.agent_id,
                    "reason": type(exc).__name__,
                    "detail": str(exc),
                })

    return findings, missing, False


def _extract_redacted_code_for_cluster(
    cluster: dict[str, Any],
    slices: list[dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    """Collect redacted file entries from `slices` matching the cluster's canonical file (never W1 ToolResults)."""
    if not slices:
        return []
    loc = cluster.get("canonical_location") or {}
    target_file = str(loc.get("file") or "")
    if not target_file:
        return []
    matched: list[dict[str, Any]] = []
    seen: set[tuple[str, int | None, int | None]] = set()
    for sl in slices:
        for fentry in sl.get("files") or []:
            if not isinstance(fentry, dict):
                continue
            fpath = str(fentry.get("path") or fentry.get("file") or "")
            if fpath != target_file:
                continue
            key = (fpath, fentry.get("line_start"), fentry.get("line_end"))
            if key in seen:
                continue
            seen.add(key)
            item: dict[str, Any] = {"path": fpath}
            if fentry.get("line_start") is not None:
                item["line_start"] = fentry["line_start"]
            if fentry.get("line_end") is not None:
                item["line_end"] = fentry["line_end"]
            if "content" in fentry:
                item["content"] = fentry["content"]
            elif "snippet" in fentry:
                item["content"] = fentry["snippet"]
            matched.append(item)
    return matched


def run_w3_verify_and_adjudicate(
    *,
    gateway: ModelGateway,
    budget_guard: BudgetGuard,
    engagement_id: str,
    run_id: str,
    data_class: DataClass,
    redaction_map_ref: str,
    findings: list[FindingInput],
    tool_results: list[ToolResult],
    verifiers: list[AgentBinding],
    slices: list[dict[str, Any]] | None = None,
    calibration: dict[str, Any] | None = None,
    lane_a: bool = False,
    estimated_call_cost_usd: float = 0.08,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], bool]:
    """Cluster W2+W1, run cross-family W3 verifiers, adjudicate via R0–R16, and emit seed threats (M2-X2/X4)."""
    clusters = cluster_findings_and_tools(run_id=run_id, findings=findings, tool_results=tool_results)
    tr_by_sarif = {tr.sarif_ref: tr for tr in tool_results if tr.sarif_ref}
    verdicts: list[dict[str, Any]] = []
    seed_threats: list[dict[str, Any]] = []
    missing: list[dict[str, Any]] = []
    theta_confirm: float | None = None
    if isinstance(calibration, dict):
        tc = ((calibration.get("result") or {}).get("thresholds") or {}).get("theta_confirm")
        if isinstance(tc, dict) and isinstance(tc.get("value"), (int, float)):
            theta_confirm = float(tc["value"])

    for cl in clusters:
        member_families = set(cl.get("families", []))
        # Enforce cross-family verifier exclusion (05 §3): verifier.family MUST NOT be in member_families.
        eligible_verifiers = [v for v in verifiers if v.role == "verifier" and v.family not in member_families]

        weighted_support = False
        weighted_refute = False
        score = 0.0
        votes: list[dict[str, Any]] = []

        code_context = _extract_redacted_code_for_cluster(cl, slices)

        for ver in eligible_verifiers:
            if not budget_guard.check_before_call(estimated_call_cost_usd):
                return clusters, verdicts, seed_threats, missing, True
            verify_payload: dict[str, Any] = {
                "cluster_id": cl["cluster_id"],
                "canonical_location": cl["canonical_location"],
                "cwe_bucket": cl["cwe_bucket"],
            }
            if code_context:
                verify_payload["code_context"] = code_context
            try:
                res = gateway.complete(CompletionRequest(
                    engagement_id=engagement_id,
                    run_id=run_id,
                    node=f"W3:{ver.agent_id}",
                    model_key=ver.model_key,
                    data_class=data_class,
                    redaction_map_ref=redaction_map_ref,
                    prompt_template_sha256=PROMPT_TEMPLATE_HASHES["W3"],
                    messages=(
                        {"role": "system", "content": W3_SYSTEM_PROMPT},
                        {"role": "user", "content": json.dumps(verify_payload, sort_keys=True)},
                    ),
                    output_schema=W3_VERIFIER_SCHEMA,
                    estimated_cost_usd=estimated_call_cost_usd,
                ))
                budget_guard.record(res.cost_usd)
                stance = str(res.parsed["stance"])
                votes.append({"agent_id": ver.agent_id, "family": ver.family, "stance": stance})
                if ver.weight > 0.0:
                    if stance == "support":
                        weighted_support = True
                        score += ver.weight
                    elif stance == "refute":
                        weighted_refute = True
                        score -= ver.weight
            except BudgetExceeded:
                budget_guard.events.append({"event_type": "budget_exhausted", "node": f"W3:{ver.agent_id}", "next_gate": "GB"})
                return clusters, verdicts, seed_threats, missing, True
            except (SchemaRepairExhausted, ProviderUnavailable, ProviderRefused) as exc:
                missing.append({
                    "node": "W3",
                    "cluster_id": cl["cluster_id"],
                    "agent_id": ver.agent_id,
                    "reason": type(exc).__name__,
                    "detail": str(exc),
                })

        # Classify strong vs weak tool corroboration on sarif_refs (never on tool_report_refs).
        strong_tool = False
        weak_sarif = False
        for sref in cl.get("sarif_refs", []):
            tr = tr_by_sarif.get(sref)
            if tr is not None:
                if classify_tool_corroboration(tr, calibration=calibration) == "strong":
                    strong_tool = True
                else:
                    weak_sarif = True

        # docs/08 §2.3 (line 340) & §11.11: independent_families counts reviewer-role members ONLY;
        # W3 verifier votes (weight 0 before calibration) must NEVER inflate independent_families (#171).
        raw_indep = cl.get("independent_families", [])
        indep_families = len(raw_indep) if isinstance(raw_indep, list) else int(raw_indep)

        out = adjudicate(Inputs(
            lane_a=lane_a,
            weighted_support=weighted_support,
            weighted_refute=weighted_refute,
            score=score,
            strong_tool=strong_tool,
            weak_sarif=weak_sarif,
            theta_confirm=theta_confirm,
            independent_families=indep_families,
            phase="W3",
        ))
        verdict = {
            "cluster_id": cl["cluster_id"],
            "status": out.status,
            "provisional": theta_confirm is None,
            "rules": out.rules,
            "independent_sources": out.sources,
            "votes": votes,
            "no_eligible_verifier": len(eligible_verifiers) == 0,
        }
        verdicts.append(verdict)

        if out.status in ("LIKELY", "CONFIRMED_CORROBORATED", "CONFIRMED_EXECUTABLE"):
            seed_threats.append({
                "seed_threat_id": f"STH-{cl['cluster_id']}",
                "source_cluster_id": cl["cluster_id"],
                "cwe_bucket": cl["cwe_bucket"],
                "canonical_location": cl["canonical_location"],
                "verdict_status": out.status,
            })

    return clusters, verdicts, seed_threats, missing, False


def run_m2_whitebox_pipeline(
    *,
    gateway: ModelGateway,
    max_cost_usd: float | None,
    engagement_id: str,
    run_id: str,
    data_class: DataClass,
    redaction_map_ref: str,
    inventory_summary: dict[str, Any],
    slices: list[dict[str, Any]],
    drafter: AgentBinding,
    reviewers: list[AgentBinding],
    verifiers: list[AgentBinding],
    tool_results: list[ToolResult] | None = None,
    calibration: dict[str, Any] | None = None,
    lane_a: bool = False,
    commander_extra_dispatches: list[tuple[str, str]] | None = None,
    cmd2_rounds: int = 0,
    estimated_call_cost_usd: float = 0.08,
) -> WhiteboxLlmResult:
    """Run the full M2 W0.5 -> Commander -> W2 -> W3 white-box LLM pipeline with GB budget guard."""
    guard = BudgetGuard(max_cost_usd=max_cost_usd)
    plan: CommanderPlan = build_commander_plan(
        slices=slices,
        extra_dispatches=commander_extra_dispatches,
        cmd2_rounds=cmd2_rounds,
    )

    invs, miss_05, gb_05 = run_w05_invariants(
        gateway=gateway,
        budget_guard=guard,
        engagement_id=engagement_id,
        run_id=run_id,
        data_class=data_class,
        redaction_map_ref=redaction_map_ref,
        inventory_summary=inventory_summary,
        drafter=drafter,
        estimated_call_cost_usd=estimated_call_cost_usd,
    )
    if gb_05:
        return WhiteboxLlmResult(
            run_status="WAITING_GATE",
            pending_gate="GB",
            invariants=invs,
            commander_plan=plan.to_dict(),
            missing_votes=miss_05,
            budget_events=list(guard.events),
            spent_usd=round(guard.spent_usd, 6),
        )

    findings, miss_w2, gb_w2 = run_w2_multi_family_review(
        gateway=gateway,
        budget_guard=guard,
        engagement_id=engagement_id,
        run_id=run_id,
        data_class=data_class,
        redaction_map_ref=redaction_map_ref,
        slices=slices,
        reviewers=reviewers,
        estimated_call_cost_usd=estimated_call_cost_usd,
    )
    if gb_w2:
        return WhiteboxLlmResult(
            run_status="WAITING_GATE",
            pending_gate="GB",
            invariants=invs,
            commander_plan=plan.to_dict(),
            findings=[asdict(f) for f in findings],
            missing_votes=miss_05 + miss_w2,
            budget_events=list(guard.events),
            spent_usd=round(guard.spent_usd, 6),
        )

    clusters, verdicts, seed_threats, miss_w3, gb_w3 = run_w3_verify_and_adjudicate(
        gateway=gateway,
        budget_guard=guard,
        engagement_id=engagement_id,
        run_id=run_id,
        data_class=data_class,
        redaction_map_ref=redaction_map_ref,
        findings=findings,
        tool_results=tool_results or [],
        verifiers=verifiers,
        slices=slices,
        calibration=calibration,
        lane_a=lane_a,
        estimated_call_cost_usd=estimated_call_cost_usd,
    )
    extra_cids = {v["cluster_id"] for v in verdicts} if plan.extra_tasks else set()
    value_add = compute_commander_value_add(plan=plan, verdicts=verdicts, extra_cluster_ids=extra_cids)

    return WhiteboxLlmResult(
        run_status="WAITING_GATE" if gb_w3 else "COMPLETED",
        pending_gate="GB" if gb_w3 else None,
        invariants=invs,
        commander_plan=plan.to_dict(),
        commander_value_add=value_add,
        findings=[asdict(f) for f in findings],
        clusters=clusters,
        verdicts=verdicts,
        seed_threats=seed_threats,
        missing_votes=miss_05 + miss_w2 + miss_w3,
        budget_events=list(guard.events),
        spent_usd=round(guard.spent_usd, 6),
    )
