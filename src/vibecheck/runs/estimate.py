# SPDX-License-Identifier: Apache-2.0
"""Pre-run deterministic cost & token estimator (`vibecheck run estimate`; docs/08 §4.2, §11.12; #159)."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from ..keys import yamlstrict
from ..slicer import is_excluded_path

_FACET_GROUPS = 3  # 13 facets grouped into 3 W2 passes (§11.12)
_DEFAULT_TOKENS_PER_SLICE = 2500
_DEFAULT_OUTPUT_TOKENS = 1200


@dataclass(frozen=True)
class ModelPricingInfo:
    model_key: str
    family: str
    hosting: str
    source: str  # "verified_pricing" | "price_assumptions" | "self_hosted" | "missing"
    input_usd_per_mtok: float
    output_usd_per_mtok: float


@dataclass(frozen=True)
class RunEstimateResult:
    ok: bool
    exit_code: int
    repo_commit: str
    slice_count: int
    pricing_mode: str  # "enforced" | "assumed_upper_bound" | "missing_pricing"
    estimated_calls: dict[str, int]
    estimated_input_tokens: int
    estimated_output_tokens: int
    estimated_cost_usd: float
    budget_cap_usd: float | None
    family_costs_usd: dict[str, float]
    models: tuple[dict[str, Any], ...]
    exceeded: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _count_repo_slices(repo_path: Path) -> int:
    """Deterministically count non-excluded source files as baseline slice count S (no LLM)."""
    if not repo_path.is_dir():
        return 1
    count = 0
    for p in sorted(repo_path.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(repo_path).as_posix()
        if is_excluded_path(rel):
            continue
        if p.suffix.lower() in {".py", ".ts", ".tsx", ".js", ".jsx", ".sql", ".go", ".java", ".rb", ".rs"}:
            count += 1
    return max(1, count)


def _resolve_model_pricing(
    model_key: str,
    model_cfg: dict[str, Any],
    price_assumptions: dict[str, Any],
) -> ModelPricingInfo:
    family = str(model_cfg.get("family", "unknown"))
    hosting = str(model_cfg.get("hosting", "cloud"))
    if hosting == "self":
        return ModelPricingInfo(model_key, family, hosting, "self_hosted", 0.0, 0.0)

    pricing = model_cfg.get("pricing")
    if isinstance(pricing, dict):
        inp = pricing.get("input_usd_per_mtok")
        out = pricing.get("output_usd_per_mtok")
        if isinstance(inp, (int, float)) and isinstance(out, (int, float)) and inp >= 0 and out >= 0:
            return ModelPricingInfo(model_key, family, hosting, "verified_pricing", float(inp), float(out))

    assumed = price_assumptions.get(model_key)
    if isinstance(assumed, dict):
        inp = assumed.get("input_usd_per_mtok")
        out = assumed.get("output_usd_per_mtok")
        if isinstance(inp, (int, float)) and isinstance(out, (int, float)) and inp > 0 and out > 0:
            return ModelPricingInfo(model_key, family, hosting, "price_assumptions", float(inp), float(out))

    return ModelPricingInfo(model_key, family, hosting, "missing", 0.0, 0.0)


def _models_dict(models_doc: dict[str, Any]) -> dict[str, Any]:
    nested = models_doc.get("models")
    if isinstance(nested, dict):
        return nested
    return {k: v for k, v in models_doc.items() if isinstance(v, dict)}


def _collect_active_models(
    engagement: dict[str, Any],
    models_doc: dict[str, Any],
) -> list[str]:
    data_class = str(engagement.get("data_class", "C"))
    allowed_map = engagement.get("allowed_models")
    if isinstance(allowed_map, dict):
        allowed = allowed_map.get(data_class)
        if isinstance(allowed, list) and allowed:
            return [str(m) for m in allowed if isinstance(m, str)]
    return sorted(str(k) for k in _models_dict(models_doc))


def estimate_run_cost(
    *,
    engagement_path: Path,
    models_path: Path,
    repo_path: Path,
    repo_commit: str,
    slice_count_override: int | None = None,
) -> RunEstimateResult:
    """Estimate calls, tokens, and USD cost before starting a run (docs/08 §11.12; #159).

    Returns exit_code=10 if any cloud model lacks pricing & price_assumptions (E-ENG-PRICING)
    or if estimated cost exceeds any engagement budget cap (run_total, W, or family cap).
    """
    eng = yamlstrict.load(engagement_path.read_text(encoding="utf-8"))
    mod_doc = yamlstrict.load(models_path.read_text(encoding="utf-8"))
    if not isinstance(eng, dict) or not isinstance(mod_doc, dict):
        return RunEstimateResult(
            ok=False,
            exit_code=3,
            repo_commit=repo_commit,
            slice_count=0,
            pricing_mode="missing_pricing",
            estimated_calls={},
            estimated_input_tokens=0,
            estimated_output_tokens=0,
            estimated_cost_usd=0.0,
            budget_cap_usd=None,
            family_costs_usd={},
            models=(),
            exceeded=("invalid engagement or models YAML",),
        )

    models_map: dict[str, Any] = _models_dict(mod_doc)
    raw_budgets = eng.get("budgets")
    budgets: dict[str, Any] = raw_budgets if isinstance(raw_budgets, dict) else {}
    raw_pa = budgets.get("price_assumptions")
    price_assumptions: dict[str, Any] = raw_pa if isinstance(raw_pa, dict) else {}

    active_keys = _collect_active_models(eng, mod_doc)
    pricing_infos: list[ModelPricingInfo] = []
    exceeded: list[str] = []

    for mk in active_keys:
        mcfg = models_map.get(mk)
        if not isinstance(mcfg, dict):
            exceeded.append(f"unknown model_key in engagement: {mk}")
            continue
        info = _resolve_model_pricing(mk, mcfg, price_assumptions)
        pricing_infos.append(info)
        if info.source == "missing":
            exceeded.append(f"E-ENG-PRICING: cloud model {mk!r} has pricing=null and no budgets.price_assumptions")

    slice_count = max(1, int(slice_count_override)) if slice_count_override is not None else _count_repo_slices(repo_path)
    num_models = max(1, len(pricing_infos))

    w05_calls = 1
    cmd_calls = 5
    w2_calls = slice_count * num_models * _FACET_GROUPS
    w3_calls = max(1, slice_count)
    w5_calls = 2
    calls_by_stage = {
        "W0.5": w05_calls,
        "CMD": cmd_calls,
        "W2": w2_calls,
        "W3": w3_calls,
        "W5": w5_calls,
    }

    total_in = 0
    total_out = 0
    total_usd = 0.0
    family_costs: dict[str, float] = {}

    for info in pricing_infos:
        # Per-model share: W2 runs every slice * 3 facet groups on each active model;
        # W0.5/CMD/W3/W5 share evenly across participating models.
        model_calls = (slice_count * _FACET_GROUPS) + max(1, (w05_calls + cmd_calls + w3_calls + w5_calls) // num_models)
        m_in = model_calls * _DEFAULT_TOKENS_PER_SLICE
        m_out = model_calls * _DEFAULT_OUTPUT_TOKENS
        m_usd = (m_in / 1_000_000.0) * info.input_usd_per_mtok + (m_out / 1_000_000.0) * info.output_usd_per_mtok
        total_in += m_in
        total_out += m_out
        total_usd += m_usd
        family_costs[info.family] = round(family_costs.get(info.family, 0.0) + m_usd, 6)

    total_usd = round(total_usd, 6)

    # Compare against engagement budgets (run_total, W, families)
    raw_rt = budgets.get("run_total")
    run_total_cfg: dict[str, Any] = raw_rt if isinstance(raw_rt, dict) else {}
    run_cap = run_total_cfg.get("max_cost_usd")
    cap_usd: float | None = float(run_cap) if isinstance(run_cap, (int, float)) else None
    if cap_usd is None:
        exceeded.append("budgets.run_total.max_cost_usd is missing (fail-closed)")
    elif total_usd > cap_usd:
        exceeded.append(f"estimated cost ${total_usd:.4f} exceeds budgets.run_total.max_cost_usd ${cap_usd:.4f}")

    raw_w = budgets.get("W")
    w_cfg: dict[str, Any] = raw_w if isinstance(raw_w, dict) else {}
    w_cap = w_cfg.get("max_cost_usd")
    if isinstance(w_cap, (int, float)) and total_usd > float(w_cap):
        exceeded.append(f"estimated cost ${total_usd:.4f} exceeds budgets.W.max_cost_usd ${float(w_cap):.4f}")

    raw_fam = budgets.get("families")
    fam_caps: dict[str, Any] = raw_fam if isinstance(raw_fam, dict) else {}
    for fam, cost in sorted(family_costs.items()):
        fcap = fam_caps.get(fam)
        if isinstance(fcap, (int, float)) and cost > float(fcap):
            exceeded.append(f"family {fam!r} cost ${cost:.4f} exceeds budgets.families.{fam} ${float(fcap):.4f}")

    if any(i.source == "missing" for i in pricing_infos):
        pricing_mode = "missing_pricing"
    elif any(i.source == "price_assumptions" for i in pricing_infos):
        pricing_mode = "assumed_upper_bound"
    else:
        pricing_mode = "enforced"

    ok = len(exceeded) == 0
    return RunEstimateResult(
        ok=ok,
        exit_code=0 if ok else 10,
        repo_commit=repo_commit,
        slice_count=slice_count,
        pricing_mode=pricing_mode,
        estimated_calls=calls_by_stage,
        estimated_input_tokens=total_in,
        estimated_output_tokens=total_out,
        estimated_cost_usd=total_usd,
        budget_cap_usd=cap_usd,
        family_costs_usd=family_costs,
        models=tuple(asdict(i) for i in pricing_infos),
        exceeded=tuple(exceeded),
    )
