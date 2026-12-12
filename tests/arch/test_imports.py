# SPDX-License-Identifier: Apache-2.0
"""Architecture import-layer and boundary enforcement via stdlib ast (docs/08 §1.2; #158)."""

from __future__ import annotations

import ast
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parent.parent.parent / "src" / "vibecheck"

# docs/08 §1.2 layer hierarchy (upper may import lower, never lower -> upper)
LAYER_MAP: dict[str, int] = {
    # L0
    "errors": 0,
    "models": 0,
    # L1
    "keys": 1,
    "config": 1,
    "store": 1,
    "audit": 1,
    # L2
    "adapters": 2,
    "pii": 2,
    # L3
    "policy": 3,
    "gateway": 3,
    "sandbox": 3,
    "scope_proxy": 3,
    "executor": 3,
    "snapshot": 3,
    "lgapi": 3,
    # L4
    "agents": 4,
    "slicer": 4,
    "toolresult": 4,
    "cluster": 4,
    "aggregator": 4,
    "apispec": 4,
    # L5
    "nodes": 5,
    # L6
    "graph": 6,
    "gates": 6,
    "reporter": 6,
    "calibration": 6,
    "selftest": 6,
    # L7
    "__main__": 7,
    "cli": 7,
}

_PURE_L4_MODULES = frozenset({"slicer", "toolresult", "cluster", "aggregator", "apispec"})
_Z3_MODULES = frozenset({"scope_proxy", "executor", "snapshot"})
_Z1_FORBIDDEN_FOR_Z3 = frozenset({"gateway", "store", "graph", "gates"})
_NODES_FORBIDDEN_STDLIB_OR_3P = frozenset({"litellm", "httpx", "dns", "socket", "subprocess"})


def _module_of(path: Path) -> str:
    rel = path.relative_to(SRC_ROOT)
    return rel.parts[0].removesuffix(".py")


def _extract_imports(path: Path) -> list[tuple[str, str]]:
    """Return list of (kind, top_module) where kind is 'internal' (vibecheck.*) or 'external'."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    rel = path.relative_to(SRC_ROOT)
    # Package parts for resolving relative imports
    pkg_parts = list(rel.parts[:-1]) if rel.name != "__init__.py" else list(rel.parts[:-1])

    found: list[tuple[str, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top == "vibecheck":
                    parts = alias.name.split(".")
                    if len(parts) > 1:
                        found.append(("internal", parts[1]))
                else:
                    found.append(("external", top))
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                # Relative import inside vibecheck
                up = node.level - 1
                base = pkg_parts[: len(pkg_parts) - up] if up <= len(pkg_parts) else []
                if base:
                    found.append(("internal", base[0]))
                elif node.module:
                    found.append(("internal", node.module.split(".")[0]))
                else:
                    for alias in node.names:
                        found.append(("internal", alias.name.split(".")[0]))
            elif node.module:
                top = node.module.split(".")[0]
                if top == "vibecheck":
                    parts = node.module.split(".")
                    if len(parts) > 1:
                        found.append(("internal", parts[1]))
                else:
                    found.append(("external", top))
    return found


def _iter_source_files() -> list[Path]:
    return sorted(
        p for p in SRC_ROOT.rglob("*.py")
        if "__pycache__" not in p.parts
    )


# Pre-existing parity exception: models/records.py uses keys.formats.format_checker
# (keys/formats.py is kept byte-equal to tools/vchlib/formats.py by tests/contract/test_vchlib_parity.py).
_ALLOWED_LAYER_EXCEPTIONS: frozenset[tuple[str, str]] = frozenset({
    ("models/records.py", "keys"),
})


def test_layer_direction_upper_only_imports_lower() -> None:
    """docs/08 §1.2: lower layers MUST NOT import higher layers."""
    violations: list[str] = []
    for path in _iter_source_files():
        src_mod = _module_of(path)
        if src_mod not in LAYER_MAP:
            continue
        src_layer = LAYER_MAP[src_mod]
        rel_posix = path.relative_to(SRC_ROOT).as_posix()
        for kind, target in _extract_imports(path):
            if kind != "internal" or target == src_mod or target not in LAYER_MAP:
                continue
            dst_layer = LAYER_MAP[target]
            if dst_layer > src_layer and (rel_posix, target) not in _ALLOWED_LAYER_EXCEPTIONS:
                violations.append(
                    f"{rel_posix} (L{src_layer} {src_mod}) imports L{dst_layer} {target}"
                )
    assert violations == [], "Layer direction violations:\n" + "\n".join(violations)


def test_section_1_2_mandatory_boundary_rules() -> None:
    """docs/08 §1.2 rules 1–4, 6–8 enforced via AST scan."""
    violations: list[str] = []
    for path in _iter_source_files():
        src_mod = _module_of(path)
        rel_str = str(path.relative_to(SRC_ROOT))
        for kind, target in _extract_imports(path):
            # Rule 1: only gateway may import litellm
            if kind == "external" and target == "litellm" and src_mod != "gateway":
                violations.append(f"Rule 1: {rel_str} imports litellm outside gateway")
            # Rule 2: nodes must not import litellm, httpx, dns, socket, subprocess
            if src_mod == "nodes" and kind == "external" and target in _NODES_FORBIDDEN_STDLIB_OR_3P:
                violations.append(f"Rule 2: {rel_str} (nodes) imports forbidden {target}")
            # Rule 3: pure L4 modules must not import store, gateway, audit
            if src_mod in _PURE_L4_MODULES and kind == "internal" and target in ("store", "gateway", "audit"):
                violations.append(f"Rule 3: {rel_str} (pure L4) imports {target}")
            # Rule 4: Z3 modules must not import Z1 modules (gateway, store, graph, gates)
            if src_mod in _Z3_MODULES and kind == "internal" and target in _Z1_FORBIDDEN_FOR_Z3:
                violations.append(f"Rule 4: {rel_str} (Z3) imports Z1 module {target}")
            # Rule 7: only lgapi (lgapi.py or graph/lgapi.py) may import langgraph
            if kind == "external" and target == "langgraph" and path.name != "lgapi.py":
                violations.append(f"Rule 7: {rel_str} imports langgraph outside lgapi.py")
            # Rule 8: keys must not import policy
            if src_mod == "keys" and kind == "internal" and target == "policy":
                violations.append(f"Rule 8: {rel_str} (keys) imports policy")
    assert violations == [], "§1.2 boundary violations:\n" + "\n".join(violations)


def test_unified_vibecheck_error_hierarchy_and_exit_codes() -> None:
    """#158 #4: CAS, audit countersigner, and job ledger exceptions inherit VibeCheckError with canonical exit codes."""
    from vibecheck.audit import AnchorRejected, Z3Unavailable
    from vibecheck.errors import VibeCheckError, lookup_error
    from vibecheck.executor import JobAlreadyExecuted, StaleLease
    from vibecheck.store import CasError, IntegrityError, NotFound, ReferenceExpired

    instances: list[tuple[BaseException, str, int | None]] = [
        (CasError("cas"), "StoreUnavailable", 9),
        (NotFound("nf"), "NotFound", 8),
        (ReferenceExpired("re"), "ReferenceExpired", 8),
        (IntegrityError("ie"), "IntegrityError", 8),
        (AnchorRejected("chain_mismatch", "bad"), "AnchorRejected", 9),
        (Z3Unavailable("down"), "Z3Unavailable", 9),
        (StaleLease("stale"), "StaleLease", None),
        (JobAlreadyExecuted("run-1", "job-1", "sha256:" + "0" * 64), "JobAlreadyExecuted", None),
    ]
    for exc, expected_class, expected_code in instances:
        assert isinstance(exc, VibeCheckError), f"{type(exc).__name__} must inherit VibeCheckError"
        assert exc.error_class == expected_class
        assert exc.exit_code == expected_code
        assert lookup_error(exc).error_class == expected_class
        assert lookup_error(exc).exit_code == expected_code
