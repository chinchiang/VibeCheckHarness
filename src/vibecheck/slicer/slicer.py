# SPDX-License-Identifier: Apache-2.0
"""Deterministic equivalence-unit Slicer for W2 multi-family review (docs/08 §11.3; #159)."""

from __future__ import annotations

import hashlib
import math
import posixpath
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..keys.canonical import content_hash

MAX_FILE_BYTES = 1024 * 1024  # 1 MiB (§11.3)
UNKNOWN_TOKENIZER_SAFETY_FACTOR = 1.25

_EXCLUDED_DIRS = frozenset({"node_modules", "site-packages", ".next", "dist", "build", ".git", "__pycache__", ".venv"})
_LOCKFILES = frozenset({
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "uv.lock",
    "Cargo.lock",
    "requirements.lock",
})

ALL_FACETS: tuple[str, ...] = (
    "authz",
    "authn_session",
    "injection",
    "data_access",
    "secrets_config",
    "business_logic",
    "llm_integration",
    "file_handling",
    "ssrf_outbound",
    "frontend_client",
    "webhooks_integrations",
    "crypto",
    "cicd_iac",
)


@dataclass(frozen=True)
class ModelContextSpec:
    model_key: str
    context_window: int
    max_output_tokens: int = 4096
    prompt_overhead_tokens: int = 2048
    tokenizer: str | None = None
    allowed_data_classes: tuple[str, ...] = ("P", "C")


@dataclass(frozen=True)
class SliceAnchor:
    entry_point: str
    files: tuple[tuple[str, int, int], ...]  # (posix_rel_path, line_start, line_end)
    facets: tuple[str, ...] = ("authz", "injection", "data_access")


def is_excluded_path(rel_posix: str) -> bool:
    """Return True if a repo-relative path must be excluded by §11.3 rules."""
    norm = posixpath.normpath(rel_posix.replace("\\", "/")).lstrip("/")
    if norm.startswith("..") or norm == ".":
        return True
    parts = norm.split("/")
    if any(p in _EXCLUDED_DIRS for p in parts):
        return True
    name = parts[-1]
    lower = name.lower()
    if name in _LOCKFILES:
        return True
    if lower.endswith(".min.js") or lower.endswith(".min.css"):
        return True
    if lower.startswith("test_") or lower.endswith("_test.py") or ".test." in lower or ".spec." in lower:
        return True
    return False


def merge_file_ranges(ranges: list[tuple[str, int, int]]) -> list[tuple[str, int, int]]:
    """Sort by POSIX path and merge overlapping or adjacent line ranges (§11.3)."""
    by_path: dict[str, list[tuple[int, int]]] = {}
    for raw_path, start, end in ranges:
        norm = posixpath.normpath(raw_path.replace("\\", "/")).lstrip("/")
        s = max(1, int(start))
        e = max(s, int(end))
        by_path.setdefault(norm, []).append((s, e))

    merged: list[tuple[str, int, int]] = []
    for path in sorted(by_path):
        spans = sorted(by_path[path])
        cur_s, cur_e = spans[0]
        for s, e in spans[1:]:
            if s <= cur_e + 1:
                cur_e = max(cur_e, e)
            else:
                merged.append((path, cur_s, cur_e))
                cur_s, cur_e = s, e
        merged.append((path, cur_s, cur_e))
    return merged


def estimate_tokens(text: str, tokenizer: str | None) -> int:
    """Deterministic token estimate; applies 1.25x safety factor when tokenizer is None (§11.3)."""
    # Simple, deterministic approximation (~4 chars/token)
    base = max(1, math.ceil(len(text.encode("utf-8")) / 4)) if text else 0
    if tokenizer is None:
        return math.ceil(base * UNKNOWN_TOKENIZER_SAFETY_FACTOR)
    return base


def compute_slice_id(
    files: list[dict[str, Any]],
    *,
    redaction_map_sha256: str,
    prompt_template_sha256: str,
) -> str:
    """Compute canonical slice_id = sha256(JCS({files, redaction_map_sha256, prompt_template_sha256})) (§11.3)."""
    return content_hash({
        "files": files,
        "redaction_map_sha256": redaction_map_sha256,
        "prompt_template_sha256": prompt_template_sha256,
    })


def build_slices(
    *,
    run_id: str,
    repo_root: Path,
    anchors: list[SliceAnchor],
    models: list[ModelContextSpec],
    redaction_map_sha256: str,
    prompt_template_sha256: str,
    data_class: str = "C",
) -> list[dict[str, Any]]:
    """Build deterministic slice.schema.json-conformant equivalence units for W2 review (§11.3)."""
    slices: list[dict[str, Any]] = []
    for anchor in sorted(anchors, key=lambda a: a.entry_point):
        merged = merge_file_ranges(list(anchor.files))
        file_entries: list[dict[str, Any]] = []
        combined_parts: list[str] = []

        for rel_path, l_start, l_end in merged:
            if is_excluded_path(rel_path):
                continue
            full_path = (repo_root / rel_path).resolve()
            try:
                full_path.relative_to(repo_root.resolve())
            except ValueError:
                continue
            if not full_path.is_file():
                continue
            raw = full_path.read_bytes()
            if len(raw) > MAX_FILE_BYTES or b"\x00" in raw:
                continue
            text = raw.decode("utf-8", errors="replace")
            lines = text.splitlines()
            total = max(1, len(lines))
            s = min(max(1, l_start), total)
            e = min(max(s, l_end), total)
            snippet = "\n".join(lines[s - 1 : e])
            combined_parts.append(snippet)
            file_entries.append({
                "path": rel_path,
                "sha256": "sha256:" + hashlib.sha256(raw).hexdigest(),
                "line_start": s,
                "line_end": e,
            })

        if not file_entries:
            continue

        combined_text = "\n".join(combined_parts)
        max_tokens = 0
        chosen_tokenizer = "reference-cl100k-1.25x"
        excluded_models: list[dict[str, str]] = []

        for m in sorted(models, key=lambda x: x.model_key):
            if data_class not in m.allowed_data_classes:
                excluded_models.append({"model_key": m.model_key, "reason": "data_class"})
                continue
            tok = estimate_tokens(combined_text, m.tokenizer)
            if tok >= max_tokens:
                max_tokens = tok
                chosen_tokenizer = m.tokenizer or "reference-cl100k-1.25x"
            usable = max(0, m.context_window - m.max_output_tokens - m.prompt_overhead_tokens)
            if tok > usable:
                excluded_models.append({"model_key": m.model_key, "reason": "context_exceeded"})

        facets = [f for f in anchor.facets if f in ALL_FACETS] or ["authz"]
        slice_id = compute_slice_id(
            file_entries,
            redaction_map_sha256=redaction_map_sha256,
            prompt_template_sha256=prompt_template_sha256,
        )
        slices.append({
            "slice_id": slice_id,
            "run_id": run_id,
            "files": file_entries,
            "entry_points": [anchor.entry_point],
            "facets": facets,
            "redaction_map_sha256": redaction_map_sha256,
            "prompt_template_sha256": prompt_template_sha256,
            "token_count": max_tokens,
            "tokenizer": chosen_tokenizer,
            "redacted": True,
            "excluded_models": excluded_models,
        })
    return slices
