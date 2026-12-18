# SPDX-License-Identifier: Apache-2.0
"""M4 B4_preflight (build_identity, whoami, seed lifecycle) and 5-step abort_handler (M4-X3, §11.6/§11.7; #176)."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import asdict, dataclass
from typing import Any

from ..errors import BuildMismatch, PolicyDenied, RestoreFailed, SessionUnavailable
from ..runs.artifacts import PinnedSeedManifest, seed_manifest_doc

_HEX_RE = re.compile(r"^[0-9a-f]+$")
_SEED_TOKEN_RE = re.compile(r"\{seed:([a-z0-9_]+)\}")
_CREATED_TOKEN_RE = re.compile(r"\{created:([a-z][a-z0-9_]*)\}")


def check_build_identity(observed_build_id: str | None, repo_commit: str) -> None:
    """Enforce N-36 / MVP2-X1: observed build must equal repo_commit or share >= 12-char hex prefix; else BuildMismatch."""
    if not observed_build_id:
        raise BuildMismatch("observed_build_id is missing")
    obs = observed_build_id.strip().lower()
    exp = repo_commit.strip().lower()
    if obs == exp:
        return
    shorter, longer = (obs, exp) if len(obs) <= len(exp) else (exp, obs)
    if len(shorter) >= 12 and _HEX_RE.match(shorter) and _HEX_RE.match(longer) and longer.startswith(shorter):
        return
    raise BuildMismatch(f"observed_build_id {observed_build_id!r} does not match repo_commit {repo_commit!r}")


@dataclass(frozen=True)
class PreflightResult:
    ok: bool
    target_id: str
    status: str  # "READY" | "SKIPPED"
    reason: str
    baseline_p95_ms: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def run_b4_preflight(
    *,
    target_id: str,
    repo_commit: str,
    observed_build_id: str | None,
    build_method: str = "header",
    whoami_expected: str | None = None,
    whoami_observed: str | None = None,
    baseline_p95_ms: float = 100.0,
) -> PreflightResult:
    """Run B4_preflight checks: build_identity (N-36) and per-batch whoami check (§11.7)."""
    if build_method != "none":
        try:
            check_build_identity(observed_build_id, repo_commit)
        except BuildMismatch as exc:
            return PreflightResult(
                ok=False,
                target_id=target_id,
                status="SKIPPED",
                reason=f"build_mismatch: {exc}",
            )
    if whoami_expected is not None and whoami_observed != whoami_expected:
        err = SessionUnavailable(f"whoami mismatch: expected {whoami_expected!r}, got {whoami_observed!r}")
        return PreflightResult(
            ok=False,
            target_id=target_id,
            status="SKIPPED",
            reason=f"session_unavailable: {err}",
        )
    return PreflightResult(
        ok=True,
        target_id=target_id,
        status="READY",
        reason="preflight passed",
        baseline_p95_ms=baseline_p95_ms,
    )


def _shape_matches(path: str, template: str) -> bool:
    p_segs = [s for s in path.split("/") if s]
    t_segs = [s for s in template.split("/") if s]
    if len(p_segs) != len(t_segs):
        return False
    for ps, ts in zip(p_segs, t_segs):
        if "{" in ps:
            if "{" not in ts:
                return False
        elif "{" in ts or ps != ts:
            return False
    return True


class SeedLifecycleManager:
    """Idempotent seed setup, resolution ({seed:}/{created:}), reset, and teardown (§11.6)."""

    def __init__(self, run_id: str, manifest: PinnedSeedManifest) -> None:
        doc = seed_manifest_doc(manifest)
        if doc is None:
            raise TypeError("the seed lifecycle needs the run's pinned seed manifest (runs.artifacts.load_pinned_seed_manifest)")
        self.run_id = run_id
        self.manifest = doc
        ns_tmpl = str(doc.get("namespace") or f"vc-{run_id}-")
        self.namespace = ns_tmpl.replace("{run_id}", run_id)
        self.seed_ids: dict[str, str] = {}
        self.created_ids: dict[str, str] = {}
        self.teardown_completed: bool = False

    def setup(self, *, creator: Callable[[str, str], str] | None = None) -> dict[str, str]:
        """Idempotently populate seed_ids for all seeds in the manifest."""
        for key, spec in (self.manifest.get("seeds") or {}).items():
            if key in self.seed_ids:
                continue
            if isinstance(spec, dict) and spec.get("id"):
                self.seed_ids[key] = str(spec["id"])
            elif creator is not None:
                self.seed_ids[key] = creator(key, self.namespace)
            else:
                self.seed_ids[key] = f"{self.namespace}{key}"
        return dict(self.seed_ids)

    def register_created(self, step_id: str, resource_id: str) -> None:
        self.created_ids[step_id] = resource_id

    def resolve_path(self, path_template: str) -> str:
        """Resolve {seed:key} and {created:step_id}; enforces seed path_templates (D11 / §11.6)."""
        seeds_spec = self.manifest.get("seeds") or {}
        resolved = path_template
        for m in _SEED_TOKEN_RE.finditer(path_template):
            key = m.group(1)
            if key not in self.seed_ids:
                raise PolicyDenied(f"seed {key!r} has not been set up")
            spec = seeds_spec.get(key) or {}
            allowed_templates = list(spec.get("path_templates") or [])
            if allowed_templates and not any(_shape_matches(path_template, str(pt)) for pt in allowed_templates):
                raise PolicyDenied(f"{{seed:{key}}} is not allowed on path {path_template!r}")
            resolved = resolved.replace(m.group(0), self.seed_ids[key])
        for m in _CREATED_TOKEN_RE.finditer(path_template):
            sid = m.group(1)
            if sid not in self.created_ids:
                raise PolicyDenied(f"{{created:{sid}}} has not been created by an earlier step")
            resolved = resolved.replace(m.group(0), self.created_ids[sid])
        return resolved

    def teardown(self, *, cleaner: Callable[[str], None] | None = None) -> str:
        method = str((self.manifest.get("teardown") or {}).get("method") or "delete_namespace")
        if cleaner is not None and method != "manual":
            cleaner(self.namespace)
        self.teardown_completed = True
        return method


# docs/03 section 5.6 ah_report: what the run becomes when the restore succeeded. STOPPED can be resumed by the test lead.
STOPPED_CAUSES: tuple[str, ...] = ("stop_condition", "kill_switch", "ownership_lost")
ABORTED_CAUSES: tuple[str, ...] = ("roe_verify_failed", "gb_abort", "policy_violation")


def final_status_after_abort(cause: str, *, restore_ok: bool) -> str:
    """FAILED when the restore failed (staging state unknown); STOPPED for a stop condition, the kill switch or every
    target losing ownership; ABORTED otherwise. A cause this table does not know is ABORTED, the state nobody can
    resume: the handler still has to finish, and an unknown cause must not make a run resumable."""
    if not restore_ok:
        return "FAILED"
    return "STOPPED" if cause in STOPPED_CAUSES else "ABORTED"


@dataclass(frozen=True)
class AbortHandlerReport:
    """Result of executing the 5-step M4 abort_handler (ah_cancel, ah_restore, ah_escalate, ah_revoke, ah_report)."""

    run_id: str
    reason: str
    final_run_status: str  # "STOPPED" | "ABORTED" | "FAILED"
    steps_executed: tuple[str, ...]
    restore_ok: bool
    escalated_contacts: tuple[str, ...]
    cause: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def run_abort_handler(
    *,
    run_id: str,
    reason: str,
    cause: str,
    cancel_jobs: Callable[[], None],
    restore_snapshot: Callable[[], None],
    escalate_contacts: Callable[[str], list[str]],
    revoke_sessions: Callable[[], None],
    write_report: Callable[[str, str], None],
) -> AbortHandlerReport:
    """Execute all 5 abort_handler steps in canonical order; restore failure escalates and sets final_run_status=FAILED.
    `cause` (STOPPED_CAUSES / ABORTED_CAUSES) decides between STOPPED and ABORTED; `reason` is the free text."""
    steps: list[str] = []
    cancel_jobs()
    steps.append("ah_cancel")

    restore_ok = True
    try:
        restore_snapshot()
        steps.append("ah_restore")
    except RestoreFailed:
        restore_ok = False
        steps.append("ah_restore:failed")

    contacts = tuple(escalate_contacts(reason if restore_ok else f"restore_failed: {reason}"))
    steps.append("ah_escalate")

    revoke_sessions()
    steps.append("ah_revoke")

    final_status = final_status_after_abort(cause, restore_ok=restore_ok)
    write_report(final_status, reason)
    steps.append("ah_report")

    return AbortHandlerReport(
        run_id=run_id,
        reason=reason,
        final_run_status=final_status,
        steps_executed=tuple(steps),
        restore_ok=restore_ok,
        escalated_contacts=contacts,
        cause=cause,
    )
