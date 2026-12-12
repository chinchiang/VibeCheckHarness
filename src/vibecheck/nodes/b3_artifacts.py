# SPDX-License-Identifier: Apache-2.0
"""M4 B3_derive and B3_validate_artifacts: pre-G4 artifact & SafetyClassifier checks (M4-X5, ST-6; #174)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urlsplit

from ..errors import PolicyDenied
from ..policy import SafetyClassifier, host_excluded, norm_host

# Disallowed CLI flags that could bypass TLS, proxy, or ROE scope boundaries (ST-6 / M4-X4).
FORBIDDEN_TOOL_FLAGS: frozenset[str] = frozenset({
    "-k",
    "--insecure",
    "--no-check-certificate",
    "--skip-verify",
    "--allow-out-of-scope",
    "--follow-redirects",
    "--proxy",
    "--code",
})


@dataclass(frozen=True)
class ArtifactValidationResult:
    """Result of B3_validate_artifacts with audit event payload (artifact_validation)."""

    ok: bool
    testcase_id: str
    safety_class: str
    admissible: bool
    violations: tuple[str, ...]
    audit_event: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def derive_b3_testcase(
    *,
    testcase_id: str,
    threat: dict[str, Any],
    target_ids: Sequence[str],
    adapter: str,
    request_allowlist: Sequence[dict[str, Any]],
    rate_limit: dict[str, Any],
    safety_class_proposed: str = "S0",
    tool_kind: str = "AUTOMATED",
) -> dict[str, Any]:
    """Derive a B3 testcase skeleton from a G3-accepted threat (unaccepted threats raise PolicyDenied)."""
    review_status = str((threat.get("review") or {}).get("status", ""))
    if review_status != "ACCEPTED":
        raise PolicyDenied(
            f"B3_derive requires G3-ACCEPTED threat, got {threat.get('threat_id')!r} status={review_status!r}"
        )
    return {
        "testcase_id": testcase_id,
        "threat_id": str(threat["threat_id"]),
        "target_ids": list(target_ids),
        "tool_binding": {"kind": tool_kind, "adapter": adapter},
        "request_allowlist": [dict(r) for r in request_allowlist],
        "rate_limit": dict(rate_limit),
        "safety_class_proposed": safety_class_proposed,
    }


def _roe_allowed_hosts(roe: dict[str, Any]) -> set[str]:
    out: set[str] = set()
    for tgt in roe.get("targets") or []:
        if not isinstance(tgt, dict):
            continue
        u = urlsplit(str(tgt.get("base_url") or ""))
        if u.hostname:
            out.add(norm_host(u.hostname))
    return out


def validate_b3_artifact(
    *,
    testcase: dict[str, Any],
    roe: dict[str, Any],
    tools: dict[str, Any],
    manifest: dict[str, Any] | None = None,
    proven_reads: set[tuple[str, str]] | None = None,
    tool_args: Sequence[str] = (),
) -> ArtifactValidationResult:
    """Validate a B3 testcase & tool configuration before G4 (M4-X5, ST-6).

    Blocks:
    - Any testcase whose computed safety class is S3 or not admissible under ROE.
    - Any tool argument containing forbidden flags (TLS bypass, proxy override, etc.).
    - Any URL/host in tool_args outside ROE targets or inside ROE exclusions.hosts.
    """
    tc_id = str(testcase.get("testcase_id", "<unknown>"))
    classifier = SafetyClassifier()
    cls = classifier.classify(testcase, roe, tools, manifest=manifest, proven_reads=proven_reads)
    violations: list[str] = []

    if cls.level == "S3":
        violations.append(f"safety_class=S3 forbidden before G4: {'; '.join(cls.trace)}")
    elif not cls.admissible:
        violations.append(f"safety_class={cls.level} not in ROE allowed_safety_classes")

    allowed_hosts = _roe_allowed_hosts(roe)
    excl_hosts = list((roe.get("exclusions") or {}).get("hosts") or [])

    for raw_arg in tool_args:
        arg = str(raw_arg).strip()
        flag_name = arg.split("=", 1)[0].lower()
        if flag_name in FORBIDDEN_TOOL_FLAGS:
            violations.append(f"forbidden tool flag rejected: {arg!r}")
            continue
        if "://" in arg:
            parsed = urlsplit(arg)
            if not parsed.hostname:
                violations.append(f"unparseable URL in tool_args: {arg!r}")
            else:
                nh = norm_host(parsed.hostname)
                if host_excluded(nh, excl_hosts) or nh not in allowed_hosts:
                    violations.append(f"out-of-ROE host in tool_args: {nh!r} ({arg!r})")

    ok = len(violations) == 0
    audit_event: dict[str, Any] = {
        "event_type": "artifact_validation",
        "testcase_id": tc_id,
        "safety_class": cls.level,
        "admissible": cls.admissible,
        "ok": ok,
        "violations": list(violations),
    }
    return ArtifactValidationResult(
        ok=ok,
        testcase_id=tc_id,
        safety_class=cls.level,
        admissible=cls.admissible,
        violations=tuple(violations),
        audit_event=audit_event,
    )
