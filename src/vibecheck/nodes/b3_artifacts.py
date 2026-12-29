# SPDX-License-Identifier: Apache-2.0
"""M4 B3_derive and B3_validate_artifacts: pre-G4 artifact & SafetyClassifier checks (M4-X5, ST-6; #174)."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urlsplit

from ..errors import PolicyDenied
from ..executor import http_program
from ..policy import SafetyClassifier
from ..roe_rules import proven_reads, seed_side_effect_problems, shared_platform_testcase_problems, whoami_problems
from ..runs.artifacts import PinnedSeedManifest, seed_manifest_doc
from ..safety import ambiguous_ip_host, host_excluded, norm_host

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


# #213: the flags are matched by what they do, not by eight spellings; hosts are read from every argument.
_FORBIDDEN_FLAG_PARTS: tuple[str, ...] = ("insecure", "skip-verify", "no-check-cert", "no-verify", "allow-out-of-scope",
                                          "follow-redirect")
_FORBIDDEN_FLAG_PREFIXES: tuple[str, ...] = ("proxy",)
_FORBIDDEN_FLAG_NAMES: frozenset[str] = frozenset({"k", "x", "code", "location"})   # after the dashes; -x is curl's proxy
_METHOD_FLAGS: frozenset[str] = frozenset({"-X", "--method", "--request"})
# Not top-level domains: a bare `plan.json` is a file. Anything else with a dot and letters at the end is read as a host.
_FILE_SUFFIXES: frozenset[str] = frozenset({"json", "jsonl", "yaml", "yml", "txt", "xml", "csv", "log", "toml", "conf",
                                            "cfg", "sarif", "html", "js", "ts"})
_HOST_TOKEN_RE = re.compile(
    r"^(?:[^@/\s]+@)?(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)(:\d+)?(/.*)?$"
)


def forbidden_flag(arg: str) -> bool:
    """A flag that turns off TLS verification, redirects the traffic, widens the scope or runs code."""
    if not arg.startswith("-"):
        return False
    if arg.split("=", 1)[0] in _METHOD_FLAGS:
        return False
    name = arg.split("=", 1)[0].lstrip("-").lower()
    if name in FORBIDDEN_TOOL_FLAGS or ("-" + name) in FORBIDDEN_TOOL_FLAGS or ("--" + name) in FORBIDDEN_TOOL_FLAGS:
        return True
    return (name in _FORBIDDEN_FLAG_NAMES or name.startswith(_FORBIDDEN_FLAG_PREFIXES)
            or any(part in name for part in _FORBIDDEN_FLAG_PARTS))


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        return False
    return True


def hosts_in_tool_arg(arg: str) -> tuple[list[str], list[str]]:
    """(hosts, unparseable pieces) named by one tool argument: `scheme://host`, `//host`, `host:port`, a bare dotted
    name, an IP address; also inside `--flag=value` and after the name of a `Name: value` header. A first check only
    (docs/03 section 7.2): generated code can hide a host from any static reader; the Scope Proxy is what enforces."""
    hosts: list[str] = []
    bad: list[str] = []
    text = arg.split("=", 1)[1] if arg.startswith("-") and "=" in arg else ("" if arg.startswith("-") else arg)
    for piece in re.split(r"[\s,;]+", text):
        piece = piece.strip("\"'")
        if re.fullmatch(r"[A-Za-z0-9-]+:", piece) or not piece:       # the name of a header, `Host:`
            continue
        if "://" in piece or piece.startswith("//"):
            host = urlsplit(piece).hostname
            if host:
                hosts.append(host)
            else:
                bad.append(piece)
            continue
        m = _HOST_TOKEN_RE.match(piece)
        if not m:
            continue
        name, port, path = m.group(1), m.group(2), m.group(3)
        last = name.rsplit(".", 1)[-1].lower()
        if _is_ip(name):
            hosts.append(name.strip("[]"))
        elif "." in name and last.isalpha() and len(last) >= 2:
            if last in _FILE_SUFFIXES and not port and not path:
                continue
            hosts.append(name)
        elif port and name.lower() != "localhost" and not name.isdigit():
            hosts.append(name)                                        # `intranet:8443`
        elif name.lower() == "localhost":
            hosts.append(name)
    return hosts, bad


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
        if u.hostname and not ambiguous_ip_host(u.hostname):
            out.add(norm_host(u.hostname))
    return out


def validate_b3_artifact(
    *,
    testcase: dict[str, Any],
    roe: dict[str, Any],
    tools: dict[str, Any],
    manifest: PinnedSeedManifest | None = None,
    tool_args: Sequence[str] = (),
    inventory: dict[str, Any] | None = None,
) -> ArtifactValidationResult:
    """Validate a B3 testcase & tool configuration before G4 (M4-X5, ST-6).

    Blocks:
    - Any testcase whose computed safety class is S3 or not admissible under ROE.
    - Any tool argument containing forbidden flags (TLS bypass, proxy override, etc.).
    - Any URL/host in tool_args outside ROE targets or inside ROE exclusions.hosts.
    - An http:request testcase, or a playwright:api one that lists requests, whose program is not one its executor and the
      Scope Proxy would run (#314, #318).
    - The ROE rules that need a testcase or the W0 inventory (#236; roe_rules): a test role it uses without a whoami
      check (E-ROE-WHOAMI); a class above S0 on a shared-platform target without a technical_proof, judged on the class
      computed here (E-ROE-PLATFORM); and, when `inventory` is given, a W0 endpoint that writes and that the seed
      manifest would have read as a read (E-SEED-SIDE-EFFECT): the class itself cannot be trusted then, so every
      testcase is refused.

    The reads the W0 inventory proves (D5) come from `inventory` only, never as a separate argument: a class that used
    the inventory is always checked against the seed manifest with that same inventory (#236 review).
    """
    tc_id = str(testcase.get("testcase_id", "<unknown>"))
    classifier = SafetyClassifier()
    reads = proven_reads(inventory) if inventory is not None else None       # D5: only with the inventory itself
    cls = classifier.classify(testcase, roe, tools, manifest=seed_manifest_doc(manifest), proven_reads=reads)
    violations: list[str] = []

    if cls.level == "S3":
        violations.append(f"safety_class=S3 forbidden before G4: {'; '.join(cls.trace)}")
    elif not cls.admissible:
        violations.append(f"safety_class={cls.level} not in ROE allowed_safety_classes")
    violations += whoami_problems(roe, testcase)
    violations += shared_platform_testcase_problems(roe, testcase, cls.level)
    if inventory is not None:
        violations += seed_side_effect_problems(inventory, seed_manifest_doc(manifest) or {})

    if http_program.declared(testcase):
        violations += http_program.problems(testcase, roe, seed_manifest_doc(manifest), reads)

    allowed_hosts = _roe_allowed_hosts(roe)
    excl_hosts = list((roe.get("exclusions") or {}).get("hosts") or [])

    allowed_methods = {str(r.get("method", "")).upper() for r in testcase.get("request_allowlist") or []
                       if isinstance(r, dict)}
    method_follows = False
    for raw_arg in tool_args:
        arg = str(raw_arg).strip()
        if method_follows:
            method_follows = False
            if arg.upper() not in allowed_methods:
                violations.append(f"HTTP method not in request_allowlist: {arg!r}")
            continue
        flag = arg.split("=", 1)[0]
        if flag in _METHOD_FLAGS:
            if "=" in arg:
                if arg.split("=", 1)[1].upper() not in allowed_methods:
                    violations.append(f"HTTP method not in request_allowlist: {arg!r}")
            else:
                method_follows = True
            continue
        if forbidden_flag(arg):
            violations.append(f"forbidden tool flag rejected: {arg!r}")
            continue
        hosts, bad = hosts_in_tool_arg(arg)
        for piece in bad:
            violations.append(f"unparseable URL in tool_args: {piece!r}")
        for host in hosts:
            nh = norm_host(host)
            if ambiguous_ip_host(host) or host_excluded(nh, excl_hosts) or nh not in allowed_hosts:
                violations.append(f"out-of-ROE host in tool_args: {nh!r} ({arg!r})")
    if method_follows:
        violations.append("HTTP method flag without a method")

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
