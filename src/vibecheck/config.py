# SPDX-License-Identifier: Apache-2.0
"""Configuration loading, cross-file validation, and key registry queries (docs/08 §4.2, §5, T-07; #150)."""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .keys import crypto, yamlstrict
from .keys.canonical import content_hash
from .keys.registry import registry_problems, test_only_keys
from .models import RecordInvalid, validate_record

REQUIRED_CONFIG_FILES: dict[str, str] = {
    "toolkit.yaml": "toolkit-config",
    "key-registry.yaml": "key-registry",
    "engagement.yaml": "engagement",
    "models.yaml": "model-registry",
    "agents.yaml": "agent-registry",
    "tools.yaml": "tool-registry",
    "licenses.yaml": "licenses",
}
SIGNED_CONFIG_FILES: frozenset[str] = frozenset({"key-registry.yaml", "engagement.yaml", "roe.yaml"})
DETERMINISTIC_ROLES: frozenset[str] = frozenset({"aggregator", "scope_proxy", "executor"})
NON_ADJUDICATING_ROLES: frozenset[str] = frozenset({"reporter"})
TOOLKIT_DENYLIST: frozenset[str] = frozenset({"nuclei:code_protocol", "restler:fuzz"})


@dataclass(frozen=True)
class ConfigReport:
    ok: bool
    problems: tuple[str, ...]
    exit_code: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def validate_config_dir(config_dir: Path, *, allow_test_keys: bool = False) -> ConfigReport:
    """Validate the 7 core configuration files (schema + cross-file rules; docs/08 §5, T-07)."""
    if not config_dir.is_dir():
        return ConfigReport(False, (f"configuration directory not found: {config_dir}",), 6)

    loaded: dict[str, dict[str, Any]] = {}
    problems: list[str] = []
    worst_code = 0

    def _fail(msg: str, code: int) -> None:
        nonlocal worst_code
        problems.append(msg)
        # Signature / signed-doc failures (4) take precedence over unsigned config failures (3)
        if worst_code == 0 or (code == 4 and worst_code != 4):
            worst_code = code

    for fname, schema_kind in REQUIRED_CONFIG_FILES.items():
        path = config_dir / fname
        code = 4 if fname in SIGNED_CONFIG_FILES else 3
        if not path.is_file():
            _fail(f"missing required config file: {fname}", code)
            continue
        try:
            doc = yamlstrict.load(path.read_text(encoding="utf-8"))
            validate_record(schema_kind, doc)
        except (OSError, yamlstrict.StrictYAMLError, RecordInvalid, ValueError) as exc:
            _fail(f"{fname}: {exc}", code)
            continue
        loaded[fname] = doc

    toolkit = loaded.get("toolkit.yaml")
    registry = loaded.get("key-registry.yaml")
    engagement = loaded.get("engagement.yaml")
    models = loaded.get("models.yaml")
    agents = loaded.get("agents.yaml")
    tools = loaded.get("tools.yaml")
    licenses = loaded.get("licenses.yaml")

    if registry is not None and toolkit is not None:
        for prob in registry_problems(registry, toolkit):
            _fail(f"key-registry.yaml: {prob}", 4)
        if not allow_test_keys:
            for name in test_only_keys(registry):
                _fail(f"key-registry.yaml: trusts published TEST ONLY key {name!r}", 4)

    # models.yaml: fallback must be known and same family
    if models is not None:
        for mk, m in models.items():
            if not isinstance(m, dict):
                continue
            fam = m.get("family")
            for fb in m.get("fallback") or []:
                target = models.get(fb)
                if not isinstance(target, dict) or target.get("family") != fam:
                    _fail(f"models.yaml {mk}: fallback {fb!r} unknown or cross-family", 3)

    # agents.yaml: model existence, data class, tool restrictions, fallback_models
    if agents is not None and models is not None and engagement is not None:
        dc = engagement.get("data_class")
        allowed = set((engagement.get("allowed_models") or {}).get(dc, []))
        for aname, a in agents.items():
            if not isinstance(a, dict):
                continue
            role = a.get("role")
            agent_model = a.get("model")
            tools_set = set(a.get("tools") or [])
            if role in DETERMINISTIC_ROLES:
                if agent_model is not None:
                    _fail(f"agents.yaml {aname}: deterministic role {role} must have model null", 3)
            else:
                if agent_model not in models:
                    _fail(f"agents.yaml {aname}: unknown model {agent_model!r}", 3)
                elif agent_model not in allowed:
                    _fail(f"agents.yaml {aname}: model {agent_model!r} not allowed for data_class {dc}", 3)
                for fb in a.get("fallback_models") or []:
                    if role not in NON_ADJUDICATING_ROLES:
                        _fail(f"agents.yaml {aname}: cross-family fallback_models only allowed on non-adjudicating roles", 3)
                    if fb not in models or fb not in allowed:
                        _fail(f"agents.yaml {aname}: fallback_model {fb!r} unknown or not allowed", 3)
            if role in ("reviewer", "verifier") and not (tools_set <= {"read_slice"}):
                _fail(f"agents.yaml {aname}: {role} may only use read_slice (got {sorted(tools_set)})", 3)
            elif role == "commander" and tools_set:
                _fail(f"agents.yaml {aname}: commander must have no tools (got {sorted(tools_set)})", 3)
            elif role == "invariant_drafter" and "read_slice" in tools_set:
                _fail(f"agents.yaml {aname}: invariant_drafter must not have read_slice", 3)

    # tools.yaml vs licenses.yaml + TOOLKIT_DENYLIST
    if tools is not None and licenses is not None:
        comp_names = {c.get("component") for c in (licenses.get("components") or []) if isinstance(c, dict)}
        for tname, tspec in (tools.get("tools") or {}).items():
            if not isinstance(tspec, dict):
                continue
            if tspec.get("license_ref") not in comp_names:
                _fail(f"tools.yaml {tname}: license_ref {tspec.get('license_ref')!r} not in licenses.yaml", 3)
            for mname, mspec in (tspec.get("modes") or {}).items():
                if not isinstance(mspec, dict):
                    continue
                adapter = f"{tname}:{mname}"
                if mspec.get("b4_executable") is True and tspec.get("zone") != "Z3":
                    _fail(f"tools.yaml {adapter}: b4_executable mode must be in zone Z3", 3)
                if adapter in TOOLKIT_DENYLIST and mspec.get("toolkit_denied") is not True:
                    _fail(f"tools.yaml {adapter}: TOOLKIT_DENYLIST mode must set toolkit_denied: true", 3)

    # engagement.config_pins cross-check for every loaded pinned file
    if engagement is not None:
        pins = engagement.get("config_pins") or {}
        pin_files = {
            "models": "models.yaml",
            "agents": "agents.yaml",
            "tools": "tools.yaml",
            "licenses": "licenses.yaml",
            "toolkit": "toolkit.yaml",
        }
        for key, fname in pin_files.items():
            if fname in loaded and pins.get(key) != content_hash(loaded[fname]):
                _fail(f"engagement.yaml: config_pins.{key} does not match {fname}", 4)

    return ConfigReport(not problems, tuple(problems), 0 if not problems else worst_code)


def verify_key_registry(registry_path: Path, toolkit_path: Path, *, allow_test_keys: bool = False) -> ConfigReport:
    """Verify key-registry.yaml root pin, root signature, rollback version, and entry invariants (`keys verify`)."""
    if not registry_path.is_file():
        return ConfigReport(False, (f"key-registry not found: {registry_path}",), 6)
    if not toolkit_path.is_file():
        return ConfigReport(False, (f"toolkit.yaml not found: {toolkit_path}",), 6)
    try:
        toolkit = yamlstrict.load(toolkit_path.read_text(encoding="utf-8"))
        validate_record("toolkit-config", toolkit)
    except (OSError, yamlstrict.StrictYAMLError, RecordInvalid, ValueError) as exc:
        return ConfigReport(False, (f"toolkit.yaml invalid: {exc}",), 3)
    try:
        registry = yamlstrict.load(registry_path.read_text(encoding="utf-8"))
        validate_record("key-registry", registry)
    except (OSError, yamlstrict.StrictYAMLError, RecordInvalid, ValueError) as exc:
        return ConfigReport(False, (f"key-registry.yaml invalid: {exc}",), 4)

    problems = list(registry_problems(registry, toolkit))
    if not allow_test_keys:
        problems.extend(f"test_only_key:{name}" for name in test_only_keys(registry))
    return ConfigReport(not problems, tuple(problems), 0 if not problems else 4)


def show_keys(
    registry_path: Path,
    *,
    person_id: str | None = None,
    fingerprint: str | None = None,
) -> list[dict[str, Any]]:
    """Return key-registry entries matching optional person_id / fingerprint filters (`keys show`)."""
    registry = yamlstrict.load(registry_path.read_text(encoding="utf-8"))
    validate_record("key-registry", registry)
    out: list[dict[str, Any]] = []
    for entry in registry.get("entries") or []:
        if not isinstance(entry, dict):
            continue
        if person_id is not None and entry.get("person_id") != person_id:
            continue
        if fingerprint is not None and entry.get("fingerprint") != fingerprint:
            continue
        out.append(dict(entry))
    return out


def pubkey_fingerprint(path: Path) -> str:
    """Compute the ed25519:SHA256:... fingerprint from an Ed25519 public PEM, raw base64, or unencrypted private PEM."""
    raw = path.read_bytes().strip()
    if b"-----BEGIN PUBLIC KEY-----" in raw:
        pub = serialization.load_pem_public_key(raw)
        if not isinstance(pub, Ed25519PublicKey):
            raise ValueError(f"{path}: not an Ed25519 public key")
        return crypto.fingerprint(crypto.raw_public(pub))
    if b"-----BEGIN PRIVATE KEY-----" in raw:
        priv = serialization.load_pem_private_key(raw, password=None)
        if not isinstance(priv, Ed25519PrivateKey):
            raise ValueError(f"{path}: not an Ed25519 private key")
        return crypto.fingerprint(crypto.raw_public(priv))
    try:
        decoded = base64.b64decode(raw, validate=True)
    except ValueError as exc:
        raise ValueError(f"{path}: unsupported public key format") from exc
    if len(decoded) != 32:
        raise ValueError(f"{path}: raw Ed25519 public key must be 32 bytes (got {len(decoded)})")
    return crypto.fingerprint(decoded)
