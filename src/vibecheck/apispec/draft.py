# SPDX-License-Identifier: Apache-2.0
"""L4 pure OpenAPI 3.1 drafter from W0 inventory and G1 declarations (docs/08 §11.10; #175)."""

from __future__ import annotations

from typing import Any


def draft_openapi_from_inventory(
    w0_inventory: dict[str, Any],
    *,
    g1_declarations: dict[str, Any] | None = None,
    title: str = "VibeCheck Draft API",
    version: str = "0.1.0",
) -> dict[str, Any]:
    """Draft an OpenAPI 3.1.0 spec with security definitions when the target lacks an OpenAPI spec (§11.10)."""
    g1 = g1_declarations or {}
    auth_scheme_name = str(g1.get("auth_scheme") or "bearerAuth")
    paths: dict[str, dict[str, Any]] = {}

    for ep in w0_inventory.get("endpoints") or []:
        if not isinstance(ep, dict):
            continue
        path_str = str(ep.get("path") or "/")
        if not path_str.startswith("/"):
            path_str = "/" + path_str
        method = str(ep.get("method") or "GET").lower()
        auth_required = bool(ep.get("auth_required", False))

        operation: dict[str, Any] = {
            "summary": f"{method.upper()} {path_str}",
            "security": [{auth_scheme_name: []}] if auth_required else [],
            "responses": {"200": {"description": "OK"}},
        }
        paths.setdefault(path_str, {})[method] = operation

    return {
        "openapi": "3.1.0",
        "info": {"title": title, "version": version},
        "components": {
            "securitySchemes": {
                auth_scheme_name: {
                    "type": "http",
                    "scheme": "bearer",
                }
            }
        },
        "paths": paths,
    }
