# SPDX-License-Identifier: Apache-2.0
"""L4 pure OpenAPI 3.1 drafter from W0 inventory and G1 declarations (docs/08 §11.10; #175).

#213: every operation of the draft requires authentication. §11.10 rule 5 takes `security` from the G1 access matrix
and lets an operation be anonymous only when the matrix says so; the matrix (invariants.schema.json) names roles,
resources and actions but no endpoint, so no endpoint can be matched to it here and each one takes the rule's last
branch: authentication required, marked for the G4 reviewer. What the W0 extractor saw is kept as an annotation, it
does not decide (`auth_required: false` or null used to give `security: []`, which makes Schemathesis skip
`ignored_auth` for that operation without a word)."""

from __future__ import annotations

from typing import Any

SECURITY_NOTE_KEY = "x-vibecheck-security"
INVENTORY_AUTH_KEY = "x-vibecheck-inventory-auth-required"
UNMATCHED_DEFAULT_AUTH = "unmatched_default_auth"      # no access-matrix entry names this endpoint: G4 reviews it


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
        seen = ep.get("auth_required")
        operation: dict[str, Any] = {
            "summary": f"{method.upper()} {path_str}",
            "security": [{auth_scheme_name: []}],
            SECURITY_NOTE_KEY: UNMATCHED_DEFAULT_AUTH,
            INVENTORY_AUTH_KEY: seen if isinstance(seen, bool) else None,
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
