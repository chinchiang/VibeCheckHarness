# SPDX-License-Identifier: Apache-2.0
"""Wheel build hook: ship docs/schemas/*.schema.json inside the package as vibecheck/schemas (review 2026-12-07, R9).

The schemas stay in docs/schemas, the single source of truth; nothing is copied into src. Only the schema files go in:
not the examples, not the README.
"""

from pathlib import Path
from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class SchemaHook(BuildHookInterface):  # type: ignore[type-arg]
    def initialize(self, version: str, build_data: dict[str, Any]) -> None:
        schemas = sorted((Path(self.root) / "docs" / "schemas").glob("*.schema.json"))
        if not schemas:
            raise RuntimeError("docs/schemas holds no *.schema.json: the wheel would validate nothing")
        for path in schemas:
            build_data["force_include"][str(path)] = f"vibecheck/schemas/{path.name}"
