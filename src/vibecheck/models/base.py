# SPDX-License-Identifier: Apache-2.0
"""The base of every generated model (pyproject.toml [tool.datamodel-codegen] base-class; docs/08 section 3 rule 4).

JSON Schema allows properties a schema does not list unless it says `additionalProperties: false`, and the validator
(tools/validate_schemas.py, jsonschema) follows that rule. Pydantic's default is to drop them (`extra="ignore"`), which
loses, for example, the `baseline_run_id` that audit-event.schema.json requires of a run_created payload only inside an
`allOf` condition. The generated models that the schema closes still set `extra="forbid"` themselves.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class SchemaModel(BaseModel):
    model_config = ConfigDict(extra="allow")
