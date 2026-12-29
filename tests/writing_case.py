# SPDX-License-Identifier: Apache-2.0
"""TC-012-01 as a test that writes: its control is a PUT by the owner, its test request a DELETE by another tenant, judged
by the row (#349). The main example (docs/schemas/examples/testcase.idor.example.json) only reads since #346, so the tests
of the rules for writes take this one."""
import json
import pathlib

FIXTURE = pathlib.Path(__file__).resolve().parent / "fixtures" / "testcase.cross-tenant-delete.json"


def writing_case() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def put_in(data: dict) -> dict:
    """Make the testcase `data` of a bundle the one that writes, in place."""
    data.clear()
    data.update(writing_case())
    return data
