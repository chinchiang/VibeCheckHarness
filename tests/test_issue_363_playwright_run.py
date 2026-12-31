# SPDX-License-Identifier: Apache-2.0
"""#363, the fourth part: MVP1-X1 with the adapter the roadmap names for it (MVP1-X5: `playwright:api`).

The run of test_issue_363_b6_white_box, whose testcase is sent by Playwright in a tool container: the white-box finding is
CONFIRMED_EXECUTABLE in the report of a COMPLETED run."""

import json

import test_issue_363_b5_white_source as white
from test_issue_310_job_proxy import pytestmark  # noqa: F401 -- the mark skips this file without a proxy
from test_issue_314_http_executor import CASE_PATH
from test_issue_318_playwright_api import by_tool, containers, names_left, shift_the_entry
from test_issue_318_playwright_api import started  # noqa: F401 -- a fixture
from test_issue_318_tool_container import container_test
from test_issue_363_b6_white_box import mvp1_x1


@container_test
def test_the_white_box_finding_is_confirmed_by_a_test_playwright_sent(tmp_path, monkeypatch, capfd, started):  # noqa: F811
    source = white.source

    def as_tool_job(run, path, cluster_id):
        source(run, path, cluster_id)
        if path == CASE_PATH:
            (run.root / path).write_text(json.dumps(by_tool(json.loads((run.root / path).read_text(encoding="utf-8"))), ensure_ascii=False,
                                                    indent=2), encoding="utf-8")
        return path
    monkeypatch.setattr(white, "source", as_tool_job)
    shift_the_entry(monkeypatch)
    run = mvp1_x1(tmp_path, monkeypatch, capfd, "vulnerable", "CONFIRMED_EXECUTABLE", "FAIL")
    assert json.loads((run.root / CASE_PATH).read_text(encoding="utf-8"))["tool_binding"]["adapter"] == "playwright:api"
    # the reads of the baseline and the health, the job, and each of its two replays in a container of its own
    assert len(containers(started)) == 4 and names_left(started) == []
