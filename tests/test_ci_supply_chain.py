# SPDX-License-Identifier: Apache-2.0
"""CI hardening of the 2026-11-22 review (findings E9 and E10).

E9   requirements.lock pinned versions only (docs/09 BL-57): pip accepted any file an index served under a version.
     Both requirement files now list the sha256 of every file of each pinned release (tools/lock_hashes.py) and every
     `pip install -r` in CI passes --require-hashes.
E10  CI checked only that mutation anchors still match (--anchors-only); it never ran a mutation. A pull request now runs
     the lists it touched (tools/changed_mutation_lists.py, job `mutations`), and a weekly workflow runs all of them.

Each test failed before the change and passes after it (tests/mutations/ci_supply_chain.json); see CONTRIBUTING.md."""
import importlib.util
import pathlib
import re

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
LOCKS = ("requirements.lock", "requirements-dev.txt")


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def lh():
    return load("lock_hashes")


@pytest.fixture(scope="module")
def cml():
    return load("changed_mutation_lists")


def workflow(name):
    return yaml.safe_load((ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8"))


def runs(wf):
    return [s["run"] for job in wf["jobs"].values() for s in job["steps"] if "run" in s]


# ================================================================ E9: hashes
@pytest.mark.parametrize("name", LOCKS)
def test_every_pinned_requirement_carries_a_hash(lh, name):
    text = (ROOT / name).read_text(encoding="utf-8")
    assert lh.problems(text) == []
    pins = [e for e in lh.parse(text) if "name" in e]
    assert len(pins) >= 5 and all(e["hashes"] and all(re.fullmatch(r"[0-9a-f]{64}", h) for h in e["hashes"]) for e in pins)
    assert lh.render(lh.parse(text)) == text                  # the file is exactly what the tool writes


def test_the_postgres_driver_is_hashed_and_its_job_cannot_skip(lh):
    """Issue #214: the checkpointer tests run on a real PostgreSQL in their own job. The driver is pinned like every
    other requirement, it stays out of the validator's requirements, and the job fails where the tests would skip."""
    text = (ROOT / "requirements-pg.txt").read_text(encoding="utf-8")
    assert lh.problems(text) == []
    pins = {e["name"]: e for e in lh.parse(text) if "name" in e}
    assert sorted(pins) == ["psycopg", "psycopg-binary"] and all(e["hashes"] for e in pins.values())
    assert lh.render(lh.parse(text)) == text
    assert "psycopg" not in (ROOT / "requirements.txt").read_text(encoding="utf-8")
    assert "psycopg" not in (ROOT / "requirements.lock").read_text(encoding="utf-8")
    job = workflow("validate.yml")["jobs"]["postgres"]
    assert job["env"]["VCH_REQUIRE_POSTGRES"] == "1" and job["env"]["VCH_TEST_POSTGRES_DSN"].startswith("postgresql://")
    steps = [str(s.get("run", "")) for s in job["steps"]]
    assert "services" not in job and "container" not in job              # no image to pin
    assert any("tools/lock_hashes.py --check" in c and "requirements-pg.txt" in c for c in steps)
    assert any("pytest" in c and "tests/test_lgapi_1121_compat.py" in c for c in steps)
    # the seeds of a job that writes (#314); a mutation run without the database would report every one of its lines
    assert job["env"]["VCH_REQUIRE_SCOPE_PROXY"] == "1"
    assert any("pytest" in c and "test_issue_314_local_postgres.py" in c and "test_issue_314_writing_job.py" in c
               and "test_issue_317_snapshots.py" in c and "test_issue_315_created_ids.py" in c
               and "test_issue_315_graphql.py" in c for c in steps)
    for other in (workflow("validate.yml")["jobs"]["mutations"], *workflow("mutations.yml")["jobs"].values()):
        assert other["env"]["VCH_TEST_POSTGRES_DSN"] == job["env"]["VCH_TEST_POSTGRES_DSN"]
        assert any("createdb --owner=vch_test" in str(s.get("run")) for s in other["steps"])
    sources = "".join(p.read_text(encoding="utf-8") for d in ("src", "tools") for p in (ROOT / d).rglob("*.py"))
    assert "import psycopg" not in sources


def test_mitmproxy_has_its_own_environment_and_its_job_cannot_skip(lh):
    """Issue #310: the proxy of a B4 job is installed from its own hashed file into its own environment, and CI runs it."""
    text = (ROOT / "requirements-mitmproxy.txt").read_text(encoding="utf-8")
    assert lh.problems(text) == [] and lh.render(lh.parse(text)) == text
    assert "mitmproxy" in {e["name"] for e in lh.parse(text) if "name" in e}
    for name in ("requirements.txt", "requirements.lock", "requirements-dev.txt", "pyproject.toml"):
        assert "mitmproxy" not in (ROOT / name).read_text(encoding="utf-8"), name
    importing = [p.name for d in ("src", "tools") for p in (ROOT / d).rglob("*.py")
                 if re.search(r"^\s*(from|import) mitmproxy", p.read_text(encoding="utf-8"), re.M)]
    assert importing == ["mitm_process.py"]
    jobs = workflow("validate.yml")["jobs"]
    assert jobs["scope-proxy"]["env"]["VCH_REQUIRE_SCOPE_PROXY"] == "1"
    for tests in ("tests/test_issue_310_job_proxy.py", "tests/test_issue_311_egress.py", "tests/test_issue_312_ownership.py",
                  "tests/test_issue_314_http_executor.py", "tests/test_issue_357_whole_run.py",
                  "tests/test_issue_360_b5_adjudicate.py", "tests/test_issue_361_replay.py",
                 "tests/test_issue_362_b6_report.py", "tests/test_issue_363_seed_threats.py",
                  "tests/test_issue_363_b5_white_source.py", "tests/test_issue_363_b6_white_box.py",
                  "tests/test_issue_372_regression_drafts.py", "tests/test_issue_372_regression_start.py",
                  "tests/test_issue_372_regression_g1.py", "tests/test_issue_372_regression_g3.py",
                  "tests/test_issue_372_regression_b5.py"):
        assert any("pytest" in str(s.get("run")) and tests in s["run"] for s in jobs["scope-proxy"]["steps"])
    for job in (jobs["scope-proxy"], jobs["mutations"], *workflow("mutations.yml")["jobs"].values()):
        steps = [str(s.get("run", "")) for s in job["steps"]]
        assert any("--require-hashes -r requirements-mitmproxy.txt" in c and "VIBECHECK_SCOPE_PROXY_PYTHON=" in c for c in steps)


def test_the_tool_container_is_fetched_by_its_pins_and_its_job_cannot_skip():
    """Issue #318: CI fetches the image and the package a tool container reads by the digests the code pins, checks the
    package before a test sees it, and the job that runs the container fails where it cannot."""
    from vibecheck.sandbox.tool_container import NODE, PLAYWRIGHT_CORE, PLAYWRIGHT_CORE_ENV
    jobs = workflow("validate.yml")["jobs"]
    job = jobs["tool-container"]
    assert job["env"]["VCH_REQUIRE_TOOL_CONTAINER"] == "1" and job["env"]["VCH_REQUIRE_SCOPE_PROXY"] == "1"
    assert job["runs-on"] == "ubuntu-latest" and "if" not in job and "continue-on-error" not in job
    for tests in ("tests/test_issue_318_tool_container.py", "tests/test_issue_318_playwright_api.py", "tests/test_issue_363_playwright_run.py"):
        assert any("pytest" in str(s.get("run")) and tests in s["run"] for s in job["steps"]), tests
    package = f"https://registry.npmjs.org/{PLAYWRIGHT_CORE.name}/-/{PLAYWRIGHT_CORE.name}-{PLAYWRIGHT_CORE.version}.tgz"
    for job in (job, jobs["mutations"], *workflow("mutations.yml")["jobs"].values()):
        fetch = [str(s.get("run", "")) for s in job["steps"] if "docker pull" in str(s.get("run", ""))]
        assert len(fetch) == 1 and not any(s.get("continue-on-error") for s in job["steps"])
        lines = fetch[0].splitlines()
        assert f"docker pull {NODE.reference}" in lines and sum("docker pull" in line for line in lines) == 1
        assert any(package in line and "curl --fail" in line for line in lines)
        assert any(line.startswith(f'echo "{PLAYWRIGHT_CORE.sha512}  ') and line.endswith("| sha512sum --check") for line in lines)
        assert any(f"{PLAYWRIGHT_CORE_ENV}=" in line and "GITHUB_ENV" in line for line in lines)
        assert lines.index(next(line for line in lines if "sha512sum" in line)) < lines.index(next(line for line in lines if "GITHUB_ENV" in line))
        assert any("--require-hashes -r requirements-mitmproxy.txt" in str(s.get("run", "")) for s in job["steps"])


def test_a_pin_without_a_hash_is_reported(lh):
    assert lh.problems("a==1.0\nb==2.0 \\\n    --hash=sha256:" + "0" * 64 + "\n") == ["a==1.0: no --hash line"]
    assert lh.problems("# only a comment\n") == ["no pinned requirement"]
    assert lh.problems("a>=1.0\n")[0].startswith("line 1: not a comment")
    assert lh.problems("    --hash=sha256:" + "0" * 64 + "\n")[0].startswith("line 1:")      # a hash that belongs to no pin
    assert lh.problems("a==1.0 \\\n    --hash=md5:abc\n")[0].startswith("line 2:")


def test_render_keeps_comments_and_sorts_hashes(lh):
    h1, h2 = "b" * 64, "a" * 64
    text = lh.render([{"comment": "# note"}, {"name": "x", "version": "1", "hashes": [h1, h2, h1]}, {"name": "y", "version": "2", "hashes": []}])
    assert text == f"# note\nx==1 \\\n    --hash=sha256:{h2} \\\n    --hash=sha256:{h1}\ny==2\n"
    assert lh.parse(text)[1]["hashes"] == [h2, h1]


def test_ci_installs_every_requirement_file_with_require_hashes():
    seen = 0
    for name in ("validate.yml", "mutations.yml"):
        for cmd in runs(workflow(name)):
            for line in cmd.splitlines():
                if "pip install" in line and " -r " in line:
                    seen += 1
                    assert "--require-hashes" in line, (name, line)
    assert seen >= 7
    validate = [s["run"] for s in workflow("validate.yml")["jobs"]["validate"]["steps"] if "run" in s]    # this job, not another's
    assert any("tools/lock_hashes.py --check requirements.lock requirements-dev.txt" in c for c in validate)


def test_a_dependency_only_some_platforms_need_must_be_pinned(lh):
    """The first hashed lock installed where it was made and failed on three of the four CI platforms of the time: referencing needs
    typing_extensions below Python 3.13 and pytest needs colorama on Windows; neither was pinned."""
    requires = {"referencing": ["attrs>=22.2.0", 'typing-extensions>=4.4.0; python_version < "3.13"'],
                "pytest": ['colorama>=0.4; sys_platform == "win32"', "pluggy<2,>=1.5", 'tomli>=1; python_version < "3.11"'],
                "pytest-xdist": ["pytest>=7.0.0", 'psutil>=3.0; extra == "psutil"']}
    lock = {"referencing": "0.37.0", "attrs": "26.1.0", "pytest": "9.1.1", "pluggy": "1.7.0"}
    got = lh.closure_problems([("requirements.lock", lock)], requires)
    assert got == ["requirements.lock: pytest needs colorama on python 3.11 / win32, which is not pinned in this file or an earlier one",
                   "requirements.lock: pytest needs colorama on python 3.12 / win32, which is not pinned in this file or an earlier one",
                   "requirements.lock: pytest needs colorama on python 3.13 / win32, which is not pinned in this file or an earlier one",
                   "requirements.lock: referencing needs typing-extensions on python 3.11 / linux, which is not pinned in this file or an earlier one",
                   "requirements.lock: referencing needs typing-extensions on python 3.11 / win32, which is not pinned in this file or an earlier one",
                   "requirements.lock: referencing needs typing-extensions on python 3.12 / linux, which is not pinned in this file or an earlier one",
                   "requirements.lock: referencing needs typing-extensions on python 3.12 / win32, which is not pinned in this file or an earlier one"]
    full = dict(lock, typing_extensions="4.16.0", colorama="0.4.6")
    assert lh.closure_problems([("requirements.lock", full)], requires) == []
    # a later file may rely on an earlier one, not the other way round; an extra is not followed
    dev = {"pytest-xdist": "3.8.0"}
    assert lh.closure_problems([("requirements.lock", full), ("requirements-dev.txt", dev)], requires) == []
    assert any("pytest-xdist needs pytest" in m for m in lh.closure_problems([("requirements-dev.txt", dev), ("requirements.lock", full)], requires))
    # a pin outside the required range
    assert lh.closure_problems([("l", dict(full, pluggy="2.0.0"))], requires) == ["l: pytest needs pluggy<2,>=1.5, but pluggy is pinned to 2.0.0"]


def test_the_lock_pins_the_platform_dependent_requirements(lh):
    pins = {lh.norm(e["name"]) for e in lh.parse((ROOT / "requirements.lock").read_text(encoding="utf-8")) if "name" in e}
    assert {"typing-extensions", "colorama"} <= pins
    lint = workflow("validate.yml")["jobs"]["lint"]
    installs = [s["run"] for s in lint["steps"] if "pip install" in str(s.get("run"))]
    assert [("requirements.lock" in c, "requirements-dev.txt" in c) for c in installs] == [(True, False), (False, True)]    # lock first


def test_the_closure_covers_every_platform_the_matrix_installs_on(lh):
    """3.12 lay between the two tested versions and was never installed or run (2026-12-07 review). The matrix now has
    it, and the closure check must evaluate markers for exactly the cells the matrix installs on, or a dependency only
    one version needs is found by a failed CI run instead."""
    matrix = workflow("validate.yml")["jobs"]["validate"]["strategy"]["matrix"]
    assert matrix["python"] == ["3.11", "3.12", "3.13"]
    platform = {"ubuntu-latest": "linux", "windows-latest": "win32"}
    assert sorted(lh.CI_ENVIRONMENTS) == sorted((py, platform[o]) for py in matrix["python"] for o in matrix["os"])


# ================================================================ E10: mutations run in CI
def test_a_list_is_selected_by_its_own_change_or_its_tests(cml):
    lists = {"tests/mutations/a.json": "tests/test_a.py", "tests/mutations/b.json": "tests/test_b.py", "tests/mutations/c.json": None}
    pick = lambda *changed: cml.changed_lists(set(changed), lists)
    assert pick("tests/mutations/a.json") == ["tests/mutations/a.json", "tests/mutations/c.json"]     # c: unreadable -> look at it
    assert pick("tests/test_b.py") == ["tests/mutations/b.json", "tests/mutations/c.json"]
    assert pick("tools/vchlib/checks.py", "README.md") == ["tests/mutations/c.json"]                  # a mutated file selects nothing
    assert cml.changed_lists({"tests/test_a.py", "tests/mutations/b.json"}, {k: v for k, v in lists.items() if v}) == \
        ["tests/mutations/a.json", "tests/mutations/b.json"]


def test_every_list_in_the_repository_names_its_tests(cml):
    lists = cml.all_lists()
    assert len(lists) >= 49 and all(t and (ROOT / t).is_file() for t in lists.values()), {k: v for k, v in lists.items() if not v}
    assert cml.changed_lists(set(), lists) == []
    assert cml.changed_lists({"tests/mutations/ci_supply_chain.json"}, lists) == ["tests/mutations/ci_supply_chain.json"]
    assert "tests/mutations/ci_supply_chain.json" in cml.changed_lists({"tests/test_ci_supply_chain.py"}, lists)


def test_the_pull_request_job_runs_the_touched_lists():
    job = workflow("validate.yml")["jobs"]["mutations"]
    assert job.get("if") == "github.event_name == 'pull_request'"
    checkout = next(s for s in job["steps"] if str(s.get("uses", "")).startswith("actions/checkout@"))
    assert checkout["with"].get("fetch-depth") == 0                # the merge base must be in the clone
    run = job["steps"][-1]["run"]
    assert 'python tools/changed_mutation_lists.py "origin/$BASE_REF"' in run and "python tools/mutation_check.py" in run
    assert "--anchors-only" not in run                         # the mutations are run, not only located
    assert "${{" not in run                                    # the branch name reaches the shell through the environment
    assert job["env"]["BASE_REF"] == "${{ github.base_ref }}"
    assert sorted(job["strategy"]["matrix"]["shard"]) == [0, 1, 2, 3] and "NR % 4 == s" in run


def test_the_mutation_jobs_install_the_development_tools_too():
    """The first run of the job reported typing_ratchet.json as VERIFY: its test needs mypy (requirements-dev.txt), the job
    installed requirements.lock only, the test was skipped and a skipped test catches nothing."""
    for name, job in (("validate.yml", "mutations"), ("mutations.yml", "all-lists")):
        installs = [s["run"] for s in workflow(name)["jobs"][job]["steps"] if "pip install" in str(s.get("run"))
                    and "requirements-mitmproxy.txt" not in s["run"]]          # an environment of its own
        assert [("requirements.lock" in c, "requirements-dev.txt" in c) for c in installs] == [(True, False), (False, True)], name


def test_the_weekly_workflow_runs_every_list():
    wf = workflow("mutations.yml")
    on = wf.get("on") or wf.get(True)                          # YAML 1.1 reads the key `on` as true
    assert "schedule" in on and "workflow_dispatch" in on
    run = wf["jobs"]["all-lists"]["steps"][-1]["run"]
    assert "python tools/changed_mutation_lists.py --all" in run and "python tools/mutation_check.py" in run
    assert wf["permissions"] == {"contents": "read"}


def test_the_documents_say_so():
    c = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    assert "python tools/lock_hashes.py requirements.lock requirements-dev.txt" in c and "**CI 會執行突變清單**" in c
    row = next(ln for ln in (ROOT / "docs" / "09-backlog.md").read_text(encoding="utf-8").splitlines() if ln.startswith("| BL-57 |"))
    assert "`tools/lock_hashes.py`" in row and "已完成" in row and "不能證明檔案無害" in row
