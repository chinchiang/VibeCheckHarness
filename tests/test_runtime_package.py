# SPDX-License-Identifier: Apache-2.0
"""#96: the MVP-0 runtime package (src/vibecheck, docs/08 section 1) is importable on its own and has a CLI."""

import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]


def run_cli(*args):
    # Only src/ is on the path, so this cannot pick up tools/ or an installed copy by accident.
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    return subprocess.run([sys.executable, "-m", "vibecheck", *args], cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)


def test_the_runtime_cli_reports_its_version():
    result = run_cli("--version")
    assert (result.returncode, result.stdout, result.stderr) == (0, "vibecheck 0.5.0\n", "")


def test_the_package_version_is_the_project_version():
    # CHANGELOG's version rule keeps toolkit_version and the pyproject version together; the package follows pyproject.
    import importlib
    import importlib.util
    import tomllib

    spec = importlib.util.find_spec("vibecheck")     # pyproject's pytest pythonpath puts src/ first
    assert spec is not None and spec.origin is not None
    assert pathlib.Path(spec.origin).resolve().parent == ROOT / "src" / "vibecheck"
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert importlib.import_module("vibecheck").__version__ == project["version"]
