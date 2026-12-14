# SPDX-License-Identifier: Apache-2.0
"""Review 2026-12-07, R9 and R10: the runtime installs and runs outside the repository, its configuration directory is
a parameter, and the MVP-0a command no longer calls itself `vibecheck`.

The wheel tests build with pip (which fetches the pinned build backend). Without network that fails: on CI it is a
failure, elsewhere those tests are skipped with pip's message.
"""

import json
import os
import pathlib
import shutil
import site
import subprocess
import sys
import zipfile

import pytest
from test_gate_writer import RUN_ID, T0, T1, fresh_engagement, key
from test_run_init import ROOT, bundle_copy

from vibecheck import __main__ as cli
from vibecheck.audit import AuditWriter, LocalCountersigner
from vibecheck.gates import verify_g0a
from vibecheck.models import records
from vibecheck.runs.claim import claim_run
from vibecheck.runs.manifest import CONFIG_FILES, config_dir_of, init_run, start_audit_log

SCHEMA_FILES = sorted((ROOT / "docs" / "schemas").glob("*.schema.json"))
COMMIT = "0123456789abcdef0123456789abcdef01234567"


def run(argv, **kwargs):
    return subprocess.run([str(a) for a in argv], capture_output=True, text=True, timeout=600, **kwargs)


@pytest.fixture(scope="module")
def wheel(tmp_path_factory):
    out = tmp_path_factory.mktemp("wheel")
    built = run([sys.executable, "-m", "pip", "wheel", "--no-deps", "--wheel-dir", out, ROOT], cwd=out)
    if built.returncode != 0:
        message = "the wheel did not build: " + (built.stdout + built.stderr)[-1500:]
        if os.environ.get("CI"):
            pytest.fail(message)
        pytest.skip(message)
    wheels = list(out.glob("*.whl"))
    assert len(wheels) == 1, wheels
    return wheels[0]


@pytest.fixture(scope="module")
def installed(wheel, tmp_path_factory):
    """A fresh virtual environment with the wheel in it; the dependencies come from the interpreter running the tests.
    --system-site-packages gives the base interpreter's packages, which is not the same thing when the tests themselves
    run in a virtual environment: a .pth file adds the running interpreter's site-packages."""
    venv = tmp_path_factory.mktemp("venv")
    made = run([sys.executable, "-m", "venv", "--system-site-packages", venv])
    assert made.returncode == 0, made.stderr
    scripts = venv / ("Scripts" if os.name == "nt" else "bin")
    python = scripts / ("python.exe" if os.name == "nt" else "python")
    purelib = run([python, "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"])
    assert purelib.returncode == 0, purelib.stderr
    pathlib.Path(purelib.stdout.strip(), "running_interpreter.pth").write_text("\n".join(site.getsitepackages()) + "\n", encoding="utf-8")
    done = run([python, "-m", "pip", "install", "--no-deps", "--no-index", wheel])
    assert done.returncode == 0, done.stdout + done.stderr
    return python, scripts / ("vibecheck.exe" if os.name == "nt" else "vibecheck")


def outside(tmp_path):
    """Run from a directory that is not the repository, without the repository on the path."""
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    return {"cwd": tmp_path, "env": env}


def test_the_distribution_is_called_vibecheck_harness(wheel):
    assert wheel.name.startswith("vibecheck_harness-") and "design" not in wheel.name
    with zipfile.ZipFile(wheel) as archive:
        metadata = next(n for n in archive.namelist() if n.endswith(".dist-info/METADATA"))
        assert "\nName: vibecheck-harness\n" in archive.read(metadata).decode("utf-8")


def test_the_wheel_carries_exactly_the_schemas(wheel):
    with zipfile.ZipFile(wheel) as archive:
        names = archive.namelist()
        shipped = sorted(n for n in names if n.startswith("vibecheck/schemas/"))
        assert shipped == [f"vibecheck/schemas/{p.name}" for p in SCHEMA_FILES] and len(shipped) >= 36
        for path in SCHEMA_FILES:
            assert archive.read(f"vibecheck/schemas/{path.name}") == path.read_bytes(), path.name
    tops = {n.split("/")[0] for n in names}
    assert tops == {"vibecheck", next(t for t in tops if t.endswith(".dist-info"))}, tops     # no tools, tests or docs
    assert not [n for n in names if "example" in n]


def test_the_wheel_installs_a_vibecheck_command(wheel):
    with zipfile.ZipFile(wheel) as archive:
        entry = next((n for n in archive.namelist() if n.endswith("entry_points.txt")), None)
        assert entry is not None, "the wheel declares no entry points"
        assert "vibecheck = vibecheck.__main__:main" in archive.read(entry).decode("utf-8").splitlines()


def test_the_installed_command_runs_outside_the_repository(installed, tmp_path):
    python, command = installed
    version = run([command, "--version"], **outside(tmp_path))
    assert (version.returncode, version.stderr) == (0, ""), version.stderr
    assert version.stdout.startswith("vibecheck ")
    where = run([python, "-c", "import vibecheck.models.records as r; print(r.__file__); print(r.SCHEMAS)"], **outside(tmp_path))
    assert where.returncode == 0, where.stderr
    module, schemas = map(pathlib.Path, where.stdout.split())
    assert ROOT not in module.parents, f"the repository copy was imported: {module}"
    assert schemas == module.parents[1] / "schemas", "the installed package did not use its own schemas"


def test_the_installed_command_writes_the_same_run_record_as_the_checkout(installed, tmp_path):
    _, command = installed
    root = bundle_copy(tmp_path)
    out = tmp_path / "run.json"
    done = run([command, "run", "init", "--root", root, "--run-id", "run-2026-12-08-wheel", "--repo-commit", COMMIT,
                "--trigger", "manual", "--out", out], **outside(tmp_path))
    assert (done.returncode, done.stderr) == (0, ""), done.stdout + done.stderr
    expected = init_run(root, run_id="run-2026-12-08-wheel", repo_commit=COMMIT, trigger="manual", plan="white_box")
    assert json.loads(out.read_text(encoding="utf-8")) == expected


# --- where the schemas are found ---------------------------------------------------------------------------------------

def tree(tmp_path, *, packaged, checkout):
    module = tmp_path / "repo" / "src" / "vibecheck" / "models" / "records.py"
    module.parent.mkdir(parents=True)
    for wanted, directory in ((packaged, module.parents[1] / "schemas"), (checkout, tmp_path / "repo" / "docs" / "schemas")):
        if wanted:
            directory.mkdir(parents=True)
            (directory / "run.schema.json").write_text("{}", encoding="utf-8")
    return module


def test_the_packaged_schemas_come_first(tmp_path):
    module = tree(tmp_path, packaged=True, checkout=True)
    assert records.schema_dir(module) == module.parents[1] / "schemas"


def test_a_checkout_uses_docs_schemas(tmp_path):
    module = tree(tmp_path, packaged=False, checkout=True)
    assert records.schema_dir(module) == tmp_path / "repo" / "docs" / "schemas"
    assert records.SCHEMAS == ROOT / "docs" / "schemas"            # this checkout has no second copy
    assert not (ROOT / "src" / "vibecheck" / "schemas").exists()


def test_an_empty_package_directory_does_not_hide_the_checkout(tmp_path):
    module = tree(tmp_path, packaged=False, checkout=True)
    (module.parents[1] / "schemas").mkdir()
    assert records.schema_dir(module) == tmp_path / "repo" / "docs" / "schemas"


def test_no_schemas_anywhere_is_an_error_that_says_where_it_looked(tmp_path):
    module = tree(tmp_path, packaged=False, checkout=False)
    with pytest.raises(FileNotFoundError, match="no JSON Schemas found") as caught:
        records.schema_dir(module)
    assert str(module.parents[1] / "schemas") in str(caught.value)


# --- the configuration directory ---------------------------------------------------------------------------------------

def moved_config(tmp_path, to="cfg/alt"):
    root = fresh_engagement(tmp_path)
    shutil.copytree(root / "docs" / "examples", root / to)
    return root


def init(root, **kwargs):
    return init_run(root, run_id=RUN_ID, repo_commit=COMMIT, trigger="manual", plan="white_box", **kwargs)


def test_the_run_record_pins_the_configuration_directory_it_was_given(tmp_path):
    root = moved_config(tmp_path)
    default = init(root)
    models, engagement = root / "cfg" / "alt" / "models.yaml", root / "cfg" / "alt" / "engagement.yaml"
    models.write_text(models.read_text(encoding="utf-8") + "\nx_edited_copy: true\n", encoding="utf-8")
    engagement.write_text(engagement.read_text(encoding="utf-8").replace("engagement_id: eng-", "engagement_id: eng-alt-", 1), encoding="utf-8")
    try:
        record = init(root, config_dir="cfg/alt")
    except Exception as exc:  # noqa: BLE001 - not being able to name the directory is the defect
        pytest.fail(f"init_run does not take a configuration directory: {exc!r}")
    assert {key: record["config_refs"][key]["path"] for key in CONFIG_FILES} == {
        key: f"cfg/alt/{name}" for key, name in CONFIG_FILES.items()}
    assert config_dir_of(record) == "cfg/alt"
    assert record["config_refs"]["agents"]["sha256"] == default["config_refs"]["agents"]["sha256"]         # the same content
    assert record["config_refs"]["models"]["sha256"] != default["config_refs"]["models"]["sha256"]         # the edited copy
    assert record["engagement_id"] == default["engagement_id"].replace("eng-", "eng-alt-", 1)
    assert init(root, config_dir="cfg/alt/")["config_refs"] == record["config_refs"]                       # one spelling


def test_the_default_configuration_directory_is_unchanged(tmp_path):
    root = moved_config(tmp_path)
    record = init(root)
    assert record == init(root, config_dir="docs/examples")
    assert record["config_refs"]["models"]["path"] == "docs/examples/models.yaml"
    assert config_dir_of(record) == "docs/examples"


@pytest.mark.parametrize("how", ["dotdot", "absolute", "symlink", "missing", "file"])
def test_a_configuration_directory_outside_the_root_is_refused(tmp_path, how):
    root = moved_config(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    shutil.copytree(root / "docs" / "examples", elsewhere)
    if how == "symlink":
        (root / "cfg" / "linked").symlink_to(elsewhere, target_is_directory=True)
    given = {"dotdot": "../elsewhere", "absolute": str(elsewhere), "symlink": "cfg/linked", "missing": "cfg/nowhere",
             "file": "cfg/alt/models.yaml"}[how]
    try:
        init(root, config_dir=given)
    except Exception as exc:  # noqa: BLE001 - the kind and the message are what is asserted
        assert isinstance(exc, ValueError) and "is not a directory inside" in str(exc), repr(exc)
    else:
        pytest.fail(f"{given!r} was accepted as the configuration directory")
    out, code = tmp_path / "run.json", None
    try:
        cli.main(["run", "init", "--root", str(root), "--config-dir", given, "--run-id", RUN_ID, "--repo-commit", COMMIT,
                  "--trigger", "manual", "--out", str(out)])
    except SystemExit as stopped:
        code = stopped.code
    except Exception as exc:  # noqa: BLE001
        pytest.fail(f"the command line let {given!r} through to a traceback: {exc!r}")
    assert code == 2 and not out.exists()


def test_the_cli_passes_the_configuration_directory_on(tmp_path):
    root, out = moved_config(tmp_path), tmp_path / "run.json"
    assert cli.main(["run", "init", "--root", str(root), "--config-dir", "cfg/alt", "--run-id", RUN_ID, "--repo-commit", COMMIT,
                     "--trigger", "manual", "--out", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8")) == init(root, config_dir="cfg/alt")


def test_g0a_reads_the_directory_the_run_was_started_with(tmp_path):
    root = moved_config(tmp_path)
    record = init(root, config_dir="cfg/alt")
    writer = AuditWriter(tmp_path / "audit.jsonl", run_id=RUN_ID, engagement_id=record["engagement_id"],
                         data_class=record["data_class"])
    z3 = LocalCountersigner(tmp_path / "z3-state.json", key("z3_executor"))
    start_audit_log(writer, record, at=T0, countersigner=z3, allow_test_keys=True)
    claim_run(writer, record, person_id="alice", role="test_lead", key=key("alice"), at=T0, countersigner=z3, allow_test_keys=True)
    # the default directory now holds an engagement nobody signed: reading it would fail the gate
    default = root / "docs" / "examples" / "engagement.yaml"
    default.write_text(default.read_text(encoding="utf-8").replace("engagement_id: eng-", "engagement_id: eng-tampered-", 1), encoding="utf-8")
    gate_record = verify_g0a(root, writer, record, gate_record_id="GR-G0a-alt", opened_at=T0, at=T1, countersigner=z3,
                             allow_test_keys=True)
    assert gate_record["outcome"] == "VERIFIED" and gate_record["engagement_id"] == record["engagement_id"]


def test_a_run_record_naming_two_configuration_directories_is_refused(tmp_path):
    record = init(moved_config(tmp_path))
    record["config_refs"]["tools"]["path"] = "cfg/alt/tools.yaml"
    with pytest.raises(ValueError, match="more than one configuration directory"):
        config_dir_of(record)


# --- R10: the MVP-0a command has its own name -----------------------------------------------------------------------------

def test_the_mvp0a_command_does_not_call_itself_vibecheck():
    shown = run([sys.executable, ROOT / "tools" / "mvp0a_cli.py", "--help"])
    assert shown.returncode == 0, shown.stderr
    assert shown.stdout.split()[:2] == ["usage:", "vibecheck-mvp0a"], shown.stdout[:200]
    runtime = run([sys.executable, "-m", "vibecheck", "--help"], env={**os.environ, "PYTHONPATH": str(ROOT / "src")})
    assert runtime.stdout.split()[:2] == ["usage:", "vibecheck"]
